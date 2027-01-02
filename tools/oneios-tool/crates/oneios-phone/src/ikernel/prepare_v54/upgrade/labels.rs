//! Populate Android's own restorecon cache while One UI / MagicOS is up. A failure elsewhere
//! in init's recursive /data pass can prevent it from saving even this subtree's
//! digest. Never manufacture security.sehash or force a walk past a matching one.
use super::{build_arg, directory, guest, optional, regular, source_build, stopped};
use crate::adb::STAGE;
use anyhow::{ensure, Context, Result};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const RECORD: &str = ".oneios-restorecon";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Check,
    Prepare,
    Repair,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn has_stage_mount(stage: &str, mounts: &str) -> bool {
    mounts
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .any(|m| m == stage || m.strip_prefix(stage).is_some_and(|rest| rest.starts_with('/')))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn no_mounts(stage: &Path) -> Result<()> {
    let stage = stage.to_str().context("stage path")?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    ensure!(!has_stage_mount(stage, &mounts), "something is mounted in the OneiOS stage. Restart the phone first");
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn no_mounts(_: &Path) -> Result<()> {
    Ok(())
}

fn find_old_slots(stage: &Path) -> Result<Vec<PathBuf>> {
    let mut slots = Vec::new();
    for entry in fs::read_dir(stage)? {
        let entry = entry?;
        if entry.file_name().to_str().and_then(|s| s.strip_prefix(".v54-")).is_some_and(|s| build_arg(s).is_ok()) {
            slots.push(entry.path());
        }
    }
    slots.sort();
    Ok(slots)
}

pub(in crate::ikernel::prepare_v54) fn labels_pending(stage: &Path) -> bool {
    run(stage, Action::Check)
}

/// Called under the stage lock after verification and publication at the final
/// name. Contexts are path-specific. Labeling is independent of guest readiness.
pub(in crate::ikernel::prepare_v54) fn refresh_labels(stage: &Path, repair: bool) {
    run(stage, if repair { Action::Repair } else { Action::Prepare });
}

fn run(stage: &Path, action: Action) -> bool {
    if !cfg!(target_os = "android") || stage != Path::new(STAGE) {
        return false;
    }
    // The fingerprint schedules another platform check after an OTA. Only
    // Android can decide whether the stored digest matches its current rules.
    let build = Command::new("/system/bin/getprop")
        .arg("ro.build.fingerprint")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| oneios_common::sha256_hex(&out.stdout))
        .unwrap_or_default();
    let result = refresh_roots(stage, 0, action, &build, digest_present, |root| {
        restore(root, Path::new("/system/bin/restorecon"), digest_present)
    });
    result.unwrap_or_else(|err| {
        if action != Action::Check {
            eprintln!("iKernel: skipping Android label cache: {err:#}");
        }
        false
    })
}

fn refresh_roots(
    stage: &Path,
    owner: u32,
    action: Action,
    build: &str,
    digest: impl Fn(&File) -> Result<()>,
    mut restore: impl FnMut(&Path) -> Result<()>,
) -> Result<bool> {
    let base = directory(stage)?;
    ensure!(base.uid() == owner && base.mode() & 0o022 == 0, "unsafe stage");
    stopped(stage)?;
    no_mounts(stage)?;
    let active = stage.join("ikernel-root");
    let verified_inode = |root: &Path| -> Result<u64> {
        let meta = directory(root)?;
        ensure!(meta.uid() == owner && meta.mode() & 0o022 == 0 && meta.dev() == base.dev(), "unsafe root");
        regular(&root.join(".system-volume"))?;
        regular(&root.join("private/var/.data-volume"))?;
        Ok(meta.ino())
    };
    let active_inode = verified_inode(&active)?;
    // Guest installation publishes its stamp before this pass, including on
    // standalone installs. A change to its contents resets the retry budget.
    let stamp = active.join(guest::STAMP);
    let guest = if optional(&stamp)?.is_some() {
        ensure!(regular(&stamp)? <= 4096, "invalid guest stamp");
        oneios_common::sha256_file(&stamp)?.1
    } else {
        String::new()
    };
    let mut pending = false;
    let mut apply = |root: &Path, inode: u64| -> Result<()> {
        // The record stays beside this path even if selection swaps the roots.
        let key = format!("{build} {guest} {inode}");
        let record = root.parent().unwrap().join(RECORD);
        let previous = match optional(&record)? {
            None => String::new(),
            Some(m) => {
                ensure!(
                    m.uid() == owner && m.mode() & 0o022 == 0 && m.nlink() == 1 && regular(&record)? <= 256,
                    "unsafe Android label record"
                );
                fs::read_to_string(&record)?
            }
        };
        if action != Action::Repair
            && (previous == format!("deferred {key}")
                || previous == format!("present {key}") && digest(&File::open(root)?).is_ok())
        {
            return Ok(());
        }
        pending = true;
        if action == Action::Check {
            return Ok(());
        }
        // Reserve this attempt before starting the possibly long walk. A kill
        // or reboot leaves one retry, just like a nonzero exit or missing xattr.
        let save = |state: &str| -> Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let tmp = record.with_extension("tmp");
            let _ = fs::remove_file(&tmp);
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            f.write_all(format!("{state} {key}").as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &record).with_context(|| format!("renaming {} to {}", tmp.display(), record.display()))
        };
        let retry = action != Action::Repair && previous == format!("retry {key}");
        save(if retry { "deferred" } else { "retry" })?;
        let target = if root == active { "iKernel" } else { "the saved iOS copy" };
        println!("CHECKING: Checking Android SELinux labels for {target}. This can take several minutes…");
        match restore(root) {
            Ok(()) => {
                println!("iKernel: security.sehash present for {}. Android checks the match at boot.", root.display());
                save("present")?;
            }
            Err(err) => {
                eprintln!("iKernel: Android label cache unavailable for {}: {err:#}", root.display());
            }
        }
        Ok(())
    };
    apply(&active, active_inode)?;
    // A retained rollback copy can be just as large as the active installation.
    for slot in find_old_slots(stage)? {
        let Ok(meta) = directory(&slot) else { continue };
        if meta.uid() != owner || meta.mode() & 0o077 != 0 || meta.dev() != base.dev() {
            continue;
        }
        let root = slot.join("root");
        if source_build(stage, &root).is_ok() {
            if let Err(err) = verified_inode(&root).and_then(|inode| apply(&root, inode)) {
                if action != Action::Check {
                    eprintln!("iKernel: skipping Android label cache for {}: {err:#}", root.display());
                }
            }
        }
    }
    Ok(pending)
}

fn restore(root: &Path, tool: &Path, digest: impl FnOnce(&File) -> Result<()>) -> Result<()> {
    let dir = File::open(root)?;
    let mut child = Command::new(tool)
        .arg("-R")
        .arg(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running Android restorecon")?;
    // Toybox prints a path and errno. Drain other implementations' diagnostics
    // too, but never buffer the whole walk or log guest-controlled names.
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut message = Vec::new();
    let _ = stderr.by_ref().take(2048).read_to_end(&mut message);
    let _ = io::copy(&mut stderr, &mut io::sink());
    let status = child.wait()?;
    if !status.success() {
        let message = String::from_utf8_lossy(&message);
        let reason = message.lines().filter_map(|line| line.rsplit_once(": ")).map(|(_, msg)| msg).find(|msg| {
            matches!(
                *msg,
                "Permission denied"
                    | "Operation not permitted"
                    | "Operation not supported"
                    | "Read-only file system"
                    | "No space left on device"
                    | "No such file or directory"
                    | "Invalid argument"
                    | "Input/output error"
                    | "No data available"
            )
        });
        anyhow::bail!("restorecon failed ({status}): {}", reason.unwrap_or("see Android SELinux log"));
    }
    // libselinux can report a failed setxattr only to logcat and return success.
    digest(&dir)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn digest_present(dir: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is held open and a zero-size query needs no output buffer.
    let len = unsafe { libc::fgetxattr(dir.as_raw_fd(), c"security.sehash".as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 {
        return Err(io::Error::last_os_error()).context("reading security.sehash");
    }
    ensure!(len == 20, "unexpected security.sehash length {len}");
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn digest_present(_: &File) -> Result<()> {
    anyhow::bail!("security.sehash unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikernel::prepare_v54::{guest, tests::fixture};
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    fn install(root: &Path) {
        fs::create_dir_all(root.join("private/var")).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join(".system-volume"), b"").unwrap();
        fs::write(root.join("private/var/.data-volume"), b"").unwrap();
    }

    fn fixture_profile_24c69() -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../profiles/ios-27.3-iPhone18,2.toml")
            .canonicalize()
            .unwrap();
        fs::read_to_string(path).unwrap()
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn detects_mounts_on_or_under_the_stage_only() {
        let stage = "/data/local/tmp/oneios";
        let other = format!(
            "1 0 8:1 / /data rw - ext4 /dev/block/data rw\n\
             2 1 8:1 {stage} {stage}-backup rw - ext4 /dev/block/data rw\n"
        );
        assert!(!has_stage_mount(stage, &other));
        for suffix in ["", "/ikernel-root/private/var", "/.v54-24C69/root"] {
            let mounts = format!("{other}3 1 8:1 /src {stage}{suffix} rw - ext4 /dev/block/data rw\n");
            assert!(has_stage_mount(stage, &mounts), "{stage}{suffix}");
        }
    }

    #[test]
    fn a_current_guest_recovers_after_interruption_without_repeating_completed_work() {
        let (stage, _guard) = fixture();
        let owner = stage.metadata().unwrap().uid();
        let root = stage.join("ikernel-root");
        install(&root);
        let stamp = root.join(guest::STAMP);
        fs::create_dir_all(stamp.parent().unwrap()).unwrap();
        fs::write(&stamp, b"installed").unwrap();
        let check = |build, present: bool| {
            refresh_roots(
                &stage,
                owner,
                Action::Check,
                build,
                |_| {
                    ensure!(present, "digest lost");
                    Ok(())
                },
                |_| panic!("read-only preflight ran restorecon"),
            )
            .unwrap()
        };
        assert!(check("android", true));
        assert!(!stage.join(RECORD).exists());
        let mut interrupted = Vec::new();
        refresh_roots(
            &stage,
            owner,
            Action::Prepare,
            "android",
            |_| Ok(()),
            |_| {
                interrupted = fs::read(stage.join(RECORD))?;
                Ok(())
            },
        )
        .unwrap();
        assert!(!check("android", true));
        fs::write(stage.join(RECORD), &interrupted).unwrap();
        assert!(check("android", true));
        assert_eq!(fs::read(stage.join(RECORD)).unwrap(), interrupted);
        assert!(refresh_roots(&stage, owner, Action::Prepare, "android", |_| Ok(()), |_| Ok(())).unwrap());
        assert!(!check("android", true));
        assert!(
            !refresh_roots(&stage, owner, Action::Prepare, "android", |_| Ok(()), |_| panic!("repeat walk")).unwrap()
        );
        assert!(check("android", false));
        assert!(check("ota", true));
        fs::write(&stamp, b"updated").unwrap();
        assert!(check("android", true));
        fs::write(&stamp, b"installed").unwrap();
        fs::rename(&root, stage.join("previous")).unwrap();
        install(&root);
        fs::create_dir_all(stamp.parent().unwrap()).unwrap();
        fs::write(stamp, b"installed").unwrap();
        assert!(check("android", true));
    }

    #[test]
    fn persistent_errors_get_one_retry_and_do_not_block_explicit_repair() {
        let (stage, _guard) = fixture();
        let owner = stage.metadata().unwrap().uid();
        install(&stage.join("ikernel-root"));
        let attempt = |action, build| {
            let mut called = false;
            let pending = refresh_roots(&stage, owner, action, build, digest_present, |_| {
                called = true;
                anyhow::bail!("read-only filesystem")
            })
            .unwrap();
            (pending, called)
        };
        assert_eq!(attempt(Action::Prepare, "android"), (true, true));
        assert_eq!(attempt(Action::Check, "android"), (true, false));
        assert_eq!(attempt(Action::Prepare, "android"), (true, true));
        assert_eq!(attempt(Action::Check, "android"), (false, false));
        assert_eq!(attempt(Action::Prepare, "android"), (false, false));
        assert_eq!(attempt(Action::Check, "ota"), (true, false));
        assert_eq!(attempt(Action::Repair, "android"), (true, true));
    }

    #[test]
    fn only_the_published_root_and_verified_private_copies_are_labeled() {
        let (stage, _guard) = fixture();
        let active = stage.join("ikernel-root");
        let slot = stage.join(".v54-24C69");
        let copy = slot.join("root");
        fs::DirBuilder::new().mode(0o700).create(&slot).unwrap();
        install(&active);
        install(&copy);
        let tree = copy.join(guest::TREE);
        fs::create_dir_all(tree.parent().unwrap()).unwrap();
        fs::write(&tree, b"fixture").unwrap();
        let (size, hash) = oneios_common::sha256_file(&tree).unwrap();
        fs::create_dir_all(copy.join("System/Library/CoreServices")).unwrap();
        fs::write(
            copy.join("System/Library/CoreServices/SystemVersion.plist"),
            r#"<plist version="1.0"><dict><key>ProductBuildVersion</key><string>24C69</string></dict></plist>"#,
        )
        .unwrap();
        let firmware = slot.join("firmware");
        fs::DirBuilder::new().mode(0o700).create(&firmware).unwrap();
        let raw_profile = fixture_profile_24c69();
        let parsed = crate::ikernel::prepare_v54::upgrade::profile::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../../profiles/ios-27.3-iPhone18,2.toml")
                .canonicalize()
                .unwrap(),
        )
        .unwrap();
        let profile = raw_profile
            .replace(&parsed.members[0].size.to_string(), &size.to_string())
            .replace(&parsed.members[0].sha, &hash);
        fs::write(firmware.join("profile.toml"), profile).unwrap();
        install(&stage.join("custom"));
        install(&stage.join(".ikernel-prepare/root"));
        symlink(&slot, stage.join(".v54-99X2")).unwrap();
        let run = |fail: &Path| {
            let mut calls = Vec::new();
            refresh_roots(
                &stage,
                stage.metadata().unwrap().uid(),
                Action::Prepare,
                "phone",
                |_| Ok(()),
                |root| {
                    calls.push(root.to_owned());
                    ensure!(root != fail, "unavailable");
                    Ok(())
                },
            )
            .unwrap();
            calls
        };
        assert_eq!(run(&active), [active.clone(), copy.clone()]);
        assert_eq!(run(&active), std::slice::from_ref(&active));
        assert!(run(&active).is_empty());
        fs::remove_file(slot.join(RECORD)).unwrap();
        assert_eq!(run(&copy), std::slice::from_ref(&copy));
        fs::write(tree, b"unverified").unwrap();
        assert!(run(&copy).is_empty());
    }

    #[test]
    fn redirected_incomplete_or_writable_roots_and_uncertain_sessions_are_untouched() {
        let (stage, _guard) = fixture();
        let owner = stage.metadata().unwrap().uid();
        let root = stage.join("ikernel-root");
        let outside = stage.join("custom");
        let refused = || {
            assert!(refresh_roots(&stage, owner, Action::Prepare, "phone", digest_present, |_| panic!(
                "unsafe restorecon"
            ))
            .is_err())
        };
        install(&outside);
        symlink(&outside, &root).unwrap();
        refused();
        fs::remove_file(&root).unwrap();
        fs::create_dir(&root).unwrap();
        refused();
        install(&root);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o775)).unwrap();
        refused();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(outside.join(".system-volume"), stage.join(RECORD)).unwrap();
        refused();
        assert!(stage.join(RECORD).is_symlink());
        fs::remove_file(stage.join(RECORD)).unwrap();
        fs::create_dir(stage.join("session")).unwrap();
        symlink(root.join(".system-volume"), stage.join("session/xnuhost.pid")).unwrap();
        refused();
    }

    #[test]
    fn android_checks_the_digest_and_command_success_alone_is_insufficient() {
        let (stage, _guard) = fixture();
        let root = stage.join("ikernel-root");
        install(&root);
        let tool = stage.join("restorecon");
        fs::write(
            &tool,
            r#"#!/bin/sh
[ "$#" = 2 ] && [ "$1" = -R ] && [ "$2" = "${0%/*}/ikernel-root" ] || exit 2
"#,
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        restore(&root, &tool, |dir| {
            assert_eq!(dir.metadata()?.ino(), root.metadata()?.ino());
            Ok(())
        })
        .unwrap();
        assert!(restore(&root, &tool, digest_present).unwrap_err().to_string().contains("security.sehash"));
        fs::write(&tool, "#!/bin/sh\necho 'restorecon: /private/guest-name: Permission denied' >&2\nexit 1\n").unwrap();
        let error = restore(&root, &tool, |_| Ok(())).unwrap_err().to_string();
        assert!(error.contains("Permission denied") && !error.contains("guest-name"), "{error}");
        fs::write(&tool, "#!/bin/sh\necho 'restorecon: /guest: unknown private name' >&2\nexit 1\n").unwrap();
        let error = restore(&root, &tool, |_| Ok(())).unwrap_err().to_string();
        assert!(error.contains("exit status") && !error.contains("private"), "{error}");
        fs::remove_file(&tool).unwrap();
        assert!(restore(&root, &tool, |_| Ok(())).is_err());
    }
}
