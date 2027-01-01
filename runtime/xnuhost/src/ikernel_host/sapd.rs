// SPDX-License-Identifier: MIT
//! Session-only mounts for the owner-staged iOS storefront, Anisette, and Apple ID compat services.
//! No guest runs during installation.
use crate::config::Config;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use xh_core::{loge, logi};

fn disabled_by_boot_arg(args: &str) -> Option<&'static str> {
    ["oneios-service-addon", "oneios-sapd-inject", "sheng-gpu-addon"]
        .into_iter()
        .find(|key| crate::config::boot_arg_is_zero(args, key))
}

#[cfg(test)]
fn enabled(program: &str, args: &str) -> bool {
    program == super::options::DEFAULT_PROGRAM && disabled_by_boot_arg(args).is_none()
}

#[cfg(test)]
fn should_start(mode: Option<&str>, runtime: &str, image: &str, program: &str, args: &str, local_ns: bool) -> bool {
    mode == Some("ikernel")
        && (local_ns || (runtime == "/data/runtime" && image == "/data/image"))
        && program == super::options::DEFAULT_PROGRAM
        && disabled_by_boot_arg(args).is_none()
}

fn staged_kit_dir(image: &Path) -> Option<PathBuf> {
    let kit = image.parent()?.join("sapd-kit");
    kit.join("sapd-ios").is_file().then_some(kit)
}

fn has_any_source(image: &Path, kit: Option<&Path>, runtime: &Path) -> bool {
    image.join("kernel.kc.gpuaddon").is_file()
        || image.join("overlay/userland/sapd/oneios/enabled/sapd").is_file()
        || kit.is_some()
        || runtime.join("kernel/gpuaddon").is_file()
        || runtime.join("kernel/24C69/gpuaddon").is_file()
        || runtime.join("kernel/24A446/gpuaddon").is_file()
}

pub(super) fn start(config: &Config) -> Option<Session> {
    // Bind mounts belong exclusively to a private mount namespace: either the OneOS switch
    // namespace (`/data/runtime` + `/data/image`) or a local takeover stage that opts into
    // `ONEIOS_NATIVE_SAPD_LOCAL=1` so xnuhost creates its own private mount namespace first.
    let local_ns = std::env::var("ONEIOS_NATIVE_SAPD_LOCAL").as_deref() == Ok("1");
    let mode = std::env::var("ONEIOS_MODE").ok();
    if mode.as_deref() != Some("ikernel")
        || (!local_ns && (config.runtime != "/data/runtime" || config.image != "/data/image"))
    {
        return None;
    }
    if config.ikernel.program != super::options::DEFAULT_PROGRAM {
        logi!("ikernel: sapd: off (custom program {})", config.ikernel.program);
        return None;
    }
    if let Some(key) = disabled_by_boot_arg(&config.boot_args) {
        logi!("ikernel: sapd: off (disabled by {key}=0)");
        return None;
    }
    match prepare(config, local_ns) {
        Ok(session) => session,
        Err(err) => {
            loge!("ikernel: sapd: unavailable: {err}");
            None
        }
    }
}

fn isolate_mount_namespace() -> io::Result<()> {
    // SAFETY: called once from the single-threaded ikernel startup path before any bridge or guest spawns.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::other(format!("unshare CLONE_NEWNS: {}", io::Error::last_os_error())));
    }
    // SAFETY: NUL-terminated "/" target, null source/fstype/data for propagation change.
    if unsafe {
        libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_SLAVE, std::ptr::null())
    } != 0
    {
        return Err(io::Error::other(format!("mount rslave /: {}", io::Error::last_os_error())));
    }
    Ok(())
}

fn prepare(config: &Config, local_ns: bool) -> io::Result<Option<Session>> {
    let image = Path::new(&config.image);
    let runtime = Path::new(&config.runtime);
    let kit = staged_kit_dir(image);
    if !has_any_source(image, kit.as_deref(), runtime) {
        logi!(
            "ikernel: sapd: off (no staged SAPD kit in {}/kernel.kc.gpuaddon, {}/overlay/userland/sapd, sibling sapd-kit, or {}/kernel/gpuaddon)",
            image.display(),
            image.display(),
            runtime.display()
        );
        return Ok(None);
    }
    let root = Path::new(&config.ikernel.root).canonicalize()?;
    let out = Path::new(&config.ikernel.scratch).join("native-sapd");
    let mut cmd = Command::new(Path::new(&config.runtime).join("bin/oneios-tool"));
    cmd.arg("sapd")
        .arg("native")
        .arg("--image")
        .arg(image)
        .arg("--root")
        .arg(&root)
        .arg("--out")
        .arg(&out);
    if !local_ns || kit.is_none() {
        cmd.arg("--runtime").arg(&config.runtime);
    }
    if let Some(kit) = &kit {
        cmd.arg("--kit").arg(kit);
    }
    let result = cmd.output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!("{} {}", result.status, String::from_utf8_lossy(&result.stderr).trim())));
    }
    let reply = String::from_utf8_lossy(&result.stdout);
    if !reply.trim().starts_with("sapd-native: ready (") {
        logi!("ikernel: sapd: {}", reply.trim());
        return Ok(None);
    }
    let cache = root.join("System/Library/xpc/launchd.plist");
    if cache.canonicalize()? != cache || !cache.is_file() {
        return Err(io::Error::other("invalid guest launchd cache path"));
    }
    if local_ns {
        isolate_mount_namespace()?;
    }
    let payload = mountpoint(&root)?;
    let mut session = Session(Vec::new());
    session.bind(&out.join("payload"), &payload)?;
    session.bind(&out.join("launchd.plist"), &cache)?;
    let has_sapd = out.join("payload/sapd-ios").is_file();
    let has_anisette = out.join("payload/oneios-anisetted").is_file();
    let has_fairplayd = out.join("payload/oneios-fairplayd").is_file();
    let nac_state = nac_engines_state(&out.join("payload/sapd-home/fp-engines"));
    if has_sapd && has_anisette {
        logi!(
            "ikernel: sapd: {}: org.oneios.sapd ({}), com.oneios.anisetted (127.0.0.1:6969), {}and compat shims mounted read-only",
            reply.trim(),
            nac_state,
            if has_fairplayd { "com.oneios.fairplayd (127.0.0.1:6968), " } else { "" },
        );
    } else if has_anisette {
        logi!(
            "ikernel: sapd: {}: com.oneios.anisetted (127.0.0.1:6969), {}and compat shims mounted read-only (no sapd-ios)",
            reply.trim(),
            if has_fairplayd { "com.oneios.fairplayd (127.0.0.1:6968), " } else { "" },
        );
    } else {
        logi!(
            "ikernel: sapd: {}: org.oneios.sapd and Mescal client mounted read-only (no oneios-anisetted)",
            reply.trim()
        );
    }
    Ok(Some(session))
}

/// The NAC engine readiness line: the kit fetch stages both the x86-64 AOSKit slice and the
/// arm64 AppleAccount engine, so a staged kit should report `SAP + NAC ready`.
fn nac_engines_state(engines: &Path) -> &'static str {
    let aoskit = engines.join("AOSKit_x86_64").is_file() || engines.join("AOSKit_x86_64.zlib").is_file();
    let apple_account = engines.join("AppleAccount_26A434").is_file();
    match (aoskit, apple_account) {
        (true, true) => "SAP + NAC ready (AOSKit + AppleAccount)",
        (true, false) => "SAP + NAC ready (AOSKit only)",
        (false, true) => "SAP + NAC ready (AppleAccount only)",
        (false, false) => "SAP only, no NAC slice",
    }
}

fn ensure_guest_state_dir(oneios_dir: &Path, name: &str) -> io::Result<()> {
    let dir = oneios_dir.join(name);
    if !dir.try_exists()? {
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    if !dir.symlink_metadata()?.is_dir() {
        return Err(io::Error::other(format!("guest SAPD state path {name} crosses a link")));
    }
    // Match ikernel's guest owner xattr (`user.idroid.owner` = [501, 501] mobile:mobile) so oneios-anisetted
    // and sapd-ios (both running as mobile) can read/write ADI state and FairPlay credentials. Ignore ENOTSUP
    // on filesystems without user xattrs because ikernel's darwin::owner_for_path also defaults these paths to mobile.
    #[cfg(target_os = "linux")]
    {
        if let Ok(c_path) = CString::new(dir.as_os_str().as_encoded_bytes()) {
            let owner: [u32; 2] = [501, 501];
            // SAFETY: c_path is NUL-terminated and owner points to 8 valid bytes.
            unsafe {
                libc::lsetxattr(
                    c_path.as_ptr(),
                    c"user.idroid.owner".as_ptr(),
                    owner.as_ptr().cast(),
                    std::mem::size_of_val(&owner),
                    0,
                );
            }
        }
    }
    Ok(())
}

fn mountpoint(root: &Path) -> io::Result<PathBuf> {
    let mut dir = root.to_owned();
    for part in ["private", "var", "oneios"] {
        dir.push(part);
        if !dir.try_exists()? && part == "oneios" {
            fs::create_dir(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        }
        if !dir.symlink_metadata()?.is_dir() {
            return Err(io::Error::other("guest SAPD mountpoint crosses a link"));
        }
    }
    // Pre-create mobile-writable state dirs under root-owned /private/var/oneios so oneios-anisetted and
    // sapd-ios never fail with EACCES trying to mkdir inside /private/var/oneios (issue #563).
    ensure_guest_state_dir(&dir, "adi")?;
    ensure_guest_state_dir(&dir, "fairplay")?;
    dir.push("native-sapd");
    if !dir.try_exists()? {
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    }
    if !dir.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("guest SAPD mountpoint crosses a link"));
    }
    Ok(dir)
}

pub(super) struct Session(Vec<CString>);

impl Session {
    fn bind(&mut self, source: &Path, target: &Path) -> io::Result<()> {
        let src = CString::new(source.as_os_str().as_encoded_bytes())?;
        let dst = CString::new(target.as_os_str().as_encoded_bytes())?;
        let mount = |flags| {
            // SAFETY: source and destination stay live, no filesystem type or data for bind mounts.
            if unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), std::ptr::null(), flags, std::ptr::null()) } != 0 {
                return Err(io::Error::other(format!("mount {}: {}", target.display(), io::Error::last_os_error())));
            }
            Ok(())
        };
        mount(libc::MS_BIND)?;
        self.0.push(dst.clone());
        mount(libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        for dst in self.0.iter().rev() {
            // SAFETY: only mountpoints successfully bound by this session, in reverse order.
            if unsafe { libc::umount2(dst.as_ptr(), libc::MNT_DETACH) } != 0 {
                loge!("ikernel: sapd: unmount {:?}: {}", dst, io::Error::last_os_error());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_sapd_respects_launch_program_and_explicit_switches() {
        assert!(enabled("/sbin/launchd", ""));
        assert!(!enabled("/usr/local/bin/test", ""));
        for arg in ["oneios-service-addon", "oneios-sapd-inject", "sheng-gpu-addon"] {
            assert!(!enabled("/sbin/launchd", &format!("{arg}=1 {arg}=0")));
            assert_eq!(disabled_by_boot_arg(&format!("{arg}=1 {arg}=0")), Some(arg));
            assert!(enabled("/sbin/launchd", &format!("{arg}=0 {arg}=1")));
            assert_eq!(disabled_by_boot_arg(&format!("{arg}=0 {arg}=1")), None);
        }
    }

    #[test]
    fn native_sapd_local_namespace_gate() {
        assert!(should_start(Some("ikernel"), "/data/runtime", "/data/image", "/sbin/launchd", "", false));
        assert!(!should_start(
            Some("ikernel"),
            "/data/local/tmp/oneios/runtime",
            "/data/local/tmp/oneios/image",
            "/sbin/launchd",
            "",
            false
        ));
        assert!(should_start(
            Some("ikernel"),
            "/data/local/tmp/oneios/runtime",
            "/data/local/tmp/oneios/image",
            "/sbin/launchd",
            "",
            true
        ));
        assert!(!should_start(
            Some("hosted"),
            "/data/local/tmp/oneios/runtime",
            "/data/local/tmp/oneios/image",
            "/sbin/launchd",
            "",
            true
        ));
        assert!(!should_start(
            Some("ikernel"),
            "/data/local/tmp/oneios/runtime",
            "/data/local/tmp/oneios/image",
            "/sbin/launchd",
            "oneios-sapd-inject=0",
            true
        ));
    }

    #[test]
    fn native_sapd_detects_sidecar_overlay_and_sibling_sapd_kit() {
        let base = std::env::temp_dir().join(format!("xh-sapd-src-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let image = base.join("image");
        let runtime = base.join("runtime");
        fs::create_dir_all(&image).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        assert!(staged_kit_dir(&image).is_none());
        assert!(!has_any_source(&image, None, &runtime));

        let kit = base.join("sapd-kit");
        fs::create_dir_all(&kit).unwrap();
        fs::write(kit.join("sapd-ios"), b"bin").unwrap();
        assert_eq!(staged_kit_dir(&image).as_deref(), Some(kit.as_path()));
        assert!(has_any_source(&image, Some(kit.as_path()), &runtime));

        fs::remove_dir_all(&kit).unwrap();
        assert!(!has_any_source(&image, staged_kit_dir(&image).as_deref(), &runtime));
        fs::create_dir_all(runtime.join("kernel")).unwrap();
        fs::write(runtime.join("kernel/gpuaddon"), b"addon").unwrap();
        assert!(has_any_source(&image, None, &runtime));
        fs::remove_file(runtime.join("kernel/gpuaddon")).unwrap();
        assert!(!has_any_source(&image, None, &runtime));

        fs::create_dir_all(image.join("overlay/userland/sapd/oneios/enabled")).unwrap();
        fs::write(image.join("overlay/userland/sapd/oneios/enabled/sapd"), b"").unwrap();
        assert!(has_any_source(&image, None, &runtime));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn nac_engines_state_reports_both_slices_when_present() {
        let dir = std::env::temp_dir().join(format!("xh-sapd-nac-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(nac_engines_state(&dir), "SAP only, no NAC slice");
        fs::write(dir.join("AOSKit_x86_64.zlib"), b"aos").unwrap();
        assert_eq!(nac_engines_state(&dir), "SAP + NAC ready (AOSKit only)");
        fs::write(dir.join("AppleAccount_26A434"), b"aa").unwrap();
        assert_eq!(nac_engines_state(&dir), "SAP + NAC ready (AOSKit + AppleAccount)");
        fs::remove_file(dir.join("AOSKit_x86_64.zlib")).unwrap();
        assert_eq!(nac_engines_state(&dir), "SAP + NAC ready (AppleAccount only)");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn native_sapd_mountpoint_never_follows_guest_symlinks() {
        let base = std::env::temp_dir().join(format!("xh-sapd-{}", std::process::id()));
        let guest = base.join("root");
        fs::create_dir_all(guest.join("private/var")).unwrap();
        std::os::unix::fs::symlink(&base, guest.join("private/var/oneios")).unwrap();
        assert!(mountpoint(&guest).is_err());
        assert!(!base.join("native-sapd").exists());
        fs::remove_file(guest.join("private/var/oneios")).unwrap();
        assert_eq!(mountpoint(&guest).unwrap(), guest.join("private/var/oneios/native-sapd"));
        assert!(guest.join("private/var/oneios/adi").symlink_metadata().unwrap().is_dir());
        assert!(guest.join("private/var/oneios/fairplay").symlink_metadata().unwrap().is_dir());
        fs::remove_dir(guest.join("private/var/oneios/adi")).unwrap();
        std::os::unix::fs::symlink(&base, guest.join("private/var/oneios/adi")).unwrap();
        assert!(mountpoint(&guest).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_sapd_binds_read_only_and_restores_originals() {
        // This must never mount anything in the test runner's namespace.
        const TEST: &str = "ikernel_host::sapd::tests::native_sapd_binds_read_only_and_restores_originals";
        const CHILD: &str = "XH_TEST_SAPD_NAMESPACE";
        let ns = fs::read_link("/proc/self/ns/mnt").unwrap();
        if let Some(parent) = std::env::var_os(CHILD) {
            assert_ne!(ns.as_os_str(), parent);
        } else {
            let mut cmd = Command::new("unshare");
            cmd.args(["--user", "--map-root-user", "--mount"]);
            if !cmd.arg("true").status().is_ok_and(|status| status.success()) {
                eprintln!("skipped: private user and mount namespaces unavailable");
                return;
            }
            let output = Command::new("unshare")
                .args(["--user", "--map-root-user", "--mount"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, ns)
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("xh-sapd-mount-{}", std::process::id()));
        let payload = dir.join("payload");
        let mountpoint = dir.join("target");
        let cache = dir.join("launchd.plist");
        fs::create_dir_all(&payload).unwrap();
        fs::create_dir(&mountpoint).unwrap();
        fs::write(payload.join("service"), b"service").unwrap();
        fs::write(dir.join("new"), b"prepared").unwrap();
        fs::write(&cache, b"original").unwrap();
        {
            let mut session = Session(vec![]);
            session.bind(&payload, &mountpoint).unwrap();
            session.bind(&dir.join("new"), &cache).unwrap();
            assert_eq!(fs::read(&cache).unwrap(), b"prepared");
            assert_eq!(fs::read(mountpoint.join("service")).unwrap(), b"service");
            assert_eq!(fs::write(&cache, b"edit").unwrap_err().raw_os_error(), Some(libc::EROFS));
            assert_eq!(fs::write(mountpoint.join("other"), b"edit").unwrap_err().raw_os_error(), Some(libc::EROFS));
        }
        assert_eq!(fs::read(&cache).unwrap(), b"original");
        assert!(!mountpoint.join("service").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
