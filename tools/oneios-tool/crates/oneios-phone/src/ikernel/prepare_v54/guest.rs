//! Apply the matching guest side of an installed runtime once, before takeover.
//! Keep signed files and launchd's DNS-SD ownership together. Only touch the
//! known V54 default root or a verified upgrade candidate.

use super::super::{
    airplay_clock_default, camera_lens_map, pin_bundle_in_icon_state, CameraLenses, AIRPLAY_PREFS, CAMERA_PREFS,
    ONEIOS_APP_BUNDLE_ID,
};
use super::{check_bundle, optional, regular, sync_native_cellular, upgrade, TREE_SHA};
use anyhow::{ensure, Context, Result};
use oneios_fwprep::{camera, launchd};
use oneios_package::pack;
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) const STAMP: &str = "System/Library/Caches/idroid/oneios-guest.sha256";
pub(super) const TREE: &str = "System/Library/Caches/idroid/DeviceTree";
const LAUNCHD: &str = "System/Library/xpc/launchd.plist";
const STOCK: &str = "System/Library/xpc/launchd.plist.orig";
const DISABLED: &str = "private/var/db/com.apple.xpc.launchd/disabled.plist";
const CAM: &str = "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist";
const CAM_ORIG: &str =
    "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist.idroid-original";
const REGISTRY: &str = "System/Library/Caches/idroid/registry.bin";
const ICON_STATES: [&str; 2] = [
    "private/var/mobile/Library/SpringBoard/IconState.plist",
    "private/var/mobile/Library/SpringBoard/DesiredIconState.plist",
];

pub(super) fn v54(stage: &Path, root: &Path) -> Result<bool> {
    let dt = root.join(TREE);
    if optional(&dt)?.is_none() {
        return Ok(false);
    }
    let size = regular(&dt)?;
    if size > 4 * 1024 * 1024 {
        return Ok(false);
    }
    let hash = oneios_common::sha256_file(&dt)?.1;
    if size == 68_474 && hash == TREE_SHA && oneios_fwprep::install::root_build(root).is_ok_and(|b| b == "24B156") {
        return Ok(true);
    }
    upgrade::matches_tree(stage, root, size, &hash)
}

pub(super) struct Payload {
    files: Vec<(PathBuf, String, u32)>,
    stamp: String,
}

fn verify_runtime_file(sums: &str, file: &str, path: &Path) -> Result<()> {
    let hash = oneios_common::sha256_file(path)?.1;
    let mut entries = sums.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let digest = fields.next()?;
        (fields.next() == Some(file) && fields.next().is_none()).then_some(digest)
    });
    ensure!(entries.next() == Some(hash.as_str()) && entries.next().is_none(), "unverified runtime file {file}");
    Ok(())
}

impl Payload {
    pub(super) fn load(stage: &Path, config: &str) -> Result<Self> {
        let runtime = stage.join("runtime");
        let bundle = check_bundle(stage)?;
        let mut files = Vec::new();
        for (rel, mode) in pack::ikernel_guest_files_in(&runtime.join(pack::IKERNEL_GUEST)) {
            let dest = pack::ikernel_guest_destination(rel);
            files.push((runtime.join(pack::IKERNEL_GUEST).join(rel), dest.to_owned(), mode));
        }
        for name in ["Info.plist", "reims-graphics", "wire-version-3"] {
            let mode = if name == "reims-graphics" { 0o755 } else { 0o644 };
            files.push((bundle.join(name), format!("System/Library/Extensions/reims-graphics.bundle/{name}"), mode));
        }
        let sums = stage.join("runtime.sha256");
        regular(&sums)?;
        let mut stamp = oneios_common::sha256_file(sums)?.1;
        if !super::super::session_flag(config, "ikernel-home-grid", true)? {
            stamp.push_str(":stock-grid");
        }
        for (src, _, _) in &files {
            let size = regular(src).context("incomplete iKernel guest kit. Update the runtime")?;
            ensure!(size > 0 || src.ends_with("wire-version-3"), "empty guest file {}", src.display());
        }
        Ok(Self { files, stamp })
    }

    fn runtime_sums(&self, stage: &Path) -> Result<String> {
        let path = stage.join("runtime.sha256");
        regular(&path)?;
        let sums = fs::read_to_string(path)?;
        ensure!(
            self.stamp.split(':').next() == Some(oneios_common::sha256_hex(sums.as_bytes()).as_str()),
            "runtime changed during iOS preparation. Try again"
        );
        Ok(sums)
    }

    fn has_companion(&self) -> bool {
        self.files.iter().any(|(_, rel, _)| Path::new(rel).starts_with(pack::IKERNEL_APP))
    }

    /// OneOS upgrades always need the bundled app, even from a guest that
    /// predates it. Check the package identities before fetching any firmware.
    pub(super) fn require_companion(&self, stage: &Path) -> Result<()> {
        ensure!(self.has_companion(), "OneiOS.app is missing. Update the OneiOS runtime before upgrading iOS");
        let sums = self.runtime_sums(stage)?;
        let guest = stage.join("runtime").join(pack::IKERNEL_GUEST);
        for (name, _) in pack::IKERNEL_APP_FILES {
            let src = guest.join(name);
            regular(&src).context("incomplete OneiOS.app. Update the OneiOS runtime")?;
            verify_runtime_file(&sums, &format!("{}/{name}", pack::IKERNEL_GUEST), &src)?;
        }
        pack::check_ikernel_guest(&guest).map_err(|e| match e {
            pack::Stop::Failed(s) | pack::Stop::Refused(s) => anyhow::anyhow!(s),
        })
    }

    // Legacy host-assisted upgrades may use an older kit only if there is
    // no installed companion that the new System volume would leave behind.
    pub(super) fn check_upgrade_kit(&self, stage: &Path, old: &Path) -> Result<()> {
        if self.has_companion() || optional(&old.join(pack::IKERNEL_APP))?.is_some() {
            self.require_companion(stage)?;
        }
        Ok(())
    }

    /// install() checked the signed bundle in the private update directory.
    /// Re-read the final System copy against that same manifest before publication.
    pub(super) fn verify_migrated_companion(&self, stage: &Path, old: &Path, root: &Path) -> Result<()> {
        if !self.has_companion() {
            return self.check_upgrade_kit(stage, old);
        }
        let sums = self.runtime_sums(stage)?;
        let app = root.join(pack::IKERNEL_APP);
        upgrade::directory(&app)?;
        ensure!(fs::read_dir(&app)?.count() == pack::IKERNEL_APP_FILES.len(), "unexpected OneiOS.app members");
        for (name, mode) in pack::IKERNEL_APP_FILES {
            let target = root.join(pack::ikernel_guest_destination(name));
            regular(&target).context("incomplete migrated OneiOS.app")?;
            let meta = target.symlink_metadata()?;
            ensure!(meta.nlink() == 1 && meta.mode() & 0o7777 == mode, "unexpected migrated OneiOS.app metadata");
            verify_runtime_file(&sums, &format!("{}/{name}", pack::IKERNEL_GUEST), &target)
                .context("migrated OneiOS.app differs from the verified runtime")?;
        }
        Ok(())
    }

    pub(super) fn current(&self, root: &Path) -> Result<bool> {
        let stamp = root.join(STAMP);
        if optional(&stamp)?.is_none() {
            return Ok(false);
        }
        regular(&stamp)?;
        if fs::read_to_string(stamp)? != self.stamp {
            return Ok(false);
        }
        // A restored System tree can retain the stamp without the companion.
        // Legacy kits have no app members, so leave their manual installs alone.
        for (src, rel, mode) in &self.files {
            if Path::new(rel).starts_with(pack::IKERNEL_APP) {
                let Some(installed) = optional(&root.join(rel))? else { return Ok(false) };
                if !installed.is_file()
                    || installed.len() != regular(src)?
                    || installed.permissions().mode() & 0o777 != *mode
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn install(&self, stage: &Path, root: &Path, config: &str) -> Result<()> {
        ensure!(v54(stage, root)?, "unexpected iKernel DeviceTree");
        let base = stage.join(".ikernel-guest-update");
        DirBuilder::new().mode(0o700).create(&base).context("check for an interrupted .ikernel-guest-update")?;
        let cleanup = oneios_common::job::temp(&base);
        let tmp = base.join("new");
        fs::create_dir(&tmp)?;
        let sums = self.runtime_sums(stage)?;
        let mut updates = Vec::new();
        for (source, rel, mode) in &self.files {
            let file = source.strip_prefix(stage.join("runtime"))?.to_str().context("guest file name")?;
            let target = tmp.join(rel);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::copy(source, &target)?;
            verify_runtime_file(&sums, file, &target)?;
            updates.push((rel.as_str(), *mode));
        }
        pack::check_ikernel_guest_destination(&tmp).map_err(|e| match e {
            pack::Stop::Failed(s) | pack::Stop::Refused(s) => anyhow::anyhow!(s),
        })?;
        // Prepare the same stock job migration as sync-v54, without rewriting
        // system-wide preferences or resetting user launchctl overrides.
        for rel in [LAUNCHD, STOCK, DISABLED, CAMERA_PREFS, AIRPLAY_PREFS, REGISTRY] {
            let path = tmp.join(rel);
            fs::create_dir_all(path.parent().unwrap())?;
            if optional(&root.join(rel))?.is_some() {
                regular(&root.join(rel))?;
                fs::copy(root.join(rel), path)?;
            }
        }
        ensure!(tmp.join(LAUNCHD).is_file(), "missing native launchd cache");
        launchd::restore_pruned_jobs(&tmp, sync_native_cellular(config)?).map_err(|e| anyhow::anyhow!("{e}"))?;
        launchd::ensure_own_jobs(&tmp).map_err(|e| anyhow::anyhow!("{e}"))?;
        let grid = tmp.join(pack::IKERNEL_ISLAND);
        let model = if grid.is_file() && super::super::session_flag(config, "ikernel-home-grid", true)? {
            Some(android_model()?)
        } else {
            None
        };
        let job = tmp.join(LAUNCHD);
        let change = super::super::IslandInstall::Home {
            model: model.as_deref(),
            installed: optional(&root.join(pack::IKERNEL_ISLAND))?.is_some(),
        };
        let layout = super::super::configure_island(&fs::read(&job)?, change)?;
        if layout.is_none() || !model.as_deref().is_some_and(|m| m.starts_with("SM-S928")) {
            updates.retain(|(path, _)| *path != pack::IKERNEL_ISLAND);
        }
        if let Some(bytes) = layout {
            fs::write(job, bytes)?;
        }
        launchd::validate_native_dns(&tmp.join(LAUNCHD)).map_err(|e| anyhow::anyhow!("{e}"))?;
        if tmp.join(DISABLED).is_file() {
            updates.push((DISABLED, 0o644));
        }
        let airplay = tmp.join(AIRPLAY_PREFS);
        let prior = if airplay.exists() { Some(fs::read(&airplay)?) } else { None };
        if let Some(bytes) = airplay_clock_default(prior.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))? {
            fs::write(airplay, bytes)?;
            updates.push((AIRPLAY_PREFS, 0o600));
        }
        camera::default_camera_encoding(&tmp).map_err(|e| anyhow::anyhow!("{e}"))?;
        updates.push((CAMERA_PREFS, 0o600));
        camera::publish_camera_services(&tmp.join(REGISTRY)).map_err(|e| anyhow::anyhow!("{e}"))?;
        updates.push((REGISTRY, 0o644));
        // A busy or unavailable camera HAL must not block startup or
        // substitute another phone's lenses. Leave its saved profile alone.
        match prepare_camera(stage, root, &tmp) {
            Ok(()) => {
                if tmp.join(CAM_ORIG).is_file() {
                    updates.push((CAM_ORIG, 0o644));
                }
                updates.push((CAM, 0o644));
            }
            Err(e) => eprintln!("iKernel: retaining current camera profile ({e})"),
        }
        updates.push((LAUNCHD, 0o644));
        updates.extend(companion_registration(root, &tmp, root, &tmp)?);
        fs::create_dir_all(tmp.join(STAMP).parent().unwrap())?;
        fs::write(tmp.join(STAMP), &self.stamp)?;
        updates.push((STAMP, 0o600));

        oneios_fwprep::data::restore_wallpapers(root)?;
        publish(cleanup, root, &updates)
    }
}

// The system and Data directories are different during a firmware migration.
// Invalidate only on a bundle change. A user can move or hide the app after
// installation, so never pin it again on a later runtime refresh.
fn companion_registration(
    previous: &Path,
    candidate: &Path,
    data: &Path,
    tmp: &Path,
) -> Result<Vec<(&'static str, u32)>> {
    let mut updates = Vec::new();
    if optional(&candidate.join(pack::IKERNEL_APP))?.is_none() {
        return Ok(updates);
    }
    let mut changed = false;
    for (rel, _) in pack::IKERNEL_APP_FILES {
        let path = pack::ikernel_guest_destination(rel);
        let old = previous.join(path);
        let new = candidate.join(path);
        if optional(&old)?.is_none()
            || regular(&old)? != regular(&new)?
            || oneios_common::sha256_file(old)?.1 != oneios_common::sha256_file(new)?.1
        {
            changed = true;
            break;
        }
    }
    if !changed {
        return Ok(updates);
    }
    oneios_fwprep::data::invalidate_app_registration(data)?;
    if optional(&previous.join(pack::IKERNEL_APP).join("OneiOS"))?.is_some() {
        return Ok(updates);
    }
    for rel in ICON_STATES {
        let src = data.join(rel);
        if optional(&src)?.is_none() {
            continue;
        }
        if regular(&src)? > 4 * 1024 * 1024 {
            continue;
        }
        let raw = fs::read(src)?;
        let Ok(pinned) = pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID) else { continue };
        if pinned != raw {
            let dst = tmp.join(rel);
            fs::create_dir_all(dst.parent().unwrap())?;
            fs::write(dst, pinned)?;
            updates.push((rel, 0o644));
        }
    }
    Ok(updates)
}

/// The candidate's initial Data volume was replaced after guest installation.
/// Only the private migration copy may be changed. The outer preparation
/// guard discards this entire candidate on failure.
pub(super) fn register_migrated_companion(old: &Path, root: &Path, work: &Path) -> Result<()> {
    let updates = companion_registration(old, root, root, &work.join("new"))?;
    publish_files(work, root, &updates, &mut Vec::new())
}

fn publish(cleanup: oneios_common::job::Temp, root: &Path, updates: &[(&str, u32)]) -> Result<()> {
    let base = cleanup.path();
    let mut applied = Vec::new();
    if let Err(error) = publish_files(base, root, updates, &mut applied) {
        for (dst, old) in applied.into_iter().rev() {
            let rollback = if let Some(src) = old { fs::rename(src, dst) } else { fs::remove_file(dst) };
            if let Err(e) = rollback {
                let base = base.to_owned();
                cleanup.keep();
                return Err(error.context(format!("rollback failed ({e}). Saved prior files in {}", base.display())));
            }
        }
        return Err(error);
    }
    Ok(())
}

fn android_model() -> Result<String> {
    let prop = Command::new("/system/bin/getprop").arg("ro.product.model").output()?;
    ensure!(prop.status.success(), "model unavailable");
    Ok(std::str::from_utf8(&prop.stdout)?.trim().to_owned())
}

fn prepare_camera(stage: &Path, root: &Path, tmp: &Path) -> Result<()> {
    let product = android_model()?;
    let model = product.as_str();
    let camctl = stage.join("runtime/bin/camctl");
    regular(&camctl)?;
    let mut inventory = Command::new("/system/bin/toybox")
        .args(["timeout", "-k", "1", "12"])
        .arg(&camctl)
        .args(["--backend", "hal", "inventory"])
        .output()?;
    if !inventory.status.success()
        || !std::str::from_utf8(&inventory.stdout).unwrap_or("").contains("oneios-camera-v1 ")
    {
        inventory = Command::new("/system/bin/toybox")
            .args(["timeout", "-k", "1", "12"])
            .arg(&camctl)
            .args(["--backend", "hidl", "inventory"])
            .output()?;
    }
    ensure!(inventory.status.success(), "camera HAL/HIDL inventory unavailable");
    let lenses = camera_lens_map(model, CameraLenses::Auto, Some(std::str::from_utf8(&inventory.stdout)?))?;
    let saved = optional(&root.join(CAM_ORIG))?.is_some();
    let source = root.join(if saved { CAM_ORIG } else { CAM });
    regular(&source)?;
    let original = fs::read(source)?;
    let patched = camera::configure_camera_profile(&original, &lenses, model).map_err(|e| anyhow::anyhow!("{e}"))?;
    fs::create_dir_all(tmp.join(CAM).parent().unwrap())?;
    if !saved {
        fs::write(tmp.join(CAM_ORIG), original)?;
    }
    fs::write(tmp.join(CAM), patched)?;
    Ok(())
}

// Only constant relative names enter here. Never create through a guest link.
fn parent_dirs(root: &Path, rel: &str) -> Result<()> {
    let mut path = root.to_path_buf();
    for name in Path::new(rel).parent().unwrap().components() {
        path.push(name);
        if let Some(meta) = optional(&path)? {
            ensure!(meta.is_dir(), "expected a directory at {}", path.display());
        } else {
            fs::create_dir(&path)?;
            fs::set_permissions(&path, Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

fn publish_files(
    base: &Path,
    root: &Path,
    updates: &[(&str, u32)],
    applied: &mut Vec<(PathBuf, Option<PathBuf>)>,
) -> Result<()> {
    for &(rel, mode) in updates {
        parent_dirs(root, rel)?;
        let src = base.join("new").join(rel);
        let dst = root.join(rel);
        let old = if optional(&dst)?.is_some() {
            regular(&dst)?;
            let bytes = fs::read(&src)?;
            let preserve_mobile = matches!(rel, CAMERA_PREFS | AIRPLAY_PREFS) || ICON_STATES.contains(&rel);
            if fs::read(&dst)? == bytes && (preserve_mobile || fs::metadata(&dst)?.permissions().mode() & 0o777 == mode)
            {
                continue;
            }
            if preserve_mobile {
                // Preserve mobile ownership and Darwin uid/mode xattrs as in sync-v54.
                let mut cp = Command::new("cp");
                cp.arg("-p");
                if !cfg!(target_os = "macos") {
                    cp.arg("--preserve=xattr");
                }
                let status = cp.arg(&dst).arg(&src).status()?;
                ensure!(status.success(), "could not preserve the original {rel} metadata");
                fs::write(&src, bytes)?;
            } else {
                fs::set_permissions(&src, Permissions::from_mode(mode))?;
            }
            let backup = base.join("old").join(rel);
            fs::create_dir_all(backup.parent().unwrap())?;
            fs::hard_link(&dst, &backup)?;
            Some(backup)
        } else {
            fs::set_permissions(&src, Permissions::from_mode(mode))?;
            None
        };
        fs::rename(&src, &dst)?;
        applied.push((dst, old));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn setup_work(stage: &Path) -> oneios_common::job::Temp {
        let base = stage.join("work");
        fs::create_dir_all(base.join("new")).unwrap();
        oneios_common::job::temp(base)
    }

    fn member(root: &Path, rel: &str, bytes: &[u8]) {
        parent_dirs(root, rel).unwrap();
        fs::write(root.join(rel), bytes).unwrap();
    }

    fn companion(root: &Path) {
        for (name, _) in pack::IKERNEL_APP_FILES {
            member(root, pack::ikernel_guest_destination(name), b"guest");
        }
    }

    fn legacy_kit(stage: &Path) -> PathBuf {
        let guest = stage.join("runtime").join(pack::IKERNEL_GUEST);
        fs::create_dir_all(&guest).unwrap();
        for (name, _) in pack::ikernel_guest_files() {
            member(&guest, name, b"guest");
        }
        for name in ["Info.plist", "reims-graphics", "wire-version-3"] {
            member(stage, &format!("runtime/lib/guest/reims-graphics.bundle/{name}"), b"guest");
        }
        fs::write(stage.join("runtime.sha256"), b"test").unwrap();
        guest
    }

    #[test]
    fn companion_upgrade_refuses_legacy_kit_if_app_would_be_lost() {
        let (stage, _guard) = super::super::tests::fixture();
        let old = stage.join("old");
        fs::create_dir(&old).unwrap();
        let guest = legacy_kit(&stage);
        let payload = Payload::load(&stage, "").unwrap();
        assert!(payload.require_companion(&stage).is_err());
        payload.check_upgrade_kit(&stage, &old).unwrap();
        companion(&old);
        assert!(payload.check_upgrade_kit(&stage, &old).is_err());
        assert!(payload.verify_migrated_companion(&stage, &old, &stage.join("new")).is_err());
        member(&guest, "Applications/OneiOS.app/OneiOS", b"incomplete");
        assert!(Payload::load(&stage, "").is_err());
        assert_eq!(fs::read(old.join("Applications/OneiOS.app/OneiOS")).unwrap(), b"guest");
    }

    #[test]
    fn companion_publication_requires_all_four_verified_members_and_original_runtime() {
        let (stage, _guard) = super::super::tests::fixture();
        let guest = legacy_kit(&stage);
        let old = stage.join("old");
        let root = stage.join("new");
        fs::create_dir(&root).unwrap();
        let mut sums = String::new();
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let dest = pack::ikernel_guest_destination(rel);
            member(&guest, rel, rel.as_bytes());
            member(&root, dest, rel.as_bytes());
            fs::set_permissions(root.join(dest), Permissions::from_mode(mode)).unwrap();
            let hash = oneios_common::sha256_hex(rel.as_bytes());
            sums.push_str(&format!("{hash}  {}/{rel}\n", pack::IKERNEL_GUEST));
        }
        fs::write(stage.join("runtime.sha256"), &sums).unwrap();
        let payload = Payload::load(&stage, "").unwrap();
        // A matching digest alone cannot make this fake executable a signed app.
        assert!(payload.require_companion(&stage).is_err());
        let check = || payload.verify_migrated_companion(&stage, &old, &root);
        check().unwrap();
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let file = root.join(pack::ikernel_guest_destination(rel));
            fs::write(&file, vec![0; rel.len()]).unwrap();
            assert!(check().is_err(), "same-size change accepted for {rel}");
            fs::write(&file, rel.as_bytes()).unwrap();
            fs::set_permissions(&file, Permissions::from_mode(mode ^ 0o111)).unwrap();
            assert!(check().is_err());
            fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
        }
        check().unwrap();
        fs::write(stage.join("runtime.sha256"), format!("{sums}\n")).unwrap();
        assert!(check().unwrap_err().to_string().contains("runtime changed"));
    }

    #[test]
    fn companion_uses_transport_names_for_checksums_and_uikit_names_on_disk() {
        let (stage, _guard) = super::super::tests::fixture();
        let guest = legacy_kit(&stage);
        let legacy = Payload::load(&stage, "").unwrap();
        for (rel, _) in pack::IKERNEL_APP_FILES {
            member(&guest, rel, b"guest");
        }
        let payload = Payload::load(&stage, "").unwrap();
        assert_eq!(payload.files.len(), legacy.files.len() + 4);
        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        member(&root, STAMP, payload.stamp.as_bytes());
        assert!(legacy.current(&root).unwrap());
        assert!(!payload.current(&root).unwrap());
        for (rel, mode) in pack::IKERNEL_APP_FILES {
            let dest = pack::ikernel_guest_destination(rel);
            member(&root, dest, b"guest");
            fs::set_permissions(root.join(dest), Permissions::from_mode(mode)).unwrap();
        }
        assert!(payload.current(&root).unwrap());
        fs::remove_file(root.join("Applications/OneiOS.app/AppIcon60x60@3x.png")).unwrap();
        assert!(!payload.current(&root).unwrap());
        for scale in [2, 3] {
            let src = guest.join(format!("Applications/OneiOS.app/AppIcon60x60-{scale}x.png"));
            let dst = format!("Applications/OneiOS.app/AppIcon60x60@{scale}x.png");
            assert!(payload.files.contains(&(src, dst, 0o644)));
        }
    }

    const LS: &str =
        "private/var/mobile/Containers/Data/InternalDaemon/ls/Library/Caches/com.apple.LaunchServices-1.csstore";

    #[test]
    fn companion_migration_registers_only_the_new_copy_and_keeps_mobile_metadata() {
        use oneios_fwprep::plistx::{dict, marshal_binary, strs};
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let old = stage.join("old");
        let root = work.path().join("root");
        let mut pages = strs(&[]);
        pages.as_array_mut().unwrap().push(strs(&["com.apple.Preferences"]));
        let raw = marshal_binary(&dict([("iconLists", pages)])).unwrap();
        for dir in [&old, &root] {
            fs::create_dir(dir).unwrap();
            member(dir, LS, b"old");
            for rel in ICON_STATES {
                member(dir, rel, &raw);
                fs::set_permissions(dir.join(rel), Permissions::from_mode(0o640)).unwrap();
            }
        }
        companion(&root);
        register_migrated_companion(&old, &root, work.path()).unwrap();
        assert!(old.join(LS).is_file());
        assert!(!root.join(LS).exists());
        let pinned = pin_bundle_in_icon_state(&raw, ONEIOS_APP_BUNDLE_ID).unwrap();
        assert_ne!(pinned, raw);
        for rel in ICON_STATES {
            assert_eq!(fs::read(old.join(rel)).unwrap(), raw);
            assert_eq!(fs::read(root.join(rel)).unwrap(), pinned);
            assert_eq!(fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777, 0o640);
        }
    }

    #[test]
    fn companion_refresh_respects_hidden_icons_and_only_invalidates_changed_bundles() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("root");
        fs::create_dir(&root).unwrap();
        member(&root, LS, b"old");
        member(&root, ICON_STATES[0], br#"<plist><dict><key>iconLists</key><array><array/></array></dict></plist>"#);
        companion(&root);
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(root.join(LS).is_file());
        companion(&tmp);
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(root.join(LS).is_file());
        member(&tmp, "Applications/OneiOS.app/OneiOS", b"newer");
        assert!(companion_registration(&root, &tmp, &root, &tmp).unwrap().is_empty());
        assert!(!root.join(LS).exists());
        assert!(!tmp.join(ICON_STATES[0]).exists());
    }

    #[test]
    fn late_failure_restores_prior_files_and_does_not_publish_version() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("ikernel-root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("existing"), b"old").unwrap();
        fs::write(tmp.join("existing"), b"new").unwrap();
        fs::write(tmp.join("helper"), b"new").unwrap();
        symlink(&stage, root.join("escape")).unwrap();
        assert!(publish(
            work,
            &root,
            &[("existing", 0o755), ("helper", 0o755), ("escape/file", 0o644), (STAMP, 0o600)]
        )
        .is_err());
        assert_eq!(fs::read(root.join("existing")).unwrap(), b"old");
        assert!(!root.join("helper").exists());
        assert!(!root.join(STAMP).exists());
        assert!(!stage.join("file").exists());
    }

    #[test]
    fn release_marker_is_written_last_and_explicit_preferences_survive_updates() {
        let (stage, _guard) = super::super::tests::fixture();
        let work = setup_work(&stage);
        let tmp = work.path().join("new");
        let root = stage.join("ikernel-root");
        fs::create_dir(&root).unwrap();
        parent_dirs(&root, AIRPLAY_PREFS).unwrap();
        fs::write(root.join(AIRPLAY_PREFS), b"old").unwrap();
        fs::set_permissions(root.join(AIRPLAY_PREFS), Permissions::from_mode(0o640)).unwrap();
        parent_dirs(&tmp, AIRPLAY_PREFS).unwrap();
        parent_dirs(&tmp, STAMP).unwrap();
        fs::write(tmp.join(AIRPLAY_PREFS), b"merged").unwrap();
        fs::write(tmp.join(STAMP), b"installed").unwrap();
        let mut payload = Payload { files: Vec::new(), stamp: "installed".into() };
        assert!(!payload.current(&root).unwrap());
        publish(work, &root, &[(AIRPLAY_PREFS, 0o600), (STAMP, 0o600)]).unwrap();
        assert_eq!(fs::read(root.join(AIRPLAY_PREFS)).unwrap(), b"merged");
        assert_eq!(fs::metadata(root.join(AIRPLAY_PREFS)).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(payload.current(&root).unwrap());
        payload.stamp = "upgrade".into();
        assert!(!payload.current(&root).unwrap());
    }
}
