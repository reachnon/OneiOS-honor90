// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};

use plist::{Dictionary, Value};

use crate::flags::FlagSet;
use crate::launchd::{disabled_labels, ensure_own_jobs, is_watch, prune_launchd_cache, LAUNCHD_REENABLED_LABELS};
use crate::plistx::{
    b, dict, int, marshal_binary, marshal_xml, marshal_xml_indent, s, str_field, strs, unmarshal, write_plist,
    write_xml_plist,
};
use crate::util::{
    chmod, errno_text, errorf, last_lines, mkdir_all, path_err, read_file, remove, remove_all, rename, symlink, touch,
    write_file_atomic, Error, Result,
};

/// Prepare the restore-time Data tree, preserving files that the guest has created.
pub fn prepare_data(root: &Path, ikernel: &str, lockscreen: bool) -> Result<()> {
    let v = root.join("private/var");
    let xarts = root.join("private/xarts");
    mkdir_all(&xarts, 0o755)?;
    touch(xarts.join("6B0E3C9A-1D27-4F2A-9C11-D27A00000001.gl"))?;
    for dir in [
        "tmp",
        "vm",
        "boot",
        "containers/Shared/SystemGroup",
        "containers/Data/System",
        "containers/Bundle/Application",
        "mobile/Library/Preferences",
        "mobile/Library/Caches",
        "mobile/Media",
        "root/Library/Preferences",
        "root/Library/Caches",
        "db/timezone",
        "run/lockdown",
        "logs/CrashReporter",
        "installd/Library/Caches",
        "keybags",
    ] {
        mkdir_all(v.join(dir), 0o755)?;
    }
    chmod(v.join("tmp"), 0o1777)?;
    chmod(v.join("keybags"), 0o700)?;
    let localtime = v.join("db/timezone/localtime");
    let _ = remove(&localtime);
    symlink("/usr/share/zoneinfo/UTC", &localtime)?;
    make_disk(root, ikernel)?;

    let persona = v.join("keybags/persona.kb");
    if fs::symlink_metadata(&persona).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        write_plist(
            &persona,
            &dict([
                ("UsePersonaManifestVersion", int(1)),
                ("UsePersonaGenerationID", int(1)),
                ("UserPersonaDictionary", dict([])),
            ]),
        )?;
    }

    let prefs = v.join("mobile/Library/Preferences");
    let setup_date = plist::Date::from_xml_format("2026-12-01T00:00:00Z").map_err(|err| errorf!("plist: {err}"))?;
    write_plist(
        prefs.join("com.apple.purplebuddy.plist"),
        &dict([
            ("SetupDone", b(true)),
            ("SetupFinishedAllSteps", b(true)),
            ("SetupState", s("SetupUsingAssistant")),
            ("SetupVersion", int(11)),
            ("ForceNoBuddy", b(true)),
            ("SetupLastExit", Value::Date(setup_date)),
            ("setupMigratorVersion", int(13)),
            ("HSA2UpgradeMiniBuddy3Ran", b(true)),
            ("PaymentMiniBuddy4Ran", b(true)),
            ("Language", s("en-US")),
            ("Locale", s("en_US")),
        ]),
    )?;
    let watch = is_watch(root);
    if watch {
        write_plist(
            prefs.join("com.apple.nanobuddy.plist"),
            &dict([("ForceNoBuddy", b(true)), ("SetupDone", b(true))]),
        )?;
    }

    let managed = v.join("Managed Preferences/mobile");
    mkdir_all(&managed, 0o755)?;
    // OneiOS forwards the physical Power Button (IDKY 0x0c/0x30) and hardware DT2W (KEY_WAKEUP):
    // never leave SBDontLockEver=true in Managed Preferences, which prevents SpringBoard from locking.
    let _ = lockscreen;
    clear_dont_lock_ever(&v)?;
    let ca_fb_prefs = dict([
        ("CAEnableDeepFramebuffer", b(false)),
        ("CAEnableFramebufferCompression", b(false)),
        ("CAEnableIOSurfaceCompression", b(false)),
    ]);
    let ca_medina_prefs = dict([("CAEnableMedina", b(false))]);
    let root_prefs = v.join("root/Library/Preferences");
    let sys_prefs = v.join("preferences");
    mkdir_all(&root_prefs, 0o755)?;
    mkdir_all(&sys_prefs, 0o755)?;
    // backboardd reads /private/var/preferences/.GlobalPreferences.plist and its own per-user
    // domains rather than Managed Preferences; without disabling 10-bit/compressed framebuffers
    // its swaps are rejected, and on Medina (Dynamic Island) devices like iPhone18,2 (24B156)
    // SpringBoard aborts with CASecureIndicatorLayerInvalidName unless CAEnableMedina is false.
    write_plist(prefs.join("com.apple.backboardd.plist"), &ca_fb_prefs)?;
    write_plist(root_prefs.join("com.apple.backboardd.plist"), &ca_fb_prefs)?;
    write_plist(sys_prefs.join(".GlobalPreferences.plist"), &ca_fb_prefs)?;
    write_plist(prefs.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(root_prefs.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(managed.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(managed.join(".GlobalPreferences.plist"), &ca_fb_prefs)?;
    apply_hosted_ios_prefs(&v)?;
    if !watch {
        // Seed only new domains here. sync-v54 handles the guarded merge
        // of existing guest files, including their ownership metadata.
        let airplay = root.join(AIRPLAY_PREFS);
        if fs::symlink_metadata(&airplay).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
            if let Some(bytes) = airplay_clock_default(None)? {
                crate::util::write_file(&airplay, &bytes, 0o600)?;
            }
        }
    }
    seed_wifi_config(&v)?;
    stage_system_apps(root)?;
    mark_migrated(root, &v)?;
    prune_launchd_cache(root)?;
    ensure_own_jobs(root)?;
    disable_daemons(&v.join("db/com.apple.xpc.launchd"), watch)
}

pub const AIRPLAY_PREFS: &str = "private/var/mobile/Library/Preferences/com.apple.airplay.plist";

/// The local Mach clocks do not supply a network grandmaster. Have the sender negotiate
/// its stock NTP clock with the receiver. Preserve explicit choices and
/// peer data. A malformed file must never turn into an empty dictionary.
pub fn airplay_clock_default(existing: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    const KEY: &str = "forceAirPlay2NTP";
    let mut values = match existing {
        Some(raw) => {
            unmarshal(raw)?.into_dictionary().ok_or_else(|| errorf!("AirPlay preferences require a dictionary"))?
        }
        None => Dictionary::new(),
    };
    if values.contains_key(KEY) {
        return Ok(None);
    }
    values.insert(KEY.into(), int(1));
    let values = Value::Dictionary(values);
    if existing.is_some_and(|raw| !raw.starts_with(b"bplist")) {
        marshal_xml_indent(&values).map(Some)
    } else {
        crate::plistx::marshal_binary(&values).map(Some)
    }
}

fn merge_plist_entries(path: impl AsRef<Path>, entries: &[(&str, Value)]) -> Result<()> {
    let path = path.as_ref();
    let mut map = match read_file(path) {
        Ok(raw) => unmarshal(&raw).ok().and_then(Value::into_dictionary).unwrap_or_else(Dictionary::new),
        Err(err) if err.is_not_exist() => Dictionary::new(),
        Err(err) => return Err(err),
    };
    for (k, v) in entries {
        map.insert((*k).to_string(), v.clone());
    }
    write_plist(path, &Value::Dictionary(map))
}

fn merge_plist_defaults(path: impl AsRef<Path>, entries: &[(&str, Value)]) -> Result<()> {
    let path = path.as_ref();
    let mut map = match read_file(path) {
        Ok(raw) => unmarshal(&raw).ok().and_then(Value::into_dictionary).unwrap_or_else(Dictionary::new),
        Err(err) if err.is_not_exist() => Dictionary::new(),
        Err(err) => return Err(err),
    };
    let mut changed = false;
    for (k, v) in entries {
        if !map.contains_key(*k) {
            map.insert((*k).to_string(), v.clone());
            changed = true;
        }
    }
    if changed || !path.exists() {
        write_plist(path, &Value::Dictionary(map))?;
    }
    Ok(())
}

/// Removes `SBDontLockEver` from `Managed Preferences/mobile/com.apple.springboard.plist` (deleting the file if no
/// other keys remain) so SpringBoard accepts physical Power Button lock/wake presses and Always-On Display.
pub fn clear_dont_lock_ever(v: &Path) -> Result<()> {
    let path = v.join("Managed Preferences/mobile/com.apple.springboard.plist");
    let raw = match read_file(&path) {
        Ok(raw) => raw,
        Err(err) if err.is_not_exist() => return Ok(()),
        Err(err) => return Err(err),
    };
    let mut map = match unmarshal(&raw).ok().and_then(Value::into_dictionary) {
        Some(map) => map,
        None => {
            let _ = remove(&path);
            return Ok(());
        }
    };
    if map.remove("SBDontLockEver").is_none() {
        return Ok(());
    }
    if map.is_empty() {
        let _ = remove(&path);
        return Ok(());
    }
    write_plist(path, &Value::Dictionary(map))
}

pub const NATIVE_CELLULAR_MIGRATION_PREFS: &str =
    "private/var/mobile/Library/Preferences/com.apple.imdsmsrecordstore.plist";
pub const NATIVE_CELLULAR_MIGRATION_KEY: &str = "kIMDPersistenceLastBuild";

/// Insert a default key into an XML or binary plist dictionary without overwriting
/// an existing key or changing the file's serialization format.
pub fn preference_default(existing: Option<&[u8]>, key: &str, value: Value) -> Result<Option<Vec<u8>>> {
    let mut values = match existing {
        Some(raw) => {
            unmarshal(raw)?.into_dictionary().ok_or_else(|| errorf!("{key} preferences require a dictionary"))?
        }
        None => Dictionary::new(),
    };
    if values.contains_key(key) {
        return Ok(None);
    }
    values.insert(key.into(), value);
    let plist = Value::Dictionary(values);
    if existing.is_some_and(|raw| !raw.starts_with(b"bplist")) {
        marshal_xml(&plist).map(Some)
    } else {
        marshal_binary(&plist).map(Some)
    }
}

/// Seed the native-cellular SMS notification migration marker without replacing guest data.
pub fn seed_native_cellular_migration(root: &Path, build: &str) -> Result<()> {
    let mut dir = root.to_path_buf();
    for name in Path::new(NATIVE_CELLULAR_MIGRATION_PREFS).parent().unwrap().components() {
        dir.push(name);
        match fs::symlink_metadata(&dir) {
            Ok(info) if info.is_dir() => (),
            Ok(_) => return Err(errorf!("expected a directory at {}", dir.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&dir).map_err(path_err("mkdir", &dir))?;
                chmod(&dir, 0o755)?;
            }
            Err(err) => return Err(path_err("lstat", &dir)(err)),
        }
    }
    let path = root.join(NATIVE_CELLULAR_MIGRATION_PREFS);
    let (existing, mode) = match fs::symlink_metadata(&path) {
        Ok(info) if info.file_type().is_file() => {
            use std::os::unix::fs::PermissionsExt;
            (Some(fs::read(&path).map_err(path_err("read", &path))?), info.permissions().mode() & 0o777)
        }
        Ok(_) => return Err(errorf!("expected a regular file at {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, 0o600),
        Err(err) => return Err(path_err("lstat", &path)(err)),
    };
    if let Some(bytes) = preference_default(existing.as_deref(), NATIVE_CELLULAR_MIGRATION_KEY, s(build))? {
        write_file_atomic(&path, &bytes)?;
        chmod(&path, mode)?;
    }
    Ok(())
}

/// Ported hosted OneiOS `userland/config/prefs.toml` preferences for iPhone18,2 (24B156):
/// prevents 10 s `0x8BADF00D` watchdog kills on PosterBoard/SpringBoard/Preferences extensions, prevents
/// the `AFDictationConnection` 105% CPU keyboard spin loop when `assistantd` is disabled,
/// disables mini-buddy prompts, enables Always-On Display defaults, clears `SBDontLockEver` so Power Button
/// lock/wake works, and keeps the display from auto-dimming/idle-sleeping unattended.
pub fn apply_hosted_ios_prefs(v: &Path) -> Result<()> {
    let prefs = v.join("mobile/Library/Preferences");
    let root_prefs = v.join("root/Library/Preferences");
    let sys_prefs = v.join("preferences");
    mkdir_all(&prefs, 0o755)?;
    mkdir_all(&root_prefs, 0o755)?;
    mkdir_all(&sys_prefs, 0o755)?;
    clear_dont_lock_ever(v)?;

    let poster_exceptions = dict([
        ("com.apple.purplebuddy", Value::Real(100.0)),
        ("com.apple.Preferences", Value::Real(100.0)),
        ("com.apple.WallpaperKit.CollectionsPoster", Value::Real(100.0)),
        ("com.apple.MercuryPoster", Value::Real(100.0)),
        ("com.apple.NanoUniverse.AegirProxyApp.AegirPoster", Value::Real(100.0)),
        ("com.apple.Posters.WeatherPosterApp.WeatherPoster", Value::Real(100.0)),
    ]);

    let global_entries = [
        ("CAEnableDeepFramebuffer", b(false)),
        ("CAEnableFramebufferCompression", b(false)),
        ("CAEnableIOSurfaceCompression", b(false)),
        ("BKNoWatchdogs", b(true)),
    ];
    merge_plist_entries(prefs.join(".GlobalPreferences.plist"), &global_entries)?;
    merge_plist_entries(root_prefs.join(".GlobalPreferences.plist"), &global_entries)?;
    merge_plist_entries(sys_prefs.join(".GlobalPreferences.plist"), &global_entries)?;
    merge_plist_entries(prefs.join("com.apple.Preferences.plist"), &[("BKNoWatchdogs", b(true))])?;
    merge_plist_entries(
        prefs.join("com.apple.springboard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions.clone()),
            ("MCForceShowCloudConfigurationUI", b(false)),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
            ("SBDisableAutoDim", b(true)),
            ("SBDontDimOrLockOnAC", b(true)),
            ("SBDisableIdleSleep", b(true)),
            ("SBMinimumLockscreenIdleTime", int(2_147_483_647)),
        ],
    )?;
    // Seed Always-On Display preferences only when absent so explicit user toggles in
    // Settings -> Display & Brightness -> Always On Display survive runtime/image updates.
    merge_plist_defaults(
        prefs.join("com.apple.springboard.plist"),
        &[
            ("SBEnableAlwaysOn", b(true)),
            ("SBShowWallpaperInAlwaysOn", b(true)),
            ("SBShowNotificationsInAlwaysOn", b(true)),
        ],
    )?;
    merge_plist_entries(
        prefs.join("com.apple.frontboard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions.clone()),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
        ],
    )?;
    merge_plist_entries(
        prefs.join("com.apple.PosterBoard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
        ],
    )?;
    // Disable CoreLocation/CLAutoCohort (matching hosted OneiOS 0048) so locationd keeps
    // per-silo queues instead of crashing on Cohort:0 queues.
    let ff_domain = sys_prefs.join("FeatureFlags/Domain");
    mkdir_all(&ff_domain, 0o755)?;
    merge_plist_entries(ff_domain.join("CoreLocation.plist"), &[("CLAutoCohort", dict([("Enabled", b(false))]))])?;
    // Enable Andromeda/M31 so iOS 27 (24B156) DisplayAndBrightnessSettings (`-[DBSSettingsController shouldShowAlwaysOn]`)
    // and SpringBoard (`-[SBBacklightPlatformProvider _updateAlwaysOnEnabled]`) expose Settings -> Display & Brightness
    // -> Always On Display and enter Always-On mode on Lock. Hardware capability gating still comes from MobileGestalt's
    // `DeviceSupportsAlwaysOnTime` (`IODeviceTree:/arm-io/disp0/always-on-time`), keeping non-OLED LCD targets unaffected.
    merge_plist_entries(ff_domain.join("Andromeda.plist"), &[("M31", dict([("Enabled", b(true))]))])?;
    merge_plist_entries(prefs.join("com.apple.assistant.support.plist"), &[("Offline Dictation Status", dict([]))])?;
    merge_plist_entries(
        prefs.join("com.apple.purplebuddy.notbackedup.plist"),
        &[
            ("ShouldRunDiagnosticsMiniBuddy", b(false)),
            ("ShouldRunHSA2MiniBuddy", b(false)),
            ("ShouldRunKeychainSyncMiniBuddy", b(false)),
            ("ShouldRunMesaMiniBuddy", b(false)),
            ("ShouldRunPaymentMiniBuddy", b(false)),
            ("ShouldRunStandardMiniBuddy", b(false)),
            ("SilentICDPUpgrade", b(false)),
        ],
    )?;
    Ok(())
}

fn merge_xml_plist_entries(path: impl AsRef<Path>, entries: &[(&str, Value)]) -> Result<()> {
    let path = path.as_ref();
    let mut map = match read_file(path) {
        Ok(raw) => unmarshal(&raw).ok().and_then(Value::into_dictionary).unwrap_or_else(Dictionary::new),
        Err(err) if err.is_not_exist() => Dictionary::new(),
        Err(err) => return Err(err),
    };
    for (k, v) in entries {
        map.insert((*k).to_string(), v.clone());
    }
    write_xml_plist(path, &Value::Dictionary(map))
}

/// Seeds `/private/var/preferences/SystemConfiguration/` so iOS boots with Wi-Fi enabled by default
/// (`AllowEnable = 1`, `Power = 1`, `en0` registered as built-in `IEEE80211` Wi-Fi with `AirPort.PowerEnabled = true`).
/// Existing `NetworkInterfaces.plist` / `preferences.plist` and known-network keys in `com.apple.wifi.plist` are preserved.
pub fn seed_wifi_config(v: &Path) -> Result<()> {
    const SET_ID: &str = "11111111-1111-1111-1111-111111111111";
    const WIFI_SVC_ID: &str = "22222222-2222-2222-2222-222222222222";
    const DEFAULT_EN0_MAC: [u8; 6] = [0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01];

    let sc = v.join("preferences/SystemConfiguration");
    mkdir_all(&sc, 0o755)?;

    merge_xml_plist_entries(
        sc.join("com.apple.wifi.plist"),
        &[("AllowEnable", int(1)), ("Power", int(1)), ("JoinMode", s("Automatic"))],
    )?;

    let net_ifaces = sc.join("NetworkInterfaces.plist");
    if fs::symlink_metadata(&net_ifaces).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        let en0 = dict([
            ("Active", b(true)),
            ("BSD Name", s("en0")),
            ("IOBuiltin", b(true)),
            ("IOInterfaceType", int(6)),
            ("IOInterfaceUnit", int(0)),
            ("IOMACAddress", Value::Data(DEFAULT_EN0_MAC.to_vec())),
            ("SCNetworkInterfaceInfo", dict([("UserDefinedName", s("Wi-Fi"))])),
            ("SCNetworkInterfaceType", s("IEEE80211")),
        ]);
        write_xml_plist(&net_ifaces, &dict([("Interfaces", Value::Array(vec![en0])), ("Model", s("iPhone18,2"))]))?;
    }

    let sc_prefs = sc.join("preferences.plist");
    if fs::symlink_metadata(&sc_prefs).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        let wifi_service = dict([
            ("DNS", dict([])),
            ("IPv4", dict([("ConfigMethod", s("DHCP"))])),
            ("IPv6", dict([("ConfigMethod", s("Automatic"))])),
            (
                "Interface",
                dict([
                    ("DeviceName", s("en0")),
                    ("Hardware", s("AirPort")),
                    ("Type", s("Ethernet")),
                    ("UserDefinedName", s("Wi-Fi")),
                ]),
            ),
            ("Proxies", dict([("ExceptionsList", strs(&["*.local", "169.254/16"])), ("FTPPassive", int(1))])),
            ("UserDefinedName", s("Wi-Fi")),
        ]);
        let set_entry = dict([
            (
                "Network",
                dict([
                    ("Global", dict([("IPv4", dict([("ServiceOrder", strs(&[WIFI_SVC_ID]))]))])),
                    (
                        "Interface",
                        dict([(
                            "en0",
                            dict([(
                                "AirPort",
                                dict([("JoinModeFallback", strs(&["DoNothing"])), ("PowerEnabled", b(true))]),
                            )]),
                        )]),
                    ),
                    (
                        "Service",
                        dict([(WIFI_SVC_ID, dict([("__LINK__", s(&format!("/NetworkServices/{WIFI_SVC_ID}")))]))]),
                    ),
                ]),
            ),
            ("UserDefinedName", s("Automatic")),
        ]);
        write_xml_plist(
            &sc_prefs,
            &dict([
                ("CurrentSet", s(&format!("/Sets/{SET_ID}"))),
                ("NetworkServices", dict([(WIFI_SVC_ID, wifi_service)])),
                ("Sets", dict([(SET_ID, set_entry)])),
            ]),
        )?;
    }
    Ok(())
}

const PREVIOUSLY_PRUNED_POSTER_APPS: &[&str] = &[
    "AegirProxyApp.app",
    "EmojiPoster.app",
    "GradientPoster.app",
    "KaleidoscopePosterApp.app",
    "PridePosterApp.app",
    "UnityPosterApp.app",
    "WeatherPosterApp.app",
];

/// Have LaunchServices rescan a changed system app or restored placeholder
/// on the next boot. Invalidate just the daemon's derived stores.
pub fn invalidate_app_registration(root: &Path) -> std::io::Result<()> {
    let mut containers = root.to_owned();
    for part in ["private", "var", "mobile", "Containers", "Data", "InternalDaemon"] {
        containers.push(part);
        match fs::symlink_metadata(&containers) {
            Ok(m) if m.is_dir() => (),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => return Ok(()),
        }
    }
    for entry in fs::read_dir(containers)? {
        let entry = entry?;
        let lib = entry.path().join("Library");
        let caches = lib.join("Caches");
        if !entry.file_type()?.is_dir()
            || !fs::symlink_metadata(lib).is_ok_and(|m| m.is_dir())
            || !fs::symlink_metadata(&caches).is_ok_and(|m| m.is_dir())
        {
            continue;
        }
        for file in fs::read_dir(caches)? {
            let file = file?;
            let name = file.file_name();
            let name = name.to_string_lossy();
            if name.strip_prefix("SystemDataOnly-").unwrap_or(&name).starts_with("com.apple.LaunchServices-")
                && name.ends_with(".csstore")
                && file.file_type()?.is_file()
            {
                fs::remove_file(file.path())?;
            }
        }
    }
    Ok(())
}

fn existing_directory(root: &Path, parts: &[&str]) -> std::io::Result<Option<std::path::PathBuf>> {
    let mut path = root.to_owned();
    for part in parts {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            _ => return Ok(None),
        }
    }
    Ok(Some(path))
}

const POSTER_STORE: &[&str] =
    &["private", "var", "mobile", "Library", "Application Support", "PRBPosterExtensionDataStore", "61", "Extensions"];

// A failed Metal preview can leave a database that PosterBoard treats as fresh.
// Only park a descriptor cache if every snapshot has metadata but no image.
// Unknown layouts, mixed caches and symlinks are left alone.
fn metadata_only_snapshots(cache: &Path) -> std::io::Result<bool> {
    let Some(bundles) = existing_directory(cache, &["PosterSnapshotCache.bundle", "SnapshotBundles"])? else {
        return Ok(false);
    };
    let mut found = false;
    for entry in fs::read_dir(bundles)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            return Ok(false);
        }
        let Some(contents) = existing_directory(&entry.path(), &["Snapshot.pks", "Contents"])? else {
            return Ok(false);
        };
        let Some(resources) = existing_directory(&entry.path(), &["Snapshot.pks", "Resources"])? else {
            return Ok(false);
        };
        if fs::read_dir(resources)?.next().is_some() {
            return Ok(false);
        }
        let mut files = fs::read_dir(contents)?;
        let Some(file) = files.next().transpose()? else { return Ok(false) };
        if file.file_name() != "Info.plist" || !file.file_type()?.is_file() || files.next().is_some() {
            return Ok(false);
        }
        found = true;
    }
    Ok(found)
}

fn refresh_incomplete_previews(root: &Path) -> std::io::Result<()> {
    let Some(store) = existing_directory(root, POSTER_STORE)? else { return Ok(()) };
    for provider in [
        "com.apple.EmojiPoster.EmojiPosterExtension",
        "com.apple.GradientPoster.GradientPosterExtension",
        "com.apple.MercuryPoster",
        "com.apple.NanoUniverse.AegirProxyApp.AegirPoster",
        "com.apple.Posters.UnityPosterApp.ExtragalacticPoster",
        "com.apple.Posters.UnityPosterApp.Unity2025Poster",
        "com.apple.Posters.UnityPosterApp.UnityPosterExtension",
        "com.apple.Posters.WeatherPosterApp.WeatherPoster",
        "com.apple.PridePoster.PridePosterExtension",
        "com.apple.WallpaperKit.CollectionsPoster",
    ] {
        let Some(descriptors) = existing_directory(&store, &[provider, "descriptors"])? else { continue };
        for entry in fs::read_dir(descriptors)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Some(cache) =
                existing_directory(&entry.path(), &["versions", "0", "scratch", "SnapshotCache.cachedb"])?
            else {
                continue;
            };
            let backup = cache.with_file_name("SnapshotCache.cachedb.oneios-incomplete");
            if matches!(fs::symlink_metadata(&backup), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                && metadata_only_snapshots(&cache)?
            {
                fs::rename(cache, backup)?;
            }
        }
    }
    Ok(())
}

/// Restore parked providers and retire only their redundant download placeholders.
/// Keeping both registrations lets appstored terminate the built-in extension
/// during its first descriptor reload, even though the uninstall itself fails.
pub fn restore_wallpapers(root: &Path) -> std::io::Result<()> {
    let Some(apps) = existing_directory(root, &["Applications"])? else { return Ok(()) };
    // Optional generated caches must never prevent firmware installation.
    if let Err(e) = refresh_incomplete_previews(root) {
        eprintln!("iKernel: could not refresh incomplete wallpaper previews ({e})");
    }
    let parked = existing_directory(root, &["private", "var", "staged_system_apps", ".pruned"])?;
    let placeholders = existing_directory(root, &["System", "Library", "AppPlaceholders"])?;
    let posters = existing_directory(root, &["System", "Library", "Posters"])?;
    let mut invalidated = false;
    let mut move_bundle = |src: &Path, dst: &Path| -> std::io::Result<()> {
        if fs::symlink_metadata(dst).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && fs::symlink_metadata(src).is_ok_and(|m| m.is_dir())
            && fs::symlink_metadata(src.join("Info.plist")).is_ok_and(|m| m.is_file())
        {
            if !invalidated {
                invalidate_app_registration(root)?;
                invalidated = true;
            }
            fs::rename(src, dst)?;
        }
        Ok(())
    };
    for name in PREVIOUSLY_PRUNED_POSTER_APPS {
        let app = apps.join(name);
        if let Some(parked) = &parked {
            move_bundle(&parked.join(name), &app)?;
        }
        if let (Some(placeholders), Some(posters)) = (&placeholders, &posters) {
            if existing_directory(&apps, &[name, "Extensions"])?.is_some()
                && fs::symlink_metadata(app.join("Info.plist")).is_ok_and(|m| m.is_file())
            {
                move_bundle(&placeholders.join(name), &posters.join(format!("{name}.placeholder")))?;
            }
        }
    }
    Ok(())
}

fn move_replace(src: &Path, dst: &Path) -> Result<()> {
    mkdir_all(dst.parent().unwrap_or(Path::new("")), 0o755)?;
    if fs::symlink_metadata(dst).is_ok() {
        remove_all(dst)?;
    }
    rename(src, dst)
}

fn stage_system_apps(root: &Path) -> Result<()> {
    let staged = root.join("private/var/staged_system_apps");
    let apps = root.join("Applications");
    match fs::read_dir(&staged).map_err(path_err("open", &staged)) {
        Ok(entries) => {
            let mut names = entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(path_err("readdirent", &staged))?;
            names.sort_unstable();
            for name in names {
                if name.to_string_lossy().ends_with(".app") {
                    move_replace(&staged.join(&name), &apps.join(&name))?;
                }
            }
        }
        Err(err) if err.is_not_exist() => {}
        Err(err) => return Err(err),
    }
    restore_wallpapers(root).map_err(path_err("restore wallpaper apps", root))?;
    Ok(())
}

fn mark_migrated(root: &Path, v: &Path) -> Result<()> {
    let path = v.join("mobile/Library/Preferences/com.apple.migration.plist");
    if fs::symlink_metadata(&path).is_ok() {
        return Ok(());
    }
    let raw = read_file(root.join("System/Library/CoreServices/SystemVersion.plist"))
        .map_err(|err| err.wrap("read SystemVersion.plist"))?;
    let version = unmarshal(&raw).map_err(|err| err.wrap("parse SystemVersion.plist"))?;
    let build = str_field(&version, "ProductBuildVersion");
    if build.is_empty() {
        return Err(errorf!("SystemVersion.plist: missing ProductBuildVersion"));
    }
    write_plist(
        path,
        &dict([
            ("DMLastMigrationResults", dict([("buildVersion", s(&build)), ("success", b(true))])),
            (
                "DMUserDataDisposition",
                dict([
                    ("EraseIsRapidReturnToService", b(false)),
                    ("SyntheticDidUpgrade", b(false)),
                    ("buildVersion", s(&build)),
                ]),
            ),
            ("LastSystemVersion", s(&build)),
        ]),
    )
}

fn make_disk(root: &Path, ikernel: &str) -> Result<()> {
    let parent = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let disks = parent.join("disks");
    let image = disks.join("disk0s1");
    if fs::metadata(&image).is_ok_and(|info| info.len() > 0) {
        return Ok(());
    }
    mkdir_all(&disks, 0o755)?;
    File::create(&image).map_err(path_err("open", &image))?.set_len(128 << 30).map_err(path_err("truncate", &image))?;

    let scratch = parent.join("fwprep-scratch");
    let _ = remove_all(&scratch);
    mkdir_all(&scratch, 0o755)?;
    let mut cmd = Command::new(ikernel);
    cmd.arg("--root")
        .arg(root)
        .arg("--scratch")
        .arg(&scratch)
        .args(["--panel-port", "0", "/sbin/newfs_apfs", "-C", "-v", "System", "/dev/disk0s1"])
        .current_dir(parent);
    let (out, status) = combined_output(&mut cmd);
    let _ = remove_all(&scratch);
    let mut magic = [0; 4];
    if let Ok(mut disk) = File::open(&image) {
        if disk.seek(SeekFrom::Start(32)).is_ok() {
            let _ = disk.read_exact(&mut magic);
        }
    }
    if &magic != b"NXSB" {
        let _ = remove(&image);
        return Err(errorf!("newfs_apfs did not format disk0s1 ({status}): {}", last_lines(&out, 10)));
    }
    Ok(())
}

fn combined_output(cmd: &mut Command) -> (Vec<u8>, String) {
    let mut run = || -> std::io::Result<_> {
        let (mut read, write) = UnixStream::pair()?;
        let stderr = write.try_clone()?;
        cmd.stdout(Stdio::from(OwnedFd::from(write))).stderr(Stdio::from(OwnedFd::from(stderr)));
        let child = cmd.spawn();
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        let mut child = child?;
        let mut out = Vec::new();
        let read_result = read.read_to_end(&mut out);
        let status = child.wait()?;
        read_result?;
        Ok((out, status))
    };
    match run() {
        Ok((out, status)) => (
            out,
            if status.success() {
                "<nil>".into()
            } else if let Some(code) = status.code() {
                format!("exit status {code}")
            } else {
                status.to_string()
            },
        ),
        Err(err) => (Vec::new(), errno_text(&err)),
    }
}

pub fn disable_daemons(dir: &Path, watch: bool) -> Result<()> {
    mkdir_all(dir, 0o755)?;
    let path = dir.join("disabled.plist");
    let old = match read_file(&path) {
        Ok(raw) => Some(raw),
        Err(err) if err.is_not_exist() => None,
        Err(err) => return Err(err),
    };
    let mut disabled = old
        .as_deref()
        .and_then(|raw| unmarshal(raw).ok())
        .and_then(Value::into_dictionary)
        .unwrap_or_else(Dictionary::new);
    // Store jobs clear their old override only when restoring a missing job.
    for label in LAUNCHD_REENABLED_LABELS {
        disabled.remove(label);
    }
    for label in disabled_labels(watch) {
        disabled.insert(label.into(), b(true));
    }
    let out = marshal_xml_indent(&Value::Dictionary(disabled))?;
    let migrated = dir.join("disabled.migrated");
    if old.as_deref() == Some(out.as_slice()) && fs::metadata(&migrated).is_ok() {
        return Ok(());
    }
    write_file_atomic(&path, &out)?;
    touch(migrated)
}

pub fn data_cmd(args: &[String]) -> Result<()> {
    let mut flags = FlagSet::new("data");
    flags.string("root", "", "the root");
    flags.string("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk");
    flags.bool("lockscreen", false, "keep the phone's lock screen");
    flags.parse(args)?;
    let root = flags.get_str("root");
    if root.is_empty() || flags.narg() != 0 {
        return Err(Error::Usage);
    }
    let root = Path::new(&root);
    if read_file(root.join("System/Library/CoreServices/SystemVersion.plist"))
        .is_ok_and(|raw| raw.windows(5).any(|window| window == b"macOS"))
    {
        return crate::macos::prepare_macos_data(root);
    }
    let ikernel = flags.get_str("ikernel");
    if ikernel.is_empty() {
        return Err(Error::Usage);
    }
    prepare_data(root, &ikernel, flags.get_bool("lockscreen"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launchd::{
        prune_launchd_cache, LAUNCHD_CORE_KEEP_LABELS, LAUNCHD_DISABLED_APP_EXTENSIONS, LAUNCHD_DISABLED_LABELS,
    };
    use crate::util::testutil::TempDir;
    use std::collections::HashSet;

    #[test]
    fn airplay_ntp_defaults_are_lossless_and_respect_explicit_choices() {
        let seed = airplay_clock_default(None).unwrap().unwrap();
        assert_eq!(unmarshal(&seed).unwrap(), dict([("forceAirPlay2NTP", int(1))]));
        assert!(airplay_clock_default(Some(&seed)).unwrap().is_none());
        let other = dict([("Output", s("local")), ("Blob", Value::Data(vec![0xff, 0, 2]))]);
        for raw in [marshal_xml_indent(&other).unwrap(), crate::plistx::marshal_binary(&other).unwrap()] {
            let merged = airplay_clock_default(Some(&raw)).unwrap().unwrap();
            assert_eq!(merged.starts_with(b"bplist"), raw.starts_with(b"bplist"));
            let mut value = unmarshal(&merged).unwrap();
            assert_eq!(value.as_dictionary_mut().unwrap().remove("forceAirPlay2NTP"), Some(int(1)));
            assert_eq!(value, other);
        }
        for choice in [int(0), int(1), b(false)] {
            let old = marshal_xml_indent(&dict([("forceAirPlay2NTP", choice)])).unwrap();
            assert!(airplay_clock_default(Some(&old)).unwrap().is_none());
        }
        assert!(airplay_clock_default(Some(b"truncated")).is_err());
        assert!(airplay_clock_default(Some(&marshal_xml_indent(&s("value")).unwrap())).is_err());
    }

    #[test]
    fn wallpaper_repair_only_parks_incomplete_builtin_previews() {
        let dir = TempDir::new();
        let root = dir.path();
        let store = root.join(POSTER_STORE.join("/"));
        let weather = store.join("com.apple.Posters.WeatherPosterApp.WeatherPoster");
        let create = |base: &Path, rel: &str| {
            let cache = base.join(rel).join("versions/0/scratch/SnapshotCache.cachedb");
            let info = cache.join("PosterSnapshotCache.bundle/SnapshotBundles/a/Snapshot.pks/Contents/Info.plist");
            fs::create_dir_all(info.parent().unwrap()).unwrap();
            fs::create_dir_all(info.ancestors().nth(2).unwrap().join("Resources")).unwrap();
            fs::write(&info, b"metadata").unwrap();
            (cache, info)
        };
        let (bad, _) = create(&weather, "descriptors/bad");
        let backup = bad.with_file_name("SnapshotCache.cachedb.oneios-incomplete");
        let (_, good) = create(&weather, "descriptors/good");
        let (_, saved) = create(&weather, "configurations/active");
        let (_, other) = create(&store.join("other"), "descriptors/a");
        let image = good.ancestors().nth(2).unwrap().join("Resources/Composite.atx");
        fs::write(&image, b"preview").unwrap();
        let (_, mixed) = create(&weather, "descriptors/mixed");
        let second = mixed.ancestors().nth(4).unwrap().join("b/Snapshot.pks");
        fs::create_dir_all(second.join("Contents")).unwrap();
        fs::create_dir_all(second.join("Resources")).unwrap();
        fs::write(second.join("Contents/Info.plist"), b"metadata").unwrap();
        fs::write(second.join("Resources/Composite.atx"), b"preview").unwrap();
        refresh_incomplete_previews(root).unwrap();
        assert!(!bad.exists() && backup.is_dir());
        let (_, retry) = create(&weather, "descriptors/bad");
        refresh_incomplete_previews(root).unwrap();
        for path in [good, saved, other, mixed, image, retry] {
            assert!(path.is_file(), "{}", path.display());
        }
    }

    #[test]
    fn installed_poster_supersedes_only_its_own_placeholder() {
        let dir = TempDir::new();
        let root = dir.path();
        let app = root.join("Applications/EmojiPoster.app");
        fs::create_dir_all(app.join("Extensions")).unwrap();
        fs::write(app.join("Info.plist"), b"app").unwrap();
        let placeholders = root.join("System/Library/AppPlaceholders");
        let posters = root.join("System/Library/Posters");
        fs::create_dir_all(&posters).unwrap();
        for name in ["EmojiPoster.app", "WeatherPosterApp.app", "Other.app"] {
            fs::create_dir_all(placeholders.join(name)).unwrap();
            fs::write(placeholders.join(name).join("Info.plist"), b"stub").unwrap();
        }
        restore_wallpapers(root).unwrap();
        restore_wallpapers(root).unwrap();
        assert!(!placeholders.join("EmojiPoster.app").exists());
        assert_eq!(fs::read(posters.join("EmojiPoster.app.placeholder/Info.plist")).unwrap(), b"stub");
        assert!(placeholders.join("WeatherPosterApp.app").is_dir());
        assert!(placeholders.join("Other.app").is_dir());
        assert_eq!(fs::read(app.join("Info.plist")).unwrap(), b"app");
    }

    #[test]
    fn test_stage_system_apps() {
        let dir = TempDir::new();
        let root = dir.path();
        let staged = root.join("private/var/staged_system_apps");
        fs::create_dir_all(staged.join("Calculator.app")).unwrap();
        fs::write(staged.join("Calculator.app/Info.plist"), b"calc").unwrap();
        for name in PREVIOUSLY_PRUNED_POSTER_APPS {
            fs::create_dir_all(staged.join(name)).unwrap();
            fs::write(staged.join(name).join("Info.plist"), b"fresh").unwrap();
        }
        fs::write(staged.join(".DS_Store"), b"ignore").unwrap();
        fs::create_dir_all(root.join("Applications/Preferences.app")).unwrap();

        stage_system_apps(root).unwrap();
        assert_eq!(fs::read(root.join("Applications/Calculator.app/Info.plist")).unwrap(), b"calc");
        assert!(fs::metadata(staged.join("Calculator.app")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        for name in PREVIOUSLY_PRUNED_POSTER_APPS {
            assert_eq!(fs::read(root.join("Applications").join(name).join("Info.plist")).unwrap(), b"fresh");
        }
        assert!(!staged.join(".pruned").exists());
        assert!(fs::metadata(staged.join(".DS_Store")).is_ok());
        assert!(fs::metadata(root.join("Applications/Preferences.app")).is_ok());

        // Second call must be a clean no-op.
        stage_system_apps(root).unwrap();

        // Re-staging over an existing /Applications/<App> replaces cleanly.
        fs::create_dir_all(staged.join("Calculator.app")).unwrap();
        fs::write(staged.join("Calculator.app/Info.plist"), b"calc2").unwrap();
        stage_system_apps(root).unwrap();
        assert_eq!(fs::read(root.join("Applications/Calculator.app/Info.plist")).unwrap(), b"calc2");
    }

    #[test]
    fn restores_only_parked_wallpapers_and_refreshes_registration_once() {
        let dir = TempDir::new();
        let root = dir.path();
        let parked = root.join("private/var/staged_system_apps/.pruned");
        let apps = root.join("Applications");
        fs::create_dir_all(&apps).unwrap();
        for name in PREVIOUSLY_PRUNED_POSTER_APPS.iter().copied().chain(["Other.app"]) {
            fs::create_dir_all(parked.join(name)).unwrap();
            fs::write(parked.join(name).join("Info.plist"), name).unwrap();
        }
        let caches = root.join("private/var/mobile/Containers/Data/InternalDaemon/example/Library/Caches");
        fs::create_dir_all(&caches).unwrap();
        let ls = caches.join("com.apple.LaunchServices-123-v2.csstore");
        let system = caches.join("SystemDataOnly-com.apple.LaunchServices-123-v2.csstore");
        fs::write(&ls, b"placeholder").unwrap();
        fs::write(&system, b"placeholder").unwrap();
        fs::write(caches.join("other.csstore"), b"other").unwrap();
        stage_system_apps(root).unwrap();
        for name in PREVIOUSLY_PRUNED_POSTER_APPS {
            assert_eq!(fs::read_to_string(apps.join(name).join("Info.plist")).unwrap(), *name);
            assert!(!parked.join(name).exists());
        }
        assert!(parked.join("Other.app").is_dir());
        assert!(!ls.exists());
        assert!(!system.exists());
        assert!(caches.join("other.csstore").is_file());
        fs::write(&ls, b"rebuilt").unwrap();
        fs::create_dir_all(parked.join("WeatherPosterApp.app")).unwrap();
        fs::write(parked.join("WeatherPosterApp.app/Info.plist"), b"old").unwrap();
        restore_wallpapers(root).unwrap();
        assert_eq!(fs::read(ls).unwrap(), b"rebuilt");
        assert_eq!(fs::read(apps.join("WeatherPosterApp.app/Info.plist")).unwrap(), b"WeatherPosterApp.app");
        assert!(parked.join("WeatherPosterApp.app/Info.plist").is_file());
    }

    #[test]
    fn test_mark_migrated() {
        let dir = TempDir::new();
        let root = dir.path();
        let v = root.join("private/var");
        fs::create_dir_all(v.join("mobile/Library/Preferences")).unwrap();
        let sys_dir = root.join("System/Library/CoreServices");
        fs::create_dir_all(&sys_dir).unwrap();
        write_plist(
            sys_dir.join("SystemVersion.plist"),
            &dict([("ProductBuildVersion", s("24B156")), ("ProductVersion", s("27.2.1"))]),
        )
        .unwrap();

        mark_migrated(root, &v).unwrap();
        let mig_path = v.join("mobile/Library/Preferences/com.apple.migration.plist");
        let raw = fs::read(&mig_path).unwrap();
        let got = unmarshal(&raw).unwrap();
        let got_dict = got.as_dictionary().unwrap();
        assert_eq!(got_dict.get("LastSystemVersion").and_then(Value::as_string), Some("24B156"));
        let res = got_dict.get("DMLastMigrationResults").and_then(Value::as_dictionary).unwrap();
        assert_eq!(res.get("buildVersion").and_then(Value::as_string), Some("24B156"));
        assert_eq!(res.get("success").and_then(Value::as_boolean), Some(true));

        // Existing migration plist must be preserved across subsequent runs.
        write_plist(&mig_path, &dict([("LastSystemVersion", s("CUSTOM"))])).unwrap();
        mark_migrated(root, &v).unwrap();
        let raw = fs::read(&mig_path).unwrap();
        let got = unmarshal(&raw).unwrap();
        assert_eq!(got.as_dictionary().unwrap().get("LastSystemVersion").and_then(Value::as_string), Some("CUSTOM"));
    }

    #[test]
    fn test_prune_launchd_cache() {
        // Guard against accidental duplicates or overlap between core keep and disabled sets.
        let mut seen = HashSet::new();
        for &lbl in LAUNCHD_DISABLED_LABELS {
            assert!(seen.insert(lbl), "duplicate label {lbl:?} in LAUNCHD_DISABLED_LABELS");
            assert!(
                !LAUNCHD_CORE_KEEP_LABELS.contains(&lbl),
                "label {lbl:?} is in both LAUNCHD_DISABLED_LABELS and LAUNCHD_CORE_KEEP_LABELS"
            );
        }

        let mut seen_ax = HashSet::new();
        for &ax in LAUNCHD_DISABLED_APP_EXTENSIONS {
            assert!(seen_ax.insert(ax), "duplicate appex {ax:?} in LAUNCHD_DISABLED_APP_EXTENSIONS");
        }

        let dir = TempDir::new();
        let root = dir.path();
        // Missing launchd.plist is a clean no-op.
        prune_launchd_cache(root).unwrap();

        let xpc_dir = root.join("System/Library/xpc");
        fs::create_dir_all(&xpc_dir).unwrap();
        let orig_doc = dict([
            ("VersionNumber", Value::Integer(42u64.into())),
            (
                "AppExtensions",
                dict([
                    (
                        "/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex",
                        dict([("_executablePath", s("mercury"))]),
                    ),
                    (
                        "/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex",
                        dict([("_executablePath", s("photos"))]),
                    ),
                ]),
            ),
            (
                "LaunchDaemons",
                dict([
                    (
                        "/System/Library/LaunchDaemons/com.apple.SpringBoard.plist",
                        dict([
                            ("Label", s("com.apple.SpringBoard")),
                            ("RunAtLoad", b(true)),
                            ("KeepAlive", b(true)),
                            ("MachServices", dict([("com.apple.springboard.services", b(true))])),
                        ]),
                    ),
                    (
                        "/System/Library/LaunchDaemons/com.apple.coreduetd.plist",
                        dict([
                            ("Label", s("com.apple.coreduetd")),
                            ("RunAtLoad", b(true)),
                            ("LaunchEvents", dict([("com.apple.notifyd.matching", dict([]))])),
                            ("MachServices", dict([("com.apple.coreduetd", b(true))])),
                        ]),
                    ),
                    (
                        "/System/Library/LaunchDaemons/com.apple.mobile.installd.plist",
                        dict([
                            ("Label", s("com.apple.mobile.installd")),
                            ("Program", s("/usr/libexec/installd")),
                            ("RunAtLoad", b(true)),
                            ("KeepAlive", dict([("SuccessfulExit", b(false))])),
                            ("LaunchEvents", dict([("com.apple.xpc.activity", dict([]))])),
                            ("MachServices", dict([("com.apple.mobile.installd", b(true))])),
                        ]),
                    ),
                ]),
            ),
        ]);
        let cache_path = xpc_dir.join("launchd.plist");
        write_plist(&cache_path, &orig_doc).unwrap();
        let orig_bytes = fs::read(&cache_path).unwrap();

        prune_launchd_cache(root).unwrap();
        // Original backup preserved byte-for-byte.
        let bak_bytes = fs::read(xpc_dir.join("launchd.plist.orig")).unwrap();
        assert_eq!(bak_bytes, orig_bytes);

        let got = unmarshal(&fs::read(&cache_path).unwrap()).unwrap();
        let got_dict = got.as_dictionary().unwrap();
        let appex = got_dict.get("AppExtensions").and_then(Value::as_dictionary).unwrap();
        assert!(appex.contains_key("/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex"));
        assert!(appex.contains_key("/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex"));
        let lds = got_dict.get("LaunchDaemons").and_then(Value::as_dictionary).unwrap();

        let sb = lds
            .get("/System/Library/LaunchDaemons/com.apple.SpringBoard.plist")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(sb.get("RunAtLoad").and_then(Value::as_boolean), Some(true));
        assert_eq!(sb.get("KeepAlive").and_then(Value::as_boolean), Some(true));

        let duet = lds["/System/Library/LaunchDaemons/com.apple.coreduetd.plist"].as_dictionary().unwrap();
        assert!(duet.contains_key("MachServices"));
        assert!(!duet.contains_key("RunAtLoad") && !duet.contains_key("LaunchEvents"));

        let inst = lds
            .get("/System/Library/LaunchDaemons/com.apple.mobile.installd.plist")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_ne!(inst.get("Disabled").and_then(Value::as_boolean), Some(true));
        for k in ["RunAtLoad", "KeepAlive", "LaunchEvents"] {
            assert!(!inst.contains_key(k), "installd still has {k}");
        }
        assert!(inst.get("MachServices").and_then(Value::as_dictionary).is_some());
        assert_eq!(inst.get("Program").and_then(Value::as_string), Some("/usr/libexec/installd"));

        // Second call with matching stamp is a clean no-op; removing stamp re-prunes from .orig.
        prune_launchd_cache(root).unwrap();
        fs::remove_file(xpc_dir.join(".launchd.pruned")).unwrap();
        prune_launchd_cache(root).unwrap();
    }

    #[test]
    fn test_seed_wifi_config() {
        let dir = TempDir::new();
        let v = dir.path().join("private/var");
        let sc = v.join("preferences/SystemConfiguration");
        fs::create_dir_all(&sc).unwrap();
        // Pre-existing known-networks entry in com.apple.wifi.plist must be preserved while AllowEnable/Power are set.
        write_xml_plist(sc.join("com.apple.wifi.plist"), &dict([("List of known networks", strs(&["Home6E"]))]))
            .unwrap();

        seed_wifi_config(&v).unwrap();

        let wifi = unmarshal(&fs::read(sc.join("com.apple.wifi.plist")).unwrap()).unwrap();
        let wd = wifi.as_dictionary().unwrap();
        assert_eq!(wd.get("AllowEnable").and_then(Value::as_signed_integer), Some(1));
        assert_eq!(wd.get("Power").and_then(Value::as_signed_integer), Some(1));
        assert_eq!(wd.get("JoinMode").and_then(Value::as_string), Some("Automatic"));
        assert!(wd.contains_key("List of known networks"));

        let ifaces = unmarshal(&fs::read(sc.join("NetworkInterfaces.plist")).unwrap()).unwrap();
        let arr = ifaces.as_dictionary().unwrap().get("Interfaces").and_then(Value::as_array).unwrap();
        assert_eq!(arr.len(), 1);
        let en0 = arr[0].as_dictionary().unwrap();
        assert_eq!(en0.get("BSD Name").and_then(Value::as_string), Some("en0"));
        assert_eq!(en0.get("SCNetworkInterfaceType").and_then(Value::as_string), Some("IEEE80211"));
        assert_eq!(en0.get("Active").and_then(Value::as_boolean), Some(true));

        let prefs = unmarshal(&fs::read(sc.join("preferences.plist")).unwrap()).unwrap();
        let pd = prefs.as_dictionary().unwrap();
        assert_eq!(pd.get("CurrentSet").and_then(Value::as_string), Some("/Sets/11111111-1111-1111-1111-111111111111"));
        let airport = pd
            .get("Sets")
            .and_then(Value::as_dictionary)
            .and_then(|s| s.get("11111111-1111-1111-1111-111111111111"))
            .and_then(Value::as_dictionary)
            .and_then(|s| s.get("Network"))
            .and_then(Value::as_dictionary)
            .and_then(|n| n.get("Interface"))
            .and_then(Value::as_dictionary)
            .and_then(|i| i.get("en0"))
            .and_then(Value::as_dictionary)
            .and_then(|e| e.get("AirPort"))
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(airport.get("PowerEnabled").and_then(Value::as_boolean), Some(true));

        // Existing NetworkInterfaces.plist and preferences.plist must be preserved across re-runs.
        write_xml_plist(sc.join("NetworkInterfaces.plist"), &dict([("Model", s("CUSTOM"))])).unwrap();
        seed_wifi_config(&v).unwrap();
        let kept = unmarshal(&fs::read(sc.join("NetworkInterfaces.plist")).unwrap()).unwrap();
        assert_eq!(kept.as_dictionary().unwrap().get("Model").and_then(Value::as_string), Some("CUSTOM"));
    }

    #[test]
    fn test_apply_hosted_ios_prefs_enables_aod_clears_dont_lock_ever_and_protects_preferences() {
        let dir = TempDir::new();
        let v = dir.path().join("private/var");
        let managed = v.join("Managed Preferences/mobile");
        fs::create_dir_all(&managed).unwrap();
        let managed_sb = managed.join("com.apple.springboard.plist");
        write_plist(&managed_sb, &dict([("SBDontLockEver", b(true))])).unwrap();

        apply_hosted_ios_prefs(&v).unwrap();
        assert!(!managed_sb.exists(), "managed springboard plist with only SBDontLockEver should be removed");

        // Unrelated managed keys must be preserved while SBDontLockEver is stripped.
        write_plist(&managed_sb, &dict([("SBDontLockEver", b(true)), ("CustomKey", s("keep"))])).unwrap();
        clear_dont_lock_ever(&v).unwrap();
        let kept_managed = unmarshal(&fs::read(&managed_sb).unwrap()).unwrap();
        let km = kept_managed.as_dictionary().unwrap();
        assert!(!km.contains_key("SBDontLockEver"));
        assert_eq!(km.get("CustomKey").and_then(Value::as_string), Some("keep"));

        let sb =
            unmarshal(&fs::read(v.join("mobile/Library/Preferences/com.apple.springboard.plist")).unwrap()).unwrap();
        let sbd = sb.as_dictionary().unwrap();
        assert_eq!(sbd.get("SBEnableAlwaysOn").and_then(Value::as_boolean), Some(true));
        assert_eq!(sbd.get("SBShowWallpaperInAlwaysOn").and_then(Value::as_boolean), Some(true));
        assert_eq!(sbd.get("SBShowNotificationsInAlwaysOn").and_then(Value::as_boolean), Some(true));
        let exc = sbd.get("FBLaunchWatchdogExceptions").and_then(Value::as_dictionary).unwrap();
        assert_eq!(exc.get("com.apple.Preferences").and_then(Value::as_real), Some(100.0));

        // Andromeda/M31 feature flag must be enabled for iOS 27 DisplayAndBrightnessSettings & SpringBoard AOD.
        let andromeda =
            unmarshal(&fs::read(v.join("preferences/FeatureFlags/Domain/Andromeda.plist")).unwrap()).unwrap();
        let m31 = andromeda.as_dictionary().unwrap().get("M31").and_then(Value::as_dictionary).unwrap();
        assert_eq!(m31.get("Enabled").and_then(Value::as_boolean), Some(true));

        // Explicit user AOD toggles in com.apple.springboard.plist must survive subsequent apply_hosted_ios_prefs runs.
        merge_plist_entries(
            v.join("mobile/Library/Preferences/com.apple.springboard.plist"),
            &[("SBEnableAlwaysOn", b(false)), ("SBShowWallpaperInAlwaysOn", b(false))],
        )
        .unwrap();
        apply_hosted_ios_prefs(&v).unwrap();
        let sb_after =
            unmarshal(&fs::read(v.join("mobile/Library/Preferences/com.apple.springboard.plist")).unwrap()).unwrap();
        let sb_after_d = sb_after.as_dictionary().unwrap();
        assert_eq!(sb_after_d.get("SBEnableAlwaysOn").and_then(Value::as_boolean), Some(false));
        assert_eq!(sb_after_d.get("SBShowWallpaperInAlwaysOn").and_then(Value::as_boolean), Some(false));
        assert_eq!(sb_after_d.get("SBShowNotificationsInAlwaysOn").and_then(Value::as_boolean), Some(true));

        for rel in [
            "mobile/Library/Preferences/.GlobalPreferences.plist",
            "root/Library/Preferences/.GlobalPreferences.plist",
            "preferences/.GlobalPreferences.plist",
            "mobile/Library/Preferences/com.apple.Preferences.plist",
        ] {
            let doc = unmarshal(&fs::read(v.join(rel)).unwrap()).unwrap();
            assert_eq!(
                doc.as_dictionary().unwrap().get("BKNoWatchdogs").and_then(Value::as_boolean),
                Some(true),
                "{rel}"
            );
        }
    }

    #[test]
    fn native_cellular_migration_preserves_format_and_explicit_values_and_rejects_bad_paths() {
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new();
        let path = root.join(NATIVE_CELLULAR_MIGRATION_PREFS);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let xml = marshal_xml(&dict([("Other", s("keep"))])).unwrap();
        fs::write(&path, &xml).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        seed_native_cellular_migration(root.path(), "24C69").unwrap();
        let raw = fs::read(&path).unwrap();
        assert!(!raw.starts_with(b"bplist"));
        let values = unmarshal(&raw).unwrap();
        let values = values.as_dictionary().unwrap();
        assert_eq!(values.get("Other"), Some(&s("keep")));
        assert_eq!(values.get(NATIVE_CELLULAR_MIGRATION_KEY), Some(&s("24C69")));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);

        for input in [dict([]), dict([("Other", s("keep"))])] {
            let binary = marshal_binary(&input).unwrap();
            fs::write(&path, binary).unwrap();
            seed_native_cellular_migration(root.path(), "24C69").unwrap();
            let raw = fs::read(&path).unwrap();
            assert!(raw.starts_with(b"bplist"));
            let values = unmarshal(&raw).unwrap();
            let values = values.as_dictionary().unwrap();
            assert_eq!(values.get(NATIVE_CELLULAR_MIGRATION_KEY), Some(&s("24C69")));
            assert_eq!(values.get("Other"), input.as_dictionary().unwrap().get("Other"));
        }

        let explicit = marshal_binary(&dict([(NATIVE_CELLULAR_MIGRATION_KEY, s("24B156"))])).unwrap();
        fs::write(&path, &explicit).unwrap();
        seed_native_cellular_migration(root.path(), "24C69").unwrap();
        assert_eq!(fs::read(&path).unwrap(), explicit);

        let malformed = b"not a plist";
        fs::write(&path, malformed).unwrap();
        assert!(seed_native_cellular_migration(root.path(), "24C69").is_err());
        assert_eq!(fs::read(&path).unwrap(), malformed);

        let outside_root = TempDir::new();
        let outside = outside_root.join("outside.plist");
        fs::write(&outside, &explicit).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(seed_native_cellular_migration(root.path(), "24C69").is_err());
        assert_eq!(fs::read(&outside).unwrap(), explicit);
    }
}
