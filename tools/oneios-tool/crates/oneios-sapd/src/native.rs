//! Prepare the two read-only mounts used by one native iPhone session.
//! The image set, the live launchd cache and its original backup are inputs only.
use super::{
    fairplay_fetch, kit, nac_fetch, ACTIVATION_ADDON_PATH, ACTIVATION_DYLIB, AOSKIT_REL, AOSKIT_SHA256,
    AOSKIT_ZLIB_REL, APPLEID_ADDON_PATH, APPLEID_DYLIB, APPLE_ACCOUNT_REL, FAIRPLAYD_REL, FAIRPLAY_ADDON_PATH,
    FAIRPLAY_DYLIB, FAIRPLAY_KEXT_REL, LOCATION_ADDON_PATH, LOCATION_DYLIB, MESCAL_DYLIB, SAPD_ASSETS_DIR, SAPD_DAEMON,
};
use anyhow::{ensure, Context, Result};
use oneios_common::{json, sha256_hex};
use oneios_ios::addon;
use oneios_tweaks::{
    macho,
    plist::{self, P},
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const LABEL: &str = "org.oneios.sapd";
const JOB: &str = "/System/Library/LaunchDaemons/org.oneios.sapd.plist";
const MARKER: &str = "oneios/enabled/sapd";
const CONF: &str = "oneios/services.d/sapd.conf";
const OVERLAY: &str = "overlay/userland/sapd";
const CACHE: &str = "System/Library/xpc/launchd.plist";
const TRUST: &str = "overlay/userland/owner-trust.json";
const BIN_LIMIT: u64 = 16 << 20;
const ENGINE_ASSET_LIMIT: u64 = 32 << 20;

// The on-device Anisette/ADI provider (Stream A), staged beside sapd-ios and started on 127.0.0.1:6969.
const ANISETTE_DAEMON: &str = kit::ANISETTE_DAEMON;
const ANISETTE_ADDON_PATH: &str = "addons/oneios-anisetted";
const ANISETTE_LABEL: &str = "com.oneios.anisetted";
const ANISETTE_JOB: &str = "/System/Library/LaunchDaemons/com.oneios.anisetted.plist";

// The on-device offline FairPlay IPA decryption daemon, staged beside sapd-ios and started on 127.0.0.1:6968.
const FAIRPLAYD_DAEMON: &str = kit::FAIRPLAYD_DAEMON;
const FAIRPLAYD_ADDON_PATH: &str = "addons/oneios-fairplayd";
const FAIRPLAYD_LABEL: &str = "com.oneios.fairplayd";
const FAIRPLAYD_JOB: &str = "/System/Library/LaunchDaemons/com.oneios.fairplayd.plist";

// The optional AppleAuthStore compat members: OneiOS's split Apple ID / activation / location / FairPlay shims
// (injected per program by runtime/ikernel/src/proc.rs), the Anisette provider and the offline FairPlay daemon.
// Each is staged when present in the source and cleaned from the scratch payload when absent; none is required, so
// older sets still prepare.
// `(payload rel under /private/var/oneios/native-sapd, addon-entry name)`.
const OPTIONAL_COMPAT: [(&str, &str); 6] = [
    (APPLEID_DYLIB, APPLEID_ADDON_PATH),
    (ACTIVATION_DYLIB, ACTIVATION_ADDON_PATH),
    (LOCATION_DYLIB, LOCATION_ADDON_PATH),
    (FAIRPLAY_DYLIB, FAIRPLAY_ADDON_PATH),
    (ANISETTE_DAEMON, ANISETTE_ADDON_PATH),
    (FAIRPLAYD_DAEMON, FAIRPLAYD_ADDON_PATH),
];

const OPTIONAL_NAC_ASSETS: [&str; 5] =
    [AOSKIT_REL, AOSKIT_ZLIB_REL, APPLE_ACCOUNT_REL, FAIRPLAYD_REL, FAIRPLAY_KEXT_REL];

fn optional_compat_rel(name: &str) -> Option<&'static str> {
    OPTIONAL_COMPAT.into_iter().find_map(|(rel, addon_rel)| {
        (name == addon_rel || name.strip_prefix("oneios/sapd/") == Some(rel)).then_some(rel)
    })
}

fn is_optional_nac_addon_entry(name: &str) -> bool {
    OPTIONAL_NAC_ASSETS.iter().any(|rel| name == format!("oneios/sapd/{rel}"))
}

fn verify_nac_asset(rel: &str, data: &[u8]) -> Result<()> {
    if rel == AOSKIT_REL {
        ensure!(sha256_hex(data) == AOSKIT_SHA256, "{rel} SHA-256 mismatch");
    } else if rel == AOSKIT_ZLIB_REL {
        let plain = kit::inflate_zlib_bytes(data).with_context(|| format!("inflate {rel}"))?;
        ensure!(sha256_hex(&plain) == AOSKIT_SHA256, "{rel} inflated SHA-256 mismatch");
    } else if rel == APPLE_ACCOUNT_REL {
        let _ = nac_fetch::verify_appleaccount(data)?;
    } else if rel == FAIRPLAYD_REL {
        let _ = fairplay_fetch::verify_fairplayd(data)?;
    } else if rel == FAIRPLAY_KEXT_REL {
        let _ = fairplay_fetch::verify_exported_fairplay_kext(data)?;
    }
    Ok(())
}

/// True for an optional member that must land in the guest with an execute bit (the Anisette and FairPlay daemons
/// and the shim dylibs under `lib/`).
fn optional_is_executable(rel: &str) -> bool {
    rel == ANISETTE_DAEMON || rel == FAIRPLAYD_DAEMON || rel.starts_with("lib/")
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().with_context(|| path.display().to_string())?;
    ensure!(meta.is_file() && meta.len() <= limit, "invalid input {}", path.display());
    Ok(fs::read(path)?)
}

fn document(path: &Path) -> Result<P> {
    plist::loads(&read(path, 32 << 20)?).map_err(anyhow::Error::msg)
}

/// Builds one keep-alive launchd daemon job (mobile, background, 30 s throttle).
fn daemon_job(label: &str, program: &str, log: &str, env: &[(&str, &str)]) -> P {
    let mut job = P::dict();
    job.set("Label", P::Str(label.into()));
    job.set("ProgramArguments", P::Array(vec![P::Str(program.into())]));
    job.set("UserName", P::Str("mobile".into()));
    job.set("ProcessType", P::Str("Background".into()));
    job.set("RunAtLoad", P::Bool(true));
    job.set("KeepAlive", P::Bool(true));
    job.set("ThrottleInterval", P::Int(30));
    job.set("StandardErrorPath", P::Str(log.into()));
    if !env.is_empty() {
        let mut vars = P::dict();
        for (k, v) in env {
            vars.set(k, P::Str((*v).into()));
        }
        job.set("EnvironmentVariables", vars);
    }
    job
}

fn session_cache(
    root: &Path,
    include_sapd: bool,
    include_anisette: bool,
    include_fairplayd: bool,
) -> Result<Option<Vec<u8>>> {
    let disabled = root.join("private/var/db/com.apple.xpc.launchd/disabled.plist");
    let disabled_doc = if disabled.try_exists()? { Some(document(&disabled)?) } else { None };
    if include_sapd && disabled_doc.as_ref().is_some_and(|d| d.get(LABEL).is_some_and(P::truthy)) {
        return Ok(None);
    }
    let mut cache = document(&root.join(CACHE))?;
    let jobs = cache.get_mut("LaunchDaemons").filter(|p| p.is_dict()).context("missing LaunchDaemons")?;
    let has_existing_sapd =
        jobs.contains(JOB) || jobs.items().iter().any(|(_, job)| job.get("Label").and_then(P::as_str) == Some(LABEL));
    let has_existing_anisette = jobs.contains(ANISETTE_JOB)
        || jobs.items().iter().any(|(_, job)| job.get("Label").and_then(P::as_str) == Some(ANISETTE_LABEL));
    let has_existing_fairplayd = jobs.contains(FAIRPLAYD_JOB)
        || jobs.items().iter().any(|(_, job)| job.get("Label").and_then(P::as_str) == Some(FAIRPLAYD_LABEL));
    if include_sapd && has_existing_sapd {
        return Ok(None);
    }
    let mut added = false;
    // launchd supplies the bootstrap port needed by DNS. Throttle failed launches, including a busy port.
    if include_sapd {
        jobs.set(
            JOB,
            daemon_job(
                LABEL,
                "/private/var/oneios/native-sapd/sapd-ios",
                "/private/var/tmp/oneios-sapd.log",
                &[("SAPD_HOME", "/private/var/oneios/native-sapd/sapd-home")],
            ),
        );
        added = true;
    }
    // The on-device Anisette/ADI + fpdec provider on 127.0.0.1:6969.
    let anisette_disabled = disabled_doc.as_ref().is_some_and(|d| d.get(ANISETTE_LABEL).is_some_and(P::truthy));
    if include_anisette && !anisette_disabled && !has_existing_anisette {
        jobs.set(
            ANISETTE_JOB,
            daemon_job(
                ANISETTE_LABEL,
                "/private/var/oneios/native-sapd/oneios-anisetted",
                "/private/var/tmp/oneios-anisetted.log",
                &[("ONEIOS_ADI_DIR", "/private/var/oneios/adi")],
            ),
        );
        added = true;
    }
    // The on-device offline FairPlay IPA decryption daemon on 127.0.0.1:6968.
    let fairplayd_disabled = disabled_doc.as_ref().is_some_and(|d| d.get(FAIRPLAYD_LABEL).is_some_and(P::truthy));
    if include_fairplayd && !fairplayd_disabled && !has_existing_fairplayd {
        jobs.set(
            FAIRPLAYD_JOB,
            daemon_job(
                FAIRPLAYD_LABEL,
                "/private/var/oneios/native-sapd/oneios-fairplayd",
                "/private/var/tmp/oneios-fairplayd.log",
                &[("ONEIOS_FAIRPLAY_STATE_DIR", "/private/var/oneios")],
            ),
        );
        added = true;
    }
    if !added {
        return Ok(None);
    }
    Ok(Some(plist::dumps_binary(&cache).map_err(anyhow::Error::msg)?))
}

fn listed(manifest: &json::Value, path: &str, data: &[u8]) -> Result<()> {
    let entry = manifest
        .get("files")
        .and_then(json::Value::as_list)
        .and_then(|rows| rows.iter().find(|row| row.get("path").and_then(json::Value::as_str) == Some(path)))
        .with_context(|| format!("{path} absent from manifest"))?;
    ensure!(entry.get("sha256").and_then(json::Value::as_str) == Some(&sha256_hex(data)), "{path} digest mismatch");
    Ok(())
}

fn read_under(base: &Path, rel: &str, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        base.symlink_metadata().with_context(|| base.display().to_string())?.is_dir(),
        "invalid directory {}",
        base.display()
    );
    let mut cur = base.to_path_buf();
    let parts: Vec<_> = Path::new(rel).components().collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = cur.symlink_metadata().with_context(|| cur.display().to_string())?;
        if idx + 1 < parts.len() {
            ensure!(meta.is_dir(), "invalid subdirectory {}", cur.display());
        } else {
            ensure!(meta.is_file() && meta.len() <= limit, "invalid input {}", cur.display());
        }
    }
    Ok(fs::read(&cur)?)
}

fn verify_binary(rel: &str, data: &[u8], trust: Option<&json::Value>) -> Result<()> {
    let kind: u32 = if rel == SAPD_DAEMON || rel == ANISETTE_DAEMON || rel == FAIRPLAYD_DAEMON { 2 } else { 6 };
    let slices = macho::describe(data).map_err(anyhow::Error::msg)?;
    ensure!(data.get(12..16) == Some(&kind.to_le_bytes()) && slices.len() == 1, "wrong Mach-O type for {rel}");
    let slice = &slices[0];
    ensure!(
        matches!(slice.arch.as_str(), "arm64" | "arm64e") && slice.platform.as_deref() == Some("ios"),
        "wrong platform for {rel}"
    );
    if let Some(trust) = trust {
        let hashes = trust.get("cdhashes").and_then(json::Value::as_list).context("missing owner trust")?;
        ensure!(
            hashes.iter().filter_map(json::Value::as_str).any(|h| h.eq_ignore_ascii_case(&slice.cdhash)),
            "untrusted {rel}"
        );
    }
    Ok(())
}

// An upgraded native root may no longer run the hosted image's build.
fn native_build(image: &Path, version: &P) -> Result<Option<String>> {
    let build = match version.get("ProductBuildVersion") {
        Some(value) => Some(value.as_str().context("invalid ProductBuildVersion")?.to_owned()),
        None if image.join("manifest.json").try_exists()? => json::load(image.join("manifest.json"))?
            .get("build")
            .map(|value| value.as_str().map(str::to_owned).context("invalid image build"))
            .transpose()?,
        None => None,
    };
    if let Some(build) = build.as_deref() {
        ensure!(!build.is_empty() && build.bytes().all(|c| c.is_ascii_alphanumeric()), "invalid iOS build");
    }
    Ok(build)
}

fn supplement_from_runtime(runtime: &Path, build: Option<&str>, payload: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    const DEFAULT: &str = "kernel/gpuaddon";
    let mut path = DEFAULT.to_owned();
    if let Some(build) = build {
        let specific = format!("kernel/{build}/gpuaddon");
        if runtime.join(&specific).try_exists()? {
            path = specific;
        }
    }
    if !runtime.join(&path).try_exists()? {
        return Ok(());
    }
    // A build directory identifies the target. For the default, check the kernel profile
    // and any bundle targets before letting the runtime displace a verified library.
    let mut matched = path != DEFAULT;
    let manifest = if runtime.join("runtime.json").try_exists()? {
        let data = read_under(runtime, "runtime.json", 8 << 20)?;
        let manifest = json::parse(std::str::from_utf8(&data)?).map_err(anyhow::Error::msg)?;
        if path == DEFAULT {
            let profile = manifest.get("kernel").and_then(|k| k.get("profile")).and_then(json::Value::as_str);
            if let (Some(build), Some(profile)) = (build, profile) {
                if profile.rsplit('-').next() != Some(build) {
                    return Ok(());
                }
                matched = true;
            }
        }
        Some(manifest)
    } else {
        None
    };
    let blob = read_under(runtime, &path, addon::ADDON_MAX as u64)?;
    if let Some(manifest) = &manifest {
        listed(manifest, &path, &blob)?;
    }
    let mut members = BTreeMap::new();
    for (name, _, data) in addon::read_selected(&blob, |name, size| {
        if name.starts_with("addons/") && name.ends_with(".bundle/oneios-target") {
            ensure!(size <= 4096, "{name} too large");
            return Ok(true);
        }
        let Some(rel) = optional_compat_rel(name) else {
            return Ok(false);
        };
        ensure!(size <= BIN_LIMIT, "{name} too large");
        Ok(manifest.is_some() || !payload.contains_key(rel))
    })? {
        if name.ends_with(".bundle/oneios-target") {
            if let Some(build) = build {
                if std::str::from_utf8(&data)?.split_whitespace().nth(1) != Some(build) {
                    return Ok(());
                }
                matched = true;
            }
        } else if let Some((rel, addon_rel)) = OPTIONAL_COMPAT
            .into_iter()
            .find(|(rel, addon_rel)| name == *addon_rel || name.strip_prefix("oneios/sapd/") == Some(*rel))
        {
            // Prefer the release's canonical `addons/...` entry over a service-tree alias.
            if name == addon_rel {
                members.insert(rel, data);
            } else {
                members.entry(rel).or_insert(data);
            }
        }
    }
    for (rel, data) in members {
        let refresh = matched && manifest.is_some();
        if !refresh && payload.contains_key(rel) {
            continue;
        }
        verify_binary(rel, &data, None)?;
        payload.insert(rel.to_owned(), data);
    }
    Ok(())
}

// Only fixed names reach disk. Do not expand Metal, camera, auth or other service records.
#[cfg(test)]
fn prepare(
    image: &Path,
    root: &Path,
    out: &Path,
    kit_dir: Option<&Path>,
    assets: &[kit::Asset],
) -> Result<&'static str> {
    prepare_with_runtime(image, root, out, kit_dir, None, assets)
}

fn prepare_with_runtime(
    image: &Path,
    root: &Path,
    out: &Path,
    kit_dir: Option<&Path>,
    runtime_dir: Option<&Path>,
    assets: &[kit::Asset],
) -> Result<&'static str> {
    let mut wanted = BTreeMap::from([(SAPD_DAEMON.to_owned(), BIN_LIMIT), (MESCAL_DYLIB.to_owned(), BIN_LIMIT)]);
    for asset in assets {
        wanted.insert(format!("{SAPD_ASSETS_DIR}/{}", asset.name), asset.size);
    }
    let mut files = BTreeMap::new();
    let addon_path = image.join("kernel.kc.gpuaddon");
    if addon_path.try_exists()? {
        let blob = read(&addon_path, addon::ADDON_MAX as u64)?;
        for (name, _, data) in addon::read_selected(&blob, |name, size| {
            let limit = match name {
                CONF | MARKER => 4096,
                _ if optional_compat_rel(name).is_some() => BIN_LIMIT,
                _ if is_optional_nac_addon_entry(name) => ENGINE_ASSET_LIMIT,
                _ => match name.strip_prefix("oneios/sapd/").and_then(|key| wanted.get(key)) {
                    Some(limit) => *limit,
                    None => return Ok(false),
                },
            };
            ensure!(size <= limit, "{name} too large");
            Ok(true)
        })? {
            files.insert(name, data);
        }
    }
    // Runtime GPU add-ons also carry addons/ compatibility libraries and the daemon.
    // Only the SAPD service tree or its policy files give the image precedence over native sources.
    let sidecar = files.keys().any(|name| matches!(name.as_str(), CONF | MARKER) || name.starts_with("oneios/sapd/"));
    let overlay = image.join(OVERLAY);
    let overlay_enabled = !sidecar && overlay.join(MARKER).try_exists()?;
    // --disable-sapd leaves the configuration without its marker in either the sidecar or the overlay.
    // A separately downloaded kit must never undo that choice.
    let sidecar_disabled = sidecar && !files.contains_key(MARKER);
    let overlay_disabled = !sidecar && !overlay_enabled && overlay.join(CONF).try_exists()?;
    if sidecar_disabled || overlay_disabled {
        return Ok("off (no enabled service)");
    }
    let kit_ready = kit_dir.is_some_and(|dir| dir.join(SAPD_DAEMON).is_file());
    let sidecar_has_anisette = sidecar
        && (files.contains_key(ANISETTE_ADDON_PATH) || files.contains_key(&format!("oneios/sapd/{ANISETTE_DAEMON}")));
    let sidecar_has_fairplayd = sidecar
        && (files.contains_key(FAIRPLAYD_ADDON_PATH) || files.contains_key(&format!("oneios/sapd/{FAIRPLAYD_DAEMON}")));
    let sidecar_has_nac =
        sidecar && OPTIONAL_NAC_ASSETS.iter().any(|rel| files.contains_key(&format!("oneios/sapd/{rel}")));
    let sidecar_has_fairplay_pair = sidecar
        && files.contains_key(&format!("oneios/sapd/{FAIRPLAYD_REL}"))
        && files.contains_key(&format!("oneios/sapd/{FAIRPLAY_KEXT_REL}"));
    let overlay_has_anisette =
        overlay_enabled && overlay.join(format!("oneios/sapd/{ANISETTE_DAEMON}")).try_exists()?;
    let overlay_has_fairplayd =
        overlay_enabled && overlay.join(format!("oneios/sapd/{FAIRPLAYD_DAEMON}")).try_exists()?;
    let overlay_has_nac =
        overlay_enabled && OPTIONAL_NAC_ASSETS.iter().any(|rel| overlay.join(format!("oneios/sapd/{rel}")).is_file());
    let overlay_has_fairplay_pair = overlay_enabled
        && overlay.join(format!("oneios/sapd/{FAIRPLAYD_REL}")).is_file()
        && overlay.join(format!("oneios/sapd/{FAIRPLAY_KEXT_REL}")).is_file();
    let kit_has_anisette = kit_dir.is_some_and(|dir| dir.join(ANISETTE_DAEMON).is_file());
    let kit_has_fairplayd = kit_dir.is_some_and(|dir| dir.join(FAIRPLAYD_DAEMON).is_file());
    let kit_has_nac = kit_dir.is_some_and(|dir| OPTIONAL_NAC_ASSETS.iter().any(|rel| dir.join(rel).is_file()));
    let kit_has_fairplay_pair =
        kit_dir.is_some_and(|dir| dir.join(FAIRPLAYD_REL).is_file() && dir.join(FAIRPLAY_KEXT_REL).is_file());
    let image_has_anisette = sidecar_has_anisette || overlay_has_anisette;
    let image_has_fairplayd = sidecar_has_fairplayd || overlay_has_fairplayd;
    let image_has_nac = sidecar_has_nac || overlay_has_nac;
    let image_has_fairplay_pair = sidecar_has_fairplay_pair || overlay_has_fairplay_pair;
    let kit_improves_image = (kit_has_anisette && !image_has_anisette)
        || (kit_has_fairplayd && !image_has_fairplayd)
        || (kit_has_nac && !image_has_nac)
        || (kit_has_fairplay_pair && !image_has_fairplay_pair);
    // Use the staged /data/sapd-kit when the image carries no SAPD payload, OR when the staged kit provides
    // oneios-anisetted, oneios-fairplayd, or NAC slices (AOSKit/AppleAccount) that an older image lacks.
    let use_kit = kit_ready && ((!sidecar && !overlay_enabled) || kit_improves_image);
    let version = document(&root.join("System/Library/CoreServices/SystemVersion.plist"))?;
    if version.get("ProductName").and_then(P::as_str) != Some("iPhone OS") {
        return Ok("off (unsupported root or existing job policy)");
    }
    let mut payload = BTreeMap::new();
    let source = if !sidecar && !overlay_enabled && !use_kit {
        // The runtime alone can start Anisette, but shims alone cannot enable a service.
        "ready (runtime anisette)"
    } else if use_kit {
        let dir = kit_dir.expect("checked above");
        for (rel, limit) in wanted {
            let data = read_under(dir, &rel, limit)?;
            if let Some(asset) = assets.iter().find(|a| rel == format!("{SAPD_ASSETS_DIR}/{}", a.name)) {
                kit::check_asset(asset, data.len() as u64, &sha256_hex(&data))?;
            } else {
                verify_binary(&rel, &data, None)?;
            }
            payload.insert(rel, data);
        }
        // Optional AppleAuthStore shims + Anisette provider: staged when the kit carries them, verified like any
        // other guest binary. Never required, so a kit without them still prepares.
        for (rel, _) in OPTIONAL_COMPAT {
            if dir.join(rel).try_exists()? {
                let data = read_under(dir, rel, BIN_LIMIT)?;
                verify_binary(rel, &data, None)?;
                payload.insert(rel.to_owned(), data);
            }
        }
        // Absinthe/NAC whitebox slices and paired macOS FairPlay runtime assets: staged and verified when present.
        for rel in OPTIONAL_NAC_ASSETS {
            if dir.join(rel).try_exists()? {
                let data = read_under(dir, rel, ENGINE_ASSET_LIMIT)?;
                verify_nac_asset(rel, &data)?;
                payload.insert(rel.to_owned(), data);
            }
        }
        "ready (staged kit)"
    } else {
        let manifest = json::load(image.join("manifest.json"))?;
        let trust = if sidecar {
            let data = read(&image.join(TRUST), 8 << 20)?;
            listed(&manifest, TRUST, &data)?;
            Some(json::parse(std::str::from_utf8(&data)?).map_err(anyhow::Error::msg)?)
        } else {
            for (name, limit) in [(MARKER, 0), (CONF, 4096)] {
                let data = read(&overlay.join(name), limit)?;
                listed(&manifest, &format!("{OVERLAY}/{name}"), &data)?;
                files.insert(name.into(), data);
            }
            None
        };
        ensure!(files.get(CONF).is_some_and(|data| !data.is_empty()), "missing sapd.conf");
        for (rel, limit) in wanted {
            let name = format!("oneios/sapd/{rel}");
            let data = if sidecar {
                files.remove(&name).with_context(|| format!("missing {name}"))?
            } else {
                let data = read(&overlay.join(&name), limit)?;
                listed(&manifest, &format!("{OVERLAY}/{name}"), &data)?;
                data
            };
            if let Some(asset) = assets.iter().find(|a| rel == format!("{SAPD_ASSETS_DIR}/{}", a.name)) {
                kit::check_asset(asset, data.len() as u64, &sha256_hex(&data))?;
            } else {
                verify_binary(&rel, &data, trust.as_ref())?;
            }
            payload.insert(rel, data);
        }
        for (rel, addon_rel) in OPTIONAL_COMPAT {
            let sapd_rel = format!("oneios/sapd/{rel}");
            let opt_data = if sidecar {
                files.remove(addon_rel).or_else(|| files.remove(&sapd_rel))
            } else if overlay.join(&sapd_rel).try_exists()? {
                let data = read(&overlay.join(&sapd_rel), BIN_LIMIT)?;
                listed(&manifest, &format!("{OVERLAY}/{sapd_rel}"), &data)?;
                Some(data)
            } else {
                None
            };
            if let Some(data) = opt_data {
                verify_binary(rel, &data, trust.as_ref())?;
                payload.insert(rel.to_owned(), data);
            }
        }
        for rel in OPTIONAL_NAC_ASSETS {
            let sapd_rel = format!("oneios/sapd/{rel}");
            let opt_data = if sidecar {
                files.remove(&sapd_rel)
            } else if overlay.join(&sapd_rel).try_exists()? {
                let data = read(&overlay.join(&sapd_rel), ENGINE_ASSET_LIMIT)?;
                listed(&manifest, &format!("{OVERLAY}/{sapd_rel}"), &data)?;
                Some(data)
            } else {
                None
            };
            if let Some(data) = opt_data {
                verify_nac_asset(rel, &data)?;
                payload.insert(rel.to_owned(), data);
            }
        }
        if sidecar {
            "ready (image add-on)"
        } else {
            "ready (image overlay)"
        }
    };
    // Validate the chosen source in full before applying the runtime update, even for a complete kit.
    if let Some(runtime) = runtime_dir {
        supplement_from_runtime(runtime, native_build(image, &version)?.as_deref(), &mut payload)?;
    }
    let has_sapd = payload.contains_key(SAPD_DAEMON);
    let has_anisette = payload.contains_key(ANISETTE_DAEMON);
    let has_fairplayd = payload.contains_key(FAIRPLAYD_DAEMON);
    if !has_sapd && !has_anisette && !has_fairplayd {
        return Ok("off (no enabled service)");
    }
    let Some(cache) = session_cache(root, has_sapd, has_anisette, has_fairplayd)? else {
        return Ok("off (unsupported root or existing job policy)");
    };
    // The caller mounts only after a successful ready response. Never activate a previous session on error. Remove any
    // optional shim or stale daemon left from a previous session that no longer stages it.
    if !has_sapd {
        for rel in [SAPD_DAEMON, MESCAL_DYLIB] {
            let stale = out.join(format!("payload/{rel}"));
            if stale.try_exists()? {
                fs::remove_file(stale)?;
            }
        }
    }
    for (rel, _) in OPTIONAL_COMPAT {
        if !payload.contains_key(rel) {
            let stale = out.join(format!("payload/{rel}"));
            if stale.try_exists()? {
                fs::remove_file(stale)?;
            }
        }
    }
    for rel in OPTIONAL_NAC_ASSETS {
        if !payload.contains_key(rel) {
            let stale = out.join(format!("payload/{rel}"));
            if stale.try_exists()? {
                fs::remove_file(stale)?;
            }
        }
    }
    for (rel, data) in payload {
        let mode =
            if rel == SAPD_DAEMON || rel == MESCAL_DYLIB || optional_is_executable(&rel) { 0o755 } else { 0o644 };
        install(out, &format!("payload/{rel}"), &data, mode)?;
    }
    install(out, "launchd.plist", &cache, 0o644)?;
    Ok(source)
}

fn install(out: &Path, rel: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut dir = out.to_path_buf();
    fs::create_dir_all(out)?;
    ensure!(dir.symlink_metadata()?.is_dir(), "invalid output directory");
    for part in Path::new(rel).parent().unwrap().components() {
        dir.push(part);
        if !dir.try_exists()? {
            fs::create_dir(&dir)?;
        }
        ensure!(dir.symlink_metadata()?.is_dir(), "invalid output subdirectory");
        // The switch uses umask 077. Only the payload is mounted into the guest.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    }
    let path = out.join(rel);
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(meta.is_file(), "invalid destination {rel}");
        if meta.len() == data.len() as u64 && meta.permissions().mode() & 0o7777 == mode && fs::read(&path)? == data {
            return Ok(());
        }
    }
    let tmp = dir.join(format!(".native-{}", std::process::id()));
    let mut file = fs::File::create_new(&tmp)?;
    file.write_all(data)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    fs::rename(tmp, path)?;
    Ok(())
}

pub fn main(args: &[String]) -> i32 {
    let (mut image, mut root, mut out, mut kit_dir, mut runtime_dir) = (None, None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let Some(value) = args.get(i + 1) else { return usage() };
        match args[i].as_str() {
            "--image" => image = Some(Path::new(value)),
            "--root" => root = Some(Path::new(value)),
            "--out" => out = Some(Path::new(value)),
            "--kit" => kit_dir = Some(Path::new(value)),
            "--runtime" => runtime_dir = Some(Path::new(value)),
            _ => return usage(),
        }
        i += 2;
    }
    let (Some(image), Some(root), Some(out)) = (image, root, out) else { return usage() };
    match prepare_with_runtime(image, root, out, kit_dir, runtime_dir, &kit::ASSETS) {
        Ok(state) => {
            println!("sapd-native: {state}");
            0
        }
        Err(e) => {
            eprintln!("sapd-native: {e:#}");
            1
        }
    }
}

fn usage() -> i32 {
    eprintln!(
        "usage: oneios-tool sapd native --image IMAGE --root IKERNEL_ROOT --out SCRATCH_DIR [--kit KIT_DIR] [--runtime RUNTIME_DIR]"
    );
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::signed_manager;
    use std::os::unix::fs::{symlink, MetadataExt};
    use std::path::PathBuf;

    const ASSET: kit::Asset = kit::Asset {
        name: "sample",
        path: "",
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    };

    fn fixture(case: &str) -> (PathBuf, Vec<addon::AddonFile>) {
        service_fixture(case, false)
    }

    fn service_fixture(case: &str, complete: bool) -> (PathBuf, Vec<addon::AddonFile>) {
        let dir = std::env::temp_dir().join(format!("sapd-native-{case}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("System/Library/CoreServices")).unwrap();
        fs::create_dir_all(dir.join("System/Library/xpc")).unwrap();
        fs::create_dir_all(dir.join("overlay/userland")).unwrap();
        fs::write(
            dir.join("System/Library/CoreServices/SystemVersion.plist"),
            b"<plist><dict><key>ProductName</key><string>iPhone OS</string></dict></plist>",
        )
        .unwrap();
        fs::write(
            dir.join(CACHE),
            b"<plist><dict><key>LaunchDaemons</key><dict><key>stock</key><true/></dict></dict></plist>",
        )
        .unwrap();
        let mut lib = signed_manager();
        lib[12..16].copy_from_slice(&6u32.to_le_bytes());
        let mut files = vec![
            (MARKER.into(), 0o644, Vec::new()),
            (CONF.into(), 0o644, b"keepalive=1".to_vec()),
            (format!("oneios/sapd/{SAPD_DAEMON}"), 0o755, signed_manager()),
            (format!("oneios/sapd/{MESCAL_DYLIB}"), 0o755, lib),
            (format!("oneios/sapd/{SAPD_ASSETS_DIR}/sample"), 0o644, b"abc".to_vec()),
            // A decoy that is neither a wanted member nor an optional compat shim: it must never be staged.
            ("oneios/sapd/lib/libunrelated.dylib".into(), 0o755, b"unrelated".to_vec()),
        ];
        if complete {
            for (rel, _) in OPTIONAL_COMPAT {
                let is_daemon = rel == ANISETTE_DAEMON || rel == FAIRPLAYD_DAEMON;
                let data = if is_daemon { &files[2].2 } else { &files[3].2 };
                files.push((format!("oneios/sapd/{rel}"), 0o755, data.clone()));
            }
        }
        let hash = &macho::describe(&files[2].2).unwrap()[0].cdhash;
        files.push((TRUST.into(), 0o644, format!(r#"{{"cdhashes":["{hash}"]}}"#).into_bytes()));
        let mut entries = vec![];
        for (key, _, data) in &files {
            let rel = if key == TRUST { TRUST.to_owned() } else { format!("{OVERLAY}/{key}") };
            fs::create_dir_all(dir.join(&rel).parent().unwrap()).unwrap();
            fs::write(dir.join(&rel), data).unwrap();
            entries.push(format!(r#"{{"path":"{rel}","sha256":"{}"}}"#, sha256_hex(data)));
        }
        fs::write(dir.join("manifest.json"), format!(r#"{{"build":"24B156","files":[{}]}}"#, entries.join(",")))
            .unwrap();
        files.pop();
        (dir, files)
    }

    fn stage_runtime(runtime: &Path, addons: &[(&str, Vec<addon::AddonFile>)]) {
        let mut entries = Vec::new();
        for (rel, files) in addons {
            let blob = addon::pack(files).unwrap();
            fs::create_dir_all(runtime.join(rel).parent().unwrap()).unwrap();
            fs::write(runtime.join(rel), &blob).unwrap();
            entries.push(format!(r#"{{"path":"{rel}","sha256":"{}"}}"#, sha256_hex(&blob)));
        }
        fs::write(
            runtime.join("runtime.json"),
            format!(r#"{{"kernel":{{"profile":"ios-27.2.1-24B156"}},"files":[{}]}}"#, entries.join(",")),
        )
        .unwrap();
    }

    #[test]
    fn runtime_refreshes_compat_and_daemons_in_complete_kit_sidecar_and_overlay() {
        for source in ["staged kit", "image add-on", "image overlay"] {
            let (dir, files) = service_fixture(source, true);
            let sidecar = dir.join("kernel.kc.gpuaddon");
            let kit = dir.join("sapd-kit");
            let overlay = dir.join(OVERLAY).join("oneios/sapd");
            let kit_dir = match source {
                "staged kit" => {
                    fs::rename(&overlay, &kit).unwrap();
                    fs::remove_dir_all(dir.join(OVERLAY)).unwrap();
                    Some(kit.as_path())
                }
                "image add-on" => {
                    fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
                    None
                }
                _ => None,
            };
            // Native upgrades can leave the hosted image on its original build.
            fs::write(
                dir.join("System/Library/CoreServices/SystemVersion.plist"),
                b"<plist><dict><key>ProductName</key><string>iPhone OS</string><key>ProductBuildVersion</key><string>24C69</string></dict></plist>",
            )
            .unwrap();
            let out = dir.join("out");
            let scratch = out.join("payload");
            let old = &files[3].2;
            let mut new = old.clone();
            *new.last_mut().unwrap() ^= 1; // Distinct CodeDirectory and CDHash.
            let mut new_daemon = files[2].2.clone();
            *new_daemon.last_mut().unwrap() ^= 1;
            let runtime = dir.join("runtime");
            let run = || prepare_with_runtime(&dir, &dir, &out, kit_dir, Some(&runtime), &[ASSET]);
            assert_eq!(run().unwrap(), format!("ready ({source})"));
            assert_eq!(fs::read(scratch.join(APPLEID_DYLIB)).unwrap(), *old);
            let replacements = OPTIONAL_COMPAT
                .iter()
                .map(|&(rel, name)| {
                    let is_daemon = rel == ANISETTE_DAEMON || rel == FAIRPLAYD_DAEMON;
                    let bytes = if is_daemon { new_daemon.clone() } else { new.clone() };
                    (name.into(), 0o755, bytes)
                })
                .collect();
            stage_runtime(
                &runtime,
                &[
                    ("kernel/gpuaddon", vec![(APPLEID_ADDON_PATH.into(), 0o755, old.clone())]),
                    ("kernel/24C69/gpuaddon", replacements),
                ],
            );
            assert_eq!(run().unwrap(), format!("ready ({source})"));
            for rel in [APPLEID_DYLIB, ACTIVATION_DYLIB, LOCATION_DYLIB, FAIRPLAY_DYLIB] {
                assert_eq!(fs::read(scratch.join(rel)).unwrap(), new, "{source}: {rel}");
            }
            assert_eq!(fs::read(scratch.join(MESCAL_DYLIB)).unwrap(), *old);
            assert_eq!(fs::read(scratch.join(ANISETTE_DAEMON)).unwrap(), new_daemon);
            assert_eq!(fs::read(scratch.join(FAIRPLAYD_DAEMON)).unwrap(), new_daemon);
            assert_eq!(fs::read(scratch.join(SAPD_ASSETS_DIR).join("sample")).unwrap(), b"abc");
            assert_eq!(fs::read(kit_dir.unwrap_or(&overlay).join(APPLEID_DYLIB)).unwrap(), *old);
            if sidecar.exists() {
                assert_eq!(fs::read(&sidecar).unwrap(), addon::pack(&files).unwrap());
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn staged_kit_with_nac_supersedes_older_sidecar_lacking_nac() {
        let (dir, files) = service_fixture("kit-nac-supersedes", true);
        let sidecar = dir.join("kernel.kc.gpuaddon");
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        let kit = dir.join("sapd-kit");
        fs::rename(dir.join(OVERLAY).join("oneios/sapd"), &kit).unwrap();
        fs::remove_dir_all(dir.join(OVERLAY)).unwrap();
        // Stage a valid compressed AOSKit NAC slice in sapd-kit while the image sidecar has none.
        let nac = kit.join(AOSKIT_REL);
        fs::create_dir_all(nac.parent().unwrap()).unwrap();
        // Without a NAC slice in sapd-kit, the complete image sidecar wins.
        let out = dir.join("out");
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit), &[ASSET]).unwrap(), "ready (image add-on)");
        // Add a dummy NAC file in sapd-kit: use_kit now selects sapd-kit (and verifies the NAC SHA-256).
        fs::write(&nac, b"not-real-aoskit").unwrap();
        let err = prepare(&dir, &dir, &out, Some(&kit), &[ASSET]).unwrap_err().to_string();
        assert!(err.contains("SHA-256 mismatch"), "expected sapd-kit NAC selection & verification, got: {err}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_refresh_preserves_older_sources_and_rejects_invalid_inputs() {
        let (dir, files) = service_fixture("runtime-validation", true);
        let runtime = dir.join("runtime");
        let out = dir.join("out");
        let run = || prepare_with_runtime(&dir, &dir, &out, None, Some(&runtime), &[ASSET]);
        let scratch = out.join("payload").join(APPLEID_DYLIB);
        let old = &files[3].2;
        let mut new = old.clone();
        *new.last_mut().unwrap() ^= 1;
        let default = "kernel/gpuaddon";
        stage_runtime(&runtime, &[(default, vec![(ACTIVATION_ADDON_PATH.into(), 0o755, new.clone())])]);
        assert_eq!(run().unwrap(), "ready (image overlay)");
        assert_eq!(fs::read(&scratch).unwrap(), *old);
        let appleid = (APPLEID_ADDON_PATH.into(), 0o755, new.clone());
        stage_runtime(&runtime, &[(default, vec![appleid.clone()])]);
        fs::remove_file(runtime.join("runtime.json")).unwrap();
        assert_eq!(run().unwrap(), "ready (image overlay)");
        assert_eq!(fs::read(&scratch).unwrap(), *old);
        let target = ("addons/Test.bundle/oneios-target".into(), 0o644, b"iPhone18,2 24A446".to_vec());
        stage_runtime(&runtime, &[(default, vec![appleid.clone(), target])]);
        assert_eq!(run().unwrap(), "ready (image overlay)");
        assert_eq!(fs::read(&scratch).unwrap(), *old);
        stage_runtime(&runtime, &[(default, vec![(APPLEID_ADDON_PATH.into(), 0o755, signed_manager())])]);
        assert!(run().unwrap_err().to_string().contains("wrong Mach-O type"));
        assert_eq!(fs::read(&scratch).unwrap(), *old);
        let alias = (format!("oneios/sapd/{APPLEID_DYLIB}"), 0o755, old.clone());
        stage_runtime(&runtime, &[(default, vec![alias, appleid])]);
        assert_eq!(run().unwrap(), "ready (image overlay)");
        assert_eq!(fs::read(&scratch).unwrap(), new);
        fs::write(runtime.join(default), addon::pack(&[(APPLEID_ADDON_PATH.into(), 0o755, old.clone())]).unwrap())
            .unwrap();
        assert!(run().unwrap_err().to_string().contains("digest mismatch"));
        assert_eq!(fs::read(&scratch).unwrap(), new);
        let overlay = dir.join(OVERLAY);
        fs::write(overlay.join("oneios/sapd").join(APPLEID_DYLIB), b"damaged").unwrap();
        assert!(run().unwrap_err().to_string().contains("overlay/userland/sapd"));
        fs::remove_file(overlay.join(MARKER)).unwrap();
        assert!(run().unwrap().starts_with("off"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_refresh_requires_a_matching_build_and_a_trusted_enabled_sidecar() {
        let (dir, mut files) = service_fixture("runtime-policy", true);
        let runtime = dir.join("runtime");
        let out = dir.join("out");
        let sidecar = dir.join("kernel.kc.gpuaddon");
        let run = || prepare_with_runtime(&dir, &dir, &out, None, Some(&runtime), &[ASSET]);
        let old = files[3].2.clone();
        let mut new = old.clone();
        *new.last_mut().unwrap() ^= 1;
        stage_runtime(&runtime, &[("kernel/gpuaddon", vec![(APPLEID_ADDON_PATH.into(), 0o755, new.clone())])]);
        let version = dir.join("System/Library/CoreServices/SystemVersion.plist");
        let set_build = |build: &str| {
            fs::write(&version, format!("<plist><dict><key>ProductName</key><string>iPhone OS</string><key>ProductBuildVersion</key><string>{build}</string></dict></plist>")).unwrap();
        };
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        set_build("../24B156");
        assert!(run().unwrap_err().to_string().contains("invalid iOS build"));
        set_build("24C69");
        assert_eq!(run().unwrap(), "ready (image add-on)");
        assert_eq!(fs::read(out.join("payload").join(APPLEID_DYLIB)).unwrap(), old);
        set_build("24B156");
        files.push((APPLEID_ADDON_PATH.into(), 0o755, new));
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        assert!(run().unwrap_err().to_string().contains("untrusted"));
        fs::write(&sidecar, addon::pack(&files[1..]).unwrap()).unwrap();
        assert!(run().unwrap().starts_with("off"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sidecar_and_overlay_stage_only_the_service_and_preserve_the_stock_cache() {
        let (dir, files) = fixture("enabled");
        let orig = fs::read(dir.join(CACHE)).unwrap();
        let out = dir.join("out");
        assert_eq!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap(), "ready (image overlay)");
        let bin = out.join("payload/sapd-ios");
        let ino = bin.metadata().unwrap().ino();
        fs::write(dir.join("kernel.kc.gpuaddon"), addon::pack(&files).unwrap()).unwrap();
        fs::set_permissions(out.join("payload"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap(), "ready (image add-on)");
        assert_eq!(bin.metadata().unwrap().ino(), ino);
        assert_eq!(out.join("payload").metadata().unwrap().mode() & 0o777, 0o755);
        assert!(!out.join("payload/lib/libunrelated.dylib").exists());
        let cache = document(&out.join("launchd.plist")).unwrap();
        let jobs = cache.get("LaunchDaemons").unwrap();
        assert!(jobs.get("stock").unwrap().truthy());
        assert_eq!(jobs.items().len(), 2);
        let job = jobs.get(JOB).unwrap();
        assert_eq!(job.get("Label").unwrap().as_str(), Some(LABEL));
        assert!(job.get("RunAtLoad").unwrap().truthy());
        assert!(job.get("KeepAlive").unwrap().truthy());
        assert_eq!(fs::read(dir.join(CACHE)).unwrap(), orig);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_or_broken_sidecar_never_falls_back_to_an_enabled_overlay() {
        let (dir, mut files) = fixture("disabled");
        let out = dir.join("out");
        let sidecar = dir.join("kernel.kc.gpuaddon");
        fs::write(&sidecar, addon::pack(&files[1..]).unwrap()).unwrap();
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap().starts_with("off"));
        files[4].2[0] = b'd';
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap_err().to_string().contains("SHA-256"));
        files[4].2[0] = b'a';
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        fs::write(dir.join(TRUST), b"{}").unwrap();
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap_err().to_string().contains("digest mismatch"));
        assert!(!out.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn honors_disabled_jobs_and_excludes_watch_and_output_links() {
        let (dir, _) = fixture("policy");
        let db = dir.join("private/var/db/com.apple.xpc.launchd");
        fs::create_dir_all(&db).unwrap();
        let disabled = db.join("disabled.plist");
        fs::write(&disabled, b"<plist><dict><key>org.oneios.sapd</key><true/></dict></plist>").unwrap();
        let out = dir.join("out");
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap().starts_with("off"));
        fs::remove_file(disabled).unwrap();
        fs::create_dir(&out).unwrap();
        symlink(&dir, out.join("payload")).unwrap();
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).is_err());
        assert!(!dir.join(SAPD_DAEMON).exists());
        fs::write(
            dir.join("System/Library/CoreServices/SystemVersion.plist"),
            b"<plist><dict><key>ProductName</key><string>Watch OS</string></dict></plist>",
        )
        .unwrap();
        assert!(prepare(&dir, &dir, &out, None, &[ASSET]).unwrap().starts_with("off"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_compat_sidecar_does_not_disable_native_services() {
        let (dir, files) = fixture("compat-sidecar");
        let runtime = dir.join("runtime");
        let out = dir.join("out");
        let kit = dir.join("sapd-kit");
        let overlay = dir.join(OVERLAY);
        // An image can carry the runtime's GPU add-on without a hosted SAPD service.
        let members = vec![
            (APPLEID_ADDON_PATH.into(), 0o755, files[3].2.clone()),
            (ANISETTE_ADDON_PATH.into(), 0o755, files[2].2.clone()),
        ];
        stage_runtime(&runtime, &[("kernel/gpuaddon", members)]);
        fs::copy(runtime.join("kernel/gpuaddon"), dir.join("kernel.kc.gpuaddon")).unwrap();
        let run = |kit| prepare_with_runtime(&dir, &dir, &out, kit, Some(&runtime), &[ASSET]);
        assert_eq!(run(None).unwrap(), "ready (image overlay)");
        fs::rename(overlay.join("oneios/sapd"), &kit).unwrap();
        fs::remove_file(overlay.join(MARKER)).unwrap();
        assert_eq!(run(Some(&kit)).unwrap(), "off (no enabled service)");
        fs::remove_file(overlay.join(CONF)).unwrap();
        assert_eq!(run(Some(&kit)).unwrap(), "ready (staged kit)");
        let cache = document(&out.join("launchd.plist")).unwrap();
        let jobs = cache.get("LaunchDaemons").unwrap();
        assert!(jobs.contains(JOB) && jobs.contains(ANISETTE_JOB));
        assert_eq!(run(None).unwrap(), "ready (runtime anisette)");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_kit_fallback_supports_24c69_ikernel_sets_without_overriding_disabled_sidecar() {
        let (dir, files) = fixture("kit-24c69");
        // iKernel-only 24C69 set without kernel.kc.gpuaddon or overlay/userland/sapd.
        fs::remove_dir_all(dir.join("overlay/userland/sapd")).unwrap();
        fs::write(
            dir.join("System/Library/CoreServices/SystemVersion.plist"),
            b"<plist><dict><key>ProductName</key><string>iPhone OS</string><key>ProductBuildVersion</key><string>24C69</string></dict></plist>",
        )
        .unwrap();
        let kit_dir = dir.join("sapd-kit");
        fs::create_dir_all(kit_dir.join("lib")).unwrap();
        fs::create_dir_all(kit_dir.join(SAPD_ASSETS_DIR)).unwrap();
        fs::write(kit_dir.join(SAPD_DAEMON), &files[2].2).unwrap();
        fs::write(kit_dir.join(MESCAL_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(SAPD_ASSETS_DIR).join("sample"), &files[4].2).unwrap();

        let out = dir.join("out");
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap(), "ready (staged kit)");
        assert!(out.join("payload/sapd-ios").is_file());
        assert!(out.join("payload/lib/libhakios-mescal.dylib").is_file());
        assert!(out.join("launchd.plist").is_file());

        // A disabled SAPD sidecar (--disable-sapd) must never fall back to the staged kit folder.
        let sidecar = dir.join("kernel.kc.gpuaddon");
        fs::write(&sidecar, addon::pack(&files[1..]).unwrap()).unwrap();
        assert!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap().starts_with("off"));
        fs::remove_file(&sidecar).unwrap();

        // The same --disable-sapd choice can be stored in the image overlay.
        let conf = dir.join(OVERLAY).join(CONF);
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        fs::write(&conf, b"configuration without an enable marker").unwrap();
        assert!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap().starts_with("off"));
        fs::remove_file(conf).unwrap();

        // Symlinks inside the kit folder are rejected.
        let bad_kit = dir.join("bad-kit");
        fs::create_dir_all(&bad_kit).unwrap();
        fs::write(bad_kit.join(SAPD_DAEMON), &files[2].2).unwrap();
        symlink(kit_dir.join("lib"), bad_kit.join("lib")).unwrap();
        assert!(prepare(&dir, &dir, &dir.join("out-bad"), Some(&bad_kit), &[ASSET]).is_err());

        // Corrupted Apple asset in the kit folder is rejected.
        fs::write(kit_dir.join(SAPD_ASSETS_DIR).join("sample"), b"xyz").unwrap();
        assert!(prepare(&dir, &dir, &dir.join("out-corrupt"), Some(&kit_dir), &[ASSET])
            .unwrap_err()
            .to_string()
            .contains("SHA-256"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_kit_stages_verified_compat_shims_and_anisette_then_cleans_them_when_absent() {
        let (dir, files) = fixture("compat-kit");
        fs::remove_dir_all(dir.join("overlay/userland/sapd")).unwrap();
        let kit_dir = dir.join("sapd-kit");
        fs::create_dir_all(kit_dir.join("lib")).unwrap();
        fs::create_dir_all(kit_dir.join(SAPD_ASSETS_DIR)).unwrap();
        fs::write(kit_dir.join(SAPD_DAEMON), &files[2].2).unwrap(); // kind-2 exe
        fs::write(kit_dir.join(MESCAL_DYLIB), &files[3].2).unwrap(); // kind-6 dylib
        fs::write(kit_dir.join(APPLEID_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(ACTIVATION_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(LOCATION_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(FAIRPLAY_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(ANISETTE_DAEMON), &files[2].2).unwrap(); // the daemon is a kind-2 exe
        fs::write(kit_dir.join(FAIRPLAYD_DAEMON), &files[2].2).unwrap(); // the daemon is a kind-2 exe
        fs::write(kit_dir.join(SAPD_ASSETS_DIR).join("sample"), &files[4].2).unwrap();

        let out = dir.join("out");
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap(), "ready (staged kit)");
        for shim in [
            "liboneios-appleid.dylib",
            "liboneios-activation.dylib",
            "liboneios-location.dylib",
            "liboneios-fairplay.dylib",
        ] {
            let p = out.join(format!("payload/lib/{shim}"));
            assert!(p.is_file(), "{shim} staged");
            assert_eq!(p.metadata().unwrap().mode() & 0o777, 0o755, "{shim} executable");
        }
        let daemon = out.join("payload/oneios-anisetted");
        assert!(daemon.is_file() && daemon.metadata().unwrap().mode() & 0o777 == 0o755);
        let fairplayd = out.join("payload/oneios-fairplayd");
        assert!(fairplayd.is_file() && fairplayd.metadata().unwrap().mode() & 0o777 == 0o755);
        // The native session cache carries the Anisette and FairPlay launchd jobs when the daemons are staged.
        let cache = document(&out.join("launchd.plist")).unwrap();
        let jobs = cache.get("LaunchDaemons").unwrap();
        assert_eq!(jobs.get(ANISETTE_JOB).unwrap().get("Label").unwrap().as_str(), Some(ANISETTE_LABEL));
        assert_eq!(jobs.get(FAIRPLAYD_JOB).unwrap().get("Label").unwrap().as_str(), Some(FAIRPLAYD_LABEL));

        // Removing the shims from the kit cleans the previously staged copies and drops the daemon jobs.
        for rel in [APPLEID_DYLIB, ACTIVATION_DYLIB, LOCATION_DYLIB, FAIRPLAY_DYLIB, ANISETTE_DAEMON, FAIRPLAYD_DAEMON]
        {
            fs::remove_file(kit_dir.join(rel)).unwrap();
        }
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap(), "ready (staged kit)");
        assert!(out.join("payload/lib/libhakios-mescal.dylib").is_file());
        assert!(!out.join("payload/lib/liboneios-appleid.dylib").exists());
        assert!(!out.join("payload/oneios-anisetted").exists());
        assert!(!out.join("payload/oneios-fairplayd").exists());
        let cache = document(&out.join("launchd.plist")).unwrap();
        assert!(cache.get("LaunchDaemons").unwrap().get(ANISETTE_JOB).is_none());
        assert!(cache.get("LaunchDaemons").unwrap().get(FAIRPLAYD_JOB).is_none());

        // A corrupt compat shim is rejected (not valid Mach-O).
        fs::write(kit_dir.join(APPLEID_DYLIB), b"not-a-macho").unwrap();
        assert!(prepare(&dir, &dir, &dir.join("out-bad-compat"), Some(&kit_dir), &[ASSET]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_kit_with_anisette_upgrades_older_image_addon_without_overriding_disable() {
        let (dir, mut files) = fixture("kit-upgrade-addon");
        let sidecar = dir.join("kernel.kc.gpuaddon");
        // Image has an older pre-v0.1.115 enabled SAPD add-on (no oneios-anisetted).
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();

        let kit_dir = dir.join("sapd-kit");
        fs::create_dir_all(kit_dir.join("lib")).unwrap();
        fs::create_dir_all(kit_dir.join(SAPD_ASSETS_DIR)).unwrap();
        fs::write(kit_dir.join(SAPD_DAEMON), &files[2].2).unwrap();
        fs::write(kit_dir.join(MESCAL_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(APPLEID_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(ANISETTE_DAEMON), &files[2].2).unwrap();
        fs::write(kit_dir.join(SAPD_ASSETS_DIR).join("sample"), &files[4].2).unwrap();

        let out = dir.join("out");
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap(), "ready (staged kit)");
        assert!(out.join("payload/oneios-anisetted").is_file());
        assert!(out.join("payload/lib/liboneios-appleid.dylib").is_file());
        let cache = document(&out.join("launchd.plist")).unwrap();
        assert!(cache.get("LaunchDaemons").unwrap().get(ANISETTE_JOB).is_some());

        // When the image add-on itself already carries oneios-anisetted, keep using the image add-on.
        files.push((format!("oneios/sapd/{ANISETTE_DAEMON}"), 0o755, files[2].2.clone()));
        fs::write(&sidecar, addon::pack(&files).unwrap()).unwrap();
        assert_eq!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap(), "ready (image add-on)");

        // An explicit --disable-sapd sidecar (missing MARKER) is still honored even with a newer staged kit.
        fs::write(&sidecar, addon::pack(&files[1..]).unwrap()).unwrap();
        assert!(prepare(&dir, &dir, &out, Some(&kit_dir), &[ASSET]).unwrap().starts_with("off"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_addon_supplements_missing_anisette_for_stale_staged_kit() {
        let (dir, files) = fixture("runtime-supplement-anisette");
        fs::remove_dir_all(dir.join("overlay/userland/sapd")).unwrap();
        // Stale pre-v0.1.115 staged kit: has sapd-ios + Mescal + assets, NO oneios-anisetted or compat shims.
        let kit_dir = dir.join("sapd-kit");
        fs::create_dir_all(kit_dir.join("lib")).unwrap();
        fs::create_dir_all(kit_dir.join(SAPD_ASSETS_DIR)).unwrap();
        fs::write(kit_dir.join(SAPD_DAEMON), &files[2].2).unwrap();
        fs::write(kit_dir.join(MESCAL_DYLIB), &files[3].2).unwrap();
        fs::write(kit_dir.join(SAPD_ASSETS_DIR).join("sample"), &files[4].2).unwrap();

        // New runtime package carries addons/oneios-anisetted + addons/liboneios-appleid.dylib in kernel/gpuaddon.
        let runtime_dir = dir.join("runtime");
        fs::create_dir_all(runtime_dir.join("kernel")).unwrap();
        let rt_addon = vec![
            (ANISETTE_ADDON_PATH.to_owned(), 0o755, files[2].2.clone()),
            (APPLEID_ADDON_PATH.to_owned(), 0o755, files[3].2.clone()),
        ];
        fs::write(runtime_dir.join("kernel/gpuaddon"), addon::pack(&rt_addon).unwrap()).unwrap();

        let out = dir.join("out");
        assert_eq!(
            prepare_with_runtime(&dir, &dir, &out, Some(&kit_dir), Some(&runtime_dir), &[ASSET]).unwrap(),
            "ready (staged kit)"
        );
        assert!(out.join("payload/oneios-anisetted").is_file());
        assert!(out.join("payload/lib/liboneios-appleid.dylib").is_file());
        let cache = document(&out.join("launchd.plist")).unwrap();
        assert!(cache.get("LaunchDaemons").unwrap().get(ANISETTE_JOB).is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_addon_starts_fairplayd_and_its_launchd_job() {
        let (dir, files) = fixture("runtime-only-fairplayd");
        fs::remove_dir_all(dir.join("overlay/userland/sapd")).unwrap();
        let runtime_dir = dir.join("runtime");
        fs::create_dir_all(runtime_dir.join("kernel")).unwrap();
        let rt_addon = vec![(FAIRPLAYD_ADDON_PATH.to_owned(), 0o755, files[2].2.clone())];
        fs::write(runtime_dir.join("kernel/gpuaddon"), addon::pack(&rt_addon).unwrap()).unwrap();

        let out = dir.join("out");
        assert_eq!(
            prepare_with_runtime(&dir, &dir, &out, None, Some(&runtime_dir), &[ASSET]).unwrap(),
            "ready (runtime anisette)"
        );
        assert!(out.join("payload/oneios-fairplayd").is_file());
        let cache = document(&out.join("launchd.plist")).unwrap();
        let daemons = cache.get("LaunchDaemons").unwrap();
        let job = daemons.get(FAIRPLAYD_JOB).unwrap();
        assert_eq!(job.get("Label").unwrap().as_str(), Some(FAIRPLAYD_LABEL));
        let P::Array(args) = job.get("ProgramArguments").unwrap() else { panic!("ProgramArguments is not an array") };
        assert_eq!(args.len(), 1);
        assert_eq!(args[0].as_str(), Some("/private/var/oneios/native-sapd/oneios-fairplayd"));
        assert_eq!(job.get("StandardErrorPath").unwrap().as_str(), Some("/private/var/tmp/oneios-fairplayd.log"));
        assert_eq!(job.get("UserName").unwrap().as_str(), Some("mobile"));
        assert!(job.get("RunAtLoad").unwrap().truthy());
        assert!(job.get("KeepAlive").unwrap().truthy());
        assert_eq!(
            job.get("EnvironmentVariables").unwrap().get("ONEIOS_FAIRPLAY_STATE_DIR").unwrap().as_str(),
            Some("/private/var/oneios")
        );
        assert!(daemons.get(JOB).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_addon_starts_anisette_and_compat_shims_even_without_sapd_kit() {
        let (dir, files) = fixture("runtime-only-anisette");
        fs::remove_dir_all(dir.join("overlay/userland/sapd")).unwrap();
        let runtime_dir = dir.join("runtime");
        fs::create_dir_all(runtime_dir.join("kernel")).unwrap();
        let rt_addon = vec![
            (ANISETTE_ADDON_PATH.to_owned(), 0o755, files[2].2.clone()),
            (APPLEID_ADDON_PATH.to_owned(), 0o755, files[3].2.clone()),
            (FAIRPLAY_ADDON_PATH.to_owned(), 0o755, files[3].2.clone()),
        ];
        fs::write(runtime_dir.join("kernel/gpuaddon"), addon::pack(&rt_addon).unwrap()).unwrap();

        let out = dir.join("out");
        assert_eq!(
            prepare_with_runtime(&dir, &dir, &out, None, Some(&runtime_dir), &[ASSET]).unwrap(),
            "ready (runtime anisette)"
        );
        assert!(out.join("payload/oneios-anisetted").is_file());
        assert!(out.join("payload/lib/liboneios-appleid.dylib").is_file());
        assert!(out.join("payload/lib/liboneios-fairplay.dylib").is_file());
        assert!(!out.join("payload/sapd-ios").exists());
        let cache = document(&out.join("launchd.plist")).unwrap();
        let daemons = cache.get("LaunchDaemons").unwrap();
        assert!(daemons.get(JOB).is_none());
        assert!(daemons.get(ANISETTE_JOB).is_some());
        fs::remove_dir_all(dir).unwrap();
    }
}
