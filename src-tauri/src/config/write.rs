use crate::config::builder::BuiltConfig;
use crate::domain::CustomConfigKind;
use crate::error::{AppError, AppResult};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn config_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("config")
}

pub fn active_config_path(app_data_dir: &Path) -> PathBuf {
    config_dir(app_data_dir).join("active.json")
}

/// Custom ("自定义配置") profiles live directly under `config/` as
/// `custom-<id>.<ext>` — NOT in a subdirectory. mihomo derives its `-d` home
/// from the config path (`parent().parent().join("mihomo")`), so nesting one
/// level deeper would point its geodata home at `config/mihomo` instead of
/// the shared `<data>/mihomo`.
pub fn custom_config_path(app_data_dir: &Path, id: &str, kind: CustomConfigKind) -> PathBuf {
    let ext = match kind {
        CustomConfigKind::Singbox | CustomConfigKind::Xray => "json",
        CustomConfigKind::Mihomo => "yaml",
    };
    config_dir(app_data_dir).join(format!("custom-{}.{}", sanitize_profile_id(id), ext))
}

/// Persist a complete custom config as-is. Never writes `active.*`.
pub fn write_custom_config(
    app_data_dir: &Path,
    id: &str,
    raw: &str,
    kind: CustomConfigKind,
) -> AppResult<PathBuf> {
    let dir = config_dir(app_data_dir);
    fs::create_dir_all(&dir)?;
    let sanitized = sanitize_profile_id(id);
    let path = custom_config_path(app_data_dir, id, kind);
    let tmp = dir.join(format!("custom-{sanitized}.tmp"));
    fs::write(&tmp, raw.as_bytes())?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Drop every on-disk trace of a custom profile: both extensions (the kind
/// may have changed across edits) plus the legacy `config/custom/<id>.json`
/// layout from builds that only knew sing-box.
pub fn remove_custom_config(app_data_dir: &Path, id: &str) {
    let sanitized = sanitize_profile_id(id);
    for ext in ["json", "yaml"] {
        let _ = fs::remove_file(config_dir(app_data_dir).join(format!("custom-{sanitized}.{ext}")));
    }
    let _ = fs::remove_file(
        config_dir(app_data_dir)
            .join("custom")
            .join(format!("{sanitized}.json")),
    );
}

/// Raw subscription bodies (verbatim as fetched / pasted) live in their own
/// folder so a multi-MB airport config never bloats `store.json`. Written on
/// every successful import; read by the "view raw config" modal.
pub fn raw_subscription_path(app_data_dir: &Path, id: &str) -> PathBuf {
    app_data_dir
        .join("subscriptions")
        .join(format!("{}.txt", sanitize_profile_id(id)))
}

pub fn write_raw_subscription(app_data_dir: &Path, id: &str, body: &str) -> AppResult<()> {
    let dir = app_data_dir.join("subscriptions");
    fs::create_dir_all(&dir)?;
    let sanitized = sanitize_profile_id(id);
    let tmp = dir.join(format!("{sanitized}.tmp"));
    fs::write(&tmp, body.as_bytes())?;
    fs::rename(&tmp, raw_subscription_path(app_data_dir, id))?;
    Ok(())
}

/// Stored raw document of a subscription — `None` when no snapshot exists.
pub fn read_raw_subscription(app_data_dir: &Path, id: &str) -> Option<String> {
    fs::read_to_string(raw_subscription_path(app_data_dir, id))
        .ok()
        .filter(|body| !body.trim().is_empty())
}

pub fn remove_raw_subscription(app_data_dir: &Path, id: &str) {
    let _ = fs::remove_file(raw_subscription_path(app_data_dir, id));
}

fn sanitize_profile_id(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "profile".into()
    } else {
        cleaned
    }
}

/// Write active.json and a timestamped backup. Returns active path.
pub fn write_active_config(app_data_dir: &Path, built: &BuiltConfig) -> AppResult<PathBuf> {
    let dir = config_dir(app_data_dir);
    let backup_dir = dir.join("backup");
    fs::create_dir_all(&backup_dir)?;

    let raw = serde_json::to_string_pretty(&built.value)
        .map_err(|e| AppError::Config(format!("serialize config: {e}")))?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = backup_dir.join(format!("{ts}.json"));
    fs::write(&backup, &raw)?;

    let active = active_config_path(app_data_dir);
    let tmp = dir.join("active.json.tmp");
    fs::write(&tmp, &raw)?;
    fs::rename(&tmp, &active)?;

    // Keep at most 20 backups
    prune_backups(&backup_dir, 20)?;

    Ok(active)
}

/// Active config path for the mihomo core (Clash YAML). The JSON cores
/// share `active.json`; mihomo keeps its own file — every start rewrites it
/// whole, so the two dialects never mix (same policy as `active.json`).
pub fn active_yaml_config_path(app_data_dir: &Path) -> PathBuf {
    config_dir(app_data_dir).join("active.yaml")
}

/// Config path for the Xray sidecar companion process. Never touches
/// `active.*` — the sidecar dialect is a strict subset generated whole on
/// every start (same rewrite policy as the other config files).
pub fn xray_sidecar_config_path(app_data_dir: &Path) -> PathBuf {
    config_dir(app_data_dir).join("xray-sidecar.json")
}

/// Write the Xray sidecar config (tmp+rename, no backup churn — the file is
/// fully derived from the main config's build plan and cheap to regenerate).
pub fn write_xray_sidecar_config(app_data_dir: &Path, built: &BuiltConfig) -> AppResult<PathBuf> {
    let dir = config_dir(app_data_dir);
    fs::create_dir_all(&dir)?;

    let raw = serde_json::to_string_pretty(&built.value)
        .map_err(|e| AppError::Config(format!("serialize sidecar config: {e}")))?;

    let path = xray_sidecar_config_path(app_data_dir);
    let tmp = dir.join("xray-sidecar.json.tmp");
    fs::write(&tmp, raw)?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Config path for the mihomo sidecar companion process (Clash YAML).
/// Never touches `active.*` — same derived-subset policy as the Xray
/// sidecar config. Lives in `config/` so `mihomo_home_args` derives the
/// shared `<data>/mihomo` home dir for `-d` (the sidecar needs no geodata
/// but sharing the home is harmless).
pub fn mihomo_sidecar_config_path(app_data_dir: &Path) -> PathBuf {
    config_dir(app_data_dir).join("mihomo-sidecar.yaml")
}

/// Write the mihomo sidecar config (tmp+rename, no backup — fully derived
/// from the delegation plan on every start).
pub fn write_mihomo_sidecar_config(app_data_dir: &Path, raw: &str) -> AppResult<PathBuf> {
    let dir = config_dir(app_data_dir);
    fs::create_dir_all(&dir)?;

    let path = mihomo_sidecar_config_path(app_data_dir);
    let tmp = dir.join("mihomo-sidecar.yaml.tmp");
    fs::write(&tmp, raw)?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Write active.yaml and a timestamped backup (mirrors write_active_config).
pub fn write_active_yaml_config(app_data_dir: &Path, raw: &str) -> AppResult<PathBuf> {
    let dir = config_dir(app_data_dir);
    let backup_dir = dir.join("backup");
    fs::create_dir_all(&backup_dir)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = backup_dir.join(format!("{ts}.yaml"));
    fs::write(&backup, raw)?;

    let active = active_yaml_config_path(app_data_dir);
    let tmp = dir.join("active.yaml.tmp");
    fs::write(&tmp, raw)?;
    fs::rename(&tmp, &active)?;

    prune_backups_yaml(&backup_dir, 20)?;

    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::builder::BuiltConfig;
    use serde_json::json;

    #[test]
    fn custom_write_does_not_touch_active_json() {
        let dir = std::env::temp_dir().join(format!(
            "satelite-custom-write-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let active_before = json!({"mark":"generated"});
        let built = BuiltConfig {
            value: active_before.clone(),
            outbound_tags: Vec::new(),
            selected_tag: "direct".into(),
        };
        write_active_config(&dir, &built).unwrap();
        let user =
            r#"{"inbounds":[{"type":"mixed","listen_port":1080}],"outbounds":[{"type":"direct"}]}"#;
        let custom = write_custom_config(&dir, "abc123", user, CustomConfigKind::Singbox).unwrap();
        assert!(custom.ends_with("custom-abc123.json"));
        assert_eq!(fs::read_to_string(&custom).unwrap(), user);
        let mihomo_yaml = "mixed-port: 7890\nproxies: []\n";
        let mihomo_path =
            write_custom_config(&dir, "abc123", mihomo_yaml, CustomConfigKind::Mihomo).unwrap();
        // mihomo homes derive from parent().parent() — the file must sit at
        // config/ top level so `-d` lands on <data>/mihomo, not config/mihomo.
        assert!(mihomo_path.ends_with("custom-abc123.yaml"));
        assert_eq!(mihomo_path.parent().unwrap(), config_dir(&dir));
        let active_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(active_config_path(&dir)).unwrap()).unwrap();
        assert_eq!(active_after, active_before);
        remove_custom_config(&dir, "abc123");
        assert!(!mihomo_path.exists());
        let _ = fs::remove_dir_all(dir);
    }
}

fn prune_backups(dir: &Path, keep: usize) -> AppResult<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
    for e in entries.into_iter().skip(keep) {
        let _ = fs::remove_file(e.path());
    }
    Ok(())
}

fn prune_backups_yaml(dir: &Path, keep: usize) -> AppResult<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "yaml").unwrap_or(false))
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
    for e in entries.into_iter().skip(keep) {
        let _ = fs::remove_file(e.path());
    }
    Ok(())
}
