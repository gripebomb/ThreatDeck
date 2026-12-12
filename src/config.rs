use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme: String,
    pub alert_layout: AlertLayout,
    pub alert_retention_days: u32,
    pub dashboard_refresh_secs: u64,
    pub tick_rate_ms: u64,
    pub max_health_log_entries: usize,
    pub ioc: IocConfig,
    pub enrichment: EnrichmentConfig,
    pub triage: TriageConfig,
    pub auto_fetch: AutoFetchConfig,
    pub network: NetworkConfig,
    pub reports: ReportConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            alert_layout: AlertLayout::default(),
            alert_retention_days: 30,
            dashboard_refresh_secs: 30,
            tick_rate_ms: 250,
            max_health_log_entries: 100,
            ioc: IocConfig::default(),
            enrichment: EnrichmentConfig::default(),
            triage: TriageConfig::default(),
            auto_fetch: AutoFetchConfig::default(),
            network: NetworkConfig::default(),
            reports: ReportConfig::default(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLayout {
    #[default]
    Workbench,
    Classic,
    Table,
    Reader,
}

impl AlertLayout {
    pub fn next(self) -> Self {
        match self {
            Self::Workbench => Self::Classic,
            Self::Classic => Self::Table,
            Self::Table => Self::Reader,
            Self::Reader => Self::Workbench,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub tls_trust_store: TlsTrustStore,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            tls_trust_store: TlsTrustStore::Bundled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsTrustStore {
    Bundled,
    Os,
}

impl TlsTrustStore {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::Os => "os",
        }
    }

    pub fn toggle(&mut self) {
        *self = match self {
            Self::Bundled => Self::Os,
            Self::Os => Self::Bundled,
        };
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TriageConfig {
    pub hide_closed_by_default: bool,
    pub require_disposition_on_close: bool,
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            hide_closed_by_default: true,
            require_disposition_on_close: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoFetchConfig {
    pub enabled: bool,
    pub interval_minutes: u32,
}

impl Default for AutoFetchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_minutes: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IocConfig {
    pub enabled: bool,
    pub extract_from_raw_json: bool,
    pub max_indicators_per_content_item: usize,
}

impl Default for IocConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            extract_from_raw_json: true,
            max_indicators_per_content_item: 250,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnrichmentConfig {
    pub enabled: bool,
    pub enrich_only_alert_indicators: bool,
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            enrich_only_alert_indicators: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportConfig {
    pub export_dir: String,
    pub include_iocs_by_default: bool,
    pub include_enrichment_by_default: bool,
    pub include_triage_history_by_default: bool,
    pub include_raw_content_by_default: bool,
    pub redact_secrets: bool,
    pub overwrite_existing: bool,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            export_dir: "./exports".to_string(),
            include_iocs_by_default: true,
            include_enrichment_by_default: true,
            include_triage_history_by_default: true,
            include_raw_content_by_default: false,
            redact_secrets: true,
            overwrite_existing: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
}

impl Paths {
    pub fn new() -> Result<Self> {
        let dirs = ProjectDirs::from("", "", "ThreatDeck")
            .context("could not determine project directories")?;
        let config_dir = dirs
            .config_dir()
            .parent()
            .map(|parent| parent.join("ThreatDeck"))
            .unwrap_or_else(|| dirs.config_dir().to_path_buf());
        let data_dir = dirs
            .data_dir()
            .parent()
            .map(|parent| parent.join("ThreatDeck"))
            .unwrap_or_else(|| dirs.data_dir().to_path_buf());
        Ok(Self {
            config_file: config_dir.join("config.toml"),
            db_file: data_dir.join("ThreatDeck.db"),
            config_dir,
            data_dir,
        })
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        create_dir_all_private(&self.config_dir)
            .with_context(|| format!("creating config dir: {}", self.config_dir.display()))?;
        create_dir_all_private(&self.data_dir)
            .with_context(|| format!("creating data dir: {}", self.data_dir.display()))?;
        Ok(())
    }
}

/// Creates `path` (and any missing parents) restricted to the current user.
///
/// On Unix the directory is created with mode `0700` and then chmodded to
/// `0700` again so a permissive `umask` or an already-existing looser
/// directory cannot leave it readable by other users.
#[cfg(unix)]
pub(crate) fn create_dir_all_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating private directory: {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("securing directory permissions: {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn create_dir_all_private(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("creating private directory: {}", path.display()))?;
    Ok(())
}

/// Writes `contents` to `path`, creating or truncating it.
///
/// On Unix the file is opened with mode `0600` and chmodded to `0600` so a
/// permissive `umask` or a pre-existing looser file cannot expose the data.
#[cfg(unix)]
pub(crate) fn write_file_private(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing file: {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("securing file permissions: {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing file: {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_file_private(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("writing file: {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing file: {}", path.display()))?;
    Ok(())
}

/// Creates `path` exclusively and writes `contents` into it, erroring with
/// `io::ErrorKind::AlreadyExists` when the path is already present.
#[cfg(unix)]
pub(crate) fn create_new_file_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    file.write_all(contents)
}

#[cfg(not(unix))]
pub(crate) fn create_new_file_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)
}

pub fn load_app_config(path: &Path) -> Result<AppConfig> {
    if !path.exists() {
        let default = AppConfig::default();
        save_app_config(path, &default)?;
        return Ok(default);
    }
    let content = fs::read_to_string(path)
        .with_context(|| format!("reading config file: {}", path.display()))?;
    let config: AppConfig = toml::from_str(&content)
        .with_context(|| format!("parsing config file: {}", path.display()))?;
    Ok(config)
}

pub fn save_app_config(path: &Path, config: &AppConfig) -> Result<()> {
    let content = toml::to_string_pretty(config)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all_private(parent)?;
        }
    }
    write_file_private(path, content.as_bytes())
        .with_context(|| format!("writing config file: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_layout_defaults_to_workbench_and_round_trips_saved_choices() {
        let mut config = toml::from_str::<AppConfig>("theme = 'dark'").unwrap();
        assert_eq!(AppConfig::default().alert_layout, AlertLayout::Workbench);
        assert_eq!(config.alert_layout, AlertLayout::Workbench);
        for value in ["classic", "table", "reader", "workbench"] {
            config.alert_layout = config.alert_layout.next();
            let encoded = toml::to_string(&config).unwrap();
            assert!(encoded.contains(&format!("alert_layout = \"{value}\"")));
            assert_eq!(
                toml::from_str::<AppConfig>(&encoded).unwrap().alert_layout,
                config.alert_layout
            );
        }
    }

    #[test]
    fn app_config_defaults_new_ioc_sections_when_missing() {
        let config: AppConfig = toml::from_str(
            r#"
theme = "ansi"
alert_retention_days = 14
dashboard_refresh_secs = 10
tick_rate_ms = 100
max_health_log_entries = 50
"#,
        )
        .unwrap();

        assert_eq!(config.theme, "ansi");
        assert!(config.ioc.enabled);
        assert!(config.ioc.extract_from_raw_json);
        assert!(config.enrichment.enabled);
    }

    #[test]
    fn auto_fetch_config_defaults() {
        let config: AppConfig = toml::from_str("").unwrap();
        assert!(config.auto_fetch.enabled);
        assert_eq!(config.auto_fetch.interval_minutes, 15);
    }

    #[test]
    fn auto_fetch_config_parses_custom_values() {
        let config: AppConfig = toml::from_str(
            r#"
[auto_fetch]
enabled = false
interval_minutes = 30
"#,
        )
        .unwrap();
        assert!(!config.auto_fetch.enabled);
        assert_eq!(config.auto_fetch.interval_minutes, 30);
    }

    #[test]
    fn network_config_defaults_to_bundled_roots() {
        let config: AppConfig = toml::from_str("").unwrap();
        assert_eq!(config.network.tls_trust_store, TlsTrustStore::Bundled);
    }

    #[test]
    fn network_config_parses_os_trust_store() {
        let config: AppConfig = toml::from_str(
            r#"
[network]
tls_trust_store = "os"
"#,
        )
        .unwrap();

        assert_eq!(config.network.tls_trust_store, TlsTrustStore::Os);
    }

    #[test]
    fn network_config_rejects_unknown_trust_store() {
        let err = toml::from_str::<AppConfig>(
            r#"
[network]
tls_trust_store = "anything"
"#,
        )
        .unwrap_err();

        assert!(err.to_string().contains("unknown variant"));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dirs_creates_owner_only_directories() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("threatdeck-paths-perms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Pre-create the config dir loosely to prove ensure_dirs tightens it.
        let config_dir = root.join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let paths = Paths {
            config_dir: config_dir.clone(),
            data_dir: root.join("data").join("nested"),
            config_file: config_dir.join("config.toml"),
            db_file: root.join("data").join("ThreatDeck.db"),
        };
        paths.ensure_dirs().unwrap();

        for dir in [&paths.config_dir, &paths.data_dir] {
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "{} expected mode 0700, got {:o}",
                dir.display(),
                mode
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn save_app_config_writes_owner_only_file_and_dir() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("threatdeck-config-perms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let path = root.join("config").join("config.toml");

        save_app_config(&path, &AppConfig::default()).unwrap();

        let dir_mode = fs::metadata(root.join("config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "config dir not owner-only");
        let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "config file not owner-only");

        // Overwriting a pre-existing loose file must re-tighten it.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        save_app_config(&path, &AppConfig::default()).unwrap();
        let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "overwritten config file not owner-only");

        let loaded = load_app_config(&path).unwrap();
        assert_eq!(loaded.auto_fetch.interval_minutes, 15);

        let _ = fs::remove_dir_all(&root);
    }
}
