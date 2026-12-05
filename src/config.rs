//! Configuration (`$XDG_CONFIG_HOME/netidentity/config.json`) and XDG paths.

use anyhow::{bail, Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Public-IP echo endpoints used only when the user opts in. Each request
/// discloses this machine's public address to the service operator.
pub const DEFAULT_PUBLIC_IP_ENDPOINTS: &[&str] =
    &["https://api.ipify.org", "https://ifconfig.me/ip"];
/// ASN lookup endpoint (`{ip}` is replaced). Opt-in separately.
pub const DEFAULT_ASN_ENDPOINT: &str = "https://ipinfo.io/{ip}/org";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub public_ip: PublicIpConfig,
    pub retention: Retention,
    /// Extra regular expressions redacted from free-form text fields.
    pub redact_patterns: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            public_ip: PublicIpConfig::default(),
            retention: Retention::default(),
            redact_patterns: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PublicIpConfig {
    /// Must be true AND `--public-ip` given before any endpoint is contacted.
    pub enabled: bool,
    pub endpoints: Vec<String>,
    /// Also look up the ASN / network operator of the public IP (sends the IP
    /// to `asn_endpoint`). Default off.
    pub asn_lookup: bool,
    pub asn_endpoint: String,
    pub timeout_secs: u64,
}

impl Default for PublicIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoints: DEFAULT_PUBLIC_IP_ENDPOINTS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            asn_lookup: false,
            asn_endpoint: DEFAULT_ASN_ENDPOINT.into(),
            timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Retention {
    /// Saved snapshots kept (oldest pruned first). 0 = unlimited.
    pub max_snapshots: usize,
    /// Snapshots older than this are pruned. 0 = no age limit.
    pub max_age_days: u64,
    /// Change events kept by `watch --record`.
    pub max_events: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_snapshots: 200,
            max_age_days: 90,
            max_events: 500,
        }
    }
}

/// 0.1 config keys. `fetch_public_ip` defaulted to true in 0.1, which made the
/// tool contact third parties without consent; only an *explicit* `true` is
/// carried over, and it still needs `--public-ip` per run.
#[derive(Debug, Deserialize)]
struct LegacyKeys {
    fetch_public_ip: Option<bool>,
    public_ip_urls: Option<Vec<String>>,
}

pub struct Loaded {
    pub config: Config,
    pub path: Option<PathBuf>,
    pub warnings: Vec<String>,
}

pub fn parse(text: &str) -> Result<(Config, Vec<String>)> {
    let v: serde_json::Value = serde_json::from_str(text).context("config is not valid JSON")?;
    let mut warnings = Vec::new();
    let ver = v.get("schema_version").and_then(|x| x.as_u64());
    if let Some(n) = ver {
        if n > u64::from(CONFIG_SCHEMA_VERSION) {
            bail!("config schema_version {n} is newer than supported ({CONFIG_SCHEMA_VERSION})");
        }
    }
    let legacy: LegacyKeys = serde_json::from_value(v.clone()).context("config")?;
    let mut cfg: Config = serde_json::from_value(v.clone()).context("config")?;
    if ver.is_none() {
        cfg.schema_version = CONFIG_SCHEMA_VERSION;
        if legacy.fetch_public_ip == Some(true) && v.get("public_ip").is_none() {
            cfg.public_ip.enabled = true;
            warnings.push(
                "legacy config key fetch_public_ip=true mapped to public_ip.enabled; \
                 a lookup still requires --public-ip"
                    .into(),
            );
        }
        if let Some(urls) = legacy.public_ip_urls {
            if v.get("public_ip").is_none() {
                cfg.public_ip.endpoints = urls;
            }
        }
    }
    if let Some(obj) = v.as_object() {
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "schema_version"
                    | "public_ip"
                    | "retention"
                    | "redact_patterns"
                    | "fetch_public_ip"
                    | "public_ip_urls"
            ) {
                warnings.push(format!("unknown config key '{k}' ignored"));
            }
        }
    }
    for e in cfg
        .public_ip
        .endpoints
        .iter()
        .chain(std::iter::once(&cfg.public_ip.asn_endpoint))
    {
        if !e.starts_with("https://") {
            bail!("public-IP endpoint '{e}' must use https://");
        }
    }
    if cfg.public_ip.endpoints.is_empty() && cfg.public_ip.enabled {
        bail!("public_ip.enabled is true but public_ip.endpoints is empty");
    }
    cfg.public_ip.timeout_secs = cfg.public_ip.timeout_secs.clamp(1, 30);
    for p in &cfg.redact_patterns {
        regex::Regex::new(p).with_context(|| format!("invalid redact_patterns entry '{p}'"))?;
    }
    Ok((cfg, warnings))
}

pub fn load(explicit: Option<&Path>) -> Result<Loaded> {
    let path = match explicit {
        Some(p) => Some(p.to_path_buf()),
        None => dirs()
            .map(|d| d.config_dir().join("config.json"))
            .filter(|p| p.exists()),
    };
    let Some(path) = path else {
        return Ok(Loaded {
            config: Config::default(),
            path: None,
            warnings: vec![],
        });
    };
    let text =
        fs::read_to_string(&path).with_context(|| format!("reading config {}", path.display()))?;
    let (config, warnings) = parse(&text).with_context(|| format!("config {}", path.display()))?;
    Ok(Loaded {
        config,
        path: Some(path),
        warnings,
    })
}

fn dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("dev", "r3dg0d", "netidentity")
}

/// `$XDG_STATE_HOME/netidentity` — snapshots, baselines, events.
pub fn state_dir() -> Result<PathBuf> {
    let d = dirs().context("cannot resolve XDG directories (is HOME set?)")?;
    Ok(d.state_dir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| d.data_dir().join("state")))
}

/// Where netidentity 0.1 wrote snapshots (`$XDG_DATA_HOME/netidentity/snapshots`).
pub fn legacy_snapshot_dir() -> Option<PathBuf> {
    dirs().map(|d| d.data_dir().join("snapshots"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_off_by_default() {
        assert!(!Config::default().public_ip.enabled);
        let (c, _) = parse("{}").unwrap();
        assert!(!c.public_ip.enabled);
        assert!(!c.public_ip.asn_lookup);
    }

    #[test]
    fn legacy_explicit_true_is_honoured_but_absent_is_off() {
        let (c, w) = parse(r#"{"fetch_public_ip": true}"#).unwrap();
        assert!(c.public_ip.enabled);
        assert!(w.iter().any(|w| w.contains("--public-ip")));
        let (c, _) = parse(r#"{"redact_patterns": []}"#).unwrap();
        assert!(!c.public_ip.enabled);
    }

    #[test]
    fn rejects_plain_http_and_newer_schema() {
        assert!(parse(r#"{"public_ip":{"endpoints":["http://example.com"]}}"#).is_err());
        assert!(parse(r#"{"schema_version": 9}"#).is_err());
        assert!(parse(r#"{"redact_patterns": ["("]}"#).is_err());
    }

    #[test]
    fn unknown_keys_warn() {
        let (_, w) = parse(r#"{"bogus": 1}"#).unwrap();
        assert_eq!(w.len(), 1);
    }
}
