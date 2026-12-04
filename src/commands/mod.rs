pub mod baseline;
pub mod compare;
pub mod export;
pub mod history;
pub mod report;
pub mod snapshot;
pub mod status;
pub mod watch;

use crate::cli::Cli;
use crate::collect::{self, CollectOpts};
use crate::config::{self, Config};
use crate::exit_codes::AppError;
use crate::model::{parse_snapshot, Snapshot};
use crate::output::OutputOpts;
use crate::sanitize::{RedactOpts, Sanitizer};
use crate::storage::{self, Store, StoreLock};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub struct Ctx<'a> {
    pub cli: &'a Cli,
    pub cfg: Config,
    pub out: OutputOpts,
    pub redact: RedactOpts,
    pub sanitizer: Sanitizer,
    store: Option<Store>,
}

impl<'a> Ctx<'a> {
    pub fn new(cli: &'a Cli) -> Result<Self> {
        let loaded = config::load(cli.config.as_deref())?;
        if let Some(p) = &loaded.path {
            tracing::debug!(path = %p.display(), "loaded config");
        }
        for w in &loaded.warnings {
            tracing::warn!("{w}");
        }
        let sanitizer = Sanitizer::new(&loaded.config.redact_patterns);
        Ok(Self {
            cli,
            out: OutputOpts {
                json: cli.json,
                quiet: cli.quiet,
                verbose: cli.verbose > 0,
            },
            redact: if cli.show_sensitive {
                RedactOpts::all()
            } else {
                RedactOpts::default()
            },
            cfg: loaded.config,
            sanitizer,
            store: None,
        })
    }

    pub fn store(&mut self) -> Result<&Store> {
        if self.store.is_none() {
            self.store = Some(Store::open_default()?);
        }
        Ok(self.store.as_ref().expect("set above"))
    }

    pub fn collect_opts(&self) -> CollectOpts {
        let mut o = CollectOpts::new(self.cfg.public_ip.clone());
        o.offline = self.cli.offline;
        o.dry_run = self.cli.dry_run;
        o.public_ip_flag = self.cli.public_ip;
        o
    }

    pub fn collect_live(&self, label: Option<String>) -> Snapshot {
        let mut o = self.collect_opts();
        o.label = label;
        if self.cli.public_ip
            && !self.cli.offline
            && !self.cli.dry_run
            && self.cfg.public_ip.enabled
        {
            tracing::warn!(
                "contacting public-IP endpoints: {}",
                self.cfg.public_ip.endpoints.join(", ")
            );
        } else if self.cli.public_ip && !self.cfg.public_ip.enabled {
            tracing::warn!("--public-ip ignored: public_ip.enabled is false in the config");
        }
        collect::collect(&o, &self.sanitizer)
    }

    /// Save a snapshot and apply retention. Returns the saved path and the
    /// number of snapshots pruned.
    pub fn save(&mut self, s: &Snapshot) -> Result<(PathBuf, usize)> {
        let retention = self.cfg.retention.clone();
        let store = self.store()?.clone();
        let lock = store.lock()?;
        let path = store.save_snapshot(&lock, s)?;
        let plan = store.prune_plan(&retention, chrono::Utc::now());
        let pruned = store.prune(&lock, &plan)?;
        Ok((path, pruned))
    }

    pub fn lock(&mut self) -> Result<(Store, StoreLock)> {
        let store = self.store()?.clone();
        let lock = store.lock()?;
        Ok((store, lock))
    }

    /// Resolve a snapshot reference.
    pub fn resolve(&mut self, spec: &str) -> Result<Snapshot> {
        if let Some(name) = spec.strip_prefix("baseline:") {
            return self
                .store()?
                .load_baseline(name)?
                .ok_or_else(|| AppError::NotFound(format!("baseline not found: {name}")).into());
        }
        let p = Path::new(spec);
        if spec.contains('/') || spec.ends_with(".json") {
            if p.exists() {
                return load_path(p);
            }
            return Err(AppError::NotFound(format!("snapshot file not found: {spec}")).into());
        }
        let store = self.store()?.clone();
        let (mut list, _) = store.list_snapshots();
        if spec == "latest" || spec == "previous" {
            let idx = if spec == "latest" { 1 } else { 2 };
            return list
                .len()
                .checked_sub(idx)
                .map(|i| list.swap_remove(i).1)
                .ok_or_else(|| AppError::NotFound(format!("no {spec} snapshot saved")).into());
        }
        let (legacy, _) = Store::list_legacy(config::legacy_snapshot_dir().as_deref());
        let mut matches: Vec<Snapshot> = list
            .into_iter()
            .chain(legacy)
            .filter(|(m, _)| m.id == spec)
            .map(|(_, s)| s)
            .collect();
        if matches.is_empty() {
            let (list, _) = store.list_snapshots();
            let (legacy, _) = Store::list_legacy(config::legacy_snapshot_dir().as_deref());
            matches = list
                .into_iter()
                .chain(legacy)
                .filter(|(m, _)| m.id.starts_with(spec))
                .map(|(_, s)| s)
                .collect();
        }
        // A migrated 0.1 snapshot exists in both places; the store copy wins.
        let mut seen = std::collections::BTreeSet::new();
        matches.retain(|s| seen.insert(s.id.clone()));
        match matches.len() {
            0 => Err(AppError::NotFound(format!("snapshot not found: {spec}")).into()),
            1 => Ok(matches.remove(0)),
            n => {
                Err(AppError::Usage(format!("ambiguous snapshot id '{spec}' ({n} matches)")).into())
            }
        }
    }
}

pub fn load_path(p: &Path) -> Result<Snapshot> {
    let text = storage::read_private(p)?;
    parse_snapshot(&text).with_context(|| format!("snapshot {}", p.display()))
}

/// `netidentity migrate`: copy 0.1 snapshots into the current store.
pub fn migrate(ctx: &mut Ctx) -> Result<i32> {
    let legacy_dir = config::legacy_snapshot_dir();
    let (legacy, errors) = Store::list_legacy(legacy_dir.as_deref());
    let store = ctx.store()?.clone();
    let (existing, _) = store.list_snapshots();
    let mut migrated = Vec::new();
    let mut skipped = Vec::new();
    let lock = if ctx.cli.dry_run {
        None
    } else {
        Some(store.lock()?)
    };
    for (m, s) in legacy {
        if existing.iter().any(|(e, _)| e.id == m.id) {
            skipped.push(m.id.clone());
            continue;
        }
        if let Some(l) = &lock {
            store.save_snapshot(l, &s)?;
        }
        migrated.push(m.id.clone());
    }
    let doc = serde_json::json!({
        "schema_version": 1,
        "kind": "netidentity.migrate",
        "dry_run": ctx.cli.dry_run,
        "legacy_dir": legacy_dir,
        "store_dir": store.snapshots_dir(),
        "migrated": migrated,
        "already_present": skipped,
        "unreadable": errors,
        "note": "Original 0.1 files are left in place; delete them yourself once you have checked the migrated copies."
    });
    if ctx.out.json {
        crate::output::print_json(ctx.out, &doc)?;
    } else if !ctx.out.quiet {
        println!(
            "{} {} snapshot(s) into {}; {} already present; {} unreadable",
            if ctx.cli.dry_run {
                "would migrate"
            } else {
                "migrated"
            },
            migrated.len(),
            store.snapshots_dir().display(),
            skipped.len(),
            errors.len()
        );
        for e in &errors {
            println!("  unreadable: {} ({})", e.path.display(), e.error);
        }
        println!("Originals were not modified.");
    }
    Ok(if errors.is_empty() {
        0
    } else {
        crate::exit_codes::REFUSED
    })
}

/// `netidentity prune`.
pub fn prune(ctx: &mut Ctx, keep: Option<usize>, age: Option<u64>) -> Result<i32> {
    let mut r = ctx.cfg.retention.clone();
    if let Some(k) = keep {
        r.max_snapshots = k;
    }
    if let Some(a) = age {
        r.max_age_days = a;
    }
    let store = ctx.store()?.clone();
    let plan = store.prune_plan(&r, chrono::Utc::now());
    let removed = if ctx.cli.dry_run {
        0
    } else {
        let l = store.lock()?;
        store.prune(&l, &plan)?
    };
    let ids: Vec<&str> = plan.iter().map(|m| m.id.as_str()).collect();
    if ctx.out.json {
        crate::output::print_json(
            ctx.out,
            &serde_json::json!({
                "schema_version": 1,
                "kind": "netidentity.prune",
                "dry_run": ctx.cli.dry_run,
                "max_snapshots": r.max_snapshots,
                "max_age_days": r.max_age_days,
                "selected": ids,
                "removed": removed,
            }),
        )?;
    } else if !ctx.out.quiet {
        if ctx.cli.dry_run {
            println!("would remove {} snapshot(s): {}", ids.len(), ids.join(", "));
        } else {
            println!("removed {removed} snapshot(s)");
        }
    }
    Ok(0)
}
