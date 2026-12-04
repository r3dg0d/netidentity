use crate::sanitize::Reveal;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

const AFTER_HELP: &str = "\
Network contact: none by default. Public-IP lookup is opt-in and needs BOTH
public_ip.enabled=true in the config file AND --public-ip on the command line.
It then contacts the configured HTTPS endpoints (default: api.ipify.org,
ifconfig.me) and, only if public_ip.asn_lookup=true, ipinfo.io for the ASN.
--offline and --dry-run always skip it.

Output and exports redact public IPs, globally routable addresses, MAC
addresses, Wi-Fi SSIDs, the hostname and VPN client detail unless
--show-sensitive (or export --include) is given. Saved snapshots are kept
unredacted in $XDG_STATE_HOME/netidentity (mode 0600).

Snapshot references: an id, a unique id prefix, `latest`, `previous`,
`baseline:<name>`, or a path to a snapshot file.

Exit codes: 0 ok; 1 error; 2 usage error or missing dependency;
3 refused / not confirmed; 4 compare --exit-code found changes;
5 snapshot or baseline not found; 130 interrupted.";

#[derive(Debug, Parser)]
#[command(
    name = "netidentity",
    author = "r3dg0d",
    version,
    about = "Network identity snapshot — capture, compare, monitor and report local network identity",
    after_help = AFTER_HELP
)]
pub struct Cli {
    /// Machine-readable JSON on stdout (human text goes to stderr)
    #[arg(long, global = true)]
    pub json: bool,

    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Config file (default: $XDG_CONFIG_HOME/netidentity/config.json)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Write nothing and contact nothing; show what would happen
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Never contact external services (public IP lookup is skipped)
    #[arg(long, global = true)]
    pub offline: bool,

    /// Opt in to the public-IP/ASN lookup for this run (also requires
    /// public_ip.enabled=true in config; contacts the configured endpoints)
    #[arg(long, global = true)]
    pub public_ip: bool,

    /// Do not redact public IPs, global addresses, MACs, SSIDs, hostname
    #[arg(long, global = true)]
    pub show_sensitive: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Args, Clone)]
pub struct CompareArgs {
    /// Before snapshot (positional form: compare <BEFORE> <AFTER>)
    pub left: Option<String>,
    /// After snapshot (default: a fresh live collection, not saved)
    pub right: Option<String>,
    #[arg(long, conflicts_with = "left")]
    pub before: Option<String>,
    #[arg(long, conflicts_with = "right")]
    pub after: Option<String>,
    /// Compare against a saved baseline (as the before side)
    #[arg(long, conflicts_with_all = ["left", "before"])]
    pub baseline: Option<String>,
    /// Exit 4 when changes were found (like `git diff --exit-code`)
    #[arg(long)]
    pub exit_code: bool,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Collect and save a snapshot
    Snapshot {
        /// Print only; do not write to disk (also implied by --dry-run)
        #[arg(long)]
        no_save: bool,
        /// Free-text label stored with the snapshot
        #[arg(long)]
        label: Option<String>,
    },
    /// privsec.report/v1 report from a live collection or a saved snapshot
    Report {
        /// Snapshot reference (default: live collection, not saved)
        snapshot: Option<String>,
    },
    /// Widget/status JSON: live state, history and recent changes
    Status {
        /// History entries to include
        #[arg(long, default_value_t = 10)]
        history: usize,
    },
    /// Compare two snapshots (alias of `compare <A> <B>`)
    Diff {
        left: String,
        right: String,
        #[arg(long)]
        exit_code: bool,
    },
    /// Compare snapshots, a baseline, or a snapshot against the live state
    Compare(CompareArgs),
    /// Guided before/after VPN comparison. Takes a snapshot, waits while YOU
    /// change the VPN, takes another and compares. Never touches the VPN.
    VpnCompare {
        /// Wait this many seconds instead of waiting for Enter
        #[arg(long, value_name = "SECS")]
        wait: Option<u64>,
        /// Do not save the two snapshots
        #[arg(long)]
        no_save: bool,
    },
    /// List saved snapshots and recorded change events
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Manage named baselines
    #[command(subcommand)]
    Baseline(BaselineCmd),
    /// Write a redacted copy of a snapshot (stdout or --output)
    Export {
        /// Snapshot reference
        snapshot: String,
        /// Destination file (created 0600; refuses to overwrite without --force)
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Categories to leave unredacted
        #[arg(long, value_enum, value_delimiter = ',')]
        include: Vec<Reveal>,
        #[arg(long)]
        force: bool,
    },
    /// Apply retention to saved snapshots now
    Prune {
        /// Keep at most N snapshots (default: retention.max_snapshots)
        #[arg(long)]
        keep: Option<usize>,
        /// Remove snapshots older than D days (default: retention.max_age_days)
        #[arg(long)]
        max_age_days: Option<u64>,
    },
    /// Convert netidentity 0.1 snapshots into the current store (originals are left in place)
    Migrate,
    /// Event-driven change monitor (`ip monitor`); no polling
    Watch {
        /// Stop after N reported changes (the batch that reaches N is
        /// printed in full, so slightly more than N may be reported)
        #[arg(long)]
        max_events: Option<u64>,
        /// Stop after SECS seconds
        #[arg(long, value_name = "SECS")]
        duration: Option<u64>,
        /// Coalesce kernel events for this long before re-reading state
        #[arg(long, default_value_t = 750)]
        debounce_ms: u64,
        /// Append detected changes to the event history (retention.max_events)
        #[arg(long)]
        record: bool,
    },
    /// Print shell completions
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
pub enum BaselineCmd {
    /// Save a baseline from a snapshot reference (default: a live collection)
    Save {
        name: String,
        #[arg(long)]
        from: Option<String>,
        /// Replace an existing baseline of the same name
        #[arg(long)]
        force: bool,
    },
    List,
    Show {
        name: String,
    },
    Delete {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Shell {
    Bash,
    Elvish,
    Fish,
    Powershell,
    Zsh,
}

impl From<Shell> for clap_complete::Shell {
    fn from(s: Shell) -> Self {
        match s {
            Shell::Bash => Self::Bash,
            Shell::Elvish => Self::Elvish,
            Shell::Fish => Self::Fish,
            Shell::Powershell => Self::PowerShell,
            Shell::Zsh => Self::Zsh,
        }
    }
}
