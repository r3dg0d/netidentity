# Changelog

## [Unreleased]

### Security
- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659) and serde to 1.0.230. Lockfile-only change.

## [0.2.0] - 2026-12-04

### Security / privacy fixes
- **Public IP lookup is now strictly opt-in.** 0.1 defaulted
  `fetch_public_ip` to `true`, so `snapshot`/`report` contacted
  api.ipify.org and ifconfig.me without consent (and could fall back to plain
  HTTP). It now needs `public_ip.enabled=true` in the config **and**
  `--public-ip`, is skipped by `--offline`/`--dry-run`, uses HTTPS only
  (`curl --proto =https`) and records `status: "not_checked"` with a reason
  when not performed.
- Snapshot storage is private: 0700 directories, 0600 files, atomic writes,
  symlinks refused, exclusive writer lock.
- stdout output and exports redact public IP/ASN, global addresses, MACs,
  SSIDs, hostname and VPN client detail by default (`--show-sensitive`).
- All subprocesses are bounded (timeout, output cap, process-group kill).
- `resolvectl` and `systemctl` are called with `--no-ask-password`, so a
  missing privilege can never raise a polkit dialog.
- `nmcli` Wi-Fi query no longer triggers a radio rescan (`--rescan no`).

### Added
- Snapshot schema v2 with per-section collection status, IPv4/IPv6 routes from
  `ip -j route show table all`, default gateways across tables, effective egress
  (`ip route get`), stable interface keys, MAC assignment type, DNS per link.
- Comparison that separates collection failures from real changes, detects
  interface renames, ignores IPv6 privacy-address rotation and includes a VPN
  assessment. `compare` (`--before/--after`, `--baseline`, live), `--exit-code`.
- `vpn-compare` guided before/after VPN comparison (never toggles the VPN).
- `watch`: event-driven change monitor on `ip monitor` with `--json` streaming.
- Named baselines (`baseline save|list|show|delete`).
- `history`, `status` (widget JSON), `export` (redacted), `prune`, `migrate`.
- Retention (`retention.max_snapshots`, `max_age_days`, `max_events`).
- `docs/json.md` documenting every JSON document.

### Changed (breaking)
- `report --json` now emits the `privsec.report/v1` envelope. The redacted
  snapshot is kept under `snapshot`, so `tool == "netidentity"` and
  `snapshot.interfaces` still work, but snapshot fields changed (schema v2),
  `public_ip`/`public_ip_error` became the `public_ip` object, and values are
  redacted by default.
- `snapshot --json` prints the v2 snapshot, redacted by default.
- `diff` output is the new `netidentity.compare` document.
- Snapshots are stored in `$XDG_STATE_HOME/netidentity/snapshots`; 0.1
  snapshots in `$XDG_DATA_HOME/netidentity/snapshots` are still readable and
  can be copied with `netidentity migrate` (originals untouched).
- Exit codes follow the suite table (2 usage/dependency, 3 refused, 4 changes
  with `--exit-code`, 5 not found); 0.1's unused code 3 "config error" is gone.
- Minimum Rust version 1.89.

## [0.1.0] - 2026-09-21

### Added
- `snapshot`, `diff`, `report`, `completions`
- XDG snapshot storage, JSON output, offline mode
- VPN / firewall / wifi / mDNS-UPnP heuristics
- Secret redaction
