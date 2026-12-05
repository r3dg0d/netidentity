# netidentity

**Network identity snapshots** — capture what your machine looks like on the
network (interfaces, addresses, routes and gateways, VPN tunnels, DNS,
listening sockets, firewall, Wi-Fi, mDNS/UPnP), keep a private history,
compare snapshots or baselines, monitor changes as they happen, and produce a
`privsec.report/v1` report.

Owner: **r3dg0d** · License: **MIT**

netidentity is read-only: it never changes interfaces, MAC addresses, VPN,
DNS or firewall state. It does not contact anything on the internet unless you
explicitly opt in (see [Public IP / ASN](#public-ip--asn-opt-in)).

## Install

```bash
cargo build --release --locked
# or
nix build && ./result/bin/netidentity --offline report
```

Completions: `netidentity completions bash|zsh|fish|elvish|powershell`.

Runtime tools used when present: `ip` (iproute2, required for addresses,
routes and `watch`), `ss`, `resolvectl`, `nmcli` / `iw`, `nft` / `iptables`,
`mullvad`, `tailscale`, `systemctl`, and `curl` (only for the opt-in public
IP lookup). Missing tools make the matching section `unavailable`, never "empty".
systemd CLIs are always called with `--no-ask-password`, and only read-only
queries are made, so netidentity never raises a polkit/password prompt; a
missing privilege shows up as a failed/unavailable section.

## Usage

```bash
netidentity snapshot [--label TEXT] [--no-save]   # collect and save
netidentity report [SNAPSHOT]                     # privsec.report/v1 with --json
netidentity status                                # widget/status document (--json)
netidentity history [--limit N]                   # saved snapshots + recorded events
netidentity compare A B                           # or: diff A B
netidentity compare --before A --after B
netidentity compare A                             # A vs a fresh live collection
netidentity compare --baseline home [--after B] [--exit-code]
netidentity baseline save home [--from SNAPSHOT] [--force]
netidentity baseline list | show NAME | delete NAME
netidentity vpn-compare [--wait SECS] [--no-save] # snapshot, you toggle the VPN, snapshot, compare
netidentity watch [--json] [--duration S] [--max-events N] [--debounce-ms MS] [--record]
netidentity export SNAPSHOT [--output FILE] [--include mac,ssid,…] [--force]
netidentity prune [--keep N] [--max-age-days D]
netidentity migrate                               # copy 0.1 snapshots into the new store
```

`SNAPSHOT` is an id, a unique id prefix, `latest`, `previous`,
`baseline:<name>` or a path to a snapshot file.

### Global flags

`--json`, `-v/--verbose`, `-q/--quiet`, `--config PATH`, `--dry-run` (write
nothing, contact nothing), `--offline` (no external contact), `--public-ip`
(opt in to the public IP lookup for this run), `--show-sensitive` (disable
redaction), `--help`, `--version`.

### What each feature does

- **Snapshots** — schema version 2, every section records whether it was
  collected (`ok`, `partial`, `failed`, `unavailable`, `skipped`) and from
  which source. Addresses come from `ip -j -d addr show`; routes from
  `ip -j -4/-6 route show table all` (policy-routing tables such as WireGuard's
  are included); the effective egress interface from `ip -j route get` for a
  documentation address (a local kernel lookup, no packet is sent).
- **Stable interface identity** — interfaces are keyed by the backing
  device's bus id (`dev:0000:03:00.0`), so a rename is reported as a rename.
  Virtual links fall back to `name:<ifname>`. MACs are not used as keys.
- **Comparison** — sections that failed or were skipped on either side are
  listed as `not_compared`, never reported as "removed". Rotating IPv6
  privacy addresses are counted and ignored. Every comparison includes a VPN
  assessment (egress via tunnel or not, DNS change, public IP change when
  verified on both sides).
- **VPN before/after** — `vpn-compare` takes a snapshot, waits for you (Enter
  or `--wait`), takes another and compares. It never connects or disconnects
  anything.
- **Monitoring** — `watch` is event-driven: it runs `ip -o monitor link
  address route` and re-reads interfaces/routes/resolver only after kernel
  events (at most once per debounce window). No polling. With `--json` it
  prints one JSON object per line. `--record` keeps changes in the event history.
- **Baselines** — named snapshots kept separately and never pruned.
- **Exports** — `export` writes a redacted copy (0600, refuses to overwrite
  or follow a symlink).

## Public IP / ASN (opt-in)

Looking up the public IP tells a third party your address, so it is **off by
default** and needs both:

1. `"public_ip": {"enabled": true}` in the config file, and
2. `--public-ip` on the command line.

`--offline` and `--dry-run` always skip it. Endpoints (HTTPS only, via `curl
--proto =https`, 5 s timeout): `https://api.ipify.org`, `https://ifconfig.me/ip`
(configurable). Both are queried; matching answers are `verified`, differing
answers `inconsistent`, no answers `failed`. ASN lookup is a second opt-in
(`public_ip.asn_lookup`, default endpoint `https://ipinfo.io/{ip}/org`).

When not looked up, the snapshot records `public_ip.status: "not_checked"`
with the reason, and the report has an `unavailable` finding. It is never
shown as blank-and-fine.

## Configuration

`$XDG_CONFIG_HOME/netidentity/config.json` (or `--config`):

```json
{
  "schema_version": 1,
  "public_ip": {
    "enabled": false,
    "endpoints": ["https://api.ipify.org", "https://ifconfig.me/ip"],
    "asn_lookup": false,
    "asn_endpoint": "https://ipinfo.io/{ip}/org",
    "timeout_secs": 5
  },
  "retention": { "max_snapshots": 200, "max_age_days": 90, "max_events": 500 },
  "redact_patterns": []
}
```

| key | default | meaning |
|---|---|---|
| `public_ip.enabled` | `false` | allow the lookup (still needs `--public-ip`) |
| `public_ip.endpoints` | ipify, ifconfig.me | HTTPS echo endpoints |
| `public_ip.asn_lookup` | `false` | also look up ASN/operator |
| `public_ip.asn_endpoint` | ipinfo.io | `{ip}` is substituted |
| `public_ip.timeout_secs` | `5` | per request, clamped 1–30 |
| `retention.max_snapshots` | `200` | 0 = unlimited; oldest removed after each save |
| `retention.max_age_days` | `90` | 0 = no age limit |
| `retention.max_events` | `500` | recorded `watch` changes kept |
| `redact_patterns` | `[]` | extra regexes scrubbed from free-form text |

0.1 configs are read: `fetch_public_ip` is honoured **only when explicitly
`true`** (and still needs `--public-ip`); `public_ip_urls` maps to `endpoints`.

## Storage

| what | where |
|---|---|
| snapshots | `$XDG_STATE_HOME/netidentity/snapshots/<id>.json` |
| baselines | `$XDG_STATE_HOME/netidentity/baselines/<name>.json` |
| watch event history | `$XDG_STATE_HOME/netidentity/events.json` |
| 0.1 snapshots (read, migrated by `migrate`) | `$XDG_DATA_HOME/netidentity/snapshots/` |

Directories are 0700, files 0600, written atomically (O_EXCL temp file, fsync,
rename, directory fsync), symlinks are refused, writers take an exclusive
lock. Every file carries `schema_version`; older ones are migrated on read,
newer ones refused. Saved snapshots are **unredacted** (they are your own
records and comparisons need real values).

## Redaction

stdout output and exports hide: public IP / ASN, globally routable addresses
(including your IPv6 prefix), MAC addresses (and `enx<mac>` altnames), Wi-Fi
SSID, hostname, VPN client detail text. DNS servers are shown unless they are
inside your own public prefix. `--show-sensitive` shows everything; `export
--include public-ip,global-addresses,mac,ssid,hostname,vpn-detail` selects categories.

## JSON output

See [docs/json.md](docs/json.md) for every document (status, report,
snapshot, compare, history, watch stream) and the widget-oriented commands.

`report --json` emits `privsec.report/v1` with an additional `snapshot`
field (redacted), so `tool == "netidentity"` and `snapshot.interfaces` keep
working for opsec-check.

## Exit codes

| code | meaning |
|---|---|
| 0 | success (also for `report` with attention findings, so callers can parse it) |
| 1 | general error (including unreadable/newer-schema snapshot files) |
| 2 | usage error or missing dependency (e.g. `watch` without `ip`) |
| 3 | refused / not confirmed (existing baseline or export target, aborted `vpn-compare`, unreadable files in `migrate`) |
| 4 | `compare/diff --exit-code` found changes |
| 5 | snapshot or baseline not found |
| 130 | interrupted |

## Limitations

- Linux only (iproute2, sysfs, /proc).
- Describes configuration, not traffic: "egress via tunnel" is a kernel route
  lookup without packet marks; it does not prove packets use the VPN.
- VPN, mDNS and UPnP detection are heuristics. Tunnels with unusual names and
  no `wireguard`/`tun` kernel kind may be missed.
- Firewall rulesets and other users' process names usually need root; those
  sections are then `failed`/partial and reported as unavailable.
- `watch` needs `ip monitor`; there is no polling fallback. It watches links,
  addresses and routes; DNS-only or Wi-Fi-only changes without a netlink event
  are not noticed until the next event. `--max-events` finishes the batch in
  which the limit is reached.
- Interface keys use the sysfs `device` link; without one (virtual links,
  0.1 snapshots) matching falls back to the name.
- Local topology visualisation is not implemented.

## Architecture

```
src/collect/     per-section collectors (bounded subprocesses, never fail)
src/model.rs     snapshot schema v2 + 0.1 migration
src/compare.rs   section-aware comparison + VPN assessment
src/report.rs    privsec.report/v1 builder
src/sanitize.rs  secret scrubbing and output redaction
src/storage.rs   private atomic storage, lock, retention, events
src/process.rs   bounded command runner (timeout, output cap, kill+reap)
src/commands/    CLI commands (status, watch, baseline, export, …)
```

## License

MIT © r3dg0d
