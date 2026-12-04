# netidentity JSON reference (for widgets and scripts)

All commands below are non-interactive, print exactly one JSON document on
stdout with `--json` (except `watch`, which streams one object per line), and
send logs/human text to stderr. On failure with `--json`, stdout carries a
complete error document instead:

```json
{"schema_version": 1, "kind": "netidentity.error",
 "error": {"code": "not_found|refused|dependency_missing|usage|error", "message": "…"}}
```

**Redaction.** Output is redacted by default: public IP / ASN, globally
routable addresses (`[redacted-ipv4]`, `[redacted-ipv6]`, prefix/port kept),
MAC addresses, Wi-Fi SSID, hostname and VPN-client detail text become
`[redacted]`. DNS servers stay visible unless they sit inside this machine's
own public prefix. `--show-sensitive` disables redaction. Documents that can be
redacted list the hidden categories in `redacted` / `redaction.hidden`.

**No external contact.** None of these commands contacts a third party unless
the public-IP opt-in is active (config `public_ip.enabled=true` **and**
`--public-ip`). A widget should pass `--offline`.

| Purpose | Command | Shape |
|---|---|---|
| Everything a widget shows | `netidentity --json --offline status` | `netidentity.status` v1 |
| Audit report | `netidentity --json --offline report [SNAPSHOT]` | `privsec.report/v1` |
| Snapshot history + recorded events | `netidentity --json history [--limit N]` | `netidentity.history` v1 |
| Compare | `netidentity --json compare A B` / `--before A --after B` / `--baseline NAME` | `netidentity.compare` v1 |
| Baselines | `netidentity --json baseline list` | `netidentity.baselines` v1 |
| Live change stream | `netidentity --json watch [--duration S] [--max-events N]` | JSON lines, v1 |
| Current snapshot | `netidentity --json --offline snapshot --no-save` | snapshot v2 |

## `status` (`kind: "netidentity.status"`, `schema_version: 1`)

Collects live state (never writes), and compares it with the newest saved snapshot.

```json
{
  "schema_version": 1, "kind": "netidentity.status", "tool_version": "0.2.0",
  "generated_at": "2026-12-04T10:00:00Z", "offline": true,
  "redacted": ["public_ip", "global_addresses", "mac", "ssid", "hostname", "vpn_detail"],
  "sections": {"interfaces": {"status": "ok", "source": "ip -j -d addr show"},
               "firewall": {"status": "failed", "source": "…", "error": "ruleset not readable (usually needs root): …"}},
  "hostname": "[redacted]",
  "interfaces": [{"name": "eth0", "key": "dev:0000:03:00.0", "operstate": "UP", "up": true,
                  "loopback": false, "tunnel": false, "kind": null, "link_type": "ether",
                  "mac": "[redacted]", "mac_assign": "permanent", "mtu": 1500,
                  "addresses": [{"family": "inet", "address": "192.168.1.20", "prefixlen": 24,
                                 "scope": "global", "temporary": false}]}],
  "local_addresses": ["127.0.0.1/8", "192.168.1.20/24", "[redacted-ipv6]/64"],
  "gateway": {"ipv4": "192.168.1.1",
              "defaults": [{"family": "inet", "address": "192.168.1.1", "dev": "eth0", "metric": 100, "table": null}],
              "egress": {"ipv4": {"dev": "eth0", "gateway": "192.168.1.1", "prefsrc": "192.168.1.20"}, "ipv6": null}},
  "public_ip": {"source": "live", "status": "not_checked", "address": null,
                "reason": "offline: --offline given"},
  "vpn": {"active": false, "tunnels": [], "mullvad": "disconnected", "tailscale": null},
  "dns": {"nameservers": ["127.0.0.53"], "stub_resolved": true,
          "per_link": [{"link": "eth0", "servers": ["192.168.1.1"]}], "search_domains": 0},
  "listening": {"total": 12, "non_loopback": 3, "tcp": 5, "udp": 7, "mdns": true, "upnp_hints": []},
  "wifi": {"connected": false, "ssid": null, "device": null},
  "history": {"count": 4, "recent": [{"id": "…", "created_at": "…", "label": null, "vpn_active": false}],
              "baselines": ["home"], "unreadable": 0},
  "recent_changes": {"since_snapshot": "…", "since": "…", "changes": [/* Change */],
                     "not_compared": [/* NotCompared */], "ignored_temporary_ipv6_changes": 0},
  "recent_events": [/* last 20 recorded watch events */]
}
```

- `public_ip.status`: `not_checked` | `verified` | `failed` | `inconsistent`.
  When not looked up live, the newest saved snapshot with a verified address is
  used: `source: "snapshot"`, `snapshot_id`, `checked_at`, plus
  `live_status: "not_checked"`. **Show `not_checked` as unknown, never as OK.**
- `sections.*.status`: `ok`, `partial`, `failed`, `unavailable` (tool missing),
  `skipped` (deliberately not collected).

## `report` (`privsec.report/v1`)

Standard envelope (see privsec-tools `docs/schema/privsec-report-v1.md`) plus
additive fields `source` (`"live"` or a snapshot id), `redaction` and
`snapshot` (the redacted snapshot v2, below). `checks[]` has one entry per
section. Stable finding ids:

`netidentity.interfaces`, `netidentity.mac.permanent`, `netidentity.gateway`,
`netidentity.vpn`, `netidentity.vpn.ipv4_bypass`, `netidentity.vpn.ipv6_bypass`,
`netidentity.dns`, `netidentity.listening`, `netidentity.mdns`, `netidentity.upnp`,
`netidentity.firewall`, `netidentity.wifi`, `netidentity.public_ip`,
`netidentity.<section>.unavailable`.

`report` exits 0 whenever a report was produced; attention items are in `findings`.

## Snapshot (`schema_version: 2`)

Top-level keys: `schema_version`, `id`, `created_at`, `tool_version`, `label?`,
`migrated_from?`, `offline`, `sections`, `hostname`, `interfaces[]`
(`key`, `name`, `ifindex`, `altnames`, `link_type`, `kind`, `mac`,
`permanent_mac`, `mac_assign`, `operstate`, `flags`, `mtu`, `addresses[]`,
`ipv4[]`, `ipv6[]`, `is_loopback`, `is_vpn_like`), `local_ips`, `ipv6_enabled`,
`routes` (`ipv4[]`, `ipv6[]`: `dst`, `gateway`, `dev`, `protocol`, `metric`,
`table`, `prefsrc`), `default_gateways[]`, `default_gateway`,
`effective_routes` (`ipv4`, `ipv6`: `dev`, `gateway`, `prefsrc`), `public_ip`
(`status`, `reason`, `address`, `asn`, `as_org`, `endpoints[]`, `checked_at`),
`vpn` (`active`, `tunnels`, `mullvad`, `tailscale`, `wireguard_ifaces`,
`active_hints`), `dns` (`nameservers`, `search`, `stub_resolved`, `per_link`),
`listening_ports[]` (`protocol`, `local`, `state`, `process`), `firewall`,
`wifi`, `mdns_upnp`, `notes`.

0.1 snapshots (no `schema_version`) are migrated on read; sections 0.1 could
not distinguish from "empty" are marked `unavailable`.

## `compare` (`kind: "netidentity.compare"`, `schema_version: 1`)

```json
{
  "schema_version": 1, "kind": "netidentity.compare",
  "before": {"id": "…", "created_at": "…", "label": "home", "migrated_from": null},
  "after":  {"id": "…", "created_at": "…", "label": null, "migrated_from": null},
  "changes": [{"category": "interface", "kind": "renamed", "subject": "lan0",
               "before": "eth0", "after": "lan0"},
              {"category": "gateway", "kind": "added", "subject": "default route",
               "after": "inet default dev wg0 table 51820", "sensitivity": "address"}],
  "not_compared": [{"section": "public_ip", "before": "skipped", "after": "skipped",
                    "reason": "not verified in both snapshots (…)"}],
  "caveats": [], "ignored_temporary_ipv6_changes": 2,
  "vpn": {"before": {"active": false, "tunnels": [], "ipv4_egress_dev": "eth0", "ipv6_egress_dev": "eth0",
                     "ipv4_via_tunnel": false, "ipv6_via_tunnel": false, "dns_servers": ["…"]},
          "after": {"active": true, "tunnels": ["wg0"], "ipv4_egress_dev": "wg0", "ipv6_egress_dev": "eth0",
                    "ipv4_via_tunnel": true, "ipv6_via_tunnel": false, "dns_servers": ["…"]},
          "public_ip": "not_comparable", "dns_changed": true,
          "observations": ["VPN went from inactive to active", "IPv6 traffic would still leave via eth0 (not a tunnel) while a VPN is active"],
          "limitations": ["…"]},
  "summary": {"gateway": 1, "interface": 1}
}
```

`category`: `hostname`, `interface`, `mac`, `address`, `ipv6`, `gateway`,
`route`, `egress`, `dns`, `vpn`, `listening`, `wifi`, `mdns_upnp`, `firewall`,
`public_ip`. `kind`: `added`, `removed`, `modified`, `renamed`. A section that
was not collected in either snapshot appears in `not_compared`, never as
removals. `vpn-compare` prints the same document.

## `history` (`kind: "netidentity.history"`, `schema_version: 1`)

`store_dir`, `total`, `snapshots[]` (newest first: `id`, `created_at`,
`label`, `schema_version`, `migrated_from`, `vpn_active`, `interfaces`,
`public_ip_status`), `legacy_unmigrated`, `unreadable[]` (`path`, `error`),
`events[]`, `events_error`, `retention`.

## `watch` stream (`schema_version: 1`, one object per line)

```json
{"schema_version":1,"type":"started","at":"…","source":"ip -o monitor link address route","debounce_ms":750,"interfaces":3}
{"schema_version":1,"type":"change","at":"…","trigger_events":2,"change":{"category":"interface","kind":"added","subject":"wg0","after":"wg0"}}
{"schema_version":1,"type":"collection_failed","at":"…","section":"routes","reason":"…"}
{"schema_version":1,"type":"stopped","at":"…","reason":"max events reached|duration reached|interrupted|ip monitor exited","changes":1}
```

`no_change` objects appear only with `-v`. `--record` also appends `change`
objects to `$XDG_STATE_HOME/netidentity/events.json` (kept to
`retention.max_events`), which `status` and `history` return.
