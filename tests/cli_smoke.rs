//! End-to-end tests. Every run uses a private PATH containing only fake
//! `ip`/`ss`/`curl` scripts and private XDG directories, so nothing touches
//! the real network configuration, contacts the internet or writes real state.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const ADDR1: &str = r#"[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",
  "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
 {"ifindex":2,"ifname":"testeth0","flags":["BROADCAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:01",
  "addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"},{"family":"inet6","local":"2001:db8:5::10","prefixlen":64,"scope":"global"}]}
]"#;

const ADDR2: &str = r#"[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",
  "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
 {"ifindex":2,"ifname":"testeth0","flags":["BROADCAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:01",
  "addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"},{"family":"inet6","local":"2001:db8:5::10","prefixlen":64,"scope":"global"}]},
 {"ifindex":7,"ifname":"testwg0","flags":["POINTOPOINT","UP","LOWER_UP"],"mtu":1420,"operstate":"UNKNOWN","link_type":"none","linkinfo":{"info_kind":"wireguard"},
  "addr_info":[{"family":"inet","local":"10.64.0.2","prefixlen":32,"scope":"global"}]}
]"#;

const ROUTE4: &str = r#"[{"dst":"default","gateway":"192.0.2.1","dev":"testeth0","protocol":"dhcp","metric":100,"flags":[]},
 {"dst":"192.0.2.0/24","dev":"testeth0","protocol":"kernel","scope":"link","prefsrc":"192.0.2.10","flags":[]}]"#;
const ROUTE6: &str = r#"[{"dst":"default","gateway":"fe80::1","dev":"testeth0","protocol":"ra","metric":100,"flags":[]}]"#;
const GET4: &str = r#"[{"dst":"192.0.2.1","gateway":"192.0.2.1","dev":"testeth0","prefsrc":"192.0.2.10","flags":[]}]"#;
const SS: &str =
    "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n";

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    fake: PathBuf,
}

fn which(name: &str) -> PathBuf {
    let paths = std::env::var_os("PATH").expect("PATH");
    std::env::split_paths(&paths)
        .map(|p| p.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} needed by tests"))
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

impl Env {
    fn new() -> Self {
        Self::with(true)
    }

    fn with(ip: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let bin = root.join("bin");
        let fake = root.join("fake");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&fake).unwrap();
        for (n, c) in [
            ("addr1.json", ADDR1),
            ("addr2.json", ADDR2),
            ("route4.json", ROUTE4),
            ("route6.json", ROUTE6),
            ("get4.json", GET4),
            ("ss.txt", SS),
        ] {
            fs::write(fake.join(n), c).unwrap();
        }
        let f = fake.display();
        let sleep = which("sleep").display().to_string();
        // emit FILE: print a file using only shell builtins
        let emit = "emit() { while IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$1\"; }\n";
        if ip {
            script(
                &bin.join("ip"),
                &format!(
                    r#"{emit}F={f}
[ -e "$F/ip_fail" ] && {{ echo "ip: simulated failure" >&2; exit 1; }}
case "$*" in
  "-j -d addr show") if [ -e "$F/state2" ]; then emit "$F/addr2.json"; else emit "$F/addr1.json"; fi ;;
  "-j -4 route show table all") emit "$F/route4.json" ;;
  "-j -6 route show table all") emit "$F/route6.json" ;;
  "-j -4 route get 192.0.2.1") emit "$F/get4.json" ;;
  "-j -6 route get 2001:db8::1") echo "RTNETLINK answers: Network is unreachable" >&2; exit 2 ;;
  "-o monitor link address route")
     {sleep} 0.5; : > "$F/state2"; echo "7: testwg0: <POINTOPOINT,UP> mtu 1420"; {sleep} 30 ;;
  *) echo "unexpected ip args: $*" >&2; exit 64 ;;
esac
"#
                ),
            );
        }
        script(&bin.join("ss"), &format!("{emit}emit {f}/ss.txt\n"));
        // systemd CLIs: record argv so tests can check --no-ask-password.
        for tool in ["systemctl", "resolvectl"] {
            script(
                &bin.join(tool),
                &format!("printf '%s\\n' \"$*\" >> {f}/{tool}.log\nexit 3\n"),
            );
        }
        script(
            &bin.join("curl"),
            &format!(
                "for a in \"$@\"; do printf '%s ' \"$a\" >> {f}/curl.log; done; echo >> {f}/curl.log\nprintf '198.51.100.4'\n"
            ),
        );
        Env {
            _tmp: tmp,
            root,
            bin,
            fake,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_netidentity"));
        c.args(args)
            .env_clear()
            .env("PATH", &self.bin)
            .env("HOME", &self.root)
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"));
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?} failed: {}\n{}",
            String::from_utf8_lossy(&o.stderr),
            String::from_utf8_lossy(&o.stdout)
        );
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"))
    }

    fn state(&self) -> PathBuf {
        self.root.join("state/netidentity")
    }

    fn config(&self, body: &str) -> PathBuf {
        let p = self.root.join("cfg.json");
        fs::write(&p, body).unwrap();
        p
    }

    fn curl_called(&self) -> bool {
        self.fake.join("curl.log").exists()
    }
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn help_discloses_network_contact() {
    let o = Command::new(env!("CARGO_BIN_EXE_netidentity"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(o.status.success());
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("api.ipify.org") && t.contains("ifconfig.me") && t.contains("opt-in"));
}

#[test]
fn completions() {
    let e = Env::new();
    assert!(e.run(&["completions", "zsh"]).status.success());
}

#[test]
fn snapshot_no_save_is_redacted_and_writes_nothing() {
    let e = Env::new();
    let v = e.json(&["--json", "--offline", "snapshot", "--no-save"]);
    assert_eq!(v["schema_version"], 2);
    assert!(v.get("id").is_some() && v.get("hostname").is_some());
    assert_eq!(v["interfaces"].as_array().unwrap().len(), 2);
    assert_eq!(v["sections"]["interfaces"]["status"], "ok");
    // tools absent from PATH are unavailable, not empty-and-ok
    assert_eq!(v["sections"]["wifi"]["status"], "unavailable");
    assert_eq!(v["sections"]["firewall"]["status"], "unavailable");
    assert_eq!(v["public_ip"]["status"], "not_checked");
    let t = v.to_string();
    assert!(!t.contains("02:00:00:00:00:01"), "MAC leaked");
    assert!(!t.contains("2001:db8:5::10"), "global IPv6 leaked");
    assert!(!e.state().join("snapshots").exists());
    // --show-sensitive reveals
    let v = e.json(&[
        "--json",
        "--offline",
        "--show-sensitive",
        "snapshot",
        "--no-save",
    ]);
    assert!(v.to_string().contains("02:00:00:00:00:01"));
}

#[test]
fn report_is_privsec_v1_and_opsec_check_compatible() {
    let e = Env::new();
    let v = e.json(&["--json", "--offline", "report"]);
    assert_eq!(v["schema"], "privsec.report/v1");
    assert_eq!(v["tool"], "netidentity");
    assert!(v["snapshot"]["interfaces"].is_array());
    assert!(v["snapshot"]["listening_ports"].is_array());
    assert!(v["snapshot"]["vpn"]["active_hints"].is_array());
    assert!(v["operation"]["id"].is_string());
    assert_eq!(v["state"], "partial"); // wifi/firewall tools missing
    let f = v["findings"].as_array().unwrap();
    let pubip = f
        .iter()
        .find(|x| x["id"] == "netidentity.public_ip")
        .unwrap();
    assert_eq!(pubip["status"], "unavailable");
    let listen = f
        .iter()
        .find(|x| x["id"] == "netidentity.listening")
        .unwrap();
    assert_eq!(listen["severity"], "attention_recommended");
    assert!(f
        .iter()
        .any(|x| x["id"] == "netidentity.firewall.unavailable" && x["status"] == "unavailable"));
    assert!(!e.curl_called());
}

#[test]
fn public_ip_is_never_contacted_without_config_and_flag() {
    let e = Env::new();
    // flag alone: config default is off
    let v = e.json(&["--json", "--public-ip", "report"]);
    assert_eq!(v["snapshot"]["public_ip"]["status"], "not_checked");
    assert!(v["snapshot"]["public_ip"]["reason"]
        .as_str()
        .unwrap()
        .contains("disabled"));
    // 0.1 default config (no fetch_public_ip key) stays off
    let cfg = e.config(r#"{"redact_patterns": []}"#);
    e.json(&[
        "--json",
        "--config",
        cfg.to_str().unwrap(),
        "--public-ip",
        "snapshot",
        "--no-save",
    ]);
    // config enabled but no flag
    let cfg = e.config(r#"{"public_ip": {"enabled": true}}"#);
    let c = cfg.to_str().unwrap();
    let v = e.json(&["--json", "--config", c, "snapshot", "--no-save"]);
    assert!(v["public_ip"]["reason"]
        .as_str()
        .unwrap()
        .contains("--public-ip"));
    // enabled + flag but offline / dry-run
    e.json(&[
        "--json",
        "--config",
        c,
        "--public-ip",
        "--offline",
        "snapshot",
        "--no-save",
    ]);
    e.json(&[
        "--json",
        "--config",
        c,
        "--public-ip",
        "--dry-run",
        "snapshot",
    ]);
    assert!(
        !e.curl_called(),
        "an endpoint was contacted without consent"
    );
}

#[test]
fn public_ip_opt_in_uses_https_and_is_redacted() {
    let e = Env::new();
    let cfg = e.config(r#"{"public_ip": {"enabled": true}}"#);
    let c = cfg.to_str().unwrap();
    let v = e.json(&["--json", "--config", c, "--public-ip", "report"]);
    assert_eq!(v["snapshot"]["public_ip"]["status"], "verified");
    assert_eq!(v["snapshot"]["public_ip"]["address"], "[redacted]");
    assert!(!v.to_string().contains("198.51.100.4"));
    let log = fs::read_to_string(e.fake.join("curl.log")).unwrap();
    assert_eq!(
        log.lines().count(),
        2,
        "both default endpoints, no ASN lookup"
    );
    assert!(log.contains("--proto =https") && log.contains("https://api.ipify.org"));
    assert!(!log.contains("ipinfo"));
    let v = e.json(&[
        "--json",
        "--config",
        c,
        "--public-ip",
        "--show-sensitive",
        "snapshot",
        "--no-save",
    ]);
    assert_eq!(v["public_ip"]["address"], "198.51.100.4");
}

#[test]
fn snapshots_are_private_and_history_lists_them() {
    let e = Env::new();
    e.json(&["--json", "--offline", "snapshot", "--label", "one"]);
    let dir = e.state().join("snapshots");
    assert_eq!(mode(&e.state()), 0o700);
    assert_eq!(mode(&dir), 0o700);
    let files: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
    assert_eq!(files.len(), 1);
    assert_eq!(mode(&files[0].path()), 0o600);
    // on disk: unredacted (owner's own record)
    assert!(fs::read_to_string(files[0].path())
        .unwrap()
        .contains("02:00:00:00:00:01"));
    let h = e.json(&["--json", "history"]);
    assert_eq!(h["total"], 1);
    assert_eq!(h["snapshots"][0]["label"], "one");
}

#[test]
fn retention_applies_after_save() {
    let e = Env::new();
    let cfg = e.config(r#"{"retention": {"max_snapshots": 2}}"#);
    let c = cfg.to_str().unwrap();
    for _ in 0..3 {
        e.json(&["--json", "--offline", "--config", c, "snapshot"]);
    }
    assert_eq!(
        fs::read_dir(e.state().join("snapshots")).unwrap().count(),
        2
    );
    let v = e.json(&["--json", "--dry-run", "prune", "--keep", "1"]);
    assert_eq!(v["selected"].as_array().unwrap().len(), 1);
    assert_eq!(
        fs::read_dir(e.state().join("snapshots")).unwrap().count(),
        2
    );
}

#[test]
fn compare_detects_new_interface_and_exit_code() {
    let e = Env::new();
    e.json(&["--json", "--offline", "snapshot"]);
    std::thread::sleep(Duration::from_millis(20));
    fs::write(e.fake.join("state2"), "").unwrap();
    e.json(&["--json", "--offline", "snapshot"]);
    let v = e.json(&["--json", "compare", "previous", "latest"]);
    assert_eq!(v["kind"], "netidentity.compare");
    let ch = v["changes"].as_array().unwrap();
    assert!(ch.iter().any(|c| c["category"] == "interface"
        && c["kind"] == "added"
        && c["subject"] == "testwg0"));
    assert!(ch
        .iter()
        .any(|c| c["category"] == "vpn" && c["subject"] == "active"));
    let o = e.run(&["--json", "diff", "previous", "latest", "--exit-code"]);
    assert_eq!(o.status.code(), Some(4));
    let o = e.run(&[
        "--json",
        "compare",
        "--before",
        "latest",
        "--after",
        "latest",
        "--exit-code",
    ]);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn collection_failure_is_not_reported_as_removal() {
    let e = Env::new();
    e.json(&["--json", "--offline", "snapshot"]);
    fs::write(e.fake.join("ip_fail"), "").unwrap();
    let v = e.json(&["--json", "--offline", "compare", "latest"]); // vs live
    let ch = v["changes"].as_array().unwrap();
    assert!(
        !ch.iter().any(|c| c["kind"] == "removed"
            && (c["category"] == "interface" || c["category"] == "address")),
        "{ch:?}"
    );
    let nc = v["not_compared"].as_array().unwrap();
    assert!(nc
        .iter()
        .any(|n| n["section"] == "interfaces" && n["after"] != "ok"));
    assert!(nc.iter().any(|n| n["section"] == "routes"));
}

#[test]
fn baselines_save_compare_delete() {
    let e = Env::new();
    e.json(&["--json", "--offline", "baseline", "save", "home"]);
    let o = e.run(&["--json", "--offline", "baseline", "save", "home"]);
    assert_eq!(o.status.code(), Some(3));
    let l = e.json(&["--json", "baseline", "list"]);
    assert_eq!(l["baselines"][0]["name"], "home");
    let o = e.run(&[
        "--json",
        "--offline",
        "compare",
        "--baseline",
        "home",
        "--exit-code",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    fs::write(e.fake.join("state2"), "").unwrap();
    let o = e.run(&[
        "--json",
        "--offline",
        "compare",
        "--baseline",
        "home",
        "--exit-code",
    ]);
    assert_eq!(o.status.code(), Some(4));
    let o = e.run(&["--json", "--offline", "report", "baseline:nope"]);
    assert_eq!(o.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(err["error"]["code"], "not_found");
    e.json(&["--json", "baseline", "delete", "home"]);
    assert_eq!(e.run(&["baseline", "show", "home"]).status.code(), Some(5));
}

#[test]
fn export_is_redacted_private_and_refuses_overwrite() {
    let e = Env::new();
    e.json(&["--json", "--offline", "snapshot"]);
    let out = e.root.join("export.json");
    let o = e.run(&["export", "latest", "--output", out.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(mode(&out), 0o600);
    let t = fs::read_to_string(&out).unwrap();
    assert!(!t.contains("02:00:00:00:00:01") && !t.contains("2001:db8:5::10"));
    assert!(!t.contains("192.0.2.10"));
    let o = e.run(&["export", "latest", "--output", out.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3));
    let v = e.json(&["export", "latest", "--include", "mac"]);
    assert!(v.to_string().contains("02:00:00:00:00:01"));
    assert!(!v.to_string().contains("2001:db8:5::10"));
    // symlink at the destination is refused
    let link = e.root.join("link.json");
    std::os::unix::fs::symlink(e.root.join("victim"), &link).unwrap();
    let o = e.run(&[
        "export",
        "latest",
        "--force",
        "--output",
        link.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(!e.root.join("victim").exists());
}

#[test]
fn legacy_snapshots_migrate_without_touching_originals() {
    let e = Env::new();
    let legacy_dir = e.root.join("data/netidentity/snapshots");
    fs::create_dir_all(&legacy_dir).unwrap();
    let legacy = r#"{"id":"aaaaaaaa-0000-4000-8000-000000000001","created_at":"2026-01-01T00:00:00Z","hostname":"host.example.com",
      "interfaces":[{"name":"testeth0","operstate":"up","mac":"02:00:00:00:00:01","ipv4":["192.0.2.10/24"],"ipv6":[],"is_loopback":false,"is_vpn_like":false}],
      "local_ips":[],"public_ip":null,"public_ip_error":"offline mode","macs":[],"default_gateway":"192.0.2.1",
      "routes_summary":["default via 192.0.2.1 dev testeth0"],"vpn":{"mullvad":null,"wireguard_ifaces":[],"tailscale":null,"active_hints":[]},
      "dns":{"nameservers":[],"search":[],"stub_resolved":false},"ipv6_enabled":false,"listening_ports":[],
      "firewall":{"backend":null,"readable":false,"summary":[]},"wifi":{"ssid":null,"device":null,"method":null},
      "mdns_upnp":{"avahi_running":null,"mdns_ports_listening":false,"upnp_hints":[],"notes":[]},"offline":true,"notes":[]}"#;
    let lp = legacy_dir.join("aaaaaaaa-0000-4000-8000-000000000001.json");
    fs::write(&lp, legacy).unwrap();
    // readable in place (migrated in memory)
    let r = e.json(&["--json", "report", "aaaaaaaa"]);
    assert_eq!(r["snapshot"]["migrated_from"], 1);
    let v = e.json(&["--json", "--dry-run", "migrate"]);
    assert_eq!(v["migrated"].as_array().unwrap().len(), 1);
    assert!(!e.state().join("snapshots").exists());
    e.json(&["--json", "migrate"]);
    assert_eq!(fs::read_to_string(&lp).unwrap(), legacy);
    let h = e.json(&["--json", "history"]);
    assert_eq!(h["total"], 1);
    assert_eq!(h["legacy_unmigrated"], 0);
    // compare legacy vs live: listening (ambiguous in 0.1) is not compared
    let c = e.json(&["--json", "--offline", "compare", "aaaaaaaa"]);
    assert!(c["not_compared"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["section"] == "listening"));
}

#[test]
fn status_has_widget_fields() {
    let e = Env::new();
    e.json(&["--json", "--offline", "snapshot"]);
    let v = e.json(&["--json", "--offline", "status"]);
    for k in [
        "interfaces",
        "local_addresses",
        "gateway",
        "public_ip",
        "vpn",
        "dns",
        "listening",
        "history",
        "recent_changes",
        "sections",
    ] {
        assert!(v.get(k).is_some(), "status missing {k}");
    }
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["public_ip"]["status"], "not_checked");
    assert_eq!(v["listening"]["non_loopback"], 1);
    assert_eq!(v["history"]["count"], 1);
    assert_eq!(v["gateway"]["egress"]["ipv4"]["dev"], "testeth0");
}

#[test]
fn watch_streams_one_json_object_per_change_and_stops() {
    let e = Env::new();
    let start = Instant::now();
    let o = e.run(&[
        "--json",
        "watch",
        "--max-events",
        "1",
        "--duration",
        "20",
        "--debounce-ms",
        "200",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "watch did not stop promptly"
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("each line is one JSON object"))
        .collect();
    assert_eq!(lines.first().unwrap()["type"], "started");
    let last = lines.last().unwrap();
    assert_eq!(last["type"], "stopped");
    assert_eq!(last["reason"], "max events reached");
    let changes: Vec<_> = lines.iter().filter(|l| l["type"] == "change").collect();
    // one kernel event batch: new tunnel interface (+ VPN state follow-ons)
    assert!(!changes.is_empty());
    assert!(changes.iter().all(|c| c["at"] == changes[0]["at"]));
    assert!(changes
        .iter()
        .any(|c| c["change"]["category"] == "interface"
            && c["change"]["kind"] == "added"
            && c["change"]["subject"] == "testwg0"));
    assert_eq!(changes[0]["schema_version"], 1);
}

#[test]
fn watch_record_and_duration() {
    let e = Env::new();
    let o = e.run(&[
        "--json",
        "watch",
        "--duration",
        "2",
        "--debounce-ms",
        "100",
        "--record",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ev: Value =
        serde_json::from_str(&fs::read_to_string(e.state().join("events.json")).unwrap()).unwrap();
    assert_eq!(ev["schema_version"], 1);
    assert!(!ev["events"].as_array().unwrap().is_empty());
    assert_eq!(mode(&e.state().join("events.json")), 0o600);
    let h = e.json(&["--json", "history"]);
    assert!(!h["events"].as_array().unwrap().is_empty());
}

#[test]
fn watch_without_ip_is_a_dependency_error() {
    let e = Env::with(false);
    let o = e.run(&["--json", "watch", "--duration", "1"]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["error"]["code"], "dependency_missing");
}

#[test]
fn vpn_compare_waits_without_touching_vpn() {
    let e = Env::new();
    let o = e.run(&[
        "--json",
        "--offline",
        "vpn-compare",
        "--wait",
        "0",
        "--no-save",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["kind"], "netidentity.compare");
    assert!(v["vpn"]["observations"].is_array());
    assert!(!e.state().join("snapshots").exists());
    // without a terminal and without --wait it refuses instead of hanging
    let o = e.run(&["--offline", "vpn-compare", "--no-save"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn systemd_clis_get_no_ask_password() {
    let e = Env::new();
    e.json(&["--json", "--offline", "status"]);
    let mut checked = 0;
    for tool in ["systemctl", "resolvectl"] {
        if let Ok(log) = fs::read_to_string(e.fake.join(format!("{tool}.log"))) {
            for line in log.lines() {
                assert!(line.starts_with("--no-ask-password "), "{tool} {line}");
                checked += 1;
            }
        }
    }
    // systemctl is-active miniupnpd always runs when systemctl is on PATH
    assert!(checked >= 1);
}

#[test]
fn newer_snapshot_schema_is_refused() {
    let e = Env::new();
    let p = e.root.join("future.json");
    fs::write(&p, r#"{"schema_version": 99}"#).unwrap();
    let o = e.run(&["report", p.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("newer"));
}
