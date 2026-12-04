//! Interfaces and addresses from `ip -j -d addr show`, with stable identity
//! keys from sysfs so renames are recognised.

use crate::model::{Address, Interface, SectionState, SectionStatus};
use crate::process;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct IpLink {
    ifindex: Option<u32>,
    ifname: String,
    #[serde(default)]
    flags: Vec<String>,
    mtu: Option<u32>,
    operstate: Option<String>,
    link_type: Option<String>,
    address: Option<String>,
    permaddr: Option<String>,
    #[serde(default)]
    altnames: Vec<String>,
    linkinfo: Option<LinkInfo>,
    #[serde(default)]
    addr_info: Vec<IpAddrInfo>,
}

#[derive(Debug, Deserialize)]
struct LinkInfo {
    info_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpAddrInfo {
    family: Option<String>,
    local: Option<String>,
    prefixlen: Option<u8>,
    scope: Option<String>,
    #[serde(default)]
    temporary: bool,
}

pub fn collect(sysfs_root: &Path) -> (Vec<Interface>, SectionStatus) {
    match process::run_text("ip", &["-j", "-d", "addr", "show"]) {
        Ok(text) => match parse_ip_addr_json(&text, sysfs_root) {
            Ok(v) if !v.is_empty() => (v, SectionStatus::ok("ip -j -d addr show")),
            Ok(_) => (
                vec![],
                SectionStatus::with(
                    SectionState::Failed,
                    "ip -j -d addr show",
                    "returned no interfaces",
                ),
            ),
            Err(e) => (
                vec![],
                SectionStatus::with(SectionState::Failed, "ip -j -d addr show", e),
            ),
        },
        Err(e) => {
            // Without iproute2 we can still list links (no addresses) from sysfs.
            let v = from_sysfs(sysfs_root);
            let state = if v.is_empty() {
                if e.is_missing() {
                    SectionState::Unavailable
                } else {
                    SectionState::Failed
                }
            } else {
                SectionState::Partial
            };
            (
                v,
                SectionStatus::with(
                    state,
                    "ip -j -d addr show; /sys/class/net",
                    format!("ip: {e}; addresses not collected"),
                ),
            )
        }
    }
}

pub fn parse_ip_addr_json(text: &str, sysfs_root: &Path) -> Result<Vec<Interface>, String> {
    let links: Vec<IpLink> =
        serde_json::from_str(text).map_err(|e| format!("unexpected ip JSON: {e}"))?;
    let mut out = Vec::with_capacity(links.len());
    for l in links {
        let mut addresses = Vec::new();
        for a in &l.addr_info {
            let (Some(fam), Some(local)) = (a.family.as_deref(), a.local.as_deref()) else {
                continue;
            };
            if fam != "inet" && fam != "inet6" {
                continue;
            }
            addresses.push(Address {
                family: fam.into(),
                address: local.into(),
                prefixlen: a.prefixlen.unwrap_or(if fam == "inet" { 32 } else { 128 }),
                scope: a.scope.clone(),
                temporary: a.temporary,
            });
        }
        let fmt = |fam: &str| {
            addresses
                .iter()
                .filter(|a| a.family == fam)
                .map(|a| format!("{}/{}", a.address, a.prefixlen))
                .collect::<Vec<_>>()
        };
        let is_loopback = l.link_type.as_deref() == Some("loopback") || l.ifname == "lo";
        let kind = l.linkinfo.and_then(|i| i.info_kind);
        let mac = l
            .address
            .filter(|m| m.len() == 17 && m != "00:00:00:00:00:00");
        out.push(Interface {
            key: stable_key(sysfs_root, &l.ifname),
            ipv4: fmt("inet"),
            ipv6: fmt("inet6"),
            is_vpn_like: vpn_like(&l.ifname, kind.as_deref()),
            mac_assign: mac_assign(sysfs_root, &l.ifname),
            name: l.ifname,
            ifindex: l.ifindex,
            altnames: l.altnames,
            link_type: l.link_type,
            kind,
            mac,
            permanent_mac: l.permaddr,
            operstate: l.operstate,
            flags: l.flags,
            mtu: l.mtu,
            addresses,
            is_loopback,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Link list from sysfs only (no addresses).
fn from_sysfs(root: &Path) -> Vec<Interface> {
    let Ok(entries) = fs::read_dir(root.join("class/net")) else {
        return vec![];
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let p = e.path();
        let read = |f: &str| {
            fs::read_to_string(p.join(f))
                .ok()
                .map(|s| s.trim().to_string())
        };
        let mac = read("address").filter(|m| m.len() == 17 && m != "00:00:00:00:00:00");
        out.push(Interface {
            key: stable_key(root, &name),
            is_vpn_like: vpn_like(&name, None),
            is_loopback: name == "lo",
            mac_assign: mac_assign(root, &name),
            operstate: read("operstate").map(|s| s.to_uppercase()),
            mtu: read("mtu").and_then(|m| m.parse().ok()),
            ifindex: read("ifindex").and_then(|m| m.parse().ok()),
            name,
            altnames: vec![],
            link_type: None,
            kind: None,
            mac,
            permanent_mac: None,
            flags: vec![],
            addresses: vec![],
            ipv4: vec![],
            ipv6: vec![],
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Identity that survives renames: the bus id of the backing device (plus
/// port for multi-port NICs). Virtual links have no device and fall back to
/// their name. MAC addresses are deliberately not used (they can be random
/// and are sensitive).
pub fn stable_key(sysfs_root: &Path, ifname: &str) -> String {
    let base = sysfs_root.join("class/net").join(ifname);
    if let Ok(target) = fs::read_link(base.join("device")) {
        if let Some(bus) = target.file_name().map(|s| s.to_string_lossy().to_string()) {
            let port = fs::read_to_string(base.join("dev_port"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|p| !p.is_empty() && p != "0");
            return match port {
                Some(p) => format!("dev:{bus}#{p}"),
                None => format!("dev:{bus}"),
            };
        }
    }
    format!("name:{ifname}")
}

fn mac_assign(sysfs_root: &Path, ifname: &str) -> Option<String> {
    let t = fs::read_to_string(
        sysfs_root
            .join("class/net")
            .join(ifname)
            .join("addr_assign_type"),
    )
    .ok()?;
    Some(
        match t.trim() {
            "0" => "permanent",
            "1" => "random",
            "2" => "stolen",
            "3" => "set",
            _ => "unknown",
        }
        .into(),
    )
}

pub fn vpn_like(name: &str, kind: Option<&str>) -> bool {
    if matches!(
        kind,
        Some("wireguard") | Some("tun") | Some("ipip") | Some("gre")
    ) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    n.starts_with("wg")
        || n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("mullvad")
        || n.starts_with("tailscale")
        || n.starts_with("nordlynx")
        || n.starts_with("proton")
        || n.starts_with("ppp")
        || n.contains("wireguard")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const IP_ADDR_JSON: &str = r#"[
      {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",
       "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"},{"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},
      {"ifindex":2,"ifname":"testeth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:01","permaddr":"02:00:00:00:00:99","altnames":["enx020000000001"],
       "addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global"},
                    {"family":"inet6","local":"2001:db8::10","prefixlen":64,"scope":"global"},
                    {"family":"inet6","local":"2001:db8::abcd","prefixlen":64,"scope":"global","temporary":true},
                    {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]},
      {"ifindex":5,"ifname":"wg0","flags":["POINTOPOINT","NOARP","UP","LOWER_UP"],"mtu":1420,"operstate":"UNKNOWN","link_type":"none","linkinfo":{"info_kind":"wireguard"},
       "addr_info":[{"family":"inet","local":"198.51.100.7","prefixlen":32,"scope":"global"}]}
    ]"#;

    #[test]
    fn parses_ip_json() {
        let dir = tempfile::tempdir().unwrap();
        let v = parse_ip_addr_json(IP_ADDR_JSON, dir.path()).unwrap();
        assert_eq!(v.len(), 3);
        let eth = v.iter().find(|i| i.name == "testeth0").unwrap();
        assert_eq!(eth.mac.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(eth.permanent_mac.as_deref(), Some("02:00:00:00:00:99"));
        assert_eq!(eth.ipv4, vec!["192.0.2.10/24"]);
        assert_eq!(eth.addresses.iter().filter(|a| a.temporary).count(), 1);
        assert_eq!(eth.key, "name:testeth0");
        let lo = v.iter().find(|i| i.name == "lo").unwrap();
        assert!(lo.is_loopback && lo.mac.is_none());
        let wg = v.iter().find(|i| i.name == "wg0").unwrap();
        assert!(wg.is_vpn_like && wg.is_up());
        assert_eq!(wg.kind.as_deref(), Some("wireguard"));
    }

    #[test]
    fn bad_json_is_error() {
        assert!(parse_ip_addr_json("{oops", Path::new("/nonexistent")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn stable_key_uses_device_link() {
        let dir = tempfile::tempdir().unwrap();
        let net = dir.path().join("class/net/eth9");
        fs::create_dir_all(&net).unwrap();
        let dev = dir.path().join("devices/pci0000:00/0000:03:00.0");
        fs::create_dir_all(&dev).unwrap();
        std::os::unix::fs::symlink(&dev, net.join("device")).unwrap();
        fs::write(net.join("addr_assign_type"), "1\n").unwrap();
        assert_eq!(stable_key(dir.path(), "eth9"), "dev:0000:03:00.0");
        assert_eq!(mac_assign(dir.path(), "eth9").as_deref(), Some("random"));
        fs::write(net.join("dev_port"), "1\n").unwrap();
        assert_eq!(stable_key(dir.path(), "eth9"), "dev:0000:03:00.0#1");
        assert_eq!(stable_key(dir.path(), "veth1"), "name:veth1");
    }

    #[test]
    fn vpn_names() {
        assert!(vpn_like("wg0", None));
        assert!(vpn_like("anything", Some("wireguard")));
        assert!(!vpn_like("enp0s3", Some("bridge")));
    }
}
