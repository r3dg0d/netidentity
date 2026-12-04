# Security Policy

Report vulnerabilities privately to the maintainer (**r3dg0d**).

- netidentity is read-only and never changes network, VPN, DNS, MAC or
  firewall state.
- No external network contact by default. The public-IP/ASN lookup runs only
  when `public_ip.enabled=true` in the config **and** `--public-ip` is given,
  never under `--offline`/`--dry-run`, and only over HTTPS via `curl`.
- Saved snapshots contain unredacted local network details (addresses, MACs,
  SSID, hostname, verified public IP). They live in
  `$XDG_STATE_HOME/netidentity` with directory mode 0700 and file mode 0600;
  treat them as sensitive. Use `netidentity export` to share a redacted copy.
- Output and exports are redacted by default; `--show-sensitive` disables it.
- Firewall rulesets are included only when readable by the current user.
- Subprocesses are run without a shell, with closed stdin, a timeout and an
  output cap.
