//! `netidentity watch`: event-driven change monitor.
//!
//! `ip -o monitor link address route` is used only as a trigger: the kernel
//! pushes a line per netlink event, nothing is polled. After a burst of
//! events (fixed debounce window, so at most one re-read per window) the
//! cheap state (interfaces, routes, resolver, tunnels) is re-read and diffed
//! against the previous state; each real change is printed as one JSON
//! object per line with `--json`.

use crate::collect;
use crate::commands::Ctx;
use crate::compare::{self, redact_comparison};
use crate::exit_codes::{AppError, INTERRUPTED};
use crate::output::print_json_line;
use crate::process;
use anyhow::Result;
use chrono::Utc;
use serde_json::json;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const WATCH_SCHEMA_VERSION: u32 = 1;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        // SAFETY: the child was spawned in its own process group and has not
        // been reaped yet, so the group id is still reserved.
        unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL) };
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Msg {
    Lines(usize),
    Eof,
}

pub struct WatchArgs {
    pub max_events: Option<u64>,
    pub duration: Option<u64>,
    pub debounce_ms: u64,
    pub record: bool,
}

fn emit(ctx: &Ctx, v: serde_json::Value) -> Result<()> {
    if ctx.out.json {
        print_json_line(&v)
    } else {
        if !ctx.out.quiet {
            let t = v["type"].as_str().unwrap_or("");
            match t {
                "change" => {
                    let c = &v["change"];
                    println!(
                        "{} [{}] {} {}: {} → {}",
                        v["at"].as_str().unwrap_or(""),
                        c["category"].as_str().unwrap_or(""),
                        c["kind"].as_str().unwrap_or(""),
                        c["subject"].as_str().unwrap_or(""),
                        c["before"].as_str().unwrap_or("-"),
                        c["after"].as_str().unwrap_or("-")
                    );
                }
                _ => eprintln!(
                    "watch: {t} {}",
                    v.get("reason").and_then(|r| r.as_str()).unwrap_or("")
                ),
            }
        }
        Ok(())
    }
}

pub fn run(ctx: &mut Ctx, a: WatchArgs) -> Result<i32> {
    let Some(ip) = process::find_in_path("ip") else {
        return Err(AppError::Dependency("watch needs iproute2 (`ip`) on PATH".into()).into());
    };
    if ctx.cli.dry_run {
        crate::output::human(
            ctx.out,
            "dry-run: would run `ip -o monitor link address route` and report changes",
        );
        return Ok(0);
    }
    let debounce = Duration::from_millis(a.debounce_ms.clamp(100, 60_000));
    let opts = ctx.collect_opts();
    let mut prev = collect::collect_light(&opts);

    use std::os::unix::process::CommandExt;
    let mut child = ChildGuard(
        Command::new(ip)
            .args(["-o", "monitor", "link", "address", "route"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| AppError::Dependency(format!("could not start ip monitor: {e}")))?,
    );
    let mut stdout = child.0.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // Only newline counts are forwarded: memory stays bounded however
        // much the monitor prints.
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(Msg::Eof);
                    return;
                }
                Ok(n) => {
                    let lines = buf[..n].iter().filter(|b| **b == b'\n').count();
                    if lines > 0 && tx.send(Msg::Lines(lines)).is_err() {
                        return;
                    }
                }
            }
        }
    });

    emit(
        ctx,
        json!({
            "schema_version": WATCH_SCHEMA_VERSION, "type": "started", "at": Utc::now(),
            "source": "ip -o monitor link address route",
            "debounce_ms": debounce.as_millis() as u64,
            "interfaces": prev.interfaces.len(),
        }),
    )?;

    let started = Instant::now();
    let end = a.duration.map(|d| started + Duration::from_secs(d));
    let mut pending = 0usize;
    let mut window_end: Option<Instant> = None;
    let mut reported: u64 = 0;
    let reason: &str;
    let mut code = 0;
    loop {
        if process::interrupted() {
            reason = "interrupted";
            code = INTERRUPTED;
            break;
        }
        if end.is_some_and(|e| Instant::now() >= e) {
            reason = "duration reached";
            break;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Msg::Lines(n)) => {
                pending += n;
                window_end.get_or_insert(Instant::now() + debounce);
            }
            Ok(Msg::Eof) => {
                if pending > 0 {
                    window_end = Some(Instant::now());
                } else {
                    reason = "ip monitor exited";
                    code = 1;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if pending == 0 {
                    reason = "ip monitor exited";
                    code = 1;
                    break;
                }
                window_end = Some(Instant::now());
            }
        }
        if window_end.is_some_and(|w| Instant::now() >= w) {
            let next = collect::collect_light(&opts);
            let cmp = redact_comparison(&compare::compare(&prev, &next), &ctx.redact);
            let mut recorded = Vec::new();
            let at = Utc::now();
            for ch in &cmp.changes {
                let ev = json!({
                    "schema_version": WATCH_SCHEMA_VERSION, "type": "change", "at": at,
                    "trigger_events": pending, "change": ch,
                });
                emit(ctx, ev.clone())?;
                recorded.push(ev);
                reported += 1;
            }
            if cmp.changes.is_empty() && ctx.cli.verbose > 0 {
                emit(
                    ctx,
                    json!({"schema_version": WATCH_SCHEMA_VERSION, "type": "no_change", "at": at, "trigger_events": pending}),
                )?;
            }
            for n in cmp
                .not_compared
                .iter()
                .filter(|n| matches!(n.section.as_str(), "interfaces" | "routes" | "dns"))
            {
                emit(
                    ctx,
                    json!({
                        "schema_version": WATCH_SCHEMA_VERSION, "type": "collection_failed", "at": at,
                        "section": n.section, "reason": n.reason,
                    }),
                )?;
            }
            if a.record && !recorded.is_empty() {
                let max = ctx.cfg.retention.max_events;
                let (store, lock) = ctx.lock()?;
                store.append_events(&lock, recorded, max)?;
            }
            // Keep the last good view of a section that failed this time, so
            // a transient failure is not later reported as a change.
            let mut next = next;
            for name in ["interfaces", "routes", "dns"] {
                if !next.section(name).comparable() && prev.section(name).comparable() {
                    match name {
                        "interfaces" => next.interfaces = prev.interfaces.clone(),
                        "routes" => {
                            next.routes = prev.routes.clone();
                            next.default_gateways = prev.default_gateways.clone();
                            next.effective_routes = prev.effective_routes.clone();
                        }
                        _ => next.dns = prev.dns.clone(),
                    }
                    if let Some(s) = prev.sections.get(name).cloned() {
                        next.sections.insert(name.into(), s);
                    }
                }
            }
            prev = next;
            pending = 0;
            window_end = None;
            if a.max_events.is_some_and(|m| reported >= m) {
                reason = "max events reached";
                break;
            }
        }
    }
    drop(child);
    emit(
        ctx,
        json!({
            "schema_version": WATCH_SCHEMA_VERSION, "type": "stopped", "at": Utc::now(),
            "reason": reason, "changes": reported,
        }),
    )?;
    Ok(code)
}
