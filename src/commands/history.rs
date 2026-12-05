use crate::commands::Ctx;
use crate::config;
use crate::output::print_json;
use crate::storage::Store;
use anyhow::Result;

pub fn run(ctx: &mut Ctx, limit: usize) -> Result<i32> {
    let doc = build(ctx, limit)?;
    if ctx.out.json {
        print_json(ctx.out, &doc)?;
    } else if !ctx.out.quiet {
        println!("snapshots ({} saved):", doc["total"]);
        for s in doc["snapshots"].as_array().into_iter().flatten() {
            println!(
                "  {}  {}  {}",
                s["created_at"].as_str().unwrap_or(""),
                s["id"].as_str().unwrap_or(""),
                s["label"].as_str().unwrap_or("")
            );
        }
        if let Some(n) = doc["legacy_unmigrated"].as_u64().filter(|n| *n > 0) {
            println!(
                "  {n} netidentity 0.1 snapshot(s) not yet migrated (run `netidentity migrate`)"
            );
        }
        for e in doc["unreadable"].as_array().into_iter().flatten() {
            println!(
                "  unreadable: {} ({})",
                e["path"].as_str().unwrap_or(""),
                e["error"].as_str().unwrap_or("")
            );
        }
        let ev = doc["events"].as_array().map_or(0, |a| a.len());
        println!("recorded change events: {ev}");
    }
    Ok(0)
}

pub fn build(ctx: &mut Ctx, limit: usize) -> Result<serde_json::Value> {
    let store = ctx.store()?.clone();
    let (list, errors) = store.list_snapshots();
    let (legacy, legacy_errors) = Store::list_legacy(config::legacy_snapshot_dir().as_deref());
    let unmigrated = legacy
        .iter()
        .filter(|(m, _)| !list.iter().any(|(e, _)| e.id == m.id))
        .count();
    let total = list.len();
    let snaps: Vec<serde_json::Value> = list
        .iter()
        .rev()
        .take(limit)
        .map(|(m, s)| {
            serde_json::json!({
                "id": m.id,
                "created_at": m.created_at,
                "label": m.label,
                "schema_version": m.schema_version,
                "migrated_from": m.migrated_from,
                "vpn_active": s.vpn.active,
                "interfaces": s.interfaces.len(),
                "public_ip_status": s.public_ip.status,
            })
        })
        .collect();
    let (events, events_error) = match store.load_events() {
        Ok(l) => {
            let n = l.events.len();
            (
                l.events
                    .into_iter()
                    .skip(n.saturating_sub(limit))
                    .collect::<Vec<_>>(),
                None,
            )
        }
        Err(e) => (vec![], Some(format!("{e:#}"))),
    };
    let unreadable: Vec<_> = errors.into_iter().chain(legacy_errors).collect();
    Ok(serde_json::json!({
        "schema_version": 1,
        "kind": "netidentity.history",
        "store_dir": store.root,
        "total": total,
        "snapshots": snaps,
        "legacy_unmigrated": unmigrated,
        "unreadable": unreadable,
        "events": events,
        "events_error": events_error,
        "retention": ctx.cfg.retention,
    }))
}
