use crate::commands::Ctx;
use crate::output::print_json;
use crate::sanitize::{redact_snapshot, RedactOpts};
use crate::storage;
use anyhow::Result;
use std::path::Path;

pub fn run(
    ctx: &mut Ctx,
    spec: &str,
    output: Option<&Path>,
    include: &[crate::sanitize::Reveal],
    force: bool,
) -> Result<i32> {
    let snap = ctx.resolve(spec)?;
    let opts = if ctx.cli.show_sensitive {
        RedactOpts::all()
    } else {
        RedactOpts {
            reveal: include.iter().copied().collect(),
        }
    };
    let red = redact_snapshot(&snap, &opts);
    let doc = serde_json::json!({
        "schema_version": 1,
        "kind": "netidentity.export",
        "exported_at": chrono::Utc::now(),
        "redacted": opts.hidden_list(),
        "snapshot": red,
    });
    match output {
        None => print_json(ctx.out, &doc)?,
        Some(p) => {
            if ctx.cli.dry_run {
                crate::output::human(ctx.out, &format!("dry-run: would write {}", p.display()));
                return Ok(0);
            }
            if let Some(parent) = p.parent().filter(|x| !x.as_os_str().is_empty()) {
                if !parent.is_dir() {
                    return Err(crate::exit_codes::AppError::Usage(format!(
                        "{} is not a directory",
                        parent.display()
                    ))
                    .into());
                }
            }
            if !force && std::fs::symlink_metadata(p).is_ok() {
                return Err(crate::exit_codes::AppError::Refused(format!(
                    "{} already exists (use --force to replace)",
                    p.display()
                ))
                .into());
            }
            storage::atomic_write(p, &serde_json::to_vec_pretty(&doc)?, force)?;
            crate::output::human(
                ctx.out,
                &format!(
                    "wrote {} (mode 0600; redacted: {})",
                    p.display(),
                    opts.hidden_list().join(", ")
                ),
            );
        }
    }
    Ok(0)
}
