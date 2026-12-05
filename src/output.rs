use serde::Serialize;
use std::io::Write;

#[derive(Clone, Copy)]
pub struct OutputOpts {
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
}

/// Print one complete JSON document on stdout.
pub fn print_json<T: Serialize>(opts: OutputOpts, value: &T) -> anyhow::Result<()> {
    let s = if opts.verbose {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };
    let mut out = std::io::stdout().lock();
    writeln!(out, "{s}")?;
    out.flush()?;
    Ok(())
}

/// One compact JSON object per line (streaming), flushed immediately.
pub fn print_json_line<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", serde_json::to_string(value)?)?;
    out.flush()?;
    Ok(())
}

/// Human text: stdout normally, stderr when --json owns stdout.
pub fn human(opts: OutputOpts, msg: &str) {
    if opts.quiet {
        return;
    }
    if opts.json {
        eprintln!("{msg}");
    } else {
        println!("{msg}");
    }
}
