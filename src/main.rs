mod cli;
mod collect;
mod commands;
mod compare;
mod config;
mod exit_codes;
mod model;
mod output;
mod process;
mod report;
mod sanitize;
mod storage;

use clap::{CommandFactory, Parser};
use cli::{Cli, Commands};
use exit_codes::AppError;

fn main() {
    let cli = Cli::parse();
    let json = cli.json;
    let code = match real_main(&cli) {
        Ok(c) => c,
        Err(e) => {
            let (code, kind) = e
                .downcast_ref::<AppError>()
                .map(AppError::code)
                .unwrap_or((exit_codes::GENERAL_ERROR, "error"));
            let code = if process::interrupted() {
                exit_codes::INTERRUPTED
            } else {
                code
            };
            if json {
                // A complete error document instead of partial output.
                let doc = serde_json::json!({
                    "schema_version": 1,
                    "kind": "netidentity.error",
                    "error": {"code": kind, "message": format!("{e:#}")},
                });
                println!("{doc}");
            }
            eprintln!("error: {e:#}");
            code
        }
    };
    std::process::exit(code);
}

fn real_main(cli: &Cli) -> anyhow::Result<i32> {
    let filter = match (cli.quiet, cli.verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, _) => "debug",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    // Ctrl+C: stop running subprocesses and let commands finish cleanly.
    ctrlc::set_handler(process::request_interrupt)?;

    if let Commands::Completions { shell } = &cli.command {
        let mut cmd = Cli::command();
        let name = cmd.get_name().to_string();
        clap_complete::generate(
            clap_complete::Shell::from(*shell),
            &mut cmd,
            name,
            &mut std::io::stdout(),
        );
        return Ok(exit_codes::SUCCESS);
    }

    let mut ctx = commands::Ctx::new(cli)?;
    let code = match &cli.command {
        Commands::Snapshot { no_save, label } => {
            commands::snapshot::run(&mut ctx, *no_save, label.clone())?
        }
        Commands::Report { snapshot } => commands::report::run(&mut ctx, snapshot.as_deref())?,
        Commands::Status { history } => commands::status::run(&mut ctx, *history)?,
        Commands::Diff {
            left,
            right,
            exit_code,
        } => commands::compare::run(
            &mut ctx,
            &cli::CompareArgs {
                left: Some(left.clone()),
                right: Some(right.clone()),
                before: None,
                after: None,
                baseline: None,
                exit_code: *exit_code,
            },
        )?,
        Commands::Compare(a) => commands::compare::run(&mut ctx, a)?,
        Commands::VpnCompare { wait, no_save } => {
            commands::compare::vpn_compare(&mut ctx, *wait, *no_save)?
        }
        Commands::History { limit } => commands::history::run(&mut ctx, *limit)?,
        Commands::Baseline(b) => commands::baseline::run(&mut ctx, b)?,
        Commands::Export {
            snapshot,
            output,
            include,
            force,
        } => commands::export::run(&mut ctx, snapshot, output.as_deref(), include, *force)?,
        Commands::Prune { keep, max_age_days } => commands::prune(&mut ctx, *keep, *max_age_days)?,
        Commands::Migrate => commands::migrate(&mut ctx)?,
        Commands::Watch {
            max_events,
            duration,
            debounce_ms,
            record,
        } => commands::watch::run(
            &mut ctx,
            commands::watch::WatchArgs {
                max_events: *max_events,
                duration: *duration,
                debounce_ms: *debounce_ms,
                record: *record,
            },
        )?,
        Commands::Completions { .. } => unreachable!("handled above"),
    };
    if process::interrupted() && code == 0 {
        return Ok(exit_codes::INTERRUPTED);
    }
    Ok(code)
}
