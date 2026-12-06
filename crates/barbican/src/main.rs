//! barbican: bans addresses that abuse services, from their logs.

/// The static musl build links mimalloc in place of musl's malloc (libmimalloc-sys's `override`), so Rust, SQLite and
/// aws-lc all allocate with it: musl's allocator is slow and keeps the memory the hub frees. Named here because an
/// unused crate isn't linked. Its options are set at runtime with mimalloc's environment variables. The glibc build
/// keeps glibc's allocator; the edge keeps musl's (it is small, and runs on routers).
#[cfg(target_env = "musl")]
extern crate libmimalloc_sys as _;

use std::io::{BufRead, Write};
use std::process::ExitCode;

mod access;
mod api;
mod app;
mod config;
mod coverage;
mod db;
mod drops;
mod edge_api;
mod engine;
mod feeds;
mod geo;
mod import;
mod lines;
mod parse;
mod publish;
mod replay;
mod rpc;
mod rules;
mod run;
mod signal;
mod source;
mod state;
mod time;
mod ui;
mod web;

pub const VERSION: &str = env!("BARBICAN_VERSION");

const HELP: &str = "\
barbican: bans addresses that abuse services, from their logs

Usage:
  barbican [--config <path>]                 run the hub
  barbican parse <parser> [<file>]           print what a parser makes of each line (of stdin without a file)
  barbican healthcheck [--address <address>]  exit 0 when the UI answers [default: 127.0.0.1:8080]
  barbican edge-fingerprint [--config <path>]
                                             print the edge API certificate's fingerprint, for edges' configuration
  barbican import [--config <path>] [--since <time>] [--until <time>] <source>[:<file>]...
                                             old logs of configured sources into the database, judged at their
                                             times (stop the hub first): from a file of timestamped lines, or
                                             (without a file) from the log store the source reads
  barbican history [--config <path>] [--since <time>] [--until <time>] <source>
                                             print a log store source's lines, as replay and import read them
  barbican replay [--list] [--geoip <dir>] <parser>:<file>...
                                             run logs through the default rules and say what would be banned;
                                             each line starts with an RFC 3339 time (docker logs --timestamps)
  barbican --version

Options:
  -c, --config <path>  The configuration file [default: /etc/barbican/config.toml, or $BARBICAN_CONFIG]
  --since <time>       From: an RFC 3339 time, a date (2026-02-12) or an age (30d, 12h) [default: 365d]
  --until <time>       To, the same way [default: now]
  -h, --help           This help

Parsers: traefik, nginx, caddy, haproxy, sshd, authelia, keycloak, authentik, supertokens.
";

fn main() -> ExitCode {
    let mut args = pico_args::Arguments::from_env();
    if args.contains(["-h", "--help"]) {
        let _ = std::io::stdout().write_all(HELP.as_bytes());
        return ExitCode::SUCCESS;
    }
    if args.contains(["-V", "--version"]) {
        let _ = writeln!(std::io::stdout(), "barbican {VERSION}");
        return ExitCode::SUCCESS;
    }
    match args.subcommand() {
        Ok(Some(command)) if command == "parse" => parse_command(args),
        Ok(Some(command)) if command == "replay" => replay_command(args),
        Ok(Some(command)) if command == "import" => import_command(args),
        Ok(Some(command)) if command == "history" => history_command(args),
        Ok(Some(command)) if command == "edge-fingerprint" => fingerprint_command(args),
        Ok(Some(command)) if command == "ui-proxy" => {
            let _ = writeln!(
                std::io::stderr(),
                "barbican ui-proxy is gone: the hub serves the UI itself (ui.listen, behind ui.trusted_proxies), and \
                 the image runs the hub. See https://barbican.arhipov.net/guides/reverse-proxy/"
            );
            ExitCode::FAILURE
        }
        Ok(Some(command)) if command == "healthcheck" => {
            let address = args
                .opt_value_from_str("--address")
                .ok()
                .flatten()
                .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 8080)));
            if access::healthcheck(address, "/healthz") {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(Some(other)) => {
            let _ = writeln!(std::io::stderr(), "unknown command {other:?}\n\n{HELP}");
            ExitCode::FAILURE
        }
        Ok(None) => hub(args),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "{e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_command(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    let name = args.free_from_str::<String>().ok();
    let Some(kind) = name.as_deref().and_then(config::ParserKind::builtin) else {
        let _ = writeln!(
            err,
            "parse: name a parser: {}",
            config::ParserKind::builtin_names()
        );
        return ExitCode::FAILURE;
    };
    let input: Box<dyn BufRead> = match args.opt_free_from_str::<std::path::PathBuf>() {
        Ok(Some(path)) => match std::fs::File::open(&path) {
            Ok(f) => Box::new(std::io::BufReader::new(f)),
            Err(e) => {
                let _ = writeln!(err, "{}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        _ => Box::new(std::io::stdin().lock()),
    };
    let Some(mut parser) = parse::Parser::builtin(kind) else {
        return ExitCode::FAILURE;
    };
    let mut out = std::io::stdout().lock();
    let mut what = String::new();
    let (mut lines, mut matched) = (0u64, 0u64);
    let mut reader = lines::Reader::new(input, lines::MAX);
    let mut too_long = 0u64;
    loop {
        let ended = match reader.next() {
            Ok(Some(ended)) => ended,
            Ok(None) => match reader.finish() {
                Some(ended) => ended,
                None => break,
            },
            Err(e) => {
                let _ = writeln!(err, "parse: {e}");
                return ExitCode::FAILURE;
            }
        };
        lines += 1;
        if ended == lines::Ended::TooLong {
            too_long += 1;
            continue;
        }
        if let Some((ip, event)) = parser.parse(&reader.line()) {
            matched += 1;
            event.write_what(&mut what);
            let kind = event.kind().map_or("session", signal::Kind::name);
            let _ = writeln!(out, "{ip}	{kind}	{what}");
        }
    }
    let _ = writeln!(err, "{matched} of {lines} lines matched");
    if too_long > 0 {
        let _ = writeln!(
            err,
            "{too_long} lines longer than {} KiB skipped",
            lines::MAX / 1024
        );
    }
    ExitCode::SUCCESS
}

fn replay_command(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    let list = args.contains("--list");
    let geo: Option<std::path::PathBuf> = args.opt_value_from_str("--geoip").ok().flatten();
    let mut inputs = Vec::new();
    for arg in args.finish() {
        let arg = arg.to_string_lossy();
        let Some(input) = replay::input(&arg) else {
            let _ = writeln!(
                err,
                "replay: {arg:?} isn't <parser>:<file> (parsers: {})",
                config::ParserKind::builtin_names()
            );
            return ExitCode::FAILURE;
        };
        inputs.push(input);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(replay::run(&inputs, geo)) {
        Ok(summary) => {
            replay::print(&summary, list);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "replay: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hub(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    if args.contains("--dry-run") {
        let _ = writeln!(
            err,
            "--dry-run is gone: the hub never changes the firewall, barbican-edge does. Without an edge following \
             it, the hub only decides and records."
        );
        return ExitCode::FAILURE;
    }
    let path: std::path::PathBuf = args
        .opt_value_from_str(["-c", "--config"])
        .ok()
        .flatten()
        .or_else(|| std::env::var_os("BARBICAN_CONFIG").map(Into::into))
        .unwrap_or_else(|| config::DEFAULT_PATH.into());
    let rest = args.finish();
    if !rest.is_empty() {
        let _ = writeln!(err, "unexpected arguments: {rest:?}\n\n{HELP}");
        return ExitCode::FAILURE;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    // The journal has timestamps of its own.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
    let config = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run::run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn fingerprint_command(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    let path: std::path::PathBuf = args
        .opt_value_from_str(["-c", "--config"])
        .ok()
        .flatten()
        .or_else(|| std::env::var_os("BARBICAN_CONFIG").map(Into::into))
        .unwrap_or_else(|| config::DEFAULT_PATH.into());
    let result = config::Config::load(&path)
        .map_err(|e| e.to_string())
        .and_then(|config| {
            let edge = config
                .edge
                .as_ref()
                .ok_or("the edge API isn't configured ([edge] in the configuration)")?;
            // Only read: the hub makes the certificate on its first start, as its own user.
            edge_api::identity(&config, edge, false)
                .map_err(|e| format!("{e} (has the hub started with [edge] yet?)"))
        });
    match result {
        Ok(identity) => {
            let _ = writeln!(std::io::stdout(), "{}", identity.fingerprint);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            ExitCode::FAILURE
        }
    }
}

/// The configuration file of a command: `--config`, `$BARBICAN_CONFIG` or the default.
fn config_path(args: &mut pico_args::Arguments) -> std::path::PathBuf {
    args.opt_value_from_str(["-c", "--config"])
        .ok()
        .flatten()
        .or_else(|| std::env::var_os("BARBICAN_CONFIG").map(Into::into))
        .unwrap_or_else(|| config::DEFAULT_PATH.into())
}

/// `--since` and `--until`.
fn range(args: &mut pico_args::Arguments) -> Result<import::Range, String> {
    let now = app::now();
    let since: Option<String> = args
        .opt_value_from_str("--since")
        .map_err(|e| e.to_string())?;
    let until: Option<String> = args
        .opt_value_from_str("--until")
        .map_err(|e| e.to_string())?;
    Ok(import::Range {
        since: time::arg(since.as_deref().unwrap_or("365d"), now)?,
        until: until.map(|u| time::arg(&u, now)).transpose()?,
    })
}

fn import_command(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    let path = config_path(&mut args);
    let range = match range(&mut args) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "import: {e}");
            return ExitCode::FAILURE;
        }
    };
    let inputs: Vec<_> = args
        .finish()
        .iter()
        .map(|arg| import::input(&arg.to_string_lossy()))
        .collect();
    if inputs.is_empty() {
        let _ = writeln!(err, "import: no sources\n\n{HELP}");
        return ExitCode::FAILURE;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,barbican::import=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let config = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "import: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Windows of log stores are fetched and parsed on all cores.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(import::run(config, &inputs, range)) {
        Ok(s) => {
            let _ = writeln!(
                err,
                "{} lines ({} skipped: without a time, or too long), {} hits, {} new bans ({} active now)",
                s.lines, s.skipped, s.hits, s.bans, s.active
            );
            for source in &s.cursors {
                let _ = writeln!(err, "{source}: the hub goes on from the end of the import");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "import: {e}");
            ExitCode::FAILURE
        }
    }
}

fn history_command(mut args: pico_args::Arguments) -> ExitCode {
    let mut err = std::io::stderr();
    let path = config_path(&mut args);
    let range = match range(&mut args) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "history: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rest = args.finish();
    let [source] = rest.as_slice() else {
        let _ = writeln!(err, "history: one source\n\n{HELP}");
        return ExitCode::FAILURE;
    };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("warn"))
        .with_writer(std::io::stderr)
        .init();
    let config = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "history: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(import::history(&config, &source.to_string_lossy(), range)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(err, "history: {e}");
            ExitCode::FAILURE
        }
    }
}
