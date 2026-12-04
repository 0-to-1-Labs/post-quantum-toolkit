//! `pqtk-monitor`: count TLS handshakes per group class from access logs.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use clap::{Args, Parser, Subcommand, ValueEnum};
use pqtk_monitor::ingest::{Format, Ingest};
use pqtk_monitor::metrics::{self, Live};
use pqtk_monitor::privacy::ClientAddr;
use pqtk_monitor::report::{self, Verdict};
use pqtk_monitor::store::Store;
use pqtk_monitor::time;
use pqtk_profiles::Profiles;
use pqtk_profiles::names::MONITOR_BIN;

const EXIT_NOT_READY: u8 = 1;
const EXIT_ERROR: u8 = 2;
const EXIT_USAGE: u8 = 64;
const DEFAULT_LISTEN: &str = "127.0.0.1:9145";

#[derive(Parser)]
#[command(name = MONITOR_BIN, version, about = "Count TLS handshakes per key exchange class from access logs.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum FormatArg {
    /// The JSON access log line of the proxy images.
    Pqtk,
    /// Zeek ssl.log, JSON or TSV.
    Zeek,
}

#[derive(Clone, Copy, ValueEnum)]
enum AddrArg {
    /// The network only: /24 for IPv4, /48 for IPv6.
    Truncated,
    /// The full address.
    Full,
    /// A keyed hash of the address. Needs --hash-key-file.
    Hashed,
}

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Table,
    Json,
    Csv,
}

#[derive(Args)]
struct Input {
    /// The log file, or `-` for standard input.
    #[arg(long, value_name = "FILE")]
    input: PathBuf,
    /// The input format.
    #[arg(long, value_enum, default_value_t = FormatArg::Pqtk)]
    format: FormatArg,
    #[command(flatten)]
    privacy: Privacy,
}

#[derive(Args)]
struct Privacy {
    /// How the store keeps a client address.
    #[arg(long, value_enum, default_value_t = AddrArg::Truncated)]
    client_addr: AddrArg,
    /// The key for --client-addr hashed: a file with 16 bytes or more.
    #[arg(long, value_name = "FILE")]
    hash_key_file: Option<PathBuf>,
}

#[derive(Args)]
struct Source {
    /// The store file.
    #[arg(long, value_name = "FILE", conflicts_with = "input")]
    db: Option<PathBuf>,
    /// Read a log file with no store: `FILE`, or `-` for standard input.
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,
    /// The input format, with --input.
    #[arg(long = "input-format", value_enum, default_value_t = FormatArg::Pqtk)]
    input_format: FormatArg,
    #[command(flatten)]
    privacy: Privacy,
    /// The start of the range: `7d`, `24h`, or `YYYY-MM-DD`.
    #[arg(long, default_value = "7d")]
    since: String,
    /// The output form.
    #[arg(long, value_enum, default_value_t = Output::Table)]
    format: Output,
    /// The time now, in seconds since 1970 (for tests).
    #[arg(long, hide = true)]
    now: Option<i64>,
}

#[derive(Subcommand)]
enum Command {
    /// Follow a log file, keep the store current, and serve the metrics.
    Run {
        #[command(flatten)]
        input: Input,
        /// The store file.
        #[arg(long, value_name = "FILE")]
        db: PathBuf,
        /// The address of the metrics endpoint, or `off`.
        #[arg(long, value_name = "ADDR", default_value = DEFAULT_LISTEN)]
        listen: String,
        /// The number of client networks in the top-N gauge.
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=100))]
        top: u16,
    },
    /// Read a log file to its end, write the store, and exit.
    Ingest {
        #[command(flatten)]
        input: Input,
        /// The store file.
        #[arg(long, value_name = "FILE")]
        db: PathBuf,
    },
    /// Print the share per class, the top classical clients, and the readiness verdict.
    Report {
        #[command(flatten)]
        source: Source,
        /// The limit for the classical share and the unknown share, in percent.
        #[arg(long, value_name = "PERCENT", default_value_t = 0.1)]
        threshold: f64,
        /// The number of days that must stay under the limit.
        #[arg(long, value_name = "DAYS", default_value_t = 14, value_parser = clap::value_parser!(i64).range(1..=3650))]
        window: i64,
        /// The number of clients in the list.
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Exit with code 1 when the verdict is "not ready".
        #[arg(long)]
        fail_not_ready: bool,
    },
    /// List each service that had a classical handshake.
    Exposure {
        #[command(flatten)]
        source: Source,
    },
}

fn fail(code: u8, message: impl std::fmt::Display) -> ExitCode {
    eprintln!("{MONITOR_BIN}: {message}");
    ExitCode::from(code)
}

fn privacy(args: &Privacy) -> Result<ClientAddr, String> {
    match (args.client_addr, &args.hash_key_file) {
        (AddrArg::Hashed, Some(path)) => {
            let key = std::fs::read(path)
                .map_err(|e| format!("cannot read the hash key {}: {e}", path.display()))?;
            ClientAddr::hashed(&key)
        }
        (AddrArg::Hashed, None) => Err("--client-addr hashed needs --hash-key-file".to_string()),
        (_, Some(_)) => Err("--hash-key-file goes with --client-addr hashed".to_string()),
        (AddrArg::Truncated, None) => Ok(ClientAddr::Truncated),
        (AddrArg::Full, None) => Ok(ClientAddr::Full),
    }
}

fn format(arg: FormatArg) -> Format {
    match arg {
        FormatArg::Pqtk => Format::Pqtk,
        FormatArg::Zeek => Format::Zeek,
    }
}

fn read_all(ingest: &mut Ingest<'_>, input: &std::path::Path, follow: bool) -> Result<(), String> {
    if input.as_os_str() == "-" {
        ingest.stream(std::io::stdin().lock())
    } else {
        ingest.file(input, follow, &AtomicBool::new(false))
    }
}

/// Opens the store of a report: the file, or a store in memory from --input.
fn source_store(profiles: &Profiles, source: &Source) -> Result<Store, (u8, String)> {
    match (&source.db, &source.input) {
        (Some(path), None) => {
            if !path.is_file() {
                return Err((EXIT_ERROR, format!("no store file {}", path.display())));
            }
            Store::open_read_only(path).map_err(|e| (EXIT_ERROR, e))
        }
        (None, Some(input)) => {
            let mode = privacy(&source.privacy).map_err(|e| (EXIT_USAGE, e))?;
            let mut store = Store::in_memory().map_err(|e| (EXIT_ERROR, e))?;
            let mut ingest = Ingest::new(profiles, &mut store, &mode, format(source.input_format));
            read_all(&mut ingest, input, false).map_err(|e| (EXIT_ERROR, e))?;
            Ok(store)
        }
        _ => Err((EXIT_USAGE, "give --db FILE or --input FILE".to_string())),
    }
}

fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(if error.use_stderr() { EXIT_USAGE } else { 0 });
        }
    };
    let profiles = match Profiles::embedded() {
        Ok(profiles) => profiles,
        Err(error) => return fail(EXIT_ERROR, error),
    };
    match cli.command {
        Command::Run {
            input,
            db,
            listen,
            top,
        } => {
            let mode = match privacy(&input.privacy) {
                Ok(mode) => mode,
                Err(error) => return fail(EXIT_USAGE, error),
            };
            // The gauge uses the same address form as the store.
            let gauge_mode = match privacy(&input.privacy) {
                Ok(mode) => mode,
                Err(error) => return fail(EXIT_USAGE, error),
            };
            let mut store = match Store::open(&db) {
                Ok(store) => store,
                Err(error) => return fail(EXIT_ERROR, error),
            };
            let live = Arc::new(Mutex::new(Live::new(usize::from(top), gauge_mode)));
            if listen != "off" {
                match metrics::serve(&listen, Arc::clone(&live)) {
                    Ok(address) => eprintln!("{MONITOR_BIN}: metrics on http://{address}/metrics"),
                    Err(error) => return fail(EXIT_ERROR, error),
                }
            }
            let mut ingest = Ingest::new(&profiles, &mut store, &mode, format(input.format));
            let observed = Arc::clone(&live);
            ingest.observer = Some(Arc::new(Mutex::new(
                move |event: &pqtk_monitor::event::Event| {
                    if let Ok(mut live) = observed.lock() {
                        live.observe(event);
                    }
                },
            )));
            eprintln!("{MONITOR_BIN}: reading {}", input.input.display());
            match read_all(&mut ingest, &input.input, true) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => fail(EXIT_ERROR, error),
            }
        }
        Command::Ingest { input, db } => {
            let mode = match privacy(&input.privacy) {
                Ok(mode) => mode,
                Err(error) => return fail(EXIT_USAGE, error),
            };
            let mut store = match Store::open(&db) {
                Ok(store) => store,
                Err(error) => return fail(EXIT_ERROR, error),
            };
            let mut ingest = Ingest::new(&profiles, &mut store, &mode, format(input.format));
            if let Err(error) = read_all(&mut ingest, &input.input, false) {
                return fail(EXIT_ERROR, error);
            }
            eprintln!(
                "{MONITOR_BIN}: {} lines counted, {} malformed lines",
                ingest.parsed, ingest.malformed
            );
            ExitCode::SUCCESS
        }
        Command::Report {
            source,
            threshold,
            window,
            top,
            fail_not_ready,
        } => {
            if !(threshold > 0.0 && threshold <= 100.0) {
                return fail(
                    EXIT_USAGE,
                    "--threshold must be more than 0 and at most 100",
                );
            }
            let now = source.now.unwrap_or_else(time::now);
            let Some(since) = time::parse_since(&source.since, now) else {
                return fail(
                    EXIT_USAGE,
                    format!(
                        "--since must be like 7d, 24h, or 2026-12-01; it is '{}'",
                        source.since
                    ),
                );
            };
            let store = match source_store(&profiles, &source) {
                Ok(store) => store,
                Err((code, error)) => return fail(code, error),
            };
            let verdict = Verdict {
                threshold_percent: threshold,
                window_days: window,
            };
            let result = match report::report(&store, since, now, verdict, top) {
                Ok(result) => result,
                Err(error) => return fail(EXIT_ERROR, error),
            };
            match source.format {
                Output::Table => print!("{}", result.table()),
                Output::Csv => print!("{}", result.csv()),
                Output::Json => match serde_json::to_string_pretty(&result) {
                    Ok(text) => println!("{text}"),
                    Err(error) => return fail(EXIT_ERROR, error),
                },
            }
            if fail_not_ready && !result.readiness.ready {
                return ExitCode::from(EXIT_NOT_READY);
            }
            ExitCode::SUCCESS
        }
        Command::Exposure { source } => {
            let now = source.now.unwrap_or_else(time::now);
            let Some(since) = time::parse_since(&source.since, now) else {
                return fail(
                    EXIT_USAGE,
                    format!(
                        "--since must be like 7d or 2026-12-01; it is '{}'",
                        source.since
                    ),
                );
            };
            let store = match source_store(&profiles, &source) {
                Ok(store) => store,
                Err((code, error)) => return fail(code, error),
            };
            let result = match report::exposure(&store, since) {
                Ok(result) => result,
                Err(error) => return fail(EXIT_ERROR, error),
            };
            match source.format {
                Output::Table => print!("{}", result.table()),
                Output::Csv => print!("{}", result.csv()),
                Output::Json => match serde_json::to_string_pretty(&result) {
                    Ok(text) => println!("{text}"),
                    Err(error) => return fail(EXIT_ERROR, error),
                },
            }
            ExitCode::SUCCESS
        }
    }
}

fn main() -> ExitCode {
    run()
}
