//! pyx - High-performance reverse proxy
//!
//! A drop-in replacement for h2o with compatible configuration format.

pub mod acme;
pub mod config;
mod congestion;
pub mod http3;
pub mod limits;
pub mod minify;
pub mod menu;
pub mod middleware;
pub mod proxy;
mod quic;
pub mod request_path;
pub mod routing;
pub mod server;
pub mod systemd;
pub mod tcp_proxy;
pub mod tls;

/// Access to private parsers for the targets in `fuzz/`. Each function checks its result.
#[cfg(fuzzing)]
pub mod fuzzing {
    pub use crate::proxy::fuzz_upstream;
    pub use crate::server::static_files::fuzz_range;
    pub use crate::tcp_proxy::fuzz_client_hello;
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// Body of every request sent upstream and every response sent to a client
pub type Body = http_body_util::combinators::BoxBody<bytes::Bytes, BoxError>;

/// Body held in memory
pub fn full_body(bytes: impl Into<bytes::Bytes>) -> Body {
    use http_body_util::BodyExt;
    http_body_util::Full::new(bytes.into())
        .map_err(|e| match e {})
        .boxed()
}

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{Level, error, info};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

static MOTD: &str = r#"
      __   _               _   _     _
 .-. \  \ | /_____   ____.'_| \_'._.'_/
/ _ \_\ | | ______/ |___. '.   _> _ <_
|_\`.___/ |_\           '._| /_.' '._\
"#;

/// pyx reverse proxy
#[derive(Parser, Debug)]
#[command(name = "pyx")]
#[command(author, version, about = "High-performance reverse proxy", long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Configuration file path
    #[arg(short, long, default_value = "/etc/pyx/pyx.yaml")]
    config: PathBuf,

    /// Log level (trace, debug, info, warn, error)
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Enable JSON logging
    #[arg(long)]
    json_logs: bool,

    /// Test configuration and exit
    #[arg(short, long)]
    test: bool,

    /// Number of worker threads (0 = auto-detect)
    #[arg(short = 'w', long, default_value = "0")]
    workers: usize,

    /// Quick static file server mode: serve files from this directory
    #[arg(short = 's', long = "serve")]
    serve_dir: Option<PathBuf>,

    /// Port for quick static server (default: 8080)
    #[arg(short = 'p', long = "port", default_value = "8080")]
    port: u16,

    /// Enable HTML minification in quick static server mode
    #[arg(long = "minify-html")]
    minify_html: bool,

    /// Look of listings in quick static server mode: halves, axis, lattice, mosaic or months
    #[arg(long, default_value = "halves")]
    listing_style: config::ListingStyle,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Open the interactive configuration wizard
    Menu {
        /// Configuration file to create or edit
        target_config_file: PathBuf,
    },

    /// Install or remove a systemd service
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
}

#[derive(Subcommand, Debug)]
enum ServiceCommand {
    /// Install and optionally start a systemd service for a config file
    #[command(alias = "setup")]
    Install {
        /// Configuration file the service should run with
        config_file: PathBuf,

        /// systemd unit name
        #[arg(long, default_value = "pyx")]
        name: String,

        /// Directory where the unit file is written
        #[arg(long, default_value = "/etc/systemd/system")]
        unit_dir: PathBuf,

        /// Account the service runs as (default: root)
        #[arg(long)]
        user: Option<String>,

        /// Write the unit but do not enable it at boot
        #[arg(long)]
        no_enable: bool,

        /// Write the unit but do not start or restart it
        #[arg(long)]
        no_start: bool,
    },

    /// Stop, disable, and remove a systemd service
    #[command(alias = "uninstall")]
    Remove {
        /// systemd unit name
        #[arg(long, default_value = "pyx")]
        name: String,

        /// Directory where the unit file is located
        #[arg(long, default_value = "/etc/systemd/system")]
        unit_dir: PathBuf,

        /// Remove the unit but do not stop the running service
        #[arg(long)]
        no_stop: bool,

        /// Remove the unit but do not disable it at boot
        #[arg(long)]
        no_disable: bool,
    },
}

/// Command-line entry point, called by the `pyx` binary.
pub fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    if !args.json_logs {
        println!("{}{:>21}\n", MOTD, env!("CARGO_PKG_VERSION"));
    }

    // Needed by libraries that do not take a provider, such as the ACME client
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // Initialize logging
    init_logging(&args.log_level, args.json_logs)?;

    info!("pyx reverse proxy v{}", env!("CARGO_PKG_VERSION"));

    if let Some(command) = args.command {
        return match command {
            Command::Menu { target_config_file } => menu::run_menu(target_config_file),
            Command::Service { command } => match command {
                ServiceCommand::Install {
                    config_file,
                    name,
                    unit_dir,
                    user,
                    no_enable,
                    no_start,
                } => systemd::install(systemd::InstallOptions {
                    config_file,
                    name,
                    unit_dir,
                    user,
                    enable: !no_enable,
                    start: !no_start,
                }),
                ServiceCommand::Remove {
                    name,
                    unit_dir,
                    no_stop,
                    no_disable,
                } => systemd::remove(systemd::RemoveOptions {
                    name,
                    unit_dir,
                    stop: !no_stop,
                    disable: !no_disable,
                }),
            },
        };
    }

    // Quick static server mode
    if let Some(serve_dir) = args.serve_dir {
        return run_quick_static_server(serve_dir, args.port, args.workers, args.minify_html, args.listing_style);
    }

    // Load configuration
    info!("Loading configuration from {:?}", args.config);
    let config = config::Config::load(&args.config)?;

    // Resolve configuration
    let resolved = config.resolve()?;
    info!(
        "Loaded {} hosts, {} listeners",
        resolved.hosts.len(),
        resolved.listeners.len()
    );

    // Test mode
    if args.test {
        info!("Configuration test successful");
        return Ok(());
    }

    // Write PID file if configured
    if let Some(pid_path) = &resolved.pid_file {
        let pid = std::process::id();
        if let Err(e) = std::fs::write(pid_path, pid.to_string()) {
            error!("Failed to write PID file to {:?}: {}", pid_path, e);
            // Don't crash, just log error
        } else {
            info!("Wrote PID {} to {:?}", pid, pid_path);
        }
    }

    // Determine worker threads
    let workers = if args.workers == 0 {
        resolved.num_threads
    } else {
        args.workers
    };

    info!("Starting with {} worker threads", workers);

    // Build runtime
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;

    let pid_file = resolved.pid_file.clone();

    // Run server
    let result = runtime.block_on(async {
        if resolved.listeners.is_empty() && resolved.tcp_listeners.is_empty() {
            anyhow::bail!("nothing to do: the configuration has no hosts");
        }

        let open_files = limits::raise_open_files();
        let supported = limits::connections_for(open_files);
        if supported < resolved.max_connections {
            let message = format!(
                "Accepting up to {supported} connections instead of {}, because the limit for open files is {}",
                resolved.max_connections, open_files.unwrap_or_default()
            );
            // Nobody asked for the default.
            if resolved.max_connections == limits::DEFAULT_MAX_CONNECTIONS {
                info!("{message}");
            } else {
                tracing::warn!("{message}");
            }
        }
        let limits = std::sync::Arc::new(limits::ConnectionLimits::new(
            resolved.max_connections.min(supported),
            resolved.max_connections_per_ip,
        ));

        // Start TCP proxies
        let mut tcp_tasks = tokio::task::JoinSet::new();
        for config in &resolved.tcp_listeners {
            let proxy = tcp_proxy::TcpProxy::new(config)
                .map_err(|e| anyhow::anyhow!("TCP listener {}: {}", config.addr, e))?;
            let listener = proxy.bind().await?;
            tcp_tasks.spawn(proxy.serve(listener, limits.clone()));
        }
        if !tcp_tasks.is_empty() {
            info!("Started {} TCP proxy listeners", tcp_tasks.len());
        }

        let server = server::Server::new(resolved, config, limits.clone());

        // Before any listener starts: without a certificate, handshakes fail, and browsers then
        // avoid HTTP/3 for a while.
        server.load_certificates();

        // Start HTTP/3 server if enabled
        let quic = std::sync::Arc::new(http3::Http3Server::new(server.clone())).start()?;

        let mut signals = Signals::new()?;
        let signal_limits = limits.clone();
        tokio::spawn(async move {
            signals.next().await;
            info!("Shutting down, waiting for requests in progress");
            signal_limits.begin_shutdown();
            signals.next().await;
            info!("Second signal, exiting now");
            std::process::exit(1);
        });

        // Returns at once if there are only TCP listeners
        server.run().await?;
        while let Some(result) = tcp_tasks.join_next().await {
            result?;
        }
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, limits.drained()).await.is_err() {
            info!("Closing connections that are still open");
        }
        quic.close().await;
        Ok(())
    });

    if let Some(pid_path) = &pid_file {
        let _ = std::fs::remove_file(pid_path);
    }
    // Do not wait for blocking tasks, such as a slow DNS lookup
    runtime.shutdown_background();
    result
}

/// Longest time that open connections can delay the exit
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Requests to stop: Ctrl-C and, on Unix, SIGTERM
struct Signals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
        })
    }

    async fn next(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn init_logging(level: &str, json: bool) -> anyhow::Result<()> {
    let level = level.parse::<Level>().unwrap_or(Level::INFO);
    let filter = EnvFilter::new(format!("pyx={},hyper=warn,rustls=warn", level));

    if json {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().with_target(true).with_thread_ids(true))
            .init();
    }

    Ok(())
}

/// Quick static file server mode - lightweight server without config file
fn run_quick_static_server(
    dir: PathBuf,
    port: u16,
    workers: usize,
    minify_html: bool,
    listing_style: config::ListingStyle,
) -> anyhow::Result<()> {
    use http::Request;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use server::listing::ListingStyles;
    use server::static_files::{StaticFileConfig, serve_static};
    use std::convert::Infallible;
    use std::net::SocketAddr;

    // Resolve directory path
    let root = std::fs::canonicalize(&dir)
        .map_err(|e| anyhow::anyhow!("Cannot access directory '{}': {}", dir.display(), e))?;

    info!("Quick static server mode");
    info!("Serving files from: {}", root.display());

    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    // Determine worker threads
    let workers = if workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    } else {
        workers
    };

    // Build runtime
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        limits::raise_open_files();
        let listener = limits::listen(addr)?;
        info!("Listening on http://{}", addr);

        let static_config = StaticFileConfig {
            root,
            index: vec!["index.html".to_string(), "index.htm".to_string()],
            send_gzip: true,
            dirlisting: true,
            styles: ListingStyles::new(&[config::ListingStyleConfig::All(listing_style)]),
            nested: Vec::new(),
            prefix: "/".to_string(),
        };
        let static_config = std::sync::Arc::new(static_config);

        // Handle shutdown signal
        tokio::spawn(async {
            if let Err(e) = tokio::signal::ctrl_c().await {
                error!("Failed to listen for ctrl-c: {}", e);
                return;
            }
            info!("Received shutdown signal");
            std::process::exit(0);
        });

        loop {
            let (stream, remote_addr) = limits::accept(&listener).await;
            let config = std::sync::Arc::clone(&static_config);

            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let config = std::sync::Arc::clone(&config);
                    async move {
                        let method = req.method().clone();
                        let source = config.source_id(req.uri().path());
                        let response = match serve_static(&req, &config).await {
                            Ok(resp) => resp,
                            Err(e) => e.response(),
                        };
                        let response = if minify_html {
                            minify::minify_html_response(&method, response, Some(source)).await
                        } else {
                            response
                        };
                        
                        Ok::<_, Infallible>(response)
                    }
                });

                let io = TokioIo::new(stream);
                if let Err(e) = http1::Builder::new().serve_connection(io, service).await
                    && !e.to_string().contains("connection closed") {
                        error!("Connection error from {}: {}", remote_addr, e);
                    }
            });
        }
    })
}
