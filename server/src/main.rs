//! multimate-server: the M-Ultimate Control Plane (v0.1 skeleton).
//!
//! Three listeners:
//! - REST API (console, CLI)                      default 127.0.0.1:8080
//! - gRPC enrollment, server TLS only            default 0.0.0.0:8444
//! - gRPC agents/collectors, mutual TLS          default 0.0.0.0:8445

mod audit;
mod auth;
mod ca;
mod error;
mod grpc_agent;
mod grpc_enrollment;
mod rest;
mod state;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "multimate-server", version, about = "M-Ultimate Control Plane")]
struct Cli {
    /// PostgreSQL URL.
    #[arg(long, env = "MULTIMATE_DATABASE_URL")]
    database_url: String,

    /// Directory for the CA, server certificate and config blobs.
    #[arg(long, env = "MULTIMATE_DATA_DIR", default_value = "/var/lib/multimate")]
    data_dir: PathBuf,

    /// Organization name used for the internal CA and the first tenant.
    #[arg(long, env = "MULTIMATE_ORG", default_value = "Default")]
    org: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the server.
    Serve {
        #[arg(long, env = "MULTIMATE_REST_ADDR", default_value = "127.0.0.1:8080")]
        rest_addr: SocketAddr,
        #[arg(long, env = "MULTIMATE_ENROLL_ADDR", default_value = "0.0.0.0:8444")]
        enroll_addr: SocketAddr,
        #[arg(long, env = "MULTIMATE_AGENT_ADDR", default_value = "0.0.0.0:8445")]
        agent_addr: SocketAddr,
        /// DNS names and IPs written into the server certificate.
        #[arg(
            long,
            env = "MULTIMATE_SERVER_NAMES",
            value_delimiter = ',',
            default_value = "localhost,127.0.0.1"
        )]
        server_names: Vec<String>,
    },
    /// Create the first owner account. Refuses if any user exists.
    BootstrapOwner {
        #[arg(long)]
        username: String,
        /// Read from MULTIMATE_BOOTSTRAP_PASSWORD to keep it out of shell history.
        #[arg(long, env = "MULTIMATE_BOOTSTRAP_PASSWORD", hide_env_values = true)]
        password: String,
    },
    /// Recompute the audit hash chain and print the head hash.
    VerifyAudit,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&cli.database_url)
        .await
        .context("connecting to PostgreSQL")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("running migrations")?;

    let org_id = state::ensure_organization(&pool, &cli.org).await?;

    match cli.command {
        Command::BootstrapOwner { username, password } => {
            let id = auth::bootstrap_owner(&pool, org_id, &username, &password).await?;
            audit::append(
                &pool,
                "system",
                "user.bootstrap_owner",
                Some(&format!("user:{id}")),
                multimate_audit::Outcome::Success,
                serde_json::json!({ "username": username }),
            )
            .await?;
            println!("owner created: {id}");
            Ok(())
        }
        Command::VerifyAudit => {
            let v = audit::verify(&pool).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            if v.valid {
                Ok(())
            } else {
                std::process::exit(2)
            }
        }
        Command::Serve {
            rest_addr,
            enroll_addr,
            agent_addr,
            server_names,
        } => {
            std::fs::create_dir_all(&cli.data_dir)?;
            let ca = ca::load_or_create(&cli.data_dir, &cli.org)?;
            let server_tls = ca::server_identity(&cli.data_dir, &ca, &server_names)?;
            let app = state::AppState::new(pool, org_id, ca, cli.data_dir.clone());

            tracing::info!(%rest_addr, %enroll_addr, %agent_addr, "starting multimate-server");
            let rest = tokio::spawn(rest::serve(app.clone(), rest_addr));
            let enroll = tokio::spawn(grpc_enrollment::serve(
                app.clone(),
                enroll_addr,
                server_tls.clone(),
            ));
            let agents = tokio::spawn(grpc_agent::serve(app.clone(), agent_addr, server_tls));

            tokio::select! {
                r = rest => r??,
                r = enroll => r??,
                r = agents => r??,
                _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
            }
            Ok(())
        }
    }
}
