//! `cargo run -p teisync-example-quickstart`: the getting-started sample against the local server
//! (`docs/getting-started/rust.md`). Reads `TEISYNC_URL`, `TEISYNC_TOKEN` and `TEISYNC_SUBJECT`, with the local
//! server's values as defaults, and writes the notes it holds to standard output.

use std::io::Write;
use std::process::ExitCode;

use teisync_example_quickstart::{BoxError, SignIn, quickstart};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "quickstart: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), BoxError> {
    let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
    let sign_in = SignIn {
        url: var("TEISYNC_URL", "ws://127.0.0.1:8080/v1/sync"),
        tenant: var("TEISYNC_TENANT", "0193a1b2-0000-7000-8000-000000000001").parse()?,
        issuer: var("TEISYNC_ISSUER", "https://auth.quickstart.test"),
        subject: var("TEISYNC_SUBJECT", "alice"),
        token: std::env::var("TEISYNC_TOKEN").map_err(|_| "set TEISYNC_TOKEN (examples/quickstart/dev-token.sh)")?,
    };
    // One database per account: a device database belongs to the account that opened it.
    let db = format!("target/quickstart-{}.db", sign_in.subject);
    let notes = quickstart(&sign_in, std::path::Path::new(&db)).await?;
    let mut out = std::io::stdout().lock();
    for (note, done) in notes {
        writeln!(out, "[{}] {note}", if done { "x" } else { " " })?;
    }
    Ok(())
}
