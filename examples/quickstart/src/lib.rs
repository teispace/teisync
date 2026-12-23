//! The getting-started sample of the teisync docs (`docs/getting-started/rust.md` shows it, from the anchors below).
//! The workspace build compiles it, and CI's `docs` job runs it against a real `teisync-server`
//! (`tests/quickstart.rs`), so the page can't show code that no longer works.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use teisync::{AccountId, Client, Config, Schema, SpaceId, Store, TenantId, Value, WsTransport};

/// Any error of the sample: the SDK's, the schema's, or a wait that ran out.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The app's schema, the same file the server loads.
pub const SCHEMA: &str = include_str!("../schema.toml");

/// Where the server is and who is signed in.
#[derive(Debug, Clone)]
pub struct SignIn {
    /// The server's sync endpoint, `ws://127.0.0.1:8080/v1/sync` for the local server.
    pub url: String,
    /// The tenant id from the server's `[[tenants]]` entry.
    pub tenant: TenantId,
    /// The token's issuer (`iss`), as the tenant entry names it.
    pub issuer: String,
    /// The token's subject (`sub`): who signed in.
    pub subject: String,
    /// The sign-in token (a JWT from the app's identity provider).
    pub token: String,
}

// ANCHOR: quickstart
/// Opens a local database at `db`, writes a note and ticks it off, waits until the server has both changes, and
/// returns the notes the device holds, each with whether the tick was read back locally.
pub async fn quickstart(sign_in: &SignIn, db: &Path) -> Result<Vec<(String, bool)>, BoxError> {
    // One client per signed-in account: a SQLite database on disk, and one connection to the server.
    let schema = Arc::new(Schema::from_toml(SCHEMA)?);
    let config = Config::new(schema).path(db).token(sign_in.token.as_str());
    let client = Client::open(config, WsTransport::new(sign_in.url.as_str()))?;
    client.start();

    // Every account has a personal space; devices derive its id, so this works before the first connection.
    let account = AccountId::derived(sign_in.tenant, &sign_in.issuer, &sign_in.subject);
    let space = SpaceId::personal(sign_in.tenant, account);

    // A write commits locally at once and waits in the outbox; the background task pushes it.
    let (note, _change) = client
        .write(space, |w| w.create("note", [("body", Value::from("Hello from Rust")), ("done", Value::Bool(false))]))?;
    client.write(space, |w| w.set("note", note, "done", true))?;

    // Reads are local: they never wait for the network.
    let row = client.read(|s| s.get(space, "note", note))?;
    let done = row.is_some_and(|row| row.get("done") == Value::Bool(true));

    // Wait (at most 10 s) until the server has accepted both changes.
    for _ in 0..100 {
        if client.read(Store::pending_count)? == 0 {
            let notes = client.read(|s| s.list(space, "note", false))?;
            let bodies = notes.iter().filter_map(|row| match row.get("body") {
                Value::Text(body) => Some((body, done)),
                _ => None,
            });
            return Ok(bodies.collect());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("the server didn't accept the note within 10 s: is it running, and is the token valid?".into())
}
// ANCHOR_END: quickstart
