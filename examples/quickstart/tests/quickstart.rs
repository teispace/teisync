//! Runs the getting-started sample against a real server when `TEISYNC_QUICKSTART_URL` names one (CI's `docs` job
//! starts `teisync-server` with `examples/quickstart/teisync.local.toml`); without it there is nothing to run against,
//! and the test returns at once.
#![allow(clippy::unwrap_used)]

use teisync_example_quickstart::{SignIn, quickstart};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_quickstart_syncs_a_note() {
    let Ok(url) = std::env::var("TEISYNC_QUICKSTART_URL") else { return };
    let token = std::env::var("TEISYNC_QUICKSTART_TOKEN").unwrap();
    let subject = std::env::var("TEISYNC_QUICKSTART_SUBJECT").unwrap();
    let sign_in = SignIn {
        url,
        tenant: "0193a1b2-0000-7000-8000-000000000001".parse().unwrap(),
        issuer: "https://auth.quickstart.test".into(),
        subject,
        token,
    };
    let dir = std::env::temp_dir().join(format!("teisync-quickstart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let notes = quickstart(&sign_in, &dir.join("device.db")).await.unwrap();
    assert_eq!(notes, [("Hello from Rust".to_owned(), true)]);
}
