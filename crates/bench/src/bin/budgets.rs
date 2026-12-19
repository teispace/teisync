//! The budgets gate (docs/benchmarks.md, "Budgets"): measures the design's §1 budgets, checks a run against
//! `crates/bench/budgets.toml`, and updates the baselines and the doc's table on purpose.
//!
//! ```sh
//! cargo run --release -p teisync-bench --bin budgets -- measure target/budgets   # open and write
//! cargo run -p teisync-bench --bin budgets -- size target/budgets size_android_arm64 path/to/libteisync_jni.so
//! cargo run -p teisync-bench --bin budgets -- check target/budgets               # fails on a regression
//! cargo run -p teisync-bench --bin budgets -- update target/budgets              # new baselines (not in CI)
//! cargo run -p teisync-bench --bin budgets -- doc                                # the table in the doc
//! cargo run --release -p teisync-bench --bin budgets -- fixture /tmp/device.db     # a 100 MiB database for a phone
//! ```
//!
//! Live latency needs a server, so the `teisync-server` test `budgets` measures it into the same directory.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use teisync::{Client, Config, Store, WsTransport};
use teisync_bench::budgets::{
    BUDGETS_FILE, BudgetError, Budgets, DOC_FILE, Measured, median, quantile, read_results, repo_root, source,
    write_results,
};
use teisync_bench::{Changes, Wall, prose, schema};
use teisync_foundation::{RecordId, Seq, SpaceId, Value};
use teisync_merge::Op;

/// The device database the open and write budgets use: the design's "100 MB database".
const DB_BYTES: u64 = 100 << 20;
/// Rounds per timing; the gate judges their median.
const ROUNDS: usize = 5;
/// Opens per round (after two untimed ones), and the round's statistic is their median.
const OPENS: usize = 15;
/// Writes per round (after 100 untimed ones), and the round's statistic is their p95.
const WRITES: usize = 1000;

const USAGE: &str = "\
usage: budgets <command>      (a relative <dir> is from the repository root)
  measure <dir>             open a 100 MiB device database and time local writes (build with --release)
  size <dir> <id> <file>    record a library's size, raw and compressed (deflate -9), as metric <id>
  check <dir>               judge every measurement in <dir> against crates/bench/budgets.toml; fails on a regression
  update <dir>              set the baselines to the measurements in <dir> and rewrite the doc's table (refused in CI)
  doc                       rewrite the budget table in docs/benchmarks.md from crates/bench/budgets.toml
  fixture <file>            write the 100 MiB device database `measure` opens, to time an open on a phone
";

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // A results directory is from the repository root, as the live test (a `teisync-server` test) takes it.
    let results = |dir: &str| repo_root().join(dir);
    let out = match args.as_slice() {
        ["measure", dir] => measure(&results(dir)).map(|()| true),
        ["size", dir, id, file] => size(&results(dir), id, Path::new(file)).map(|()| true),
        ["check", dir] => check(&results(dir)),
        ["update", dir] => update(&results(dir)).map(|()| true),
        ["doc"] => doc().map(|()| true),
        ["fixture", file] => fixture(Path::new(file)).map(|()| true),
        _ => {
            let _ = write!(std::io::stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };
    match out {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "budgets: {e}");
            ExitCode::FAILURE
        }
    }
}

fn say(line: &str) {
    let _ = writeln!(std::io::stdout().lock(), "{line}");
}

fn budgets_path() -> PathBuf {
    repo_root().join(BUDGETS_FILE)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn timing(rounds: Vec<f64>) -> Measured {
    Measured { value: median(&rounds), rounds, raw: None, source: source() }
}

/// Opens and writes on a device database of [`DB_BYTES`], filled with notes synced from another device.
fn measure(dir: &Path) -> Res<()> {
    if cfg!(debug_assertions) {
        return Err("measure times release code: run it with `cargo run --release`".into());
    }
    let work = std::env::temp_dir().join(format!("teisync-budgets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let out = run_measure(&work);
    let _ = std::fs::remove_dir_all(&work);
    let measured = out?;
    write_results(dir, "local", &measured)?;
    for (id, m) in &measured {
        say(&format!("{id}: {:.3} ms (rounds {:.3?})", m.value, m.rounds));
    }
    Ok(())
}

fn run_measure(work: &Path) -> Res<BTreeMap<String, Measured>> {
    let path = work.join("device.db");
    let space = SpaceId::new_v7(1);
    let t = Instant::now();
    let probe = fill(&path, space)?;
    let bytes = std::fs::metadata(&path)?.len();
    say(&format!("filled {:.1} MiB in {:.1?}", bytes as f64 / f64::from(1 << 20), t.elapsed()));

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let _in_rt = rt.enter();
    // The transport is never started: these budgets are the device's own work.
    let open = || {
        Client::open(Config::new(schema()).path(&path), WsTransport::new("ws://127.0.0.1:9/v1/sync"))
            .map_err(|e| format!("open: {e}"))
    };

    // Open: `Client::open` and the first read, as an app does at launch.
    let mut open_rounds = Vec::with_capacity(ROUNDS);
    for _ in 0..2 {
        drop(open()?);
    }
    for _ in 0..ROUNDS {
        let mut times = Vec::with_capacity(OPENS);
        for _ in 0..OPENS {
            let t = Instant::now();
            let c = open()?;
            let row = c.read(|s| s.get(space, "note", probe))?;
            times.push(ms(t.elapsed()));
            if row.is_none() {
                return Err("the probe note is missing after open".into());
            }
            drop(c);
            // Let the dropped client's task end, so opens don't overlap.
            std::thread::sleep(Duration::from_millis(5));
        }
        open_rounds.push(median(&times));
    }

    // Write: one note per transaction into the full database, as an app writes.
    let c = open()?;
    let body = Value::Text(prose(200, 7));
    let write = || {
        c.write(space, |w| w.create("note", [("title", "Written".into()), ("body", body.clone())]))
            .map_err(|e| format!("write: {e}"))
    };
    for _ in 0..100 {
        write()?;
    }
    let mut write_rounds = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let mut times = Vec::with_capacity(WRITES);
        for _ in 0..WRITES {
            let t = Instant::now();
            write()?;
            times.push(ms(t.elapsed()));
        }
        write_rounds.push(quantile(&times, 0.95));
    }
    drop(c);

    Ok(BTreeMap::from([("open_100mb".to_owned(), timing(open_rounds)), ("write_p95".to_owned(), timing(write_rounds))]))
}

/// Fills a device database at `path` to at least [`DB_BYTES`] with notes another device wrote (1 KB bodies, applied as
/// the server delivers them, so nothing is pending). Returns one note's id, to read after an open.
fn fill(path: &Path, space: SpaceId) -> Res<RecordId> {
    let mut store = Store::open(path, schema(), Arc::new(Wall))?;
    let mut from = Changes::new(space, 1000);
    let mut seq = 0u64;
    let mut probe = None;
    loop {
        let batch: Vec<_> = from
            .take(500)
            .into_iter()
            .map(|cs| {
                seq += 1;
                (Seq(seq), cs)
            })
            .collect();
        if probe.is_none()
            && let Some(Op::Create { rec, .. }) = batch.first().and_then(|(_, cs)| cs.ops.first())
        {
            probe = Some(*rec);
        }
        store.apply_remote(space, &batch)?;
        // The file alone: the WAL's pages (checkpointed every few MB) only add to it.
        if std::fs::metadata(path)?.len() >= DB_BYTES {
            break;
        }
    }
    // Closing the last connection checkpoints the WAL into the file.
    drop(store);
    probe.ok_or_else(|| "no note was written".into())
}

/// Writes the database [`measure`] opens to `file`, for a measurement on a phone (docs/benchmarks.md, "Needs
/// devices"), and says which space and note to read after opening it.
fn fixture(file: &Path) -> Res<()> {
    if file.exists() {
        return Err(format!("{} exists; pick a new file", file.display()).into());
    }
    let space = SpaceId::new_v7(1);
    let probe = fill(file, space)?;
    let bytes = std::fs::metadata(file)?.len();
    say(&format!(
        "{}: {bytes} bytes, schema `SCHEMA` in crates/bench/src/lib.rs; after opening, read space {space} collection \
         `note` record {probe}",
        file.display()
    ));
    Ok(())
}

/// Records `file`'s size as metric `id`: raw, and compressed with deflate at level 9 (zip, as in an APK or IPA).
fn size(dir: &Path, id: &str, file: &Path) -> Res<()> {
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&bytes)?;
    let compressed = z.finish()?.len();
    let m = Measured { value: compressed as f64, rounds: vec![], raw: Some(bytes.len() as f64), source: source() };
    write_results(dir, id, &BTreeMap::from([(id.to_owned(), m)]))?;
    say(&format!("{id}: {} bytes compressed, {} raw ({})", compressed, bytes.len(), file.display()));
    Ok(())
}

fn check(dir: &Path) -> Res<bool> {
    let budgets = Budgets::read(&budgets_path())?;
    let measured = read_results(dir, &budgets)?;
    if measured.is_empty() {
        return Err(format!("no measurements in {}", dir.display()).into());
    }
    let (table, failed) = budgets.report(&measured);
    let verdict = if failed {
        "The budgets gate failed: a measurement is over its design budget, or over its baseline by more than the \
         tolerance and the noise floor. If the change is meant to cost this, update the baselines (docs/benchmarks.md, \
         \"Updating the baselines\")."
    } else {
        "No measurement failed: each is within its baseline's tolerance, and within its design limit unless the budgets file accepts the breach (see Result)."
    };
    let text = format!("## Budgets\n\n{table}\n{verdict}\n");
    say(&text);
    if let Some(summary) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(summary)?;
        f.write_all(text.as_bytes())?;
    }
    Ok(!failed)
}

fn update(dir: &Path) -> Res<()> {
    if std::env::var("CI").is_ok_and(|v| !v.is_empty() && v != "false") {
        return Err("baselines are updated on purpose, by a person, never by CI (see docs/benchmarks.md)".into());
    }
    let path = budgets_path();
    let mut budgets = Budgets::read(&path)?;
    let measured = read_results(dir, &budgets)?;
    let local: Vec<String> =
        measured.iter().filter(|(_, m)| !m.from_ci()).map(|(id, m)| format!("{id} ({})", m.source)).collect();
    if !local.is_empty() {
        return Err(format!(
            "baselines come from CI runs only; {} holds results measured elsewhere: {}",
            dir.display(),
            local.join(", ")
        )
        .into());
    }
    let changed = budgets.update(&measured);
    if changed.is_empty() {
        return Err(format!("no measurements in {}", dir.display()).into());
    }
    std::fs::write(&path, budgets.render()).map_err(|e| BudgetError::Io(path.clone(), e))?;
    write_doc(&budgets)?;
    say(&format!("updated the baselines of {}; review and commit {BUDGETS_FILE} and {DOC_FILE}", changed.join(", ")));
    Ok(())
}

fn doc() -> Res<()> {
    write_doc(&Budgets::read(&budgets_path())?)?;
    say(&format!("wrote the budget table in {DOC_FILE}"));
    Ok(())
}

fn write_doc(budgets: &Budgets) -> Res<()> {
    let path = repo_root().join(DOC_FILE);
    let text = std::fs::read_to_string(&path).map_err(|e| BudgetError::Io(path.clone(), e))?;
    std::fs::write(&path, budgets.rewrite_doc(&text)?).map_err(|e| BudgetError::Io(path, e))?;
    Ok(())
}
