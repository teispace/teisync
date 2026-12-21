//! `teisync`: tools for an app's schema.
//!
//! ```text
//! teisync schema check <old.toml|old.json> <new.toml|new.json> [--strict]
//! ```
//!
//! `schema check` compares the schema an app ships today with the one it is about to ship (design §5.2): each change
//! is compatible, needs care (why, and what to do) or breaking, followed by the rollout order. It exits 1 on a
//! breaking change, and with `--strict` on one that needs care too; 2 when a file doesn't load or the arguments are
//! wrong. In CI, compare against the schema of the last release:
//!
//! ```sh
//! git show v1.4.0:app/schema.toml > /tmp/released.toml
//! teisync schema check /tmp/released.toml app/schema.toml
//! ```
//!
//! A schema's format follows its extension (`.json` is JSON, anything else TOML).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use teisync_schema::Schema;
use teisync_schema::evolution::{self, Verdict};

const USAGE: &str = "usage: teisync schema check <old.toml|old.json> <new.toml|new.json> [--strict]";

/// A `schema check` to run.
#[derive(Debug, PartialEq, Eq)]
struct Check {
    old: PathBuf,
    new: PathBuf,
    strict: bool,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Check, String> {
    let args: Vec<String> = args.collect();
    let mut files = Vec::new();
    let mut strict = false;
    match args.iter().map(String::as_str).take(2).collect::<Vec<_>>().as_slice() {
        ["schema", "check"] => {}
        ["-h" | "--help", ..] | ["schema", "-h" | "--help"] | [] | ["schema"] => return Err(USAGE.into()),
        _ => return Err(format!("unknown command `{}`\n{USAGE}", args.join(" "))),
    }
    for a in &args[2..] {
        match a.as_str() {
            "--strict" => strict = true,
            "-h" | "--help" => return Err(USAGE.into()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n{USAGE}")),
            s => files.push(PathBuf::from(s)),
        }
    }
    match <[PathBuf; 2]>::try_from(files) {
        Ok([old, new]) => Ok(Check { old, new, strict }),
        Err(_) => Err(format!("schema check takes two schema files, the old and the new\n{USAGE}")),
    }
}

fn load(path: &Path) -> Result<Schema, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if path.extension().is_some_and(|e| e == "json") { Schema::from_json(&text) } else { Schema::from_toml(&text) }
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Runs the check and prints its report; whether it passed.
fn run(check: &Check) -> Result<bool, String> {
    let report = evolution::check(&load(&check.old)?, &load(&check.new)?);
    let mut out = std::io::stdout().lock();
    write!(out, "{report}").map_err(|e| e.to_string())?;
    let fails = report.breaking() || (check.strict && report.worst() == Some(Verdict::NeedsCare));
    if fails {
        let why = if report.breaking() { "breaking changes" } else { "changes that need care (--strict)" };
        writeln!(out, "\nschema check failed: {why}").map_err(|e| e.to_string())?;
    }
    Ok(!fails)
}

#[allow(clippy::print_stderr)] // a command line tool reports on stderr
fn main() -> ExitCode {
    match parse(std::env::args().skip(1)).and_then(|c| run(&c)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("teisync: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Check, String> {
        parse(s.split_whitespace().map(String::from))
    }

    #[test]
    fn arguments() {
        assert_eq!(
            args("schema check a.toml b.json --strict"),
            Ok(Check { old: "a.toml".into(), new: "b.json".into(), strict: true })
        );
        assert_eq!(args("schema check a.toml b.toml").map(|c| c.strict), Ok(false));
        assert!(args("").is_err());
        assert!(args("schema").is_err());
        assert!(args("schema check a.toml").is_err(), "one file");
        assert!(args("schema check a.toml b.toml c.toml").is_err(), "three files");
        assert!(args("schema check a.toml b.toml --what").is_err());
        assert!(args("schema codegen a.toml").is_err());
        assert!(args("check a.toml b.toml").is_err());
    }
}
