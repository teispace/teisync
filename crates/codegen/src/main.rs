//! `teisync-codegen`: typed Swift and Kotlin records, and the privacy manifest, from an app schema.
//!
//! ```text
//! teisync-codegen <schema.toml|schema.json> [--swift <out.swift>] [--kotlin <out.kt> --package <com.example.app>]
//!                 [--privacy <out.json>]
//! ```
//!
//! The privacy manifest (design §5.1) lists every field with its class, the key the server seals it with, and
//! whether logs, events and exports may carry it.
//!
//! The schema's format follows its extension (`.json` is JSON, anything else TOML). Each output file is written only
//! when its content changed, so builds that watch it don't rerun for nothing.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use teisync_schema::Schema;

const USAGE: &str = "usage: teisync-codegen <schema.toml|schema.json> [--swift <out.swift>] \
                     [--kotlin <out.kt> --package <com.example.app>] [--privacy <out.json>]";

/// What to generate.
#[derive(Debug, Default)]
struct Args {
    schema: PathBuf,
    swift: Option<PathBuf>,
    kotlin: Option<PathBuf>,
    package: Option<String>,
    privacy: Option<PathBuf>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut out = Args::default();
    let mut schema = None;
    while let Some(a) = args.next() {
        let mut value = |flag: &str| args.next().ok_or_else(|| format!("{flag} needs a value"));
        match a.as_str() {
            "--swift" => out.swift = Some(value("--swift")?.into()),
            "--kotlin" => out.kotlin = Some(value("--kotlin")?.into()),
            "--privacy" => out.privacy = Some(value("--privacy")?.into()),
            "--package" => out.package = Some(value("--package")?),
            "-h" | "--help" => return Err(USAGE.into()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n{USAGE}")),
            s if schema.is_none() => schema = Some(PathBuf::from(s)),
            s => return Err(format!("one schema only (got {s} too)\n{USAGE}")),
        }
    }
    out.schema = schema.ok_or_else(|| USAGE.to_owned())?;
    if out.swift.is_none() && out.kotlin.is_none() && out.privacy.is_none() {
        return Err(format!("nothing to generate: pass --swift, --kotlin or --privacy\n{USAGE}"));
    }
    if out.kotlin.is_some() && out.package.is_none() {
        return Err("--kotlin needs --package".into());
    }
    Ok(out)
}

/// Writes `text` to `path` unless it already holds it.
fn write(path: &Path, text: &str) -> Result<(), String> {
    if std::fs::read_to_string(path).is_ok_and(|old| old == text) {
        return Ok(());
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(args: &Args) -> Result<(), String> {
    let text = std::fs::read_to_string(&args.schema).map_err(|e| format!("{}: {e}", args.schema.display()))?;
    let schema = if args.schema.extension().is_some_and(|e| e == "json") {
        Schema::from_json(&text)
    } else {
        Schema::from_toml(&text)
    }
    .map_err(|e| format!("{}: {e}", args.schema.display()))?;
    if let Some(out) = &args.swift {
        write(out, &teisync_codegen::swift(&schema).map_err(|e| e.to_string())?)?;
    }
    if let (Some(out), Some(package)) = (&args.kotlin, &args.package) {
        write(out, &teisync_codegen::kotlin(&schema, package).map_err(|e| e.to_string())?)?;
    }
    if let Some(out) = &args.privacy {
        let text = serde_json::to_string_pretty(&schema.privacy_manifest()).map_err(|e| e.to_string())?;
        write(out, &format!("{text}\n"))?;
    }
    Ok(())
}

#[allow(clippy::print_stderr)] // a command line tool reports on stderr
fn main() -> ExitCode {
    match parse(std::env::args().skip(1)).and_then(|a| run(&a)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("teisync-codegen: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Args, String> {
        parse(s.split_whitespace().map(String::from))
    }

    #[test]
    fn arguments() {
        let a = args("app.toml --swift R.swift --kotlin R.kt --package com.example").unwrap_or_default();
        assert_eq!(a.schema, PathBuf::from("app.toml"));
        assert_eq!(a.swift, Some("R.swift".into()));
        assert_eq!(a.package.as_deref(), Some("com.example"));
        assert!(args("app.toml --privacy p.json").is_ok(), "the manifest alone");
        assert!(args("app.toml").is_err(), "nothing to generate");
        assert!(args("app.toml --kotlin R.kt").is_err(), "no package");
        assert!(args("--swift").is_err());
        assert!(args("a.toml b.toml --swift x").is_err());
        assert!(args("a.toml --what x").is_err());
    }
}
