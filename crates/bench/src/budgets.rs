//! The design's budgets (docs/design.md §1) as a CI gate: what each one measures, its limit, the baseline CI
//! measured, and how a new measurement is judged against both.
//!
//! The budgets and baselines live in `crates/bench/budgets.toml`; a run's measurements are JSON files in one
//! directory (see [`Measured`]). The `budgets` binary measures, checks, updates the baselines and writes the table
//! in `docs/benchmarks.md`; this module is the part of it that needs no measuring.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where the budgets file is, from the repository root.
pub const BUDGETS_FILE: &str = "crates/bench/budgets.toml";

/// Where the budget table is, from the repository root.
pub const DOC_FILE: &str = "docs/benchmarks.md";

/// The line before the generated table in [`DOC_FILE`].
pub const DOC_BEGIN: &str = "<!-- budgets:begin (generated from crates/bench/budgets.toml by `budgets doc`) -->";

/// The line after the generated table in [`DOC_FILE`].
pub const DOC_END: &str = "<!-- budgets:end -->";

const HEADER: &str = "\
# The design's budgets (docs/design.md §1) and their CI baselines, read by the `budgets` gate
# (crates/bench/src/bin/budgets.rs). `budgets update` rewrites this file from a CI run's results; edit a
# budget, tolerance or floor by hand. docs/benchmarks.md shows it as a table (`budgets doc`).
#
# A metric fails when it is over `budget`, or when it is more than `tolerance` over `baseline` and more than
# `floor` (in the metric's unit) over it too.
";

/// The repository root (this crate is `crates/bench`).
#[must_use]
pub fn repo_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.canonicalize().unwrap_or(root)
}

/// An error reading or writing budgets and results.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BudgetError {
    /// A file couldn't be read or written.
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    /// The budgets file doesn't parse.
    #[error("{0}: {1}")]
    Toml(PathBuf, toml::de::Error),
    /// A results file doesn't parse.
    #[error("{0}: {1}")]
    Json(PathBuf, serde_json::Error),
    /// A results file names a metric the budgets file doesn't have, or two files measure the same one.
    #[error("{0}")]
    Results(String),
    /// The budget table's markers are missing from the doc.
    #[error("{DOC_FILE} has no `{DOC_BEGIN}` … `{DOC_END}` block")]
    NoMarkers,
}

/// A metric's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Unit {
    /// Milliseconds.
    Ms,
    /// Bytes (shown in MB, 10⁶ bytes).
    Bytes,
}

impl Unit {
    /// `v` for people: `0.214 ms`, `2.85 MB`.
    #[must_use]
    pub fn show(self, v: f64) -> String {
        if v.is_infinite() {
            return "no limit".to_owned();
        }
        match self {
            Self::Ms if v >= 100.0 => format!("{v:.0} ms"),
            Self::Ms if v >= 10.0 => format!("{v:.1} ms"),
            Self::Ms if v >= 1.0 => format!("{v:.2} ms"),
            Self::Ms => format!("{v:.3} ms"),
            Self::Bytes => format!("{:.2} MB", v / 1e6),
        }
    }

    /// `v` rounded as a baseline is stored: microseconds, whole bytes.
    #[must_use]
    pub fn round(self, v: f64) -> f64 {
        match self {
            Self::Ms => (v * 1000.0).round() / 1000.0,
            Self::Bytes => v.round(),
        }
    }
}

/// One budget.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    /// A stable name; the results use it.
    pub id: String,
    /// What exactly is measured.
    pub what: String,
    /// The unit of `budget`, `floor`, `baseline` and the measurements.
    pub unit: Unit,
    /// The design's absolute limit.
    pub budget: f64,
    /// How far over the baseline a measurement may be, as a fraction (0.1 is 10%).
    pub tolerance: f64,
    /// A measurement within this much of the baseline never counts as a regression (runner noise).
    pub floor: f64,
    /// Where CI measures it.
    pub runs_on: String,
    /// What CI measured last time the baselines were updated; none yet means only the budget is checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<f64>,
    /// Where the baseline came from (runner, run, commit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_from: Option<String>,
    /// Why being over the design limit is accepted for now, and where its fix is tracked. While set, a measurement
    /// over the limit doesn't fail; one over the baseline's tolerance still does. Set by hand, in review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_budget_accepted: Option<String>,
}

impl Metric {
    /// The highest measurement that passes: under the budget (unless being over it is accepted), and within the
    /// tolerance or the floor of the baseline. Infinite with neither a budget to keep nor a baseline.
    #[must_use]
    pub fn limit(&self) -> f64 {
        let regression = self.baseline.map_or(f64::INFINITY, |b| (b * (1.0 + self.tolerance)).max(b + self.floor));
        if self.over_budget_accepted.is_some() { regression } else { regression.min(self.budget) }
    }

    /// How `value` fares.
    #[must_use]
    pub fn judge(&self, value: f64) -> Verdict {
        let accepted = self.over_budget_accepted.is_some();
        if value > self.budget && !accepted {
            Verdict::OverBudget
        } else if value > self.limit() {
            Verdict::Regressed
        } else if value > self.budget {
            Verdict::OverBudgetAccepted
        } else {
            match self.baseline {
                None => Verdict::NoBaseline,
                Some(b) if value < b * (1.0 - self.tolerance) && b - value > self.floor => Verdict::Improved,
                Some(_) => Verdict::Ok,
            }
        }
    }
}

/// A measurement against its metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Within the budget and the baseline's tolerance.
    Ok,
    /// Better than the baseline by more than its tolerance: update the baselines.
    Improved,
    /// Within the budget; no baseline to compare with.
    NoBaseline,
    /// Over the baseline by more than the tolerance and the floor.
    Regressed,
    /// Over the design's budget.
    OverBudget,
    /// Over the design's budget, which the budgets file accepts for now, and within the baseline's tolerance.
    OverBudgetAccepted,
}

impl Verdict {
    /// Whether the gate fails on it.
    #[must_use]
    pub fn fails(self) -> bool {
        matches!(self, Self::Regressed | Self::OverBudget)
    }

    fn show(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Improved => "ok, improved (update the baseline)",
            Self::NoBaseline => "ok, no baseline yet",
            Self::Regressed => "**FAIL: regressed**",
            Self::OverBudget => "**FAIL: over budget**",
            Self::OverBudgetAccepted => "over budget (accepted for now), within the baseline",
        }
    }
}

/// Every budget, in the order of the budgets file.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    /// The metrics.
    pub metric: Vec<Metric>,
}

impl Budgets {
    /// Parses a budgets file's text.
    pub fn parse(path: &Path, text: &str) -> Result<Self, BudgetError> {
        toml::from_str(text).map_err(|e| BudgetError::Toml(path.to_owned(), e))
    }

    /// Reads a budgets file.
    pub fn read(path: &Path) -> Result<Self, BudgetError> {
        let text = std::fs::read_to_string(path).map_err(|e| BudgetError::Io(path.to_owned(), e))?;
        Self::parse(path, &text)
    }

    /// The file's text, as `update` writes it.
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::from(HEADER);
        for m in &self.metric {
            let _ = write!(
                s,
                "\n[[metric]]\nid = {}\nwhat = {}\nunit = \"{}\"\nbudget = {:?}\ntolerance = {:?}\nfloor = {:?}\nruns_on = {}\n",
                quote(&m.id),
                quote(&m.what),
                match m.unit {
                    Unit::Ms => "ms",
                    Unit::Bytes => "bytes",
                },
                m.budget,
                m.tolerance,
                m.floor,
                quote(&m.runs_on),
            );
            if let Some(b) = m.baseline {
                let _ = writeln!(s, "baseline = {b:?}");
            }
            if let Some(from) = &m.baseline_from {
                let _ = writeln!(s, "baseline_from = {}", quote(from));
            }
            if let Some(why) = &m.over_budget_accepted {
                let _ = writeln!(s, "over_budget_accepted = {}", quote(why));
            }
        }
        s
    }

    /// Sets each measured metric's baseline to its measurement. Returns the ids it changed.
    pub fn update(&mut self, measured: &BTreeMap<String, Measured>) -> Vec<String> {
        let mut changed = Vec::new();
        for m in &mut self.metric {
            if let Some(r) = measured.get(&m.id) {
                m.baseline = Some(m.unit.round(r.value));
                m.baseline_from = Some(r.source.clone());
                changed.push(m.id.clone());
            }
        }
        changed
    }

    /// The table for [`DOC_FILE`].
    #[must_use]
    pub fn doc_table(&self) -> String {
        let mut s = String::from(
            "| Budget | What CI measures | Design limit | CI baseline | Fails above | Where CI runs it |\n\
             |---|---|---|---|---|---|\n",
        );
        for m in &self.metric {
            let accepted =
                m.over_budget_accepted.as_ref().map_or_else(String::new, |why| format!(" **Over the limit:** {why}"));
            let _ = writeln!(
                s,
                "| `{}` | {}{accepted} | {} | {} | {} | {} |",
                m.id,
                m.what,
                m.unit.show(m.budget),
                m.baseline.map_or_else(|| "none yet".to_owned(), |b| m.unit.show(b)),
                m.unit.show(m.limit()),
                m.runs_on,
            );
        }
        s
    }

    /// `doc` with its budget table replaced by [`Budgets::doc_table`].
    pub fn rewrite_doc(&self, doc: &str) -> Result<String, BudgetError> {
        let start = doc.find(DOC_BEGIN).ok_or(BudgetError::NoMarkers)? + DOC_BEGIN.len();
        let end = doc[start..].find(DOC_END).ok_or(BudgetError::NoMarkers)? + start;
        Ok(format!("{}\n\n{}\n{}", &doc[..start], self.doc_table(), &doc[end..]))
    }

    /// The gate's report: one row per metric, measured or not. Returns the table and whether any metric failed.
    #[must_use]
    pub fn report(&self, measured: &BTreeMap<String, Measured>) -> (String, bool) {
        let mut failed = false;
        let mut s = String::from(
            "| Budget | Measured | Rounds | CI baseline | Fails above | Result |\n|---|---|---|---|---|---|\n",
        );
        for m in &self.metric {
            let u = m.unit;
            let baseline = m.baseline.map_or_else(|| "none yet".to_owned(), |b| u.show(b));
            let Some(r) = measured.get(&m.id) else {
                let _ =
                    writeln!(s, "| `{}` | not measured in this run | | {baseline} | {} | |", m.id, u.show(m.limit()));
                continue;
            };
            let v = m.judge(r.value);
            failed |= v.fails();
            let stale = if m.over_budget_accepted.is_some() && r.value <= m.budget {
                " (under the design limit again: remove `over_budget_accepted`)"
            } else {
                ""
            };
            let rounds = r.rounds.iter().map(|x| u.show(*x)).collect::<Vec<_>>().join(", ");
            let raw = r.raw.map_or_else(String::new, |b| format!(" ({} raw)", u.show(b)));
            let _ = writeln!(
                s,
                "| `{}` | {}{raw} | {rounds} | {baseline} | {} | {}{stale} |",
                m.id,
                u.show(r.value),
                u.show(m.limit()),
                v.show()
            );
        }
        (s, failed)
    }
}

/// One measurement, as a results file holds it (a JSON object from metric id to this).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Measured {
    /// The number the gate judges (the median of `rounds` for timings).
    pub value: f64,
    /// Each round's statistic, for timings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rounds: Vec<f64>,
    /// For sizes: the size before compression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<f64>,
    /// Where it was measured (runner, run, commit).
    pub source: String,
}

impl Measured {
    /// Whether it was measured in a CI run (only those become baselines).
    #[must_use]
    pub fn from_ci(&self) -> bool {
        self.source.starts_with("CI ")
    }
}

/// Where a measurement is made: the GitHub Actions run and commit, or this machine.
#[must_use]
pub fn source() -> String {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    match (env("GITHUB_RUN_ID"), env("GITHUB_SHA")) {
        (Some(run), Some(sha)) => format!(
            "CI {} {} (run {run}, {})",
            env("RUNNER_OS").unwrap_or_default(),
            env("RUNNER_ARCH").unwrap_or_default(),
            sha.get(..8).unwrap_or(&sha)
        ),
        _ => format!("local {}-{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

/// Reads every `*.json` results file in `dir` into one map. A metric measured twice, or one the budgets don't
/// name, is an error.
pub fn read_results(dir: &Path, budgets: &Budgets) -> Result<BTreeMap<String, Measured>, BudgetError> {
    let mut out = BTreeMap::new();
    let entries = std::fs::read_dir(dir).map_err(|e| BudgetError::Io(dir.to_owned(), e))?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    for path in files {
        let text = std::fs::read_to_string(&path).map_err(|e| BudgetError::Io(path.clone(), e))?;
        let one: BTreeMap<String, Measured> =
            serde_json::from_str(&text).map_err(|e| BudgetError::Json(path.clone(), e))?;
        for (id, m) in one {
            if !budgets.metric.iter().any(|b| b.id == id) {
                return Err(BudgetError::Results(format!("{}: no budget named `{id}`", path.display())));
            }
            if out.insert(id.clone(), m).is_some() {
                return Err(BudgetError::Results(format!("`{id}` is measured twice in {}", dir.display())));
            }
        }
    }
    Ok(out)
}

/// Writes one results file, `dir/<name>.json`.
pub fn write_results(dir: &Path, name: &str, measured: &BTreeMap<String, Measured>) -> Result<(), BudgetError> {
    std::fs::create_dir_all(dir).map_err(|e| BudgetError::Io(dir.to_owned(), e))?;
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(measured).map_err(|e| BudgetError::Json(path.clone(), e))?;
    std::fs::write(&path, text + "\n").map_err(|e| BudgetError::Io(path, e))
}

/// The median of `xs` (the lower middle for an even count); 0 when empty.
#[must_use]
pub fn median(xs: &[f64]) -> f64 {
    let mut v = xs.to_vec();
    v.sort_by(f64::total_cmp);
    v.get(v.len().saturating_sub(1) / 2).copied().unwrap_or(0.0)
}

/// The `p` quantile of `xs` (nearest rank, `p` in 0..=1); 0 when empty.
#[must_use]
pub fn quantile(xs: &[f64], p: f64) -> f64 {
    let mut v = xs.to_vec();
    v.sort_by(f64::total_cmp);
    if v.is_empty() {
        return 0.0;
    }
    let rank = ((p * v.len() as f64).ceil() as usize).clamp(1, v.len());
    v[rank - 1]
}

fn quote(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::float_cmp)]

    use super::*;

    fn metric(baseline: Option<f64>) -> Metric {
        Metric {
            id: "write_p95".into(),
            what: "a write".into(),
            unit: Unit::Ms,
            budget: 5.0,
            tolerance: 0.1,
            floor: 0.25,
            runs_on: "Linux".into(),
            baseline,
            baseline_from: None,
            over_budget_accepted: None,
        }
    }

    fn committed() -> Budgets {
        Budgets::read(&repo_root().join(BUDGETS_FILE)).unwrap()
    }

    #[test]
    fn a_metric_fails_over_its_budget_or_over_tolerance_and_floor() {
        // Small baseline: the floor decides (1.0 + 0.25).
        let m = metric(Some(1.0));
        assert_eq!(m.limit(), 1.25);
        assert_eq!(m.judge(1.2), Verdict::Ok);
        assert_eq!(m.judge(1.3), Verdict::Regressed);
        // Large baseline: 10% decides (4.0 × 1.1 = 4.4).
        let m = metric(Some(4.0));
        assert!((m.limit() - 4.4).abs() < 1e-9);
        assert_eq!(m.judge(4.3), Verdict::Ok);
        assert_eq!(m.judge(4.5), Verdict::Regressed);
        // The budget caps the limit.
        let m = metric(Some(4.8));
        assert_eq!(m.limit(), 5.0);
        assert_eq!(m.judge(5.1), Verdict::OverBudget);
        assert!(m.judge(5.1).fails() && !m.judge(4.6).fails());
        // No baseline: only the budget.
        let m = metric(None);
        assert_eq!(m.judge(4.9), Verdict::NoBaseline);
        assert_eq!(m.judge(5.1), Verdict::OverBudget);
        // Much better than the baseline: still passes, and says so.
        let m = metric(Some(3.0));
        assert_eq!(m.judge(2.0), Verdict::Improved);
        assert!(!Verdict::Improved.fails());
    }

    #[test]
    fn an_accepted_breach_still_fails_on_a_regression() {
        let mut m = metric(Some(6.0));
        assert_eq!(m.judge(6.2), Verdict::OverBudget);
        m.over_budget_accepted = Some("tracked on #1".into());
        assert!((m.limit() - 6.6).abs() < 1e-9);
        assert_eq!(m.judge(6.2), Verdict::OverBudgetAccepted);
        assert!(!Verdict::OverBudgetAccepted.fails());
        assert_eq!(m.judge(6.7), Verdict::Regressed);
        assert_eq!(m.judge(4.0), Verdict::Improved);
        // With no baseline, nothing to regress from.
        m.baseline = None;
        assert_eq!(m.limit(), f64::INFINITY);
        assert_eq!(m.judge(9.0), Verdict::OverBudgetAccepted);
        assert_eq!(Unit::Ms.show(m.limit()), "no limit");
    }

    #[test]
    fn quantiles_use_the_nearest_rank() {
        let xs: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(quantile(&xs, 0.95), 95.0);
        assert_eq!(quantile(&xs, 0.5), 50.0);
        assert_eq!(quantile(&xs, 1.0), 100.0);
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.0);
        assert_eq!(median(&[]), 0.0);
    }

    #[test]
    fn the_budgets_file_is_as_update_writes_it() {
        let path = repo_root().join(BUDGETS_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            Budgets::parse(&path, &text).unwrap().render(),
            text,
            "{BUDGETS_FILE} isn't in the form `budgets update` writes; keep its layout (or run `budgets update`)"
        );
    }

    #[test]
    fn the_budget_table_in_the_docs_is_current() {
        let doc = std::fs::read_to_string(repo_root().join(DOC_FILE)).unwrap();
        assert_eq!(
            committed().rewrite_doc(&doc).unwrap(),
            doc,
            "the budget table in {DOC_FILE} is out of date: run `cargo run -p teisync-bench --bin budgets -- doc`"
        );
    }

    #[test]
    fn update_sets_measured_baselines_only() {
        let mut b = committed();
        let before = b.clone();
        let measured = BTreeMap::from([(
            "write_p95".to_owned(),
            Measured { value: 0.212_345, rounds: vec![], raw: None, source: "CI Linux X64 (run 1, abcdef12)".into() },
        )]);
        assert!(measured["write_p95"].from_ci());
        assert!(!Measured { value: 1.0, rounds: vec![], raw: None, source: "local macos-aarch64".into() }.from_ci());
        assert_eq!(b.update(&measured), ["write_p95"]);
        for (new, old) in b.metric.iter().zip(&before.metric) {
            if new.id == "write_p95" {
                assert_eq!(new.baseline, Some(0.212));
                assert_eq!(new.baseline_from.as_deref(), Some("CI Linux X64 (run 1, abcdef12)"));
            } else {
                assert_eq!(new, old);
            }
        }
        // And it round-trips through the file's text.
        let path = Path::new("budgets.toml");
        assert_eq!(Budgets::parse(path, &b.render()).unwrap(), b);
    }

    #[test]
    fn results_must_name_a_budget_once() {
        let dir = std::env::temp_dir().join(format!("teisync-budgets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let b = committed();
        let one = |v| {
            BTreeMap::from([(
                "write_p95".to_owned(),
                Measured { value: v, rounds: vec![v], raw: None, source: "t".into() },
            )])
        };
        write_results(&dir, "a", &one(1.0)).unwrap();
        assert_eq!(read_results(&dir, &b).unwrap()["write_p95"].value, 1.0);
        write_results(&dir, "b", &one(2.0)).unwrap();
        assert!(matches!(read_results(&dir, &b), Err(BudgetError::Results(_))));
        std::fs::remove_file(dir.join("b.json")).unwrap();
        let typo = BTreeMap::from([(
            "writ_p95".to_owned(),
            Measured { value: 1.0, rounds: vec![], raw: None, source: "t".into() },
        )]);
        write_results(&dir, "c", &typo).unwrap();
        assert!(matches!(read_results(&dir, &b), Err(BudgetError::Results(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_report_flags_failures() {
        let mut b = committed();
        for m in &mut b.metric {
            m.baseline = Some(m.budget / 10.0);
        }
        let write = b.metric.iter().find(|m| m.id == "write_p95").unwrap().clone();
        let at = |v| {
            BTreeMap::from([(
                "write_p95".to_owned(),
                Measured { value: v, rounds: vec![v], raw: None, source: "t".into() },
            )])
        };
        let (table, failed) = b.report(&at(write.baseline.unwrap()));
        assert!(!failed, "{table}");
        assert!(table.contains("not measured in this run"));
        let (table, failed) = b.report(&at(write.limit() + 0.01));
        assert!(failed && table.contains("regressed"), "{table}");
        let (table, failed) = b.report(&at(write.budget + 0.01));
        assert!(failed && table.contains("over budget"), "{table}");
    }
}
