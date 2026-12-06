//! `match_js_runtime_code` (craft-anything adoption ITEM 7b, plan
//! row 13): line static JavaScript up with what actually executed.
//!
//! The runtime side is a V8 coverage document — the JSON Node,
//! Electron, and Chromium write under `NODE_V8_COVERAGE` or return
//! from the Inspector `Profiler.takePreciseCoverage` call. Each
//! script entry carries functions whose ranges have execution
//! counts. A line counts as executed when some offset in it is
//! covered by a count > 0 range and not covered by a nested
//! count == 0 range: ranges are painted largest-first, so the
//! innermost (most specific) range wins, which is exactly how an
//! unexecuted function or an untaken branch inside an executed
//! function is represented. A line with no positive coverage is
//! reported not-executed; absence is never upgraded to a claim
//! beyond the capture (see the finding limitation).
//!
//! Script selection is by URL: an entry matches when its URL, with
//! any `file://` prefix stripped, equals the target path or ends
//! with `/` + the target's file name. Entries whose URL ends in
//! `.wasm` are never line-matched (line semantics do not apply to
//! WebAssembly; fathom has no wasm reader — recorded as an unknown
//! when such an entry is present, ITEM 7b scope note).

use serde_json::{Value, json};
use std::fs;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Per-file read bound for the static JS side.
pub const JS_BYTES_MAX: u64 = 16_777_216;
/// Per-file read bound for the coverage document.
pub const COVERAGE_BYTES_MAX: u64 = 33_554_432;
/// Coverage ranges accepted from one document.
const RANGES_MAX: usize = 1_000_000;
/// Functions reported from the matched script entries.
const FUNCTIONS_MAX: usize = 65_536;

/// One coverage range, offsets in V8 character (UTF-16 code unit)
/// positions, as the format stores them.
#[derive(Debug, Clone, Copy)]
struct Range {
    start: usize,
    end: usize,
    count: u64,
}

/// One function entry of a matched script.
#[derive(Debug)]
struct FunctionEntry {
    name: String,
    ranges: Vec<Range>,
    block_coverage: bool,
}

fn malformed(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into())
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into())
}

fn read_bounded(path: &Path, bound: u64, what: &str) -> Result<String, FathomError> {
    let metadata = fs::metadata(path).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat {what}: {e}"),
        )
    })?;
    if metadata.len() > bound {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("{what} exceeds the read bound of {bound} bytes"),
        ));
    }
    fs::read_to_string(path).map_err(|e| {
        FathomError::new(
            ErrorCode::UnreadableOutput,
            format!("cannot read {what} as UTF-8: {e}"),
        )
    })
}

/// Parse one range object; offsets and count must be present,
/// integral, non-negative, and ordered.
fn parse_range(value: &Value) -> Result<Range, FathomError> {
    let start = value
        .get("startOffset")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("coverage range has no valid startOffset"))?;
    let end = value
        .get("endOffset")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("coverage range has no valid endOffset"))?;
    let count = value
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("coverage range has no valid count"))?;
    if end < start {
        return Err(malformed("coverage range endOffset precedes startOffset"));
    }
    Ok(Range {
        start: usize::try_from(start).map_err(|_| malformed("startOffset too large"))?,
        end: usize::try_from(end).map_err(|_| malformed("endOffset too large"))?,
        count,
    })
}

/// Collect the functions of every coverage script entry whose URL
/// names the target file. Returns (functions, wasm_entries_seen).
fn matched_functions(
    document: &Value,
    target: &Path,
) -> Result<(Vec<FunctionEntry>, usize), FathomError> {
    let result = document
        .get("result")
        .and_then(Value::as_array)
        .ok_or_else(|| unsupported("coverage document has no result array (not V8 coverage)"))?;
    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let target_text = target.to_string_lossy().into_owned();
    let mut functions = Vec::new();
    let mut range_total = 0_usize;
    let mut wasm_entries = 0_usize;
    for entry in result {
        let url = entry.get("url").and_then(Value::as_str).unwrap_or("");
        let stripped = url.strip_prefix("file://").unwrap_or(url);
        if stripped.ends_with(".wasm") {
            wasm_entries += 1;
            continue;
        }
        let matches = stripped == target_text
            || (!file_name.is_empty()
                && (stripped == file_name || stripped.ends_with(&format!("/{file_name}"))));
        if !matches {
            continue;
        }
        let entries = entry
            .get("functions")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("matched coverage entry has no functions array"))?;
        for function in entries {
            if functions.len() >= FUNCTIONS_MAX {
                return Err(FathomError::new(
                    ErrorCode::ResourceConstraint,
                    format!("function count exceeds the bound of {FUNCTIONS_MAX}"),
                ));
            }
            let ranges_value = function
                .get("ranges")
                .and_then(Value::as_array)
                .ok_or_else(|| malformed("coverage function has no ranges array"))?;
            let mut ranges = Vec::with_capacity(ranges_value.len());
            for range in ranges_value {
                range_total += 1;
                if range_total > RANGES_MAX {
                    return Err(FathomError::new(
                        ErrorCode::ResourceConstraint,
                        format!("range count exceeds the bound of {RANGES_MAX}"),
                    ));
                }
                ranges.push(parse_range(range)?);
            }
            functions.push(FunctionEntry {
                name: function
                    .get("functionName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ranges,
                block_coverage: function
                    .get("isBlockCoverage")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
    }
    Ok((functions, wasm_entries))
}

/// Line-start character offsets for `chars`, one per line. A
/// trailing newline does not create an extra reported line.
fn line_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = vec![0_usize];
    for (index, ch) in chars.iter().enumerate() {
        if *ch == '\n' && index + 1 < chars.len() {
            starts.push(index + 1);
        }
    }
    starts
}

/// The 1-based line containing character offset `offset`.
fn line_of(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(index) => index + 1,
        Err(index) => index,
    }
}

/// Match a static JS file against a V8 coverage document and
/// report per-line and per-function execution. Read class; both
/// paths are validated targets.
pub fn match_js_runtime_code(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let coverage_path = paths::validate_target(config, Path::new(require_str(args, "coverage")?))?;
    let source_text = read_bounded(&target, JS_BYTES_MAX, "javascript target")?;
    let coverage_text = read_bounded(&coverage_path, COVERAGE_BYTES_MAX, "coverage document")?;
    let document: Value = serde_json::from_str(&coverage_text)
        .map_err(|e| unsupported(format!("coverage is not a JSON document: {e}")))?;
    let (functions, wasm_entries) = matched_functions(&document, &target)?;
    if functions.is_empty() {
        return Err(unsupported(
            "coverage contains no script entry naming the target file",
        ));
    }

    let chars: Vec<char> = source_text.chars().collect();
    let starts = line_starts(&chars);
    // Paint execution: largest ranges first so nested ranges
    // (an unexecuted function, an untaken branch) override the
    // wider range that contains them.
    let mut all_ranges: Vec<Range> = functions
        .iter()
        .flat_map(|function| function.ranges.iter().copied())
        .collect();
    for range in &all_ranges {
        if range.end > chars.len() {
            return Err(malformed(
                "coverage range extends past the end of the static file (stale or mismatched coverage)",
            ));
        }
    }
    all_ranges.sort_by_key(|range| std::cmp::Reverse(range.end - range.start));
    let mut executed_mask = vec![false; chars.len()];
    for range in &all_ranges {
        let value = range.count > 0;
        for slot in executed_mask
            .iter_mut()
            .skip(range.start)
            .take(range.end - range.start)
        {
            *slot = value;
        }
    }

    let mut executed_lines = Vec::new();
    let mut not_executed_lines = Vec::new();
    let mut line_rows = Vec::new();
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(chars.len());
        let content_end = if end > *start && chars[end - 1] == '\n' {
            end - 1
        } else {
            end
        };
        let text: String = chars[*start..content_end].iter().collect();
        if text.trim().is_empty() {
            continue;
        }
        // Judge the line by its code span only: leading indent is
        // painted by whatever range encloses the line and says
        // nothing about whether the line's own code ran.
        let line_chars = &chars[*start..content_end];
        let lead = line_chars
            .iter()
            .take_while(|ch| ch.is_whitespace())
            .count();
        let trail = line_chars
            .iter()
            .rev()
            .take_while(|ch| ch.is_whitespace())
            .count();
        let code_start = *start + lead;
        let code_end = content_end - trail;
        let executed = executed_mask[code_start..code_end].iter().any(|hit| *hit);
        if executed {
            executed_lines.push(index + 1);
        } else {
            not_executed_lines.push(index + 1);
        }
        line_rows.push(json!({"line": index + 1, "executed": executed}));
    }

    let function_rows: Vec<Value> = functions
        .iter()
        .map(|function| {
            let head = function.ranges.first();
            json!({
                "name": if function.name.is_empty() { "(top-level)" } else { function.name.as_str() },
                "block_coverage": function.block_coverage,
                "executed": head.is_some_and(|range| range.count > 0),
                "call_count": head.map(|range| range.count),
                "start_line": head.map(|range| line_of(&starts, range.start)),
                "end_line": head.map(|range| line_of(&starts, range.end.saturating_sub(1))),
            })
        })
        .collect();

    let mut evidence = Evidence::new("match_js_runtime_code", "javascript");
    evidence.coverage.examined = 2;
    evidence.coverage.total = 2;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(
        Finding::new(
            "js_runtime_code_match",
            Confidence::Derived,
            json!({
                "target_file": target.file_name().map(|n| n.to_string_lossy().into_owned()),
                "target_sha256": sha256_hex(source_text.as_bytes()),
                "coverage_file": coverage_path.file_name().map(|n| n.to_string_lossy().into_owned()),
                "functions": function_rows,
                "function_count": functions.len(),
                "lines": line_rows,
                "executed_lines": executed_lines,
                "not_executed_lines": not_executed_lines,
                "executed_line_count": executed_lines.len(),
                "not_executed_line_count": not_executed_lines.len(),
                "nonblank_line_count": line_rows.len(),
            }),
        )
        .with_limitation(
            "Executed means covered by a count > 0 V8 range in this capture and not overridden by a nested count == 0 range; \
             a line reported not-executed was not seen running in this capture, which is not proof it can never run. \
             V8 offsets are character positions; the line-up is computed over the file's characters.",
        ),
    );
    if wasm_entries > 0 {
        evidence.add_unknown(
            "wasm coverage entries",
            "the coverage document lists WebAssembly script entries; line matching does not apply to them and fathom carries no wasm reader, so they were counted and skipped, never matched",
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const APP_JS: &str = "function add(a, b) { return a + b; }\nfunction neverUsed(a) { return a * 99; }\nconst x = add(2, 3);\nconsole.log(x);\n";

    /// Hand-built V8 coverage for APP_JS: top-level 0..end count 1,
    /// add (chars 0..36) count 1, neverUsed (chars 37..77) count 0.
    fn coverage_json() -> String {
        let total = APP_JS.chars().count();
        format!(
            r#"{{"result": [{{"scriptId": "1", "url": "file:///fixture/app.js", "functions": [
                {{"functionName": "", "isBlockCoverage": true, "ranges": [{{"startOffset": 0, "endOffset": {total}, "count": 1}}]}},
                {{"functionName": "add", "isBlockCoverage": true, "ranges": [{{"startOffset": 0, "endOffset": 36, "count": 1}}]}},
                {{"functionName": "neverUsed", "isBlockCoverage": false, "ranges": [{{"startOffset": 37, "endOffset": 77, "count": 0}}]}}
            ]}}]}}"#
        )
    }

    fn run_match(test_name: &str, app: &str, coverage: &str) -> Result<Value, FathomError> {
        let root = std::env::temp_dir().join(format!(
            "fathom-runtime-match-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let mut file = fs::File::create(root.join("app.js")).unwrap();
        file.write_all(app.as_bytes()).unwrap();
        let mut file = fs::File::create(root.join("coverage.json")).unwrap();
        file.write_all(coverage.as_bytes()).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "target": root.join("app.js").display().to_string(),
            "coverage": root.join("coverage.json").display().to_string(),
        });
        let result = match_js_runtime_code(&Registry::new(), &config, &args);
        fs::remove_dir_all(&root).ok();
        result
    }

    fn facts(value: &Value) -> &Value {
        &value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["kind"] == "js_runtime_code_match")
            .expect("match finding")["facts"]
    }

    #[test]
    fn validation_executed_and_planted_never_lines() {
        let value = run_match("executed-and-planted", APP_JS, &coverage_json()).unwrap();
        let facts = facts(&value);
        assert_eq!(facts["executed_lines"], json!([1, 3, 4]));
        // The planted control: neverUsed's line exists statically
        // and must be reported not-executed.
        assert_eq!(facts["not_executed_lines"], json!([2]));
        let functions = facts["functions"].as_array().unwrap();
        let never = functions
            .iter()
            .find(|f| f["name"] == "neverUsed")
            .expect("neverUsed row");
        assert_eq!(never["executed"], false);
        assert_eq!(never["call_count"], 0);
    }

    #[test]
    fn validation_zero_range_inside_executed_function_clears_its_line() {
        // A three-line function whose middle line sits in a nested
        // count == 0 range (an untaken branch, block coverage).
        let app = "function pick(a) {\n  if (a > 100) { return 1; }\n  return 0; }\nconsole.log(pick(1));\n";
        let chars: Vec<char> = app.chars().collect();
        let branch_start = app.find("if (a").unwrap();
        let branch_end = branch_start + "if (a > 100) { return 1; }".chars().count();
        let total = chars.len();
        let coverage = format!(
            r#"{{"result": [{{"scriptId": "1", "url": "file:///fixture/app.js", "functions": [
                {{"functionName": "", "isBlockCoverage": true, "ranges": [{{"startOffset": 0, "endOffset": {total}, "count": 1}}]}},
                {{"functionName": "pick", "isBlockCoverage": true, "ranges": [
                    {{"startOffset": 0, "endOffset": {}, "count": 1}},
                    {{"startOffset": {branch_start}, "endOffset": {branch_end}, "count": 0}}
                ]}}
            ]}}]}}"#,
            total - "console.log(pick(1));\n".chars().count()
        );
        let value = run_match("zero-range-clears-line", app, &coverage).unwrap();
        let facts = facts(&value);
        assert_eq!(facts["executed_lines"], json!([1, 3, 4]));
        assert_eq!(facts["not_executed_lines"], json!([2]));
    }

    #[test]
    fn adversarial_no_matching_script_entry_is_unsupported() {
        let coverage =
            r#"{"result": [{"scriptId": "9", "url": "file:///other/thing.js", "functions": []}]}"#;
        assert_eq!(
            run_match("no-matching-script", APP_JS, coverage)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedTarget
        );
    }

    #[test]
    fn adversarial_range_past_end_of_file_is_a_typed_error() {
        let coverage = r#"{"result": [{"scriptId": "1", "url": "file:///fixture/app.js", "functions": [
            {"functionName": "", "isBlockCoverage": true, "ranges": [{"startOffset": 0, "endOffset": 99999, "count": 1}]}
        ]}]}"#;
        assert_eq!(
            run_match("range-past-end", APP_JS, coverage)
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn adversarial_inverted_range_is_a_typed_error() {
        let coverage = r#"{"result": [{"scriptId": "1", "url": "file:///fixture/app.js", "functions": [
            {"functionName": "", "isBlockCoverage": true, "ranges": [{"startOffset": 10, "endOffset": 4, "count": 1}]}
        ]}]}"#;
        assert_eq!(
            run_match("inverted-range", APP_JS, coverage)
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn adversarial_non_coverage_json_is_unsupported() {
        assert_eq!(
            run_match("non-coverage-json", APP_JS, r#"{"hello": 1}"#)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedTarget
        );
    }
}
