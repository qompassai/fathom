//! `compare_motion_to_bar` — a measured motion document against a
//! written bar (`motion-bar/1`), quantity by quantity.
//!
//! A bar is the durable output of a reference study: each quantity
//! names where it lives in a measure document (an RFC 6901 JSON
//! pointer), the target value, a tolerance, and where the target came
//! from (source, range, method, the source measure's digest). Pixel
//! art's derived bars carry their derivation rule beside the number.
//! The compare reads the measure of our own render at each pointer
//! and reports pass / fail / missing / non_numeric with deltas.
//!
//! Both measure producers are accepted: fathom's video instrument
//! (`fathom-motion-measure/1`) and spina's authored-timeline
//! statistics (`spina-motion-measure/1`), which share field names, so
//! a video-measured bar and a data-read bar compare the same way.
//!
//! This is a numeric proxy, never a visual verdict: it supports a
//! verdict pack and the eye decides. A missing or non-numeric value
//! is never a pass. Pure and deterministic: no files are read, and
//! the same inputs give the same bytes.

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::registry::Registry;

pub const BAR_SCHEMA: &str = "motion-bar/1";
pub const COMPARE_SCHEMA: &str = "fathom-motion-compare/1";
/// Measure documents a bar can be compared against.
pub const MEASURE_SCHEMAS: [&str; 2] = ["fathom-motion-measure/1", "spina-motion-measure/1"];
/// Quantities per bar.
const QUANTITIES_MAX: usize = 256;

const PROXY_NOTE: &str = "numeric proxy only: supports a verdict pack, never replaces the eye";

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn round6(value: f64) -> f64 {
    (value * 1e6).round() / 1e6
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tolerance {
    Abs(f64),
    Rel(f64),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Quantity {
    pub name: String,
    pub path: String,
    pub target: f64,
    pub tolerance: Tolerance,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bar {
    pub medium: String,
    pub subject: String,
    pub quantities: Vec<Quantity>,
}

fn nonempty_str<'a>(value: &'a Value, key: &str, owner: &str) -> Result<&'a str, FathomError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(format!("{owner}: '{key}' must be a non-empty string")))
}

fn finite_nonneg(value: &Value, owner: &str, key: &str) -> Result<f64, FathomError> {
    value
        .as_f64()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| {
            invalid(format!(
                "{owner}: tolerance '{key}' must be a finite number >= 0"
            ))
        })
}

fn parse_tolerance(entry: &Value, owner: &str) -> Result<Tolerance, FathomError> {
    let tol = entry
        .get("tolerance")
        .filter(|t| t.is_object())
        .ok_or_else(|| {
            invalid(format!(
                "{owner}: 'tolerance' {{abs}} or {{rel}} is required"
            ))
        })?;
    match (tol.get("abs"), tol.get("rel")) {
        (Some(a), None) => Ok(Tolerance::Abs(finite_nonneg(a, owner, "abs")?)),
        (None, Some(r)) => Ok(Tolerance::Rel(finite_nonneg(r, owner, "rel")?)),
        (Some(_), Some(_)) => Err(invalid(format!(
            "{owner}: tolerance sets both 'abs' and 'rel'; set exactly one"
        ))),
        (None, None) => Err(invalid(format!(
            "{owner}: tolerance sets neither 'abs' nor 'rel'"
        ))),
    }
}

fn parse_quantity(entry: &Value, index: usize) -> Result<Quantity, FathomError> {
    let at = format!("quantities[{index}]");
    let name = nonempty_str(entry, "name", &at)?.to_owned();
    let owner = format!("quantity '{name}'");
    let path = entry
        .get("path")
        .and_then(Value::as_str)
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| {
            invalid(format!(
                "{owner}: 'path' must be an absolute JSON pointer (starts with '/')"
            ))
        })?
        .to_owned();
    let target = entry
        .get("target")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .ok_or_else(|| invalid(format!("{owner}: 'target' must be a finite number")))?;
    let tolerance = parse_tolerance(entry, &owner)?;
    let provenance = entry
        .get("provenance")
        .filter(|p| p.is_object())
        .ok_or_else(|| invalid(format!("{owner}: 'provenance' is required")))?;
    let prov_owner = format!("{owner} provenance");
    for key in ["source", "range", "method"] {
        nonempty_str(provenance, key, &prov_owner)?;
    }
    let digest = nonempty_str(provenance, "measure_digest", &prov_owner)?;
    if !digest.starts_with("sha256:") {
        return Err(invalid(format!(
            "{prov_owner}: 'measure_digest' must be 'sha256:<hex>'"
        )));
    }
    let derivation_ok = |d: &Value| d.as_str().is_some_and(|s| !s.trim().is_empty());
    if entry.get("derivation").is_some_and(|d| !derivation_ok(d)) {
        return Err(invalid(format!(
            "{owner}: 'derivation', when present, must be a non-empty string"
        )));
    }
    Ok(Quantity {
        name,
        path,
        target,
        tolerance,
    })
}

/// Parse and validate a `motion-bar/1` document. Every refusal names
/// the field and the quantity it concerns.
pub fn parse_bar(doc: &Value) -> Result<Bar, FathomError> {
    if doc.get("schema").and_then(Value::as_str) != Some(BAR_SCHEMA) {
        return Err(invalid(format!("bar: 'schema' must be \"{BAR_SCHEMA}\"")));
    }
    let medium = nonempty_str(doc, "medium", "bar")?.to_owned();
    let subject = nonempty_str(doc, "subject", "bar")?.to_owned();
    let entries = doc
        .get("quantities")
        .and_then(Value::as_array)
        .filter(|q| !q.is_empty())
        .ok_or_else(|| invalid("bar: 'quantities' must be a non-empty array"))?;
    if entries.len() > QUANTITIES_MAX {
        return Err(invalid(format!(
            "bar: {} quantities (max {QUANTITIES_MAX})",
            entries.len()
        )));
    }
    let mut quantities: Vec<Quantity> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let quantity = parse_quantity(entry, index)?;
        if quantities.iter().any(|q| q.name == quantity.name) {
            return Err(invalid(format!(
                "bar: duplicate quantity name '{}'",
                quantity.name
            )));
        }
        quantities.push(quantity);
    }
    assert!(!quantities.is_empty() && quantities.len() <= QUANTITIES_MAX);
    Ok(Bar {
        medium,
        subject,
        quantities,
    })
}

fn check_measure(measure: &Value) -> Result<(), FathomError> {
    let schema = measure.get("schema").and_then(Value::as_str);
    if !schema.is_some_and(|s| MEASURE_SCHEMAS.contains(&s)) {
        return Err(invalid(format!(
            "measure: 'schema' must be one of {MEASURE_SCHEMAS:?}"
        )));
    }
    Ok(())
}

fn judge(quantity: &Quantity, measure: &Value) -> Value {
    let (tol_kind, tol_value) = match quantity.tolerance {
        Tolerance::Abs(v) => ("abs", v),
        Tolerance::Rel(v) => ("rel", v),
    };
    let mut row = json!({
        "name": quantity.name,
        "path": quantity.path,
        "target": quantity.target,
        "tolerance": {tol_kind: tol_value},
    });
    let Some(found) = measure.pointer(&quantity.path) else {
        row["verdict"] = json!("missing");
        return row;
    };
    // serde_json holds no NaN or infinity (they serialise as null),
    // so a non-finite measurement arrives here as non-numeric.
    let Some(measured) = found.as_f64().filter(|v| v.is_finite()) else {
        row["verdict"] = json!("non_numeric");
        row["measured"] = found.clone();
        return row;
    };
    let delta = measured - quantity.target;
    let delta_rel = (quantity.target != 0.0).then(|| delta / quantity.target.abs());
    let allowed = match quantity.tolerance {
        Tolerance::Abs(v) => v,
        Tolerance::Rel(v) => v * quantity.target.abs(),
    };
    row["measured"] = json!(measured);
    row["delta"] = json!(round6(delta));
    row["delta_rel"] = delta_rel.map_or(Value::Null, |r| json!(round6(r)));
    row["verdict"] = json!(if delta.abs() <= allowed {
        "pass"
    } else {
        "fail"
    });
    row
}

/// Compare one measure document against one bar. Pure and
/// deterministic.
pub fn compare(measure: &Value, bar_doc: &Value) -> Result<Value, FathomError> {
    check_measure(measure)?;
    let bar = parse_bar(bar_doc)?;
    let results: Vec<Value> = bar.quantities.iter().map(|q| judge(q, measure)).collect();
    let count = |verdict: &str| results.iter().filter(|r| r["verdict"] == verdict).count();
    let counts = json!({
        "total": results.len(),
        "pass": count("pass"),
        "fail": count("fail"),
        "missing": count("missing"),
        "non_numeric": count("non_numeric"),
    });
    let bar_digest = sha256_hex(&serde_json::to_vec(bar_doc).unwrap_or_default());
    let mut body = json!({
        "schema": COMPARE_SCHEMA,
        "note": PROXY_NOTE,
        "bar": {
            "medium": bar.medium,
            "subject": bar.subject,
            "digest": format!("sha256:{bar_digest}"),
        },
        "measure": {
            "schema": measure["schema"],
            "digest": measure.get("digest").cloned().unwrap_or(Value::Null),
        },
        "all_pass": counts["pass"] == counts["total"],
        "counts": counts,
        "results": results,
    });
    let digest = sha256_hex(&serde_json::to_vec(&body).unwrap_or_default());
    body["digest"] = json!(format!("sha256:{digest}"));
    Ok(body)
}

/// `compare_motion_to_bar`: both documents arrive inline; nothing is
/// read from disk.
pub fn compare_motion_to_bar(
    _registry: &Registry,
    _config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let measure = args
        .get("measure")
        .filter(|m| m.is_object())
        .ok_or_else(|| invalid("argument 'measure' (a measure document object) is required"))?;
    let bar = args
        .get("bar")
        .filter(|b| b.is_object())
        .ok_or_else(|| invalid("argument 'bar' (a motion-bar/1 document object) is required"))?;
    compare(measure, bar)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real fathom-motion-measure/1 document: G1 run on the
    /// synthetic damped-spring fixture (its own battery's spring A).
    fn spring_measure() -> Value {
        crate::motion_measure::tests::fixture_spring_measure()
    }

    fn quantity(name: &str, path: &str, target: f64, tol: Value) -> Value {
        json!({
            "name": name, "path": path, "target": target, "tolerance": tol,
            "provenance": {"source": "synthetic spring A", "range": "0s+4s",
                "method": "fathom measure_reference_motion", "measure_digest": "sha256:00"},
        })
    }

    fn bar(quantities: Vec<Value>) -> Value {
        json!({"schema": BAR_SCHEMA, "medium": "live2d-style", "subject": "fixture",
            "quantities": quantities})
    }

    /// A bar whose every target is read from `measure` itself.
    fn self_bar(measure: &Value) -> Value {
        let paths = [
            "/regions/hair/oscillation/period_ms",
            "/regions/hair/oscillation/damping_ratio",
            "/regions/hair/oscillation/natural_omega_rad_s",
            "/regions/hair/drift_px_per_s",
            "/cadence/effective_fps",
        ];
        bar(paths
            .iter()
            .map(|p| {
                let target = measure
                    .pointer(p)
                    .and_then(Value::as_f64)
                    .expect("fixture value");
                quantity(p, p, target, json!({"rel": 0.02}))
            })
            .collect())
    }

    fn verdicts(out: &Value) -> Vec<(String, String)> {
        out["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().to_owned(),
                    r["verdict"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    fn refusal(doc: &Value) -> String {
        parse_bar(doc).expect_err("must be refused").to_string()
    }

    // --- validation ---

    #[test]
    fn a_bar_compared_with_its_own_source_measure_passes_every_quantity() {
        let measure = spring_measure();
        let out = compare(&measure, &self_bar(&measure)).unwrap();
        println!("G3 self-compare counts={}", out["counts"]);
        assert_eq!(out["counts"]["total"], 5);
        assert_eq!(out["counts"]["pass"], 5);
        assert_eq!(out["all_pass"], true);
    }

    #[test]
    fn abs_and_rel_tolerances_are_inclusive_at_the_boundary() {
        let measure = json!({"schema": "fathom-motion-measure/1", "a": 816.0, "b": 10.5});
        let doc = bar(vec![
            quantity("rel_edge", "/a", 800.0, json!({"rel": 0.02})),
            quantity("rel_over", "/a", 800.0, json!({"rel": 0.019})),
            quantity("abs_edge", "/b", 10.0, json!({"abs": 0.5})),
            quantity("abs_over", "/b", 10.0, json!({"abs": 0.25})),
        ]);
        let v = verdicts(&compare(&measure, &doc).unwrap());
        let want = [
            ("rel_edge", "pass"),
            ("rel_over", "fail"),
            ("abs_edge", "pass"),
            ("abs_over", "fail"),
        ];
        for ((name, verdict), (wn, wv)) in v.iter().zip(want) {
            assert_eq!((name.as_str(), verdict.as_str()), (wn, wv));
        }
    }

    #[test]
    fn results_follow_bar_order_and_carry_signed_deltas() {
        let measure = json!({"schema": "fathom-motion-measure/1", "x": 90.0, "y": 110.0});
        let doc = bar(vec![
            quantity("z_second_alpha", "/y", 100.0, json!({"rel": 0.5})),
            quantity("a_first_alpha", "/x", 100.0, json!({"rel": 0.5})),
        ]);
        let out = compare(&measure, &doc).unwrap();
        let names: Vec<_> = verdicts(&out).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["z_second_alpha", "a_first_alpha"]);
        assert_eq!(out["results"][0]["delta"], 10.0);
        assert_eq!(out["results"][0]["delta_rel"], 0.1);
        assert_eq!(out["results"][1]["delta"], -10.0);
    }

    #[test]
    fn the_compare_is_byte_identical_across_runs() {
        let measure = spring_measure();
        let doc = self_bar(&measure);
        let a = serde_json::to_vec(&compare(&measure, &doc).unwrap()).unwrap();
        let b = serde_json::to_vec(&compare(&measure, &doc).unwrap()).unwrap();
        println!("G3 twin sha256 a={} b={}", sha256_hex(&a), sha256_hex(&b));
        assert_eq!(a, b);
    }

    #[test]
    fn a_spina_measure_and_a_derivation_rule_are_accepted() {
        let measure = json!({"schema": "spina-motion-measure/1",
            "animations": {"sway": {"bones": {"tail": {"rotate": {"oscillation": {"period_ms": 1200.0}}}}}}});
        let mut q = quantity(
            "tail_period",
            "/animations/sway/bones/tail/rotate/oscillation/period_ms",
            1200.0,
            json!({"abs": 0.0}),
        );
        q["derivation"] = json!("pixel: period kept; steps quantised to whole pixels");
        let out = compare(&measure, &bar(vec![q])).unwrap();
        assert_eq!(out["all_pass"], true);
        assert_eq!(out["measure"]["schema"], "spina-motion-measure/1");
    }

    // --- adversarial ---

    #[test]
    fn a_perturbed_measure_fails_on_exactly_the_perturbed_quantities() {
        let measure = spring_measure();
        let doc = self_bar(&measure);
        let mut perturbed = measure.clone();
        for p in [
            "/regions/hair/oscillation/damping_ratio",
            "/cadence/effective_fps",
        ] {
            let v = perturbed.pointer(p).and_then(Value::as_f64).unwrap();
            *perturbed.pointer_mut(p).unwrap() = json!(v * 1.10);
        }
        let out = compare(&perturbed, &doc).unwrap();
        let failed: Vec<_> = verdicts(&out)
            .into_iter()
            .filter(|(_, v)| v != "pass")
            .collect();
        assert_eq!(
            failed,
            [
                (
                    "/regions/hair/oscillation/damping_ratio".to_owned(),
                    "fail".to_owned()
                ),
                ("/cadence/effective_fps".to_owned(), "fail".to_owned()),
            ]
        );
        assert_eq!(out["all_pass"], false);
    }

    #[test]
    fn a_missing_path_is_missing_never_pass() {
        let measure = spring_measure();
        let doc = bar(vec![quantity(
            "ghost",
            "/regions/nope/oscillation/period_ms",
            0.0,
            json!({"abs": 1e9}),
        )]);
        let out = compare(&measure, &doc).unwrap();
        assert_eq!(verdicts(&out)[0].1, "missing");
        assert_eq!(out["counts"]["pass"], 0);
        assert_eq!(out["all_pass"], false);
    }

    #[test]
    fn a_string_null_or_nan_value_is_non_numeric_never_pass() {
        // json! turns NaN into null: the path a non-finite measurement takes.
        let measure = json!({"schema": "fathom-motion-measure/1",
            "s": "periodic", "n": null, "nan": f64::NAN, "o": {"period_ms": 1.0}});
        let doc = bar(["/s", "/n", "/nan", "/o"]
            .iter()
            .map(|p| quantity(p, p, 0.0, json!({"abs": 1e9})))
            .collect());
        let out = compare(&measure, &doc).unwrap();
        assert!(verdicts(&out).iter().all(|(_, v)| v == "non_numeric"));
        assert_eq!(out["counts"]["non_numeric"], 4);
    }

    #[test]
    fn an_unknown_measure_schema_is_refused() {
        let err = compare(
            &json!({"schema": "something/9"}),
            &self_bar(&spring_measure()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("measure: 'schema'"), "{err}");
    }

    #[test]
    fn bar_shape_errors_are_refused_by_name() {
        let ok = quantity("q", "/a", 1.0, json!({"rel": 0.1}));
        let mut cases: Vec<(Value, &str)> = vec![
            (
                json!({"schema": "motion-bar/2", "medium": "m", "subject": "s", "quantities": [ok]}),
                "'schema'",
            ),
            (
                json!({"schema": BAR_SCHEMA, "medium": "", "subject": "s", "quantities": [ok]}),
                "'medium'",
            ),
            (bar(vec![]), "'quantities'"),
            (
                bar(vec![ok.clone(), ok.clone()]),
                "duplicate quantity name 'q'",
            ),
        ];
        let mutate = |f: &dyn Fn(&mut Value)| {
            let mut q = ok.clone();
            f(&mut q);
            bar(vec![q])
        };
        cases.push((mutate(&|q| q["target"] = json!("800")), "'target'"));
        cases.push((
            mutate(&|q| q["path"] = json!("regions/a")),
            "absolute JSON pointer",
        ));
        cases.push((
            mutate(&|q| q["tolerance"] = json!({"rel": -0.1})),
            "tolerance 'rel'",
        ));
        cases.push((
            mutate(&|q| q["tolerance"] = json!({"abs": 1, "rel": 0.1})),
            "both 'abs' and 'rel'",
        ));
        cases.push((
            mutate(&|q| q["tolerance"] = json!({})),
            "neither 'abs' nor 'rel'",
        ));
        cases.push((
            mutate(&|q| q["provenance"]["source"] = json!("")),
            "'source'",
        ));
        cases.push((
            mutate(&|q| q["provenance"]["measure_digest"] = json!("md5:1")),
            "'measure_digest'",
        ));
        cases.push((mutate(&|q| q["derivation"] = json!(7)), "'derivation'"));
        for (doc, needle) in cases {
            let err = refusal(&doc);
            assert!(err.contains(needle), "expected {needle:?} in {err:?}");
        }
    }

    #[test]
    fn the_tool_refuses_missing_or_non_object_arguments() {
        let reg = Registry::default();
        let cfg = Config::restrictive_default();
        for args in [
            json!({}),
            json!({"measure": spring_measure()}),
            json!({"measure": "x", "bar": {}}),
        ] {
            assert!(compare_motion_to_bar(&reg, &cfg, &args).is_err(), "{args}");
        }
    }
}
