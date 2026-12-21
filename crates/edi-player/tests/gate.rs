//! Gate tests: fixture funscripts -> exact emitted command streams,
//! plus adversarial validation cases. Half validation / half adversarial.

use edi_player::{
    Axis, Funscript, ParseError, RecordingSink, ScriptSet, emit_stream, parse_definitions,
};

fn stream(set: &ScriptSet, rate_ms: i64) -> Vec<(i64, String, i64)> {
    let mut sink = RecordingSink::default();
    emit_stream(set, rate_ms, &mut sink);
    sink.commands
        .iter()
        .map(|c| (c.at_ms, c.axis.0.clone(), c.pos))
        .collect()
}

fn set_from(name: &str, text: &str) -> ScriptSet {
    ScriptSet::from_files([(name.to_string(), text.to_string())]).unwrap()
}

const RAMP: &str = include_str!("../fixtures/ramp.funscript");
const SPARSE: &str = include_str!("../fixtures/sparse.funscript");
const MULTI_MAIN: &str = include_str!("../fixtures/multi.funscript");
const MULTI_TWIST: &str = include_str!("../fixtures/multi.twist.funscript");

// ---------- validation-half: exact streams ----------

#[test]
fn ramp_exact_stream() {
    let set = set_from("ramp.funscript", RAMP);
    let got = stream(&set, 100);
    let want: Vec<(i64, String, i64)> = (0..=10)
        .map(|i| (i * 100, "L0".to_string(), i * 10))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn sparse_exact_stream_with_holds() {
    let set = set_from("sparse.funscript", SPARSE);
    let got = stream(&set, 500);
    assert_eq!(
        got,
        vec![
            (0, "L0".to_string(), 20),
            (1000, "L0".to_string(), 50),
            (1500, "L0".to_string(), 80),
        ]
    );
}

#[test]
fn multi_axis_merge_exact_stream() {
    let set = ScriptSet::from_files([
        ("multi.funscript".to_string(), MULTI_MAIN.to_string()),
        ("multi.twist.funscript".to_string(), MULTI_TWIST.to_string()),
    ])
    .unwrap();
    let got = stream(&set, 250);
    assert_eq!(
        got,
        vec![
            (0, "L0".to_string(), 0),
            (0, "R0".to_string(), 50),
            (250, "L0".to_string(), 25),
            (500, "L0".to_string(), 50),
            (750, "L0".to_string(), 75),
            (750, "R0".to_string(), 25),
            (1000, "L0".to_string(), 100),
            (1000, "R0".to_string(), 0),
        ]
    );
}

#[test]
fn interpolation_rounds_to_nearest() {
    let s = Funscript::parse(r#"{"actions":[{"at":0,"pos":0},{"at":3,"pos":100}]}"#).unwrap();
    assert_eq!(s.position_at(1), Some(33));
    assert_eq!(s.position_at(2), Some(67));
}

#[test]
fn inverted_flips_positions() {
    let s =
        Funscript::parse(r#"{"inverted":true,"actions":[{"at":0,"pos":0},{"at":1000,"pos":100}]}"#)
            .unwrap();
    assert_eq!(s.position_at(0), Some(100));
    assert_eq!(s.position_at(500), Some(50));
    assert_eq!(s.position_at(1000), Some(0));
}

#[test]
fn axis_from_file_name() {
    assert_eq!(
        Axis::from_file_name("clip.funscript").unwrap().1,
        Axis("L0".into())
    );
    assert_eq!(
        Axis::from_file_name("clip.surge.funscript").unwrap().1,
        Axis("L1".into())
    );
    assert_eq!(
        Axis::from_file_name("clip.twist.funscript").unwrap().1,
        Axis("R0".into())
    );
    assert_eq!(
        Axis::from_file_name("clip.weird.funscript").unwrap().1,
        Axis("weird".into())
    );
    assert_eq!(Axis::from_file_name("clip.txt"), None);
}

#[test]
fn definitions_parse() {
    let defs = parse_definitions("Name,File,Note\nScene One,001a_1.funscript,x\n").unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].name, "Scene One");
    assert_eq!(defs[0].file, "001a_1.funscript");
    assert_eq!(defs[0].extra, vec!["x".to_string()]);
    assert!(parse_definitions("File,Name\na,b\n").is_err());
}

// ---------- adversarial-half ----------

#[test]
fn unsorted_actions_rejected() {
    let err =
        Funscript::parse(r#"{"actions":[{"at":1000,"pos":0},{"at":500,"pos":10}]}"#).unwrap_err();
    assert_eq!(err, ParseError::UnsortedActions { index: 1 });
}

#[test]
fn duplicate_timestamp_rejected() {
    let err =
        Funscript::parse(r#"{"actions":[{"at":100,"pos":0},{"at":100,"pos":10}]}"#).unwrap_err();
    assert_eq!(err, ParseError::DuplicateTimestamp { at_ms: 100 });
}

#[test]
fn pos_out_of_range_rejected() {
    assert_eq!(
        Funscript::parse(r#"{"actions":[{"at":0,"pos":101}]}"#).unwrap_err(),
        ParseError::PositionOutOfRange { at_ms: 0, pos: 101 }
    );
    assert_eq!(
        Funscript::parse(r#"{"actions":[{"at":0,"pos":-1}]}"#).unwrap_err(),
        ParseError::PositionOutOfRange { at_ms: 0, pos: -1 }
    );
}

#[test]
fn negative_timestamp_rejected() {
    assert_eq!(
        Funscript::parse(r#"{"actions":[{"at":-5,"pos":0}]}"#).unwrap_err(),
        ParseError::NegativeTimestamp { at_ms: -5 }
    );
}

#[test]
fn empty_actions_play_as_silence() {
    let s = Funscript::parse(r#"{"actions":[]}"#).unwrap();
    assert_eq!(s.position_at(0), None);
    let mut set = ScriptSet::new();
    set.add(Axis::main(), s).unwrap();
    assert!(stream(&set, 100).is_empty());
}

#[test]
fn malformed_documents_rejected() {
    assert!(Funscript::parse("not json").is_err());
    assert!(Funscript::parse(r#"{"version":"1.0"}"#).is_err()); // no actions
    assert!(Funscript::parse(r#"{"actions":[{"at":0}]}"#).is_err()); // no pos
    assert!(Funscript::parse(r#"{"actions":[{"at":0,"pos":0}],}"#).is_err()); // trailing comma
}

#[test]
fn duplicate_axis_in_set_rejected() {
    let dup = ScriptSet::from_files([
        ("a.funscript".to_string(), RAMP.to_string()),
        ("b.funscript".to_string(), RAMP.to_string()),
    ]);
    assert!(dup.is_err());
}
