use chainloader_core::config::ConfigFile;
use chainloader_core::ini::Ini;
use chainloader_core::version::Version;

#[test]
fn ini_dialect() {
    let ini = Ini::parse(
        "# comment\n; another\n[General]\nenabled = true\nkey = a = b\n\n[Other]\nx=1\n",
    )
    .expect("parse");
    assert_eq!(ini.get("General", "enabled"), Some("true"));
    assert_eq!(ini.get("General", "key"), Some("a = b"));
    assert_eq!(ini.get("Other", "x"), Some("1"));
    assert!(Ini::parse("[unterminated\n").is_err());
    assert!(Ini::parse("no equals here\n").is_err());
}

#[test]
fn config_binding_semantics() {
    let ini = Ini::parse("[Logging]\nLogLevels = Fatal, Error\nBad = notabool\nLevel = Verbose\n")
        .expect("parse");
    let mut cfg = ConfigFile::from_ini(ini);
    assert_eq!(
        cfg.bind_list("Logging", "LogLevels", &["Info"]).unwrap(),
        vec!["Fatal".to_string(), "Error".to_string()]
    );
    // Unparseable typed value is a named error, not a silent default.
    assert!(cfg.bind_bool("Logging", "Bad", false).is_err());
    // Acceptable-value list is enforced.
    assert!(
        cfg.bind_enum("Logging", "Level", "Info", &["Info", "Debug"])
            .is_err()
    );
    assert_eq!(
        cfg.bind_enum("Logging", "Missing", "Info", &["Info", "Debug"])
            .unwrap(),
        "Info"
    );
    // Orphaned entries: keys never bound.
    let orphans = cfg.orphaned_entries();
    assert!(orphans.iter().any(|d| d.key == "Bad"));
}

#[test]
fn version_ordering() {
    assert!(Version::parse("1.2").unwrap() == Version::parse("1.2.0").unwrap());
    assert!(Version::parse("1.10.0").unwrap() > Version::parse("1.9.9").unwrap());
    assert!(Version::parse("5.4.23.3").unwrap() > Version::parse("5.4.23").unwrap());
    assert!(Version::parse("x.y").is_none());
    assert!(Version::parse("").is_none());
}
