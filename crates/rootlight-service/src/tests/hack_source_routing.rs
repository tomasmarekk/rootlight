//! Native Hack admission and reporting share authored filename/header evidence.
//! Missing analyzers or conflicting readers cannot fall back to the PHP default.

use super::*;
use rootlight_discovery::LanguageSignal;

fn input(path: &str, signals: &[(&str, LanguageEvidence)]) -> ManifestInput {
    ManifestInput {
        file: FileId::from_bytes([41; 20]),
        path: path.to_owned(),
        content_hash: content_hash(b"hack-routing-source"),
        bytes: 19,
        encoding: "utf-8".to_owned(),
        class: InputClass::Source,
        language_signals: signals
            .iter()
            .map(|(language, evidence)| LanguageSignal {
                language: (*language).to_owned(),
                evidence: *evidence,
            })
            .collect(),
        project_language_witnesses: Vec::new(),
        decisive_rule: None,
    }
}

#[test]
fn hack_extension_and_authored_php_header_select_the_same_native_and_reported_language() {
    let service = FirstSliceService::new(2).unwrap();
    let mut missing = service.analyzers.clone();
    assert!(missing.remove("hack").is_some());
    for input in [
        input("Node.hack", &[("hack", LanguageEvidence::Extension)]),
        input(
            "DormField.php",
            &[
                ("php", LanguageEvidence::Extension),
                ("hack", LanguageEvidence::Content),
            ],
        ),
    ] {
        assert_eq!(detected_source_language(&input), Some("hack"));
        assert_eq!(
            source_language_route(&input, &service.analyzers),
            Some("hack")
        );
        assert_eq!(
            supported_source_language(&input, &service.analyzers),
            Some("hack")
        );
        assert_eq!(source_language_route(&input, &missing), None);
    }
    let php = input("ordinary.php", &[("php", LanguageEvidence::Extension)]);
    assert_eq!(detected_source_language(&php), Some("php"));
    assert_eq!(source_language_route(&php, &service.analyzers), Some("php"));
}

#[test]
fn hack_conflicting_readers_remain_unresolved_independent_of_available_parsers() {
    let service = FirstSliceService::new(2).unwrap();
    for path in ["Node.hack", "DormField.php"] {
        for evidence in [LanguageEvidence::Content, LanguageEvidence::Shebang] {
            for foreign in ["cpp", "python", "php", "racket"] {
                let mut claims = vec![("hack", LanguageEvidence::Content), (foreign, evidence)];
                claims.push(if path.ends_with(".php") {
                    ("php", LanguageEvidence::Extension)
                } else {
                    ("hack", LanguageEvidence::Extension)
                });
                let input = input(path, &claims);
                assert_eq!(detected_source_language(&input), None, "{path}/{foreign}");
                assert_eq!(source_language_route(&input, &service.analyzers), None);
                let mut missing = service.analyzers.clone();
                missing.remove(foreign);
                assert_eq!(source_language_route(&input, &missing), None);
            }
        }
    }
}

#[test]
fn hack_configuration_and_encoding_boundaries_precede_native_admission() {
    let service = FirstSliceService::new(2).unwrap();
    for path in ["Node.hack", "DormField.php"] {
        for configured in ["json", "php", "unavailable-language"] {
            let input = input(
                path,
                &[
                    ("hack", LanguageEvidence::Content),
                    ("python", LanguageEvidence::Shebang),
                    (configured, LanguageEvidence::Configuration),
                ],
            );
            assert_eq!(detected_source_language(&input), Some(configured));
            assert_eq!(
                source_language_route(&input, &service.analyzers),
                service
                    .analyzers
                    .contains_key(configured)
                    .then_some(configured)
            );
        }
    }
    let mut opaque = input(
        "DormField.php",
        &[
            ("php", LanguageEvidence::Extension),
            ("hack", LanguageEvidence::Content),
        ],
    );
    for encoding in ["bytes", "binary", "unsupported"] {
        opaque.encoding = encoding.to_owned();
        assert_eq!(detected_source_language(&opaque), None);
        assert_eq!(source_language_route(&opaque, &service.analyzers), None);
        assert_eq!(supported_source_language(&opaque, &service.analyzers), None);
    }
    let headerless = input("unknown.php", &[("hack", LanguageEvidence::Extension)]);
    assert_eq!(
        source_language_route(&headerless, &service.analyzers),
        Some("php")
    );
}
