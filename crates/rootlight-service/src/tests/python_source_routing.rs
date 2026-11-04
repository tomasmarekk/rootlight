//! Dormant Python filenames share admission and language-reporting authority.
//! Contradictory readers remain unresolved unless explicit configuration selects a language.

use super::*;
use rootlight_discovery::LanguageSignal;

fn input(path: &str, signals: &[(&str, LanguageEvidence)]) -> ManifestInput {
    ManifestInput {
        file: FileId::from_bytes([17; 20]),
        path: path.to_owned(),
        content_hash: content_hash(b"source-filename-routing"),
        bytes: 23,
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
fn python_dormant_paths_select_the_same_native_and_reported_language() {
    let service = FirstSliceService::new(2).unwrap();
    let mut missing = service.analyzers.clone();
    assert!(missing.remove("python").is_some());
    for path in [
        "algorithm.py.DISABLED",
        "algorithm.py.DISABLED.txt",
        "algorithm.py.broken.txt",
        "gan.py_tf",
    ] {
        let input = input(path, &[("python", LanguageEvidence::Filename)]);
        assert_eq!(detected_source_language(&input), Some("python"));
        assert_eq!(
            source_language_route(&input, &service.analyzers),
            Some("python")
        );
        assert_eq!(source_language_route(&input, &missing), None);
    }
    let input = input("notes.txt", &[("python", LanguageEvidence::Content)]);
    assert_eq!(detected_source_language(&input), Some("python"));
    assert_eq!(source_language_route(&input, &service.analyzers), None);
}

#[test]
fn python_dormant_reader_conflicts_remain_unresolved_independent_of_available_parsers() {
    let service = FirstSliceService::new(2).unwrap();
    for path in [
        "algorithm.py.DISABLED",
        "algorithm.py.DISABLED.txt",
        "algorithm.py.broken.txt",
        "gan.py_tf",
    ] {
        for evidence in [LanguageEvidence::Content, LanguageEvidence::Shebang] {
            for language in ["bash", "racket", "json-schema"] {
                let input = input(
                    path,
                    &[("python", LanguageEvidence::Filename), (language, evidence)],
                );
                assert_eq!(detected_source_language(&input), None);
                assert_eq!(source_language_route(&input, &service.analyzers), None);
                let mut missing = service.analyzers.clone();
                missing.remove(language);
                assert_eq!(source_language_route(&input, &missing), None);
            }
        }
    }
}

#[test]
fn source_filename_configuration_precedes_conflicts_and_missing_parsers() {
    let service = FirstSliceService::new(2).unwrap();
    for language in ["python", "json", "unavailable-language"] {
        let input = input(
            "algorithm.py.DISABLED.txt",
            &[
                ("python", LanguageEvidence::Filename),
                ("bash", LanguageEvidence::Shebang),
                (language, LanguageEvidence::Configuration),
            ],
        );
        assert_eq!(detected_source_language(&input), Some(language));
        assert_eq!(
            source_language_route(&input, &service.analyzers),
            service.analyzers.contains_key(language).then_some(language)
        );
    }
    let mut missing = service.analyzers.clone();
    assert!(missing.remove("toml").is_some());
    let input = input("uv.lock", &[("python", LanguageEvidence::Content)]);
    assert_eq!(detected_source_language(&input), Some("toml"));
    assert_eq!(
        source_language_route(&input, &service.analyzers),
        Some("toml")
    );
    assert_eq!(source_language_route(&input, &missing), None);
}
