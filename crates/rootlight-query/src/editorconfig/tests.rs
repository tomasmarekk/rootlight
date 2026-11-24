//! Verify generation-bound EditorConfig winners at the admitted source boundary.
//! All directory observations are explicit inputs to the adapter.

use super::*;

const VUE: &[u8] =
    include_bytes!("../../../rootlight-discovery/tests/fixtures/editorconfig/vue.editorconfig");

fn identity() -> EditorConfigGeneration {
    EditorConfigGeneration {
        repository: RepositoryId::from_bytes([1; 16]),
        generation: GenerationId::from_bytes([2; 20]),
    }
}

fn path(value: &str) -> RelativePath {
    RelativePath::parse(Path::new(value)).unwrap()
}

fn source(path: &RelativePath, bytes: &[u8], generation: EditorConfigGeneration) -> SourceRef {
    let file = derive_file(FileIdentity {
        repository: generation.repository,
        path_identity: path.identity_bytes(),
    })
    .id();
    SourceRef::new(
        generation.repository,
        generation.generation,
        SourceSpan::new(file, 0, u64::try_from(bytes.len()).unwrap()).unwrap(),
        content_hash(bytes),
        None,
    )
}

fn present<'a>(
    directory: &'a str,
    path: &'a RelativePath,
    source: &'a SourceRef,
    bytes: &'a [u8],
) -> EditorConfigAncestor<'a> {
    EditorConfigAncestor {
        directory,
        slot: EditorConfigSlot::Present {
            path,
            source,
            bytes,
        },
    }
}

fn absent(directory: &str) -> EditorConfigAncestor<'_> {
    EditorConfigAncestor {
        directory,
        slot: EditorConfigSlot::Absent,
    }
}

fn coords(source: &SourceRef) -> (u64, u64) {
    (source.span().start_byte(), source.span().end_byte())
}

fn widths(value: u32) -> EditorConfigValue {
    EditorConfigValue::Columns(NonZeroU32::new(value).unwrap())
}

#[test]
fn generation_bound_vue_winners_keep_written_and_derived_physical_ranges() {
    let generation = identity();
    let config_path = path(".editorconfig");
    let config = source(&config_path, VUE, generation);
    let root = present("", &config_path, &config, VUE);
    let entries = [root, absent("src"), absent("src/compiler")];
    for (target, markdown, value_ranges) in [
        ("src/compiler/example.md", true, [(219, 224), (253, 258)]),
        ("src/compiler/example.ts", false, [(147, 151), (180, 184)]),
    ] {
        let settings = evaluate_editorconfig(
            &path(target),
            generation,
            &entries,
            EditorConfigBoundary::RepositoryRoot,
        )
        .unwrap();
        assert_eq!(settings.properties.len(), 7);
        let root_stop = settings.root.unwrap();
        assert_eq!(
            (coords(&root_stop.key), coords(&root_stop.value)),
            ((30, 34), (37, 41))
        );
        assert_eq!(root_stop.section, None);
        for (name, expected_range) in ["insert_final_newline", "trim_trailing_whitespace"]
            .into_iter()
            .zip(value_ranges)
        {
            let setting = &settings.properties[name];
            assert_eq!(setting.value, EditorConfigValue::Boolean(!markdown));
            assert_eq!(coords(&setting.evidence.value), expected_range);
            assert_eq!(setting.evidence.value.content_hash(), config.content_hash());
            assert_eq!(setting.evidence.value.span().file(), config.span().file());
            assert_eq!(setting.evidence.value.generation(), generation.generation);
        }
        let indent = &settings.properties["indent_size"];
        let tab = &settings.properties["tab_width"];
        assert_eq!(tab.value, widths(2));
        assert_eq!(tab.evidence, indent.evidence);
        assert_eq!(
            tab.derivation,
            Some(EditorConfigDerivation::TabWidthFromIndentSize)
        );
        assert_eq!(coords(&tab.evidence.value), (103, 104));
        let wire = serde_json::to_value(tab).unwrap();
        assert_eq!(
            wire["value"],
            serde_json::json!({"kind":"columns","value":2})
        );
        assert_eq!(wire["evidence"]["value"]["span"]["start_byte"], 103);
    }
}

#[test]
fn configuration_authority_rejects_wrong_locator_hash_generation_and_partial_span() {
    let generation = identity();
    let physical = path(".editorconfig");
    let wrong_path = path("foreign/.editorconfig");
    let tracked = source(&physical, VUE, generation);
    let elsewhere = source(&wrong_path, VUE, generation);
    let stale = source(
        &physical,
        VUE,
        EditorConfigGeneration {
            generation: GenerationId::from_bytes([3; 20]),
            ..generation
        },
    );
    let partial = SourceRef::new(
        tracked.repository(),
        tracked.generation(),
        SourceSpan::new(tracked.span().file(), 1, tracked.span().end_byte()).unwrap(),
        tracked.content_hash(),
        None,
    );
    let mut edit = VUE.to_vec();
    edit[103] = b'4';
    for root in [
        present("", &physical, &tracked, &edit),
        present("", &wrong_path, &elsewhere, VUE),
        present("", &physical, &stale, VUE),
        present("", &physical, &partial, VUE),
    ] {
        let result = evaluate_editorconfig(
            &path("main.ts"),
            generation,
            &[root],
            EditorConfigBoundary::RepositoryRoot,
        );
        assert_eq!(
            result,
            Err(EditorConfigUnknown::Unavailable {
                directory: String::new(),
                reason: EditorConfigUnavailable::NotAdmitted
            })
        );
    }
}

#[test]
fn nearer_root_stops_unknown_outer_slots_only_after_authority_and_syntax_checks() {
    let generation = identity();
    let physical = path("src/.editorconfig");
    let bytes = b"ROOT = TRUE\r\n[*]\nindent_style=tab\ntab_width=8\n";
    let tracked = source(&physical, bytes, generation);
    let unknown = EditorConfigAncestor {
        directory: "",
        slot: EditorConfigSlot::Unavailable(EditorConfigUnavailable::Unobserved),
    };
    let nearer = present("src", &physical, &tracked, bytes);
    assert!(editorconfig_has_root_stop(bytes));
    assert!(!editorconfig_has_root_stop(
        b"root=true\nroot=false\n[*]\nroot=true\n"
    ));
    let settings = evaluate_editorconfig(
        &path("src/main.ts"),
        generation,
        &[unknown, nearer],
        EditorConfigBoundary::RepositoryRoot,
    )
    .unwrap();
    let indent = &settings.properties["indent_size"];
    assert_eq!(indent.value, widths(8));
    let Some(EditorConfigDerivation::IndentSizeFromTabWidth { tab_request }) = &indent.derivation
    else {
        panic!("missing two-part derivation")
    };
    assert_eq!(tab_request.directory, "src");
    let tab_request_end = usize::try_from(tab_request.value.span().end_byte()).unwrap();
    let tab_request_start = usize::try_from(tab_request.value.span().start_byte()).unwrap();
    assert_eq!(&bytes[tab_request_start..tab_request_end], b"tab");

    let malformed = b"root=true\n[*]\nnot-a-pair\n";
    let malformed_ref = source(&physical, malformed, generation);
    assert!(editorconfig_has_root_stop(malformed));
    let nearer = present("src", &physical, &malformed_ref, malformed);
    let result = evaluate_editorconfig(
        &path("src/main.ts"),
        generation,
        &[unknown, nearer],
        EditorConfigBoundary::RepositoryRoot,
    );
    let Err(EditorConfigUnknown::Unsupported {
        directory,
        reason,
        source,
    }) = result
    else {
        panic!("malformed supported root produced settings")
    };
    assert_eq!(directory, "src");
    assert_eq!(reason, EditorConfigParseFailure::Line);
    assert_eq!(coords(&source), (14, 24));
    assert_eq!(source.content_hash(), malformed_ref.content_hash());
}

#[test]
fn edited_and_restored_authority_cannot_be_confused_across_generations() {
    let generation = identity();
    let changed_generation = EditorConfigGeneration {
        generation: GenerationId::from_bytes([3; 20]),
        ..generation
    };
    let physical = path(".editorconfig");
    let target = path("main.ts");
    let before = source(&physical, VUE, generation);
    let mut edited = VUE.to_vec();
    edited[103] = b'4';
    let edited_ref = source(&physical, &edited, changed_generation);
    let first = evaluate_editorconfig(
        &target,
        generation,
        &[present("", &physical, &before, VUE)],
        EditorConfigBoundary::RepositoryRoot,
    )
    .unwrap();
    let edit = evaluate_editorconfig(
        &target,
        changed_generation,
        &[present("", &physical, &edited_ref, &edited)],
        EditorConfigBoundary::RepositoryRoot,
    )
    .unwrap();
    assert_eq!(first.properties["tab_width"].value, widths(2));
    assert_eq!(edit.properties["tab_width"].value, widths(4));
    assert_ne!(
        first.properties["tab_width"].evidence,
        edit.properties["tab_width"].evidence
    );
    assert_eq!(
        coords(&first.properties["tab_width"].evidence.value),
        coords(&edit.properties["tab_width"].evidence.value)
    );
    let restored = evaluate_editorconfig(
        &target,
        generation,
        &[present("", &physical, &before, VUE)],
        EditorConfigBoundary::RepositoryRoot,
    )
    .unwrap();
    assert_eq!(restored, first);
}
