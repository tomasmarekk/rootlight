//! Replay configured compiler imports through index, edit, reload and restoration across project partitions.
use super::*;
use rootlight_adapters::typescript_program::{TypeScriptProgramRequest, TypeScriptProgramResult};
use rootlight_ir::OccurrenceTarget;
use serde::Deserialize;

#[path = "reviewed_option_members.rs"]
mod reviewed_option_members;

#[derive(Deserialize)]
struct Fixture {
    request: TypeScriptProgramRequest,
    original: TypeScriptProgramResult,
    edited_leaf: String,
    edited: TypeScriptProgramResult,
    reviewed_pins: Option<[(String, String); 3]>,
}

struct IsolatedModules;

impl FirstSliceProjectAnalyzer for IsolatedModules {
    fn provider_identity(&self) -> ContentHash {
        SourceBackedModuleNamesProject.provider_identity()
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancel: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        let mut documents = Vec::new();
        for inputs in request.inputs().chunks(1) {
            let output = SourceBackedModuleNamesProject.analyze(
                FirstSliceProjectAnalysisRequest { inputs, ..request },
                cancel,
            )?;
            documents.extend(output.into_parts().0);
        }
        Ok(FirstSliceProjectAnalysis::new_partitioned(documents, true))
    }
}

struct Provider {
    edited_path: &'static str,
    fixture: Fixture,
    template: TypeScriptProgramRequest,
}

impl FirstSliceTypeScriptProgramProvider for Provider {
    fn identity(&self) -> ContentHash {
        content_hash(b"typescript-explicit-reexport-regression")
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        cancellation.check()?;
        let inputs: BTreeMap<_, _> = request
            .sources
            .iter()
            .map(|source| (source.path.as_str(), source))
            .collect();
        assert_eq!(inputs.len(), self.fixture.request.sources.len());
        let merged = inputs[self.edited_path].text == self.fixture.edited_leaf;
        for expected in &self.fixture.request.sources {
            let text = if merged && expected.path == self.edited_path {
                &self.fixture.edited_leaf
            } else {
                &expected.text
            };
            assert_eq!(&inputs[expected.path.as_str()].text, text);
        }
        let mut result = if merged {
            self.fixture.edited.clone()
        } else {
            self.fixture.original.clone()
        };
        result.request_id = request.request_id.clone();
        for program in &mut result.programs {
            for member in &mut program.source_files {
                let source = inputs[member.path.strip_prefix("/__rootlight_project__/").unwrap()];
                member.content_hash = source.content_hash.clone();
                member.file_id = Some(source.file_id.clone());
            }
        }
        for lookup in &mut result.lookups {
            if lookup.content_hash.is_some() {
                let source = inputs[lookup.path.strip_prefix("/__rootlight_project__/").unwrap()];
                lookup.content_hash = Some(source.content_hash.clone());
            }
        }
        Ok(serde_json::to_vec(&result).unwrap())
    }

    fn capture_with_execution_provenance(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[rootlight_adapter_sdk::GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<
        rootlight_adapters::typescript_program::TypeScriptProgramCaptureResponse,
        FirstSliceTypeScriptProgramError,
    > {
        use rootlight_adapters::typescript_program::{
            ReviewedVueCompilerContext, ReviewedVueCompilerEndpoint,
            TypeScriptProgramCaptureResponse,
        };
        let bytes = self.capture(request, cancellation)?;
        let Some(pins) = &self.fixture.reviewed_pins else {
            return Ok(TypeScriptProgramCaptureResponse::stock(bytes));
        };
        let digest = |hex: &str| {
            std::array::from_fn(|index| {
                u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap()
            })
        };
        let endpoints = pins
            .each_ref()
            .map(|(name, hash)| ReviewedVueCompilerEndpoint {
                virtual_path: format!("/__rootlight_project__/{name}"),
                source: sources
                    .iter()
                    .find(|row| row.path().as_str() == name)
                    .unwrap()
                    .source_ref()
                    .clone(),
                sha256: digest(hash),
            });
        let context = ReviewedVueCompilerContext {
            repository,
            generation,
            executor: self.identity(),
            bundle: ContentHash::from_bytes(digest(request.bundle_digest())),
        };
        Ok(
            TypeScriptProgramCaptureResponse::reviewed_vue(bytes, context, endpoints, cancellation)
                .unwrap(),
        )
    }
}

#[test]
fn explicit_interface_import_replaces_both_roles_and_tracks_edited_declarations() {
    verify_lifecycle(
        include_str!("explicit_reexports_fixture.json"),
        "lib/leaf.ts",
        "lib/leaf.ts",
        &[("Chosen", "Terminal")],
        EntityKind::Interface,
        "typescript.compiler-explicit-interface-import/1",
    );
}

#[test]
fn export_assignment_named_types_keep_namespace_ownership_across_an_edit() {
    verify_lifecycle(
        include_str!("export_assignment_types_fixture.json"),
        "src/provider.d.ts",
        "src/provider.d.ts",
        &[("Result", "Result"), ("Detail", "Detail")],
        EntityKind::TypeAlias,
        "typescript.compiler-export-assignment-type-import/1",
    );
}

#[test]
fn wildcard_function_tracks_competing_branches_across_durable_reloads() {
    verify_lifecycle(
        include_str!(
            "../../../../rootlight-adapters/tests/fixtures/typescript-star-function-import.json"
        ),
        "src/peer.d.ts",
        "src/leaf.d.ts",
        &[("echo", "echo")],
        EntityKind::Function,
        "typescript.compiler-star-function-import/1",
    );
}

fn verify_lifecycle(
    input: &str,
    edited_path: &'static str,
    target_path: &str,
    fields: &[(&str, &str)],
    kind: EntityKind,
    rule: &str,
) {
    run_lifecycle(input, edited_path, |doc, exact| {
        let file = doc
            .files
            .iter()
            .find(|f| f.path == "src/client.ts")
            .unwrap();
        let provider = doc.files.iter().find(|f| f.path == target_path).unwrap();
        for &(name, remote) in fields {
            let chosen = doc
                .occurrences
                .iter()
                .filter(|o| {
                    o.file == file.id
                        && o.syntax_kind == "typescript.import_name.reference"
                        && o.syntactic_text_hash == content_hash(name.as_bytes())
                })
                .collect::<Vec<_>>();
            assert_eq!(chosen.len(), 2);
            let roles = chosen.iter().map(|r| r.role).collect::<BTreeSet<_>>();
            assert_eq!(
                roles,
                BTreeSet::from([OccurrenceRole::Reference, OccurrenceRole::ImportUse])
            );
            for role in &chosen {
                let edges = doc
                    .relations
                    .iter()
                    .filter(|e| {
                        e.subject == RelationEndpoint::Occurrence(role.id)
                            && e.predicate == RelationPredicate::RefersTo
                    })
                    .collect::<Vec<_>>();
                if exact {
                    let OccurrenceTarget::Resolved { symbol } = role.target else {
                        panic!("expected physical {kind:?} for {name}")
                    };
                    assert!(doc.entities.iter().any(|e| {
                        e.id == symbol
                            && e.kind == kind
                            && e.canonical_name == remote
                            && e.evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == provider.id)
                    }));
                    assert_eq!(edges.len(), 1);
                    assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
                    assert!(
                        doc.provenance
                            .iter()
                            .any(|p| p.id == role.provenance && p.rule.as_deref() == Some(rule))
                    );
                } else {
                    assert!(matches!(role.target, OccurrenceTarget::Unresolved { .. }));
                    assert!(edges.is_empty());
                }
            }
            assert_eq!(
                doc.skipped_regions
                    .iter()
                    .any(|g| g.source == chosen[0].source
                        && g.detail == "ecmascript-import-name-target-unavailable"),
                !exact
            );
        }
    });
}

#[test]
fn configured_augmentation_reexports_keep_exact_candidates_when_a_member_is_edited() {
    let fixture = include_str!(
        "../../../../rootlight-adapters/tests/fixtures/typescript-augmented-reexport.json"
    );
    run_lifecycle(fixture, "src/extra.ts", |doc, augmented| {
        let file_id = |path: &str| doc.files.iter().find(|f| f.path == path).unwrap().id;
        let consumer = file_id("src/main.ts");
        let expected_paths = if augmented {
            vec![file_id("src/physical.d.ts"), file_id("src/extra.ts")]
        } else {
            vec![file_id("src/physical.d.ts")]
        };
        let symbols = doc
            .entities
            .iter()
            .filter(|e| {
                e.kind == EntityKind::Interface
                    && e.canonical_name == "Entry"
                    && e.evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| expected_paths.contains(&source.span().file()))
            })
            .map(|e| e.id)
            .collect::<BTreeSet<_>>();
        assert_eq!(symbols.len(), expected_paths.len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|o| {
                o.file == consumer
                    && o.syntax_kind == "typescript.import_name.reference"
                    && o.syntactic_text_hash == content_hash(b"Entry")
            })
            .collect::<Vec<_>>();
        let expected_rule = if augmented {
            "typescript.compiler-augmented-interface-reexport/1"
        } else {
            "typescript.compiler-explicit-interface-import/1"
        };
        assert_eq!(
            sites.iter().map(|o| o.role).collect::<BTreeSet<_>>(),
            BTreeSet::from([OccurrenceRole::ImportUse, OccurrenceRole::Reference])
        );
        assert_eq!(sites.len(), 2);
        for site in sites {
            let targets = match &site.target {
                OccurrenceTarget::Candidates {
                    symbols,
                    total_count: 2,
                    completeness: rootlight_ir::CoverageStatus::Complete,
                } if augmented => symbols.iter().copied().collect(),
                OccurrenceTarget::Resolved { symbol } if !augmented => BTreeSet::from([*symbol]),
                _ => panic!("expected the complete configured declaration set"),
            };
            assert_eq!(targets, symbols);
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(site.id)
                        && edge.predicate == RelationPredicate::RefersTo
                })
                .map(|edge| edge.object)
                .collect::<BTreeSet<_>>();
            assert_eq!(
                edges,
                symbols
                    .iter()
                    .map(|id| RelationEndpoint::Entity(*id))
                    .collect::<BTreeSet<_>>()
            );
            assert!(
                doc.provenance.iter().any(|rule| rule.id == site.provenance
                    && rule.rule.as_deref() == Some(expected_rule))
            );
        }
    });
}

#[test]
fn configured_type_uses_retain_all_written_origins_through_edit_and_restore() {
    let fixture = include_str!("configured_type_reference_fixture.json");
    run_lifecycle(fixture, "src/extra.ts", |document, augmented| {
        let consumer = document
            .files
            .iter()
            .find(|file| file.path == "src/main.ts")
            .unwrap();
        let matches = document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == consumer.id
                    && site.role == OccurrenceRole::TypeUse
                    && site.source.span().start_byte() == 52
                    && site.source.span().end_byte() == 57
            })
            .collect::<Vec<_>>();
        let [site] = matches.as_slice() else {
            panic!("one written type site: {matches:?}")
        };
        let targets = match &site.target {
            OccurrenceTarget::Candidates {
                symbols,
                total_count: 2,
                completeness: rootlight_ir::CoverageStatus::Complete,
            } if augmented => symbols.clone(),
            OccurrenceTarget::Resolved { symbol } if !augmented => vec![*symbol],
            _ => panic!("incomplete configured type origins: {:?}", site.target),
        };
        let physical = targets
            .iter()
            .map(|id| {
                let entity = document.entities.iter().find(|row| row.id == *id).unwrap();
                assert_eq!(entity.kind, EntityKind::Interface);
                assert_eq!(entity.canonical_name, "Entry");
                let source = entity.evidence.source.as_ref().unwrap().span().file();
                document
                    .files
                    .iter()
                    .find(|file| file.id == source)
                    .unwrap()
                    .path
                    .as_str()
            })
            .collect::<BTreeSet<_>>();
        let expected = if augmented {
            BTreeSet::from(["src/extra.ts", "src/physical.d.ts"])
        } else {
            BTreeSet::from(["src/physical.d.ts"])
        };
        assert_eq!(physical, expected);
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::RefersTo
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), targets.len());
        assert_eq!(
            edges
                .iter()
                .map(|edge| {
                    assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
                    edge.object
                })
                .collect::<BTreeSet<_>>(),
            targets.into_iter().map(RelationEndpoint::Entity).collect()
        );
        assert!(
            document
                .provenance
                .iter()
                .any(|row| row.id == site.provenance
                    && row.rule.as_deref() == Some("typescript.compiler-project-type-reference/1"))
                || !augmented
        );
    });
}

#[test]
fn configured_ambient_and_overloaded_calls_keep_their_written_targets_across_edits() {
    run_lifecycle(
        include_str!(
            "../../../../rootlight-adapters/tests/fixtures/typescript-ambient-call-references.json"
        ),
        "globals.d.ts",
        |document, ambient| {
            let file = |path: &str| {
                document
                    .files
                    .iter()
                    .find(|row| row.path == path)
                    .unwrap()
                    .id
            };
            let consumer = file("main.ts");
            let declarations = file("globals.d.ts");
            for (name, kind, count) in [
                ("schedule", EntityKind::Function, 2),
                ("report", EntityKind::Variable, 1),
            ] {
                let spelling = content_hash(name.as_bytes());
                let sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == consumer
                            && site.role == OccurrenceRole::Reference
                            && site.syntactic_text_hash == spelling
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), count);

                let declared = document
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.file == declarations
                            && site.role == OccurrenceRole::Definition
                            && site.syntactic_text_hash == spelling
                    })
                    .unwrap();
                let OccurrenceTarget::Resolved { symbol } = declared.target else {
                    panic!("the written declaration must be indexed");
                };
                assert!(
                    document
                        .entities
                        .iter()
                        .any(|row| row.id == symbol && row.kind == kind)
                );

                for site in sites {
                    assert_eq!(
                        document
                            .provenance
                            .iter()
                            .any(|row| row.id == site.provenance
                                && row.rule.as_deref()
                                    == Some(
                                        "typescript.compiler-project-ambient-call-reference/1"
                                    )),
                        ambient
                    );
                    if ambient {
                        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
                        let mut edges = document.relations.iter().filter(|edge| {
                            edge.subject == RelationEndpoint::Occurrence(site.id)
                                && edge.predicate == RelationPredicate::RefersTo
                        });
                        let edge = edges
                            .next()
                            .expect("the authored Reference edge is present");
                        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                        assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
                        assert!(edges.next().is_none());
                    } else {
                        assert_ne!(site.target, OccurrenceTarget::Resolved { symbol });
                    }

                    let load = document
                        .occurrences
                        .iter()
                        .find(|read| {
                            read.source == site.source && read.role == OccurrenceRole::Read
                        })
                        .expect("the separate callee read is retained");
                    if ambient {
                        assert_eq!(load.target, OccurrenceTarget::Resolved { symbol });
                        assert!(
                            document
                                .provenance
                                .iter()
                                .any(|row| row.id == load.provenance
                                    && row.rule.as_deref()
                                        == Some("typescript.compiler-project-ambient-call-read/1"))
                        );
                        let mut reads = document.relations.iter().filter(|edge| {
                            edge.subject == RelationEndpoint::Occurrence(load.id)
                                && edge.predicate == RelationPredicate::Reads
                        });
                        let edge = reads
                            .next()
                            .expect("the compiler-backed lexical Read is present");
                        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                        assert_eq!(edge.evidence.source, load.evidence.source);
                        assert!(reads.next().is_none());
                    } else {
                        assert_ne!(load.target, OccurrenceTarget::Resolved { symbol });
                    }

                    let call = document
                        .occurrences
                        .iter()
                        .find(|call| {
                            call.source == site.source && call.role == OccurrenceRole::CallSite
                        })
                        .expect("the separate call is retained");
                    assert!(
                        document
                            .relations
                            .iter()
                            .all(|edge| edge.subject != RelationEndpoint::Occurrence(call.id)
                                || edge.predicate != RelationPredicate::Calls
                                || edge.object != RelationEndpoint::Entity(symbol))
                    );
                }
            }
            let overloaded = file("overload.ts");
            let choose = content_hash(b"choose");
            let named = || {
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.file == overloaded && site.syntactic_text_hash == choose)
            };
            let implementation = named()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .max_by_key(|site| site.source.span().start_byte())
                .unwrap();
            let OccurrenceTarget::Resolved { symbol } = implementation.target else {
                panic!("the overload implementation must have a written Definition");
            };
            let mut calls = named()
                .filter(|site| site.role == OccurrenceRole::CallSite)
                .collect::<Vec<_>>();
            calls.sort_by_key(|site| site.source.span().start_byte());
            let [good, bad] = calls.as_slice() else {
                panic!("both authored calls must survive");
            };
            assert_eq!(good.target, OccurrenceTarget::Resolved { symbol });
            assert_ne!(bad.target, good.target);
            assert!(
                named().any(
                    |site| site.source == good.source && site.role == OccurrenceRole::Reference
                )
            );
            let mut edges = document.relations.iter().filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(good.id)
                    && matches!(
                        edge.predicate,
                        RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                    )
            });
            let edge = edges.next().expect("the implementation edge is present");
            assert_eq!(edge.predicate, RelationPredicate::Calls);
            assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
            assert_eq!(edge.evidence.source.as_ref(), Some(&good.source));
            assert!(edges.next().is_none());
            assert!(
                document
                    .provenance
                    .iter()
                    .any(|row| row.id == good.provenance
                        && row.rule.as_deref()
                            == Some("typescript.compiler-local-overload-call/1"))
            );
        },
    );
}

#[test]
fn configured_ambient_receivers_keep_token_and_operation_geometry_across_edits() {
    let fixture = include_str!(
        "../../../../rootlight-adapters/tests/fixtures/typescript-ambient-receiver-reads.json"
    );
    let inputs: Fixture = serde_json::from_str(fixture).unwrap();
    let authored = &inputs
        .request
        .sources
        .iter()
        .find(|source| source.path == "entry.ts")
        .unwrap()
        .text;
    run_lifecycle(fixture, "globals.d.ts", |document, configured| {
        let entry = document
            .files
            .iter()
            .find(|row| row.path == "entry.ts")
            .unwrap()
            .id;
        let globals = document
            .files
            .iter()
            .find(|row| row.path == "globals.d.ts")
            .unwrap()
            .id;
        let value = document
            .entities
            .iter()
            .find(|row| {
                row.kind == EntityKind::Variable
                    && row.canonical_name == "token"
                    && row
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == globals)
            })
            .unwrap();
        let target = OccurrenceTarget::Resolved { symbol: value.id };
        for operation in ["token.value", "token['value']"] {
            let start = u64::try_from(authored.find(operation).unwrap()).unwrap();
            for (role, predicate, bytes) in [
                (OccurrenceRole::Reference, RelationPredicate::RefersTo, 5),
                (
                    OccurrenceRole::Read,
                    RelationPredicate::Reads,
                    operation.len(),
                ),
            ] {
                let mut sites = document.occurrences.iter().filter(|site| {
                    site.file == entry
                        && site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 5
                });
                let site = sites
                    .next()
                    .expect("the written receiver token has its role");
                assert!(sites.next().is_none());
                let spans = site
                    .evidence
                    .source
                    .as_ref()
                    .expect("physical receiver evidence")
                    .span();
                assert_eq!(
                    (spans.start_byte(), spans.end_byte()),
                    (start, start + u64::try_from(bytes).unwrap())
                );
                let edges: Vec<_> = document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == RelationEndpoint::Occurrence(site.id)
                            && edge.predicate == predicate
                    })
                    .collect();
                if configured {
                    assert_eq!(site.target, target);
                    assert_eq!(edges.len(), 1);
                    assert_eq!(edges[0].object, RelationEndpoint::Entity(value.id));
                    assert_eq!(edges[0].evidence.source, site.evidence.source);
                    assert!(
                        document
                            .provenance
                            .iter()
                            .any(|row| row.id == site.provenance
                                && row.rule.as_deref()
                                    == Some("typescript.compiler-ambient-receiver-value/1"))
                    );
                } else {
                    assert_ne!(site.target, target);
                    assert!(
                        edges
                            .iter()
                            .all(|edge| edge.object != RelationEndpoint::Entity(value.id))
                    );
                }
            }
        }
        let shadow = u64::try_from(authored.rfind("token.value").unwrap()).unwrap();
        let shadowed = document
            .occurrences
            .iter()
            .find(|site| {
                site.file == entry
                    && site.role == OccurrenceRole::Read
                    && site.source.span().start_byte() == shadow
            })
            .unwrap();
        assert_ne!(shadowed.target, target);
    });
}

fn run_lifecycle(
    input: &str,
    edited_path: &'static str,
    check: impl Fn(&NormalizedIrDocument, bool),
) {
    run_lifecycle_on(input, edited_path, Arc::new(IsolatedModules), check);
}

fn run_lifecycle_on(
    input: &str,
    edited_path: &'static str,
    analyzer: Arc<dyn FirstSliceProjectAnalyzer>,
    check: impl Fn(&NormalizedIrDocument, bool),
) {
    let fixture: Fixture = serde_json::from_str(input).unwrap();
    let directory = durable_test_tempdir();
    let entries: Vec<_> = fixture
        .request
        .sources
        .iter()
        .map(|s| (s.path.as_str(), s.text.as_str()))
        .collect();
    write_language_fixture(directory.path(), &entries);
    let original = entries
        .iter()
        .find(|(p, _)| *p == edited_path)
        .unwrap()
        .1
        .to_owned();
    let edited = fixture.edited_leaf.clone();
    let mut template = fixture.request.clone();
    template.sources.clear();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let configured = Arc::new(Provider {
        fixture,
        template,
        edited_path,
    });
    let open = || {
        let mut service = FirstSliceService::new_durable_with_project_analyzer(
            4,
            paths.state_dir(),
            Arc::clone(&analyzer),
            &deadline(),
        )
        .unwrap();
        service
            .configure_typescript_program_provider(Some(configured.clone()), &deadline())
            .unwrap();
        service
    };
    let mut service = open();
    for (source, exact) in [(&original, true), (&edited, false), (&original, true)] {
        fs::write(directory.path().join(edited_path), source).unwrap();
        let receipt = service
            .index_repository_with_mode(directory.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        check(snapshot.document(), exact);
        drop(snapshot);
        drop(service);
        service = open();
    }
}

#[test]
fn configured_vitest_setup_proposes_only_the_matching_ambient_runtime() {
    run_lifecycle_on(
        include_str!("vitest_setup_fixture.json"),
        "vitest.config.ts",
        Arc::new(SourceBackedModuleNamesProject),
        |document, configured| {
            let id = |path| document.files.iter().find(|r| r.path == path).unwrap().id;
            let file = id("runtime.spec.ts");
            let helper = id("helpers.ts");
            let ambient = id("ambient.d.ts");
            let spell = content_hash(b"schedule");
            let mut sites = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.file == file
                        && site.role == OccurrenceRole::CallSite
                        && site.syntactic_text_hash == spell
                })
                .collect::<Vec<_>>();
            sites.sort_by_key(|site| site.source.span().start_byte());
            let [call, local] = sites.as_slice() else {
                panic!("one ambient call and one local shadow call are expected");
            };
            assert!(matches!(local.target, OccurrenceTarget::Resolved { .. }));
            let lexical = document
                .occurrences
                .iter()
                .find(|site| {
                    site.file == ambient
                        && site.role == OccurrenceRole::Definition
                        && site.syntactic_text_hash == spell
                })
                .unwrap()
                .target
                .clone();
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .find(|site| { site.source == call.source && site.role == role })
                        .unwrap()
                        .target,
                    lexical
                );
            }
            let candidates = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(call.id)
                        && matches!(
                            edge.predicate,
                            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                        )
                })
                .collect::<Vec<_>>();
            if configured {
                let target = document
                    .entities
                    .iter()
                    .find(|row| {
                        row.kind == EntityKind::Closure
                            && row
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == helper)
                    })
                    .unwrap();
                assert_eq!(
                    call.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![target.id],
                        total_count: 1,
                        completeness: rootlight_ir::CoverageStatus::Unknown,
                    }
                );
                let [edge] = candidates.as_slice() else {
                    panic!("one configured candidate relation is expected");
                };
                assert_eq!(edge.predicate, RelationPredicate::DispatchCandidate);
                assert_eq!(edge.object, RelationEndpoint::Entity(target.id));
                assert_eq!(edge.evidence.source, call.evidence.source);
                let proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == call.provenance)
                    .unwrap();
                assert_eq!(
                    proof.rule.as_deref(),
                    Some("typescript.vitest-setup-call-candidate/1")
                );
                for source in [
                    id("vitest.config.ts"),
                    id("setup.ts"),
                    ambient,
                    helper,
                    file,
                ] {
                    assert!(
                        proof
                            .input_sources
                            .iter()
                            .any(|r| r.span().file() == source)
                    );
                }
            } else {
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
                assert!(candidates.is_empty());
            }
            for (file, spelling) in [
                (file, content_hash(b"duplicate")),
                (id("outside.ts"), spell),
            ] {
                assert!(document.occurrences.iter().any(|site| site.file == file
                    && site.syntactic_text_hash == spelling
                    && site.role == OccurrenceRole::CallSite
                    && matches!(site.target, OccurrenceTarget::Unresolved { .. })));
            }
        },
    );
}

#[test]
fn imported_constructors_keep_their_own_call_edges_across_edits_and_reloads() {
    run_lifecycle(
        include_str!("configured_constructor_fixture.json"),
        "provider.ts",
        |document, explicit| {
            let file = |path: &str| {
                document
                    .files
                    .iter()
                    .find(|file| file.path == path)
                    .unwrap()
                    .id
            };
            let source = file("app.ts");
            for (name, kind, provider, proved) in [
                ("Anchor", EntityKind::Class, "provider.ts", explicit),
                ("Value", EntityKind::Function, "leaf.ts", true),
            ] {
                let target = document
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == kind
                            && entity.canonical_name == name
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|r| r.span().file() == file(provider))
                    })
                    .unwrap();
                let mut calls = document.occurrences.iter().filter(|site| {
                    site.file == source
                        && site.role == OccurrenceRole::CallSite
                        && site.syntactic_text_hash == content_hash(name.as_bytes())
                });
                let call = calls.next().unwrap();
                assert!(calls.next().is_none());
                let edges: Vec<_> = document
                    .relations
                    .iter()
                    .filter(|r| {
                        r.predicate == RelationPredicate::Calls
                            && r.subject == RelationEndpoint::Occurrence(call.id)
                    })
                    .collect();
                assert!(document.occurrences.iter().any(|r| r.file == source
                    && r.source == call.source
                    && r.role == OccurrenceRole::Reference));
                let gaps = document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.source == call.source
                            && gap.detail
                                == "ecmascript-constructor-binding-and-dispatch-unavailable"
                    })
                    .count();
                if proved {
                    assert_eq!(call.syntax_kind, "typescript.configured_constructor.call");
                    assert_eq!(
                        call.target,
                        OccurrenceTarget::Resolved { symbol: target.id }
                    );
                    assert_eq!(edges.len(), 1);
                    assert_eq!(edges[0].object, RelationEndpoint::Entity(target.id));
                    assert_eq!(gaps, 0);
                } else {
                    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
                    assert!(edges.is_empty());
                    assert_eq!(gaps, 1);
                }
            }
        },
    );
}

#[test]
fn configured_construction_tracks_prototype_declarations_across_a_source_edit() {
    for stored_binding in [false, true] {
        let mut fixture: serde_json::Value =
            serde_json::from_str(include_str!("configured_constructor_fixture.json")).unwrap();
        let mut original_entry = None;
        for row in fixture["request"]["sources"].as_array_mut().unwrap() {
            let path = row["path"].as_str().unwrap();
            let original = row["text"].as_str().unwrap().to_owned();
            let modified = match path {
                "app.ts" if stored_binding => original + "\nexport const used = forwarded.run();\n",
                "app.ts" => original.replace("new Value();", "new Value().run();"),
                "entry.ts" => {
                    original_entry = Some(original.clone());
                    original + "\nValue.prototype.run = function () { return 2; };\n"
                }
                "leaf.ts" => original + "\nValue.prototype.run = function () { return 1; };\n",
                _ => continue,
            };
            row["text"] = serde_json::Value::String(modified);
        }
        fixture["edited_leaf"] = serde_json::Value::String(original_entry.unwrap());
        fixture["edited"] = fixture["original"].clone();
        run_lifecycle(
            &fixture.to_string(),
            "entry.ts",
            |document, has_override| {
                let owner = document
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function && entity.canonical_name == "Value"
                    })
                    .unwrap();
                let fields = document
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Field
                            && entity.canonical_name == "run"
                            && entity.container
                                == Some(rootlight_ir::ContainerRef::Entity(owner.id))
                    })
                    .map(|entity| entity.id)
                    .collect::<BTreeSet<_>>();
                assert_eq!(fields.len(), if has_override { 2 } else { 1 });
                let app = document
                    .files
                    .iter()
                    .find(|file| file.path == "app.ts")
                    .unwrap()
                    .id;
                let reference = document
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.file == app
                            && site.role == OccurrenceRole::Reference
                            && site.syntactic_text_hash == content_hash(b"run")
                    })
                    .unwrap();
                let selected = match &reference.target {
                    OccurrenceTarget::Candidates {
                        symbols,
                        total_count,
                        completeness,
                    } if has_override => {
                        assert_eq!(
                            (*total_count, *completeness),
                            (2, rootlight_ir::CoverageStatus::Complete)
                        );
                        symbols.iter().copied().collect()
                    }
                    OccurrenceTarget::Resolved { symbol } if !has_override => {
                        BTreeSet::from([*symbol])
                    }
                    other => panic!("expected written prototype declarations: {other:?}"),
                };
                assert_eq!(selected, fields);
                let edges = document
                    .relations
                    .iter()
                    .filter_map(|edge| {
                        if edge.subject != RelationEndpoint::Occurrence(reference.id)
                            || edge.predicate != RelationPredicate::RefersTo
                        {
                            return None;
                        }
                        let RelationEndpoint::Entity(symbol) = edge.object else {
                            panic!("prototype reference targets a source entity");
                        };
                        assert_eq!(edge.evidence.source, reference.evidence.source);
                        Some(symbol)
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(edges, fields);
                let writes = document
                    .occurrences
                    .iter()
                    .filter_map(|site| {
                        if site.role != OccurrenceRole::Write
                            || site.syntactic_text_hash != content_hash(b"run")
                        {
                            return None;
                        }
                        let OccurrenceTarget::Resolved { symbol } = site.target else {
                            panic!("authored prototype write keeps its declaration: {site:?}");
                        };
                        assert!(document.relations.iter().any(|edge| {
                            edge.subject == RelationEndpoint::Occurrence(site.id)
                                && edge.predicate == RelationPredicate::Writes
                                && edge.object == RelationEndpoint::Entity(symbol)
                        }));
                        Some(symbol)
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(writes, fields);
                let invocation = document
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.file == app
                            && site.role == OccurrenceRole::CallSite
                            && site.syntax_kind == "typescript.member_call.call"
                    })
                    .unwrap();
                let initializer_path = if has_override { "entry.ts" } else { "leaf.ts" };
                let initializer = document
                    .files
                    .iter()
                    .find(|file| file.path == initializer_path)
                    .unwrap()
                    .id;
                let [target] = document
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Closure
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == initializer)
                    })
                    .collect::<Vec<_>>()[..]
                else {
                    panic!("expected exactly one written initializer on the selected route");
                };
                assert_eq!(
                    invocation.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![target.id],
                        total_count: 1,
                        completeness: rootlight_ir::CoverageStatus::Unknown,
                    }
                );
                let edges = document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == RelationEndpoint::Occurrence(invocation.id)
                            && matches!(
                                edge.predicate,
                                RelationPredicate::DispatchCandidate | RelationPredicate::Calls
                            )
                    })
                    .collect::<Vec<_>>();
                let [edge] = edges.as_slice() else {
                    panic!("one dispatch candidate and no exact call are expected");
                };
                assert_eq!(edge.predicate, RelationPredicate::DispatchCandidate);
                assert_eq!(edge.object, RelationEndpoint::Entity(target.id));
                assert_eq!(edge.evidence.source, invocation.evidence.source);
                let proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == invocation.provenance)
                    .unwrap();
                assert_eq!(
                    proof.rule.as_deref(),
                    Some("typescript.configured-construction-prototype-call-candidate/1")
                );
                assert!(
                    proof
                        .evidence_sources
                        .contains(target.evidence.source.as_ref().unwrap())
                );
                assert!(proof.evidence_sources.contains(&invocation.source));
            },
        );
    }
}

#[test]
fn reexported_constructor_closes_only_its_runtime_call_across_a_type_only_edit() {
    run_lifecycle(
        include_str!(
            "../../../../rootlight-adapters/tests/fixtures/typescript-constructor-reexports.json"
        ),
        "entry.ts",
        |doc, runtime| {
            let file = doc.files.iter().find(|file| file.path == "app.ts").unwrap();
            let mut roles = doc.occurrences.iter().filter(|o| {
                o.file == file.id
                    && o.role == OccurrenceRole::CallSite
                    && o.syntactic_text_hash == content_hash(b"Alias")
            });
            let site = roles.next().unwrap();
            assert!(roles.next().is_none());
            let edges: Vec<_> = doc
                .relations
                .iter()
                .filter(|e| {
                    e.subject == RelationEndpoint::Occurrence(site.id)
                        && e.predicate == RelationPredicate::Calls
                })
                .collect();
            let gaps = doc
                .skipped_regions
                .iter()
                .filter(|g| {
                    g.source == site.source
                        && g.detail == "ecmascript-constructor-binding-and-dispatch-unavailable"
                })
                .count();
            if runtime {
                let class = doc
                    .entities
                    .iter()
                    .find(|e| e.kind == EntityKind::Class && e.canonical_name == "Root")
                    .unwrap();
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: class.id });
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].object, RelationEndpoint::Entity(class.id));
                assert_eq!(gaps, 0);
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
                assert!(edges.is_empty());
                assert_eq!(gaps, 1);
            }
        },
    );
}
