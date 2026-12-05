//! Named Python formal binders must remain independently locatable after indexing.
//! Definition leaves, exact reads and function ownership distinguish parameters
//! from annotation, documentation and body identifiers with the same spelling.

use super::*;

#[test]
fn named_function_parameter_retains_lookup_source_and_owner() {
    let fixture = TempDir::new().unwrap();
    let source = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/python_parameters/floor.py"
    );
    fs::write(fixture.path().join("floor.py"), source).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let function = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "floor")
        .unwrap();
    let located = service
        .code_locate(
            receipt.generation,
            "x".to_owned(),
            LocateMode::Exact,
            10,
            0,
            &deadline(),
        )
        .unwrap();
    let hits: Vec<_> = located
        .data
        .hits
        .iter()
        .filter(|hit| hit.symbol.is_some())
        .collect();
    assert_eq!(hits.len(), 1, "missing Python named-function parameter x");
    assert_eq!(hits[0].path, "floor.py");
    assert_eq!(hits[0].kind, "parameter");
    let parameter = service
        .symbol_explain(receipt.generation, hits[0].symbol.unwrap(), &deadline())
        .unwrap()
        .data
        .entity;
    assert_eq!(parameter.kind, EntityKind::Parameter);
    assert_eq!(parameter.container, Some(ContainerRef::Entity(function.id)));
    let definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == OccurrenceTarget::Resolved {
                        symbol: parameter.id,
                    }
        })
        .collect();
    assert_eq!(definitions.len(), 1);
    let start = source
        .windows(b"def floor(x: float)".len())
        .position(|part| part == b"def floor(x: float)")
        .unwrap()
        + b"def floor(".len();
    let reference = definitions[0].source.clone();
    assert_eq!(reference.span().start_byte(), u64::try_from(start).unwrap());
    assert_eq!(
        reference.span().end_byte(),
        u64::try_from(start + 1).unwrap()
    );
    assert_eq!(reference.repository(), receipt.repository);
    assert_eq!(reference.generation(), receipt.generation);
    assert_eq!(
        reference.content_hash(),
        rootlight_ids::content_hash(source)
    );
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            vec![reference],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, b"x");
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(function.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(parameter.id)
            })
            .count(),
        1
    );
}

struct SourceBackedPythonProjectAnalyzer {
    calls: AtomicUsize,
}

impl FirstSliceProjectAnalyzer for SourceBackedPythonProjectAnalyzer {
    fn provider_identity(&self) -> ContentHash {
        content_hash(b"source-backed-python-parameter-project-test")
    }

    fn analyze(
        &self,
        request: FirstSliceProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
        use rootlight_adapter_sdk::{
            AnalysisUnitId, BuildTargetId, EncodingId, GenerationBoundSnapshot, LanguageId,
            MemoryAdmissionPolicy, ParseProvider, ProjectAnalysisLimits, ProjectSourceInput,
            execute_project_analysis,
        };

        cancellation
            .check()
            .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        if request.language() != "python" || request.inputs().is_empty() {
            return Err(FirstSliceProjectAnalysisError::Analysis);
        }
        let sources = request
            .inputs()
            .iter()
            .map(|input| {
                let path = RelativePath::parse(Path::new(input.path()))
                    .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
                let snapshot = SourceSnapshot::from_persisted(
                    request.repository(),
                    path,
                    input.file(),
                    input.content_hash(),
                    input.source().to_vec(),
                )
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
                let span = SourceSpan::new(input.file(), 0, input.source().len() as u64)
                    .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
                let source = SourceRef::new(
                    request.repository(),
                    request.generation(),
                    span,
                    input.content_hash(),
                    None,
                );
                Ok((snapshot, source))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut sdk_inputs = sources
            .iter()
            .zip(request.inputs())
            .map(|((snapshot, source), input)| {
                let snapshot = GenerationBoundSnapshot::new(snapshot, source)
                    .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
                Ok(ProjectSourceInput::new(
                    snapshot,
                    LanguageId::new("python")
                        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
                    EncodingId::utf8(),
                    input.generated(),
                    input.origins().to_vec(),
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        sdk_inputs.sort_by(|left, right| {
            left.source()
                .path()
                .identity_bytes()
                .cmp(right.source().path().identity_bytes())
        });
        let parser = TreeSitterProvider::new(
            parser_config(64 * 1024).map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let limits = provider_analysis_limits(
            &analysis_limits(64 * 1024).map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            parser.capabilities(),
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?
        .with_project_limits(
            ProjectAnalysisLimits::new(
                sdk_inputs.len(),
                256 * 1024,
                64 * 1024,
                16,
                128 * 1024,
                128,
                128,
            )
            .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
        );
        let build_context = BuildContextIdentity::new(request.build_context());
        let config = content_hash(request.context_manifest());
        let producer = ProducerIdentity::new("rootlight-project-semantics", "1.0.0", config)
            .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
            SemanticProjectLanguage::Python,
            Arc::new(parser),
            producer,
            self.provider_identity(),
            build_context,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let sdk_request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.python-parameters")
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            BuildTargetId::new("//fixture:python-parameters")
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?,
            build_context,
            config,
            request.context_manifest(),
            sdk_inputs,
            AnalysisTier::TierB,
            &limits,
        )
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
        let output = execute_project_analysis(
            &analyzer,
            &sdk_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            cancellation,
        )
        .map_err(|error| match error {
            AdapterError::Cancelled { reason } => FirstSliceProjectAnalysisError::Cancelled(reason),
            _ => FirstSliceProjectAnalysisError::Analysis,
        })?;
        // This private service seam requires admission; process isolation is
        // qualified separately by the adapter-host tests, not this fixture.
        Ok(FirstSliceProjectAnalysis::new(
            output.document().clone(),
            true,
        ))
    }
}

#[test]
fn python_supplemental_import_recovery_uses_the_retained_generation_quota() {
    let fixture = TempDir::new().unwrap();
    let files = [
        (
            "consumer.py",
            "from provider import compute as alternate\nresult = alternate()\n",
        ),
        ("provider.py", "def compute():\n    return 3\n"),
    ];
    write_language_fixture(fixture.path(), &files);
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let inputs: Vec<_> = files
        .iter()
        .map(|(path, text)| {
            let file = native
                .document()
                .files
                .iter()
                .find(|file| file.path == *path)
                .unwrap();
            FirstSliceProjectInput {
                file: file.id,
                path,
                content_hash: file.content_hash,
                source: text.as_bytes(),
                generated: false,
                origins: &[],
            }
        })
        .collect();
    let analyzer = SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    };
    let analyze = |inputs: &[FirstSliceProjectInput<'_>]| {
        analyzer
            .analyze(
                FirstSliceProjectAnalysisRequest {
                    repository: receipt.repository,
                    generation: receipt.generation,
                    language: "python",
                    build_context: first_slice_build_context(),
                    context_manifest: b"python-module-recovery",
                    inputs,
                    typescript_routes: None,
                },
                &deadline(),
            )
            .unwrap()
    };
    let mut primary = analyze(&inputs[..1]);
    let provider = analyze(&inputs[1..]).into_parts().0.remove(0);
    let target = provider
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "compute")
        .unwrap()
        .id;
    primary.append_partition(provider, true).unwrap();
    let mut retained = primary.into_parts().0.remove(0);
    let supplemental = analyze(&inputs).into_parts().0.remove(0);
    let retained_alias = retained
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_BINDING)
        .unwrap();
    assert!(matches!(
        retained_alias.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    let unresolved_call = |document: &rootlight_ir::NormalizedIrDocument| {
        document
            .occurrences
            .iter()
            .find(|site| site.syntax_kind == "python.from_import_call.call")
            .expect("written imported call")
            .target
            .clone()
    };
    let resolve = |document| {
        apply_bounded_resolution(
            document,
            ResolutionLimits::default(),
            ResolverFactContext::new(content_hash(b"python-from-import-partition")),
            &deadline(),
        )
        .unwrap()
    };
    assert!(matches!(
        unresolved_call(&resolve(retained.clone())),
        OccurrenceTarget::Unresolved { .. }
    ));
    let captured = supplemental_module_occurrences::capture(
        &supplemental,
        supplemental_module_occurrences::RecoveryScope::Ordinary,
        &deadline(),
    )
    .unwrap();
    let mut limits = IrLimits::default();
    limits.max_document_bytes =
        usize::try_from(normalized_document_serialized_bytes(&retained).unwrap()).unwrap() - 1;
    let mut relation_limits = limits.clone();
    relation_limits.max_relations = retained.relations.len();
    let mut refused = retained.clone();
    assert!(
        supplemental_module_occurrences::recover(
            &mut refused,
            captured.as_ref(),
            &relation_limits,
            &deadline(),
        )
        .is_err()
    );
    assert_eq!(refused, retained);
    supplemental_module_occurrences::recover(
        &mut retained,
        captured.as_ref(),
        &limits,
        &deadline(),
    )
    .unwrap();
    let alias = retained
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_BINDING)
        .unwrap();
    assert_eq!(alias.target, OccurrenceTarget::Resolved { symbol: target });
    assert_eq!(
        retained
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(alias.id)
                    && edge.object == RelationEndpoint::Entity(target)
                    && edge.evidence.source.as_ref() == Some(&alias.source)
            })
            .count(),
        1
    );
    let resolved = resolve(retained.clone());
    let site = resolved
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "python.from_import_call.call")
        .expect("written imported call after the partial project is merged");
    assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
    let edges: Vec<_> = resolved
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].object, RelationEndpoint::Entity(target));

    let unresolved = retained
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "python.from_import_call.call")
        .unwrap();
    let mut transferred = supplemental
        .relations
        .iter()
        .find(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&unresolved.source)
                && edge.object == RelationEndpoint::Entity(target)
        })
        .unwrap()
        .clone();
    assert_eq!(transferred.provenance, unresolved.provenance);
    transferred.subject = RelationEndpoint::Occurrence(unresolved.id);
    transferred.id = rootlight_ir::derive_relation_record_id(&transferred).unwrap();
    let provenance = transferred.provenance;
    retained.relations.push(transferred);
    let resolved = resolve(retained);
    let repaired = resolved
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "python.from_import_call.call")
        .unwrap();
    assert_eq!(
        repaired.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let edges: Vec<_> = resolved
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&repaired.source)
        })
        .collect();
    let [edge] = edges.as_slice() else {
        panic!("one transferred call after occurrence remapping");
    };
    assert_eq!(edge.provenance, provenance);
    assert_eq!(edge.subject, RelationEndpoint::Occurrence(repaired.id));
    assert_eq!(edge.object, RelationEndpoint::Entity(target));
}

#[test]
fn python_module_member_calls_recover_across_source_partitions() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "from instruments import readings as provider\n",
        "latest = provider.measure()\n",
        "def configure():\n    return provider.Sensor()\n",
        "def shadow(provider):\n    return provider.measure(5)\n",
    );
    let files = [
        ("consumer.py", source),
        ("foreign.py", "def measure():\n    return 17\n"),
        ("instruments/__init__.py", ""),
        (
            "instruments/readings.py",
            "def measure():\n    return 11\nclass Sensor:\n    pass\n",
        ),
    ];
    write_language_fixture(fixture.path(), &files);
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let inputs: Vec<_> = files
        .iter()
        .map(|(path, text)| {
            let file = native
                .document()
                .files
                .iter()
                .find(|file| file.path == *path)
                .unwrap();
            FirstSliceProjectInput {
                file: file.id,
                path,
                content_hash: file.content_hash,
                source: text.as_bytes(),
                generated: false,
                origins: &[],
            }
        })
        .collect();
    let analyzer = SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    };
    let analyze = |inputs: &[FirstSliceProjectInput<'_>]| {
        analyzer
            .analyze(
                FirstSliceProjectAnalysisRequest {
                    repository: receipt.repository,
                    generation: receipt.generation,
                    language: "python",
                    build_context: first_slice_build_context(),
                    context_manifest: b"python-module-member-recovery",
                    inputs,
                    typescript_routes: None,
                },
                &deadline(),
            )
            .unwrap()
    };
    let mut retained = analyze(&inputs[..2]);
    retained
        .append_partition(analyze(&inputs[2..]).into_parts().0.remove(0), true)
        .unwrap();
    let original = retained.documents[0]
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(original.len(), 2);
    assert!(
        original
            .iter()
            .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
    );
    let supplemental = analyze(&inputs).into_parts().0.remove(0);
    let captured = supplemental_module_occurrences::capture(
        &supplemental,
        supplemental_module_occurrences::RecoveryScope::Ordinary,
        &deadline(),
    )
    .unwrap();
    let mut limits = IrLimits::default();
    limits.max_document_bytes = 1;
    let mut retained_catalog = retained.documents[0].clone();
    // Both the alias and the member call must survive the worker envelope's
    // limit when its fully checked records are merged into the catalog.
    supplemental_module_occurrences::recover(
        &mut retained_catalog,
        captured.as_ref(),
        &limits,
        &deadline(),
    )
    .unwrap();
    retained
        .append_supplemental_relations(supplemental, true)
        .unwrap();
    let document = retained.into_parts().0.remove(0);
    let alias_start = u64::try_from(source.find("provider").unwrap()).unwrap();
    let alias = retained_catalog
        .occurrences
        .iter()
        .find(|site| {
            site.source.span().file() == inputs[0].file
                && site.source.span().start_byte() == alias_start
                && site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_BINDING
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = alias.target else {
        panic!("expected the written module import target")
    };
    assert!(document.occurrences.contains(alias));
    assert!(retained_catalog.entities.iter().any(|entity| {
        entity.id == symbol
            && entity.kind == EntityKind::Module
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == inputs[3].file)
    }));
    for (expression, head, name, kind) in [
        (
            "provider.measure()",
            "provider.measure",
            "measure",
            EntityKind::Function,
        ),
        (
            "provider.Sensor()",
            "provider.Sensor",
            "Sensor",
            EntityKind::Class,
        ),
    ] {
        let start = source.find(expression).unwrap() as u64;
        let span = SourceSpan::new(inputs[0].file, start, start + head.len() as u64).unwrap();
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
                        .is_some_and(|source| source.span().file() == inputs[3].file)
            })
            .unwrap()
            .id;
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == span)
            .collect::<Vec<_>>();
        let [call] = sites.as_slice() else {
            panic!("expected one retained call at {expression}")
        };
        assert_eq!(
            call.target,
            OccurrenceTarget::Resolved { symbol: target },
            "{expression}"
        );
        assert!(
            retained_catalog
                .occurrences
                .iter()
                .any(|site| site == *call)
        );
        let previous = original
            .iter()
            .find(|site| site.source.span() == span)
            .unwrap();
        assert_eq!(call.enclosing, previous.enclosing);
        assert_ne!(call.id, previous.id);
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .collect::<Vec<_>>();
        assert!(
            edges
                .iter()
                .all(|edge| edge.object == RelationEndpoint::Entity(target)
                    && edge.subject != RelationEndpoint::Occurrence(previous.id))
        );
        assert_eq!(
            edges
                .iter()
                .filter(|edge| edge.subject == RelationEndpoint::Occurrence(call.id))
                .count(),
            1
        );
    }
    let negative = source.find("provider.measure(5)").unwrap() as u64;
    let site = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::CallSite && site.source.span().start_byte() == negative
        })
        .unwrap();
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source))
    );
}

#[test]
fn python_guarded_import_and_iteration_preserve_only_written_bindings() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "if __name__ == '__main__':\n",
        "    from math import prod as combine\n",
        "    result = combine([2, 3])\n",
        "    for action in choices:\n",
        "        result = action(result)\n",
        "    for action in alternatives:\n",
        "        result = action(result, 2)\n",
        "else:\n",
        "    fallback = combine([7, 8])\n",
    );
    write_language_fixture(
        fixture.path(),
        &[
            ("consumer.py", source),
            ("unrelated.py", "def combine(values):\n    return 17\n"),
            (
                "helpers.py",
                "class Unrelated:\n    def action(self, value):\n        return 29\n",
            ),
        ],
    );
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == "consumer.py")
        .unwrap();
    for (name, expression) in [
        ("combine", "combine([2"),
        ("action", "action(result)"),
        ("action", "action(result, 2)"),
    ] {
        let start = u64::try_from(source.find(expression).unwrap()).unwrap();
        let length = u64::try_from(name.len()).unwrap();
        let span = SourceSpan::new(file.id, start, start + length).unwrap();
        let start = u64::try_from(source.find(name).unwrap()).unwrap();
        let binding = SourceSpan::new(file.id, start, start + length).unwrap();
        let definition = document
            .occurrences
            .iter()
            .find(|site| site.source.span() == binding && site.role == OccurrenceRole::Definition)
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("expected one written definition of {name}")
        };
        for role in [
            OccurrenceRole::CallSite,
            OccurrenceRole::Read,
            OccurrenceRole::Reference,
        ] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.source.span() == span && site.role == role)
                .collect();
            let [site] = sites.as_slice() else {
                panic!("expected one {role:?} at {expression}")
            };
            if role == OccurrenceRole::CallSite {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            } else {
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
            }
        }
        assert!(document.relations.iter().all(|edge| {
            !matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) || edge.evidence.source.as_ref().map(SourceRef::span) != Some(span)
        }));
    }
    let first = u64::try_from(source.find("for action").unwrap() + 4).unwrap();
    let second = u64::try_from(source.rfind("for action").unwrap() + 4).unwrap();
    let first = SourceSpan::new(file.id, first, first + 6).unwrap();
    let second = SourceSpan::new(file.id, second, second + 6).unwrap();
    let target_at = |span, role| {
        &document
            .occurrences
            .iter()
            .find(|site| site.source.span() == span && site.role == role)
            .unwrap()
            .target
    };
    assert_eq!(
        target_at(first, OccurrenceRole::Definition),
        target_at(second, OccurrenceRole::Write)
    );
    let start = u64::try_from(source.find("combine([7").unwrap()).unwrap();
    let branch = SourceSpan::new(file.id, start, start + 7).unwrap();
    for role in [OccurrenceRole::CallSite, OccurrenceRole::Reference] {
        let site = document
            .occurrences
            .iter()
            .find(|site| site.source.span() == branch && site.role == role)
            .unwrap();
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_members_and_keyword_labels_do_not_borrow_lexical_targets() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "from math import prod as option\n\n",
        "def unrelated(size):\n    return size + 1\n\n",
        "def use(value, option):\n",
        "    return value.size + remote(option=option)\n",
    );
    write_language_fixture(fixture.path(), &[("consumer.py", source)]);
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == "consumer.py")
        .unwrap();
    let span = |needle: &str, displacement: usize, length: u64| {
        let start = u64::try_from(source.find(needle).unwrap() + displacement).unwrap();
        SourceSpan::new(file.id, start, start + length).unwrap()
    };
    for (field, syntax) in [
        (span("value.size", 6, 4), "python.attribute_name.reference"),
        (
            span("option=option", 0, 6),
            "python.keyword_argument_name.reference",
        ),
    ] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == field && site.role == OccurrenceRole::Reference)
            .collect();
        let [site] = sites.as_slice() else {
            panic!("expected one written name at {field:?}")
        };
        assert_eq!(site.syntax_kind, syntax);
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
    let definition = document
        .occurrences
        .iter()
        .find(|site| {
            site.source.span() == span("value, option", 7, 6)
                && site.role == OccurrenceRole::Definition
        })
        .unwrap();
    let value = document
        .occurrences
        .iter()
        .find(|site| {
            site.source.span() == span("option=option", 7, 6)
                && site.role == OccurrenceRole::Reference
        })
        .unwrap();
    assert!(matches!(
        definition.target,
        OccurrenceTarget::Resolved { .. }
    ));
    assert_eq!(value.target, definition.target);
    let alias = span("as option", 3, 6);
    let imported: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span() == alias
                && matches!(
                    site.role,
                    OccurrenceRole::ImportUse | OccurrenceRole::Reference
                )
        })
        .collect();
    let [site] = imported.as_slice() else {
        panic!("expected one import occurrence at the written alias: {imported:?}")
    };
    assert_eq!(site.role, OccurrenceRole::ImportUse);
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    assert!(document.occurrences.iter().any(|site| {
        site.source.span() == alias
            && site.role == OccurrenceRole::Definition
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
}

fn assert_python_local_read_targets(
    document: &rootlight_ir::NormalizedIrDocument,
    raw: &[u8],
) -> Vec<SourceRef> {
    let text = std::str::from_utf8(raw).unwrap();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "owned")
        .unwrap();
    let mut sources = Vec::new();
    for (name, start) in [
        ("value", text.find("= value +").unwrap() + 2),
        ("result", text.find("return result").unwrap() + 7),
    ] {
        let local = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Variable
                    && entity.canonical_name == name
                    && entity.container == Some(ContainerRef::Entity(owner.id))
            })
            .unwrap();
        let start = u64::try_from(start).unwrap();
        let end = start + u64::try_from(name.len()).unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .unwrap();
        assert_eq!(site.syntax_kind, "python.local_read.reference");
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: local.id });
        assert_eq!(site.source.content_hash(), content_hash(raw));
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(local.id)
                        && edge.evidence.source.as_ref() == Some(&site.source)
                })
                .count(),
            1
        );
        sources.push(site.source.clone());
    }
    for start in [
        text.find("print(value)").unwrap() + 6,
        text.rfind("return value").unwrap() + 7,
    ] {
        let start = u64::try_from(start).unwrap();
        let site = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference && site.source.span().start_byte() == start
            })
            .unwrap();
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id)
        }));
    }
    sources
}

#[test]
fn deep_python_local_reads_keep_project_bindings_across_updates_and_restore() {
    let fixture = TempDir::new().unwrap();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let source = b"def owned():\n    value = 1\n    result = value + 2\n    return result\n\nprint(value)\n\ndef other():\n    return value\n";
    let changed = b"def owned():\n    value = 3\n    result = value + 2\n    return result\n\nprint(value)\n\ndef other():\n    return value\n";
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        analyzer.clone(),
        &deadline(),
    )
    .unwrap();
    let mut generation = None;
    for (index, raw) in [source.as_slice(), changed.as_slice()]
        .into_iter()
        .enumerate()
    {
        fs::write(fixture.path().join("written.py"), raw).unwrap();
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_eq!(analyzer.calls.load(Ordering::Relaxed), index + 1);
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.code.ends_with("-fallback"))
        );
        let sources = {
            let snapshot = service
                .loaded_generation_snapshot(receipt.generation)
                .unwrap();
            assert_python_local_read_targets(snapshot.document(), raw)
        };
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                sources,
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(read.data.chunks.len(), 2);
        for chunk in read.data.chunks {
            let span = chunk.reference.span();
            assert_eq!(
                chunk.bytes.as_slice(),
                raw.get(
                    usize::try_from(span.start_byte()).unwrap()
                        ..usize::try_from(span.end_byte()).unwrap()
                )
                .unwrap()
            );
        }
        let no_op = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_eq!(no_op.generation, receipt.generation);
        assert_eq!(analyzer.calls.load(Ordering::Relaxed), index + 1);
        generation = Some(receipt.generation);
    }
    drop(service);
    let mut restored = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        analyzer.clone(),
        &deadline(),
    )
    .unwrap();
    let generation = generation.unwrap();
    {
        let snapshot = restored.loaded_generation_snapshot(generation).unwrap();
        assert_python_local_read_targets(snapshot.document(), changed);
    }
    let no_op = restored
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(no_op.generation, generation);
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn deep_python_doctest_read_preserves_the_comprehension_owner() {
    let fixture = TempDir::new().unwrap();
    let source = "def documented():\n    \"\"\"\n    >>> multiplier = (1, 2)\n    >>> [multiplier[0] * step for step in multiplier]\n    \"\"\"\n";
    write_language_fixture(fixture.path(), &[("documented.py", source)]);
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "multiplier")
        .unwrap();
    let open = source.find('[').unwrap() as u64;
    let close = source.rfind(']').unwrap() as u64 + 1;
    let scope = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Closure
                && entity.evidence.source.as_ref().is_some_and(|source| {
                    source.span().start_byte() == open && source.span().end_byte() == close
                })
        })
        .unwrap();
    let transcript = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Namespace && entity.canonical_name == "<doctest>")
        .unwrap();
    for (start, owner) in [
        (open + 1, scope.id),
        (source.rfind("multiplier").unwrap() as u64, transcript.id),
    ] {
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let hits: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + "multiplier".len() as u64
                })
                .collect();
            let [site] = hits.as_slice() else {
                panic!("one exact {role:?} at {start}")
            };
            assert_eq!(site.enclosing, Some(owner));
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: variable.id
                }
            );
            let (subject, predicate) = if role == OccurrenceRole::Read {
                (RelationEndpoint::Entity(owner), RelationPredicate::Reads)
            } else {
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                )
            };
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == predicate
                        && edge.subject == subject
                        && edge.object == RelationEndpoint::Entity(variable.id)
                        && edge.evidence.source.as_ref() == Some(&site.source))
                    .count(),
                1
            );
        }
    }
}

#[test]
fn deep_python_calls_keep_module_class_and_body_owners() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "total = sum([1])\n",
        "for amount in range(2):\n",
        "    print(amount)\n",
        "def helper(value=round(2.5)):\n",
        "    return abs(value)\n",
        "class Letter:\n",
        "    def handle(self, value=bool(1)):\n",
        "        return int(value)\n",
        "if __name__ == \"__main__\":\n",
        "    selected = helper\n",
        "    selected(3)\n",
        "    result = {\"known\": helper}[key](4)\n",
    );
    write_language_fixture(fixture.path(), &[("scope.py", source)]);
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    for (spelling, expression, kind, owner_name) in [
        ("sum", "sum([1])", EntityKind::Module, None),
        ("range", "range(2)", EntityKind::Module, None),
        ("print", "print(amount)", EntityKind::Module, None),
        ("round", "round(2.5)", EntityKind::Module, None),
        ("abs", "abs(value)", EntityKind::Function, Some("helper")),
        ("bool", "bool(1)", EntityKind::Class, Some("Letter")),
        ("int", "int(value)", EntityKind::Method, Some("handle")),
        ("selected", "selected(3)", EntityKind::Module, None),
        (
            "{\"known\": helper}[key]",
            "{\"known\": helper}[key](4)",
            EntityKind::Module,
            None,
        ),
    ] {
        let start = source.find(expression).unwrap() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + spelling.len() as u64
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one CallSite for {expression}");
        };
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.kind, kind, "{expression}");
        if let Some(name) = owner_name {
            assert_eq!(owner.canonical_name, name);
        }
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn deep_python_doctest_formals_stay_with_the_documented_function() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "def demonstrate():\n",
        "    \"\"\"\n",
        "    >>> delta = 9\n",
        "    >>> def adjust(delta):\n",
        "    ...     return delta + 1\n",
        "    >>> adjust(4)\n",
        "    5\n",
        "    >>> delta\n",
        "    9\n",
        "    >>> def swap(number):\n",
        "    ...     return number\n",
        "    >>> def swap(text):\n",
        "    ...     return text\n",
        "    >>> @decorate\n",
        "    ... def render(item):\n",
        "    ...     return item\n",
        "    \"\"\"\n",
    );
    write_language_fixture(fixture.path(), &[("documented.py", source)]);
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let function = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "adjust")
        .unwrap();
    let parameter = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Parameter
                && entity.canonical_name == "delta"
                && entity.container == Some(ContainerRef::Entity(function.id))
        })
        .unwrap();
    let slot = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "delta")
        .unwrap();
    let at = |needle: &str| source.find(needle).unwrap() as u64;
    let body = at("delta + 1");
    let extent = function.evidence.source.as_ref().unwrap().span();
    assert_eq!(
        (extent.start_byte(), extent.end_byte()),
        (at("def adjust"), body + 9)
    );
    for (start, width, role, owner, symbol) in [
        (
            at("delta):"),
            5,
            OccurrenceRole::Definition,
            None,
            parameter.id,
        ),
        (
            body,
            5,
            OccurrenceRole::Read,
            Some(function.id),
            parameter.id,
        ),
        (
            body,
            5,
            OccurrenceRole::Reference,
            Some(function.id),
            parameter.id,
        ),
        (
            at("adjust(4)"),
            6,
            OccurrenceRole::CallSite,
            None,
            function.id,
        ),
        (
            source.rfind("delta").unwrap() as u64,
            5,
            OccurrenceRole::Read,
            None,
            slot.id,
        ),
    ] {
        let hits: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width
            })
            .collect();
        let [site] = hits.as_slice() else {
            panic!("one {role:?} at {start}");
        };
        if owner.is_some() {
            assert_eq!(site.enclosing, owner);
        }
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
    }
    for (name, formal) in [("swap", "number"), ("swap", "text"), ("render", "item")] {
        let declaration = at(&format!("def {name}({formal}"));
        let body = at(&format!("return {formal}")) + "return ".len() as u64;
        let functions: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == name
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().start_byte() == declaration
                            && source.span().end_byte() == body + formal.len() as u64
                    })
            })
            .collect();
        let [function] = functions.as_slice() else {
            panic!("one physical scope for {name}({formal})");
        };
        let parameter = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity.canonical_name == formal
                    && entity.container == Some(ContainerRef::Entity(function.id))
            })
            .unwrap();
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == body
                        && site.source.span().end_byte() == body + formal.len() as u64
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} for {formal} inside {name}");
            };
            assert_eq!(site.enclosing, Some(function.id));
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: parameter.id
                }
            );
        }
    }
}

#[test]
fn deep_python_written_class_calls_target_their_unchanged_member() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "class Unrelated:\n",
        "    def transform(value):\n",
        "        return value\n",
        "class Pipeline:\n",
        "    def transform(item):\n",
        "        return item + 1\n",
        "converted = Pipeline.transform(4)\n",
    );
    write_language_fixture(fixture.path(), &[("class_calls.py", source)]);
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Pipeline")
        .unwrap();
    let method = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Method
                && entity.canonical_name == "transform"
                && entity.container == Some(ContainerRef::Entity(class.id))
        })
        .unwrap();
    let start = source.find("Pipeline.transform").unwrap() as u64;
    let calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == start + "Pipeline.transform".len() as u64
        })
        .collect();
    let [call] = calls.as_slice() else {
        panic!("one written class-method call");
    };
    assert_eq!(
        call.target,
        OccurrenceTarget::Resolved { symbol: method.id }
    );
    assert!(
        document
            .entities
            .iter()
            .any(|entity| Some(entity.id) == call.enclosing && entity.kind == EntityKind::Module)
    );
    assert!(
        document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(call.id)
                && edge.object == RelationEndpoint::Entity(method.id)
                && edge.evidence.source.as_ref() == Some(&call.source))
    );
}

#[test]
fn deep_python_written_name_effects_use_their_evaluation_scope() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "selector = bool\n",
        "class Pipeline:\n",
        "    def update(self, prepare=hex):\n",
        "        converted = str\n",
        "        return converted\n",
        "if available:\n",
        "    selector = tuple\n",
    );
    write_language_fixture(fixture.path(), &[("written_names.py", source)]);
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    for (name, kind, owner_name) in [
        ("bool", EntityKind::Module, None),
        ("hex", EntityKind::Class, Some("Pipeline")),
        ("str", EntityKind::Method, Some("update")),
        ("tuple", EntityKind::Module, None),
    ] {
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == kind && owner_name.is_none_or(|name| entity.canonical_name == name)
            })
            .unwrap();
        let start = source.find(name).unwrap() as u64;
        let end = start + name.len() as u64;
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} for {name}");
            };
            assert_eq!(site.enclosing, Some(owner.id), "{role:?} for {name}");
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
}

#[test]
fn deep_python_from_import_calls_select_only_the_written_provider() {
    let fixture = TempDir::new().unwrap();
    let source = concat!(
        "from math import floor\n",
        "from supplier import render as apply\n",
        "operation = floor\n",
        "def execute(value):\n",
        "    return floor(value), apply(value)\n",
        "class Typed[Value]:\n",
        "    def convert(self, value: Value):\n",
        "        return floor(value + 1), apply(value + 1)\n",
        "class Shadowed[apply]:\n",
        "    def blocked(self):\n",
        "        return apply(19)\n",
        "def shadow(apply):\n",
        "    return apply(0)\n",
    );
    write_language_fixture(
        fixture.path(),
        &[
            ("consumer.py", source),
            ("supplier.py", "def render(value):\n    return value * 7\n"),
            (
                "competing.py",
                "def floor(value):\n    return value\ndef render(value):\n    return value\n",
            ),
        ],
    );
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service =
        FirstSliceService::new_with_storage(2, MAX_RETAINED_SOURCE_BYTES, None, Some(analyzer))
            .unwrap();
    let receipt = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert!(
        receipt
            .diagnostics
            .iter()
            .all(|item| !item.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let consumer = document
        .files
        .iter()
        .find(|file| file.path == "consumer.py")
        .unwrap()
        .id;
    let provider = document
        .files
        .iter()
        .find(|file| file.path == "supplier.py")
        .unwrap()
        .id;
    let written = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Function
                && entity.canonical_name == "render"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == provider)
        })
        .unwrap()
        .id;
    let occurrence_at = |offset, role| {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == consumer
                    && site.role == role
                    && site.source.span().start_byte() == offset
                    && site.source.span().end_byte() == offset + "floor".len() as u64
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one {role:?} at {offset}");
        };
        *site
    };
    let alias = occurrence_at(
        source.find("floor").unwrap() as u64,
        OccurrenceRole::Definition,
    );
    let operand = occurrence_at(
        (source.find("operation = floor").unwrap() + "operation = ".len()) as u64,
        OccurrenceRole::Reference,
    );
    let read = occurrence_at(operand.source.span().start_byte(), OccurrenceRole::Read);
    assert!(matches!(alias.target, OccurrenceTarget::Resolved { .. }));
    assert_eq!(operand.target, alias.target);
    assert_eq!(read.target, alias.target);
    assert_eq!(read.enclosing, operand.enclosing);
    let OccurrenceTarget::Resolved { symbol } = alias.target else {
        unreachable!("the imported name binds its module slot");
    };
    for (role, predicate, expected_subject) in [
        (
            operand,
            RelationPredicate::RefersTo,
            RelationEndpoint::Occurrence(operand.id),
        ),
        (
            read,
            RelationPredicate::Reads,
            RelationEndpoint::Entity(read.enclosing.unwrap()),
        ),
    ] {
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == predicate && edge.evidence.source.as_ref() == Some(&role.source)
            })
            .collect();
        let [edge] = edges.as_slice() else {
            panic!("one {predicate:?} at the value load")
        };
        assert_eq!(edge.subject, expected_subject);
        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
    }
    for (expression, owner, kind, target, is_import) in [
        ("floor(value)", "execute", EntityKind::Function, None, true),
        (
            "apply(value)",
            "execute",
            EntityKind::Function,
            Some(written),
            true,
        ),
        (
            "floor(value + 1)",
            "convert",
            EntityKind::Method,
            None,
            true,
        ),
        (
            "apply(value + 1)",
            "convert",
            EntityKind::Method,
            Some(written),
            true,
        ),
        ("apply(19)", "blocked", EntityKind::Method, None, false),
        ("apply(0)", "shadow", EntityKind::Function, None, false),
    ] {
        let (spelling, _) = expression.split_once('(').unwrap();
        let start = source.find(expression).unwrap() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == consumer
                    && site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + spelling.len() as u64
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one call at {expression}");
        };
        assert_eq!(
            site.syntax_kind == "python.from_import_call.call",
            is_import
        );
        assert!(
            document
                .entities
                .iter()
                .any(|entity| Some(entity.id) == site.enclosing
                    && entity.kind == kind
                    && entity.canonical_name == owner)
        );
        if let Some(target) = target {
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
        } else {
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{expression}: {:?}",
                site.target
            );
        }
        if owner == "blocked" {
            assert_eq!(site.syntax_kind, "python.module_call_unavailable.call");
        }
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&site.source)
            })
            .collect();
        if let Some(target) = target {
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].predicate, RelationPredicate::Calls);
            assert_eq!(edges[0].object, RelationEndpoint::Entity(target));
        } else {
            assert!(edges.is_empty());
        }
        if is_import {
            let statement = if spelling == "floor" {
                "import floor"
            } else {
                "as apply"
            };
            let name_start =
                (source.find(statement).unwrap() + statement.len() - spelling.len()) as u64;
            let lexical: &[OccurrenceRole] = &[OccurrenceRole::Read, OccurrenceRole::Reference];
            let declaration = document
                .occurrences
                .iter()
                .find(|symbol| {
                    symbol.file == consumer
                        && symbol.role == OccurrenceRole::Definition
                        && symbol.source.span().start_byte() == name_start
                        && symbol.source.span().end_byte() == name_start + spelling.len() as u64
                })
                .expect("written alias declaration");
            let OccurrenceTarget::Resolved { symbol: alias } = declaration.target else {
                panic!("alias definition owns its written lexical name");
            };
            for role in lexical {
                let effects: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|effect| {
                        effect.file == consumer
                            && effect.role == *role
                            && effect.source.span() == site.source.span()
                    })
                    .collect();
                let [effect] = effects.as_slice() else {
                    panic!("one {role:?} at {expression}");
                };
                assert_eq!(effect.target, OccurrenceTarget::Resolved { symbol: alias });
                assert_eq!(effect.enclosing, site.enclosing);
            }
        }
    }
}

#[test]
fn deep_python_qualified_calls_require_a_receiver_target() {
    let fixture = TempDir::new().unwrap();
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    for (index, (external, member)) in [("math", "floor"), ("statistics", "mean")]
        .into_iter()
        .enumerate()
    {
        let source = format!(
            "import {external} as numbers\nimport peer as owned\n\ndef {member}(value):\n    return value\n\ndef inspect(other, value):\n    return numbers.{member}(value), owned.{member}(value), other.{member}(value), {member}(value)\n\nif __name__ == '__main__':\n    result = numbers.{member}(4)\n"
        );
        write_language_fixture(
            fixture.path(),
            &[
                ("consumer.py", &source),
                (
                    "peer.py",
                    &format!("def {member}(value):\n    return value\n"),
                ),
            ],
        );
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_eq!(analyzer.calls.load(Ordering::Relaxed), index + 1);
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|item| !item.code.ends_with("-fallback")),
            "{index}: {:?}",
            receipt
                .diagnostics
                .iter()
                .map(|item| (&item.code, &item.message))
                .collect::<Vec<_>>()
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = |path| {
            document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap()
                .id
        };
        let consumer = file("consumer.py");
        let peer = file("peer.py");
        let reader = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function && entity.canonical_name == "inspect"
            })
            .unwrap();
        let module = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Module
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == consumer)
            })
            .unwrap();
        for (qualifier, owner, link) in [
            ("numbers.", reader.id, None),
            ("owned.", reader.id, Some(peer)),
            ("other.", reader.id, None),
            ("", reader.id, Some(consumer)),
            ("numbers.", module.id, None),
        ] {
            let spelling = format!("{qualifier}{member}");
            let start = if owner == module.id {
                source.rfind(&spelling).unwrap() as u64
            } else if qualifier.is_empty() {
                (source.find(&format!(", {member}(")).unwrap() + 2) as u64
            } else {
                source.find(&spelling).unwrap() as u64
            };
            let stop = start + spelling.len() as u64;
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.file == consumer
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == stop
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one exact call for {spelling}")
            };
            assert_eq!(site.enclosing, Some(owner));
            if let Some(file) = link {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("missing written target for {spelling}")
                };
                assert!(document.entities.iter().any(|entity| {
                    entity.id == symbol
                        && entity.canonical_name == member
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == file)
                }));
            } else {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{spelling}"
                );
                assert!(
                    document.relations.iter().all(|relation| {
                        !matches!(
                            relation.predicate,
                            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                        ) || relation.evidence.source.as_ref() != Some(&site.source)
                    }),
                    "{spelling}"
                );
            }
        }
    }
}

#[test]
fn deep_python_parameter_reads_target_the_published_formal_and_owner() {
    let fixture = TempDir::new().unwrap();
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();

    for (index, parameter) in ["amount", "distance"].into_iter().enumerate() {
        let source = format!(
            "def scale({parameter}: int) -> int:\n    return {parameter} + 1\n\n\
             def halve({parameter}: int) -> int:\n    return {parameter} // 2\n\n\
             print({parameter})\n"
        );
        fs::write(fixture.path().join("effects.py"), &source).unwrap();
        let receipt = service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        assert_eq!(analyzer.calls.load(Ordering::Relaxed), index + 1);
        assert!(
            receipt
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.code.ends_with("-fallback"))
        );
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let mut positions = source
            .match_indices(parameter)
            .map(|(start, _)| start as u64);
        for owner_name in ["scale", "halve"] {
            let definition_start = positions.next().unwrap();
            let read_start = positions.next().unwrap();
            let definition = document
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span().start_byte() == definition_start
                })
                .unwrap();
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("the written formal definition must have a target");
            };
            let formal = document
                .entities
                .iter()
                .find(|row| row.id == symbol)
                .unwrap();
            assert_eq!(formal.kind, EntityKind::Parameter);
            let Some(ContainerRef::Entity(owner)) = formal.container else {
                panic!("the formal must be directly contained by its function");
            };
            assert!(document.entities.iter().any(|row| {
                row.id == owner
                    && row.kind == EntityKind::Function
                    && row.canonical_name == owner_name
            }));
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                let effects: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == role && site.source.span().start_byte() == read_start
                    })
                    .collect();
                let [effect] = effects.as_slice() else {
                    panic!("expected one {role:?} at {read_start}, found {effects:?}");
                };
                assert_eq!(
                    effect.source.span().end_byte(),
                    read_start + parameter.len() as u64
                );
                assert_eq!(effect.target, OccurrenceTarget::Resolved { symbol });
                assert_eq!(effect.enclosing, Some(owner));
                if role == OccurrenceRole::Read {
                    assert_eq!(
                        document
                            .relations
                            .iter()
                            .filter(|edge| {
                                edge.predicate == RelationPredicate::Reads
                                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner)
                                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                                    && edge.evidence.source.as_ref() == Some(&effect.source)
                                    && edge
                                        .evidence
                                        .derivation
                                        .contains(&rootlight_ir::FactRef::Fact(effect.id))
                            })
                            .count(),
                        1,
                        "missing owner-to-formal read edge at {read_start}"
                    );
                }
            }
        }
        let outside = positions.next().unwrap();
        assert_eq!(positions.next(), None);
        let outside_reads: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Read && site.source.span().start_byte() == outside
            })
            .collect();
        let [outside_read] = outside_reads.as_slice() else {
            panic!("expected one module-scope read at {outside}");
        };
        assert_eq!(
            outside_read.source.span().end_byte(),
            outside + parameter.len() as u64
        );
        assert!(matches!(
            outside_read.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Reads
                && edge.evidence.source.as_ref() == Some(&outside_read.source)
        }));
    }
}

#[test]
fn deep_refinement_preserves_named_parameter_containment_and_exact_source() {
    let fixture = TempDir::new().unwrap();
    let source = include_bytes!(
        "../../../rootlight-adapter-treesitter/tests/fixtures/python_parameters/floor.py"
    );
    fs::write(fixture.path().join("floor.py"), source).unwrap();
    let analyzer = Arc::new(SourceBackedPythonProjectAnalyzer {
        calls: AtomicUsize::new(0),
    });
    let mut service = FirstSliceService::new_with_storage(
        2,
        MAX_RETAINED_SOURCE_BYTES,
        None,
        Some(analyzer.clone()),
    )
    .unwrap();
    let structural = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let before = service
        .loaded_generation_snapshot(structural.generation)
        .unwrap();
    let function = before
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "floor")
        .unwrap()
        .id;
    let parameter = before
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "x")
        .unwrap()
        .id;
    assert_eq!(
        before
            .document()
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(function)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(parameter)
            })
            .count(),
        1
    );
    drop(before);

    let refined = service
        .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    assert_eq!(analyzer.calls.load(Ordering::Relaxed), 1);
    assert!(
        refined
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-fallback"))
    );
    let snapshot = service
        .loaded_generation_snapshot(refined.generation)
        .unwrap();
    let document = snapshot.document();
    let located = service
        .code_locate(
            refined.generation,
            "x".to_owned(),
            LocateMode::Exact,
            10,
            0,
            &deadline(),
        )
        .unwrap();
    let hits: Vec<_> = located
        .data
        .hits
        .iter()
        .filter(|hit| hit.symbol.is_some())
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].symbol, Some(parameter));
    let explained = service
        .symbol_explain(refined.generation, parameter, &deadline())
        .unwrap()
        .data
        .entity;
    assert_eq!(explained.kind, EntityKind::Parameter);
    assert_eq!(explained.container, Some(ContainerRef::Entity(function)));
    assert!(document.entities.iter().any(|entity| {
        entity.id == function
            && entity.kind == EntityKind::Function
            && entity.canonical_name == "floor"
    }));
    let definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == OccurrenceTarget::Resolved { symbol: parameter }
        })
        .collect();
    assert_eq!(definitions.len(), 1);
    let start = source
        .windows(b"def floor(x: float)".len())
        .position(|part| part == b"def floor(x: float)")
        .unwrap()
        + b"def floor(".len();
    let reference = definitions[0].source.clone();
    assert_eq!(reference.span().start_byte(), u64::try_from(start).unwrap());
    assert_eq!(
        reference.span().end_byte(),
        u64::try_from(start + 1).unwrap()
    );
    assert_eq!(reference.repository(), refined.repository);
    assert_eq!(reference.generation(), refined.generation);
    assert_eq!(reference.content_hash(), content_hash(source));
    let read = service
        .source_read_with_options_and_budget(
            refined.generation,
            vec![reference.clone()],
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert_eq!(read.data.chunks.len(), 1);
    assert_eq!(read.data.chunks[0].bytes, b"x");
    let containment: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == rootlight_ir::RelationEndpoint::Entity(function)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(parameter)
        })
        .collect();
    assert_eq!(
        containment.len(),
        1,
        "Deep refinement must preserve formal parameter containment"
    );
    let declarations: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Declares
                && edge.subject == rootlight_ir::RelationEndpoint::Entity(function)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(parameter)
        })
        .collect();
    assert_eq!(
        declarations.len(),
        1,
        "Contains must preserve the independent Declares fact"
    );
    let witness = containment[0].evidence.source.as_ref().unwrap();
    assert_eq!(Some(witness), declarations[0].evidence.source.as_ref());
    assert_eq!(witness.repository(), reference.repository());
    assert_eq!(witness.generation(), reference.generation());
    assert_eq!(witness.span().file(), reference.span().file());
    assert_eq!(witness.content_hash(), reference.content_hash());
    assert!(witness.span().start_byte() <= reference.span().start_byte());
    assert!(witness.span().end_byte() >= reference.span().end_byte());
    assert_eq!(
        containment[0].evidence.derivation,
        declarations[0].evidence.derivation
    );
}
