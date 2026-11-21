//! Retained package declarations establish the written name without dispatch.

use super::*;
use rootlight_ir::{TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureKind};
use serde_json::{Value, json};

const CODE: &str =
    "function caller() {\n  check();\n  check<string>(\"x\");\n  tool.check();\n  check();\n}\n";
const FOREIGN: &str = "export class Tool { static check() {} }\n";
const CONFIG: &str = "{\"files\":[\"caller.ts\"]}";
const DECLARATION: &str = "export {};\ndeclare global { const check: () => void; }\n";
const CHECK: &str = "check";
const CAPTURE_RULE: &str = "typescript-compiler-package-global-capture-v1.host-selected-programs";
const CALL: &str = "typescript.call.call";
const REFERENCE: &str = "typescript.identifier.reference";
const PATH: &str = "/__rootlight_project__/caller.ts";
const PRIMARY_PACKAGE: &str = "/__rootlight_project__/node_modules/dep/globals.d.ts";
const OTHER_PACKAGE: &str = "/__rootlight_project__/node_modules/alt/globals.d.ts";
const DECLARATION_HASH: &str = "8b3a7a06acecc5806eb58389bde0833ed60321e99a6ff3e12c72eb7c1e55989a";

struct PackageFixture {
    document: NormalizedIrDocument,
    receiver: OccurrenceRecord,
    calls: [OccurrenceRecord; 2],
    bare: OccurrenceRecord,
    producer: ProvenanceRecord,
    request: Value,
    response: Value,
}

impl PackageFixture {
    fn new(profiles: usize) -> Self {
        let mut fixture = Fixture::new();
        fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
        let config = fixture.add_file(2, "tsconfig.json");
        let foreign = fixture.add_file(3, "foreign.ts");
        let primary = fixture.primary_file;
        fixture.content_hash = content_hash(CODE.as_bytes());
        let repository = fixture.document.repository;
        let generation = fixture.document.generation;
        let sources = [
            (primary, "caller.ts", CODE, "typescript"),
            (config, "tsconfig.json", CONFIG, "json"),
            (foreign, "foreign.ts", FOREIGN, "typescript"),
        ];
        for (file, (_, path, text, language)) in fixture.document.files.iter_mut().zip(sources) {
            file.path = path.to_owned();
            file.language = language.to_owned();
            file.content_hash = content_hash(text.as_bytes());
            file.byte_length = u64::try_from(text.len()).unwrap();
            file.evidence.source = Some(source_ref(
                repository,
                generation,
                file.id,
                file.content_hash,
                0,
                file.byte_length,
            ));
        }
        let mut native = fixture.document.provenance[0].clone();
        native.producer = ProducerIdentity::new(
            "rootlight-first-slice-treesitter",
            "1",
            fixture.content_hash,
        )
        .unwrap();
        native.language = "typescript".to_owned();
        native.tier = AnalysisTier::TierD;
        native.input_sources = fixture
            .document
            .files
            .iter()
            .map(|f| f.evidence.source.clone().unwrap())
            .collect();
        native.input_sources.sort_unstable();
        native.evidence_sources = native.input_sources.clone();
        native.id = rootlight_ir::derive_provenance_record_id(&native).unwrap();
        fixture.document.provenance[0] = native.clone();
        fixture.provenance = native.id;
        for file in &mut fixture.document.files {
            file.provenance = native.id;
        }
        let owner = fixture.add_entity(7, "caller", primary, EntityKind::Function, None);
        let unrelated = fixture.add_entity(8, CHECK, foreign, EntityKind::Method, None);
        for (index, entity) in fixture.document.entities.iter_mut().enumerate() {
            entity.language = "typescript".to_owned();
            entity.evidence.source = fixture.document.files[if index == 0 { 0 } else { 2 }]
                .evidence
                .source
                .clone();
        }

        let mut sites = Vec::new();
        for (index, (start, _)) in CODE.match_indices(CHECK).enumerate() {
            let start = u64::try_from(start).unwrap();
            let src = source_ref(
                repository,
                generation,
                primary,
                fixture.content_hash,
                start,
                start + 5,
            );
            for (role, syntax) in if index == 2 {
                [
                    (
                        OccurrenceRole::Reference,
                        "typescript.property_identifier.reference",
                    ),
                    (
                        OccurrenceRole::CallSite,
                        "typescript.member_expression.call",
                    ),
                ]
            } else {
                [
                    (OccurrenceRole::Reference, REFERENCE),
                    (OccurrenceRole::CallSite, CALL),
                ]
            } {
                fixture.add_occurrence(11, CHECK, primary, role, Some(owner));
                let row = fixture.document.occurrences.last_mut().unwrap();
                row.syntax_kind = syntax.to_owned();
                row.source = src.clone();
                row.evidence.source = Some(src.clone());
                row.confidence = Confidence::new(399).unwrap();
                if index == 2 {
                    row.target = OccurrenceTarget::Resolved { symbol: unrelated };
                }
                row.id = rootlight_ir::derive_occurrence_record_id(row).unwrap();
                sites.push(row.clone());
            }
        }
        let receiver = sites[4].clone();
        let mut receiver_edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Occurrence(receiver.id),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Entity(unrelated),
            confidence: receiver.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: native.id,
            evidence: FactEvidence {
                source: Some(receiver.source.clone()),
                derivation: vec![FactRef::Entity(unrelated), FactRef::Fact(receiver.id)],
            },
        };
        receiver_edge.evidence.derivation.sort_unstable();
        receiver_edge.id = rootlight_ir::derive_relation_record_id(&receiver_edge).unwrap();
        fixture.document.relations.push(receiver_edge);
        let mut producer = native;
        producer.producer_kind = ProducerKind::Compiler;
        let provider = content_hash(b"package-global-test-compiler-context");
        producer.producer =
            ProducerIdentity::new("rootlight-typescript-program", "1", provider).unwrap();
        producer.frontend_version = Some("4.9.5".to_owned());
        producer.binary_digest = ContentHash::from_bytes([0xab; 32]);
        producer.build_context = BuildContextIdentity::new(provider);
        producer.rule = Some("typescript.compiler-program-capture/1".to_owned());
        producer.evidence_sources.clear();
        producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
        fixture.document.provenance.push(producer.clone());

        let package = [PRIMARY_PACKAGE, OTHER_PACKAGE].map(|path| {
            json!({
                "path":path,"kind":"declaration","text":DECLARATION,
                "content_hash":content_hash(DECLARATION.as_bytes()).to_string(),
                "sha256":DECLARATION_HASH
            })
        });
        let inventory = package.clone().map(|mut row| {
            row.as_object_mut().unwrap().remove("text");
            row["bytes"] = json!(DECLARATION.len());
            row
        });
        let compiler_seal = "de".repeat(32);
        let requested: Vec<_> = (0..profiles)
            .map(|p| {
                json!({
                    "id":format!("project-{p}"),"config_path":"tsconfig.json"
                })
            })
            .collect();
        let request = json!({
            "schema":"rootlight.typescript_program_request/1","request_id":"globals",
            "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
            "profiles":requested,"limits":{"max_lookups":16},"libraries":[],
            "sources":fixture.document.files.iter().zip(sources).map(|(file, (_, _, text, _))| json!({
                "path":file.path,"file_id":file.id.to_string(),"text":text,
                "content_hash":file.content_hash.to_string()
            })).collect::<Vec<_>>(),
            "package_context":{"schema":"rootlight.typescript_package_context/1",
                "directories":[],"absent":[],"files":package}
        });
        let config_read = json!({"operation":"read_file","outcome":"present",
            "path":"/__rootlight_project__/tsconfig.json","content_hash":content_hash(CONFIG.as_bytes()).to_string()});
        let caller_read = json!({"operation":"read_file","outcome":"present",
            "path":PATH,"content_hash":fixture.content_hash.to_string()});
        let package_reads = [PRIMARY_PACKAGE, OTHER_PACKAGE].map(|path| {
            json!({
                "operation":"read_file","outcome":"present","path":path,"origin":"package_context",
                "content_hash":content_hash(DECLARATION.as_bytes()).to_string(),
                "sha256":DECLARATION_HASH,"context_digest":compiler_seal
            })
        });
        let package_members = [PRIMARY_PACKAGE, OTHER_PACKAGE].map(|path| {
            json!({
                "path":path,"origin":"package_context","sha256":DECLARATION_HASH,
                "content_hash":content_hash(DECLARATION.as_bytes()).to_string()
            })
        });
        let declaration_start = DECLARATION.find(CHECK).unwrap();
        let declaration_end = DECLARATION.find("void").unwrap() + 4;
        let range = |start, end| json!({"start":start,"end":end});
        let observations: Vec<_> = ["check()", "check<string>(\"x\")"].map(|invocation| {
            let start = CODE.find(invocation).unwrap();
            json!({"source":PATH,"name":CHECK,"call":range(start,start+invocation.len()),
                "callee":range(start,start+CHECK.len()),
                "target":{"path":PRIMARY_PACKAGE,"declaration":range(declaration_start,declaration_end),
                    "name":range(declaration_start,declaration_start+CHECK.len())}})
        }).to_vec();
        let mut lookups = Vec::new();
        let rows: Vec<_> = (0..profiles).map(|p| {
            let start = lookups.len();
            lookups.extend([config_read.clone(), caller_read.clone(), package_reads[0].clone(), package_reads[1].clone()]);
            json!({"id":format!("project-{p}"),"config_path":"tsconfig.json","effective_options":{},
                "configuration_diagnostics":[],"lookup_start":start,
                "configuration_lookup_end":start+1,"lookup_end":lookups.len(),
                "source_files":[{"path":PATH,"origin":"project","file_id":primary.to_string(),
                    "content_hash":fixture.content_hash.to_string()},package_members[0],package_members[1]],
                "package_global_calls":observations})
        }).collect();
        let response = json!({
            "schema":"rootlight.typescript_program_result/1","request_id":"globals",
            "compiler_version":"4.9.5","bundle_digest":"ab".repeat(32),"scope":"compiler_program_only",
            "lookups":lookups,"programs":rows,
            "package_context":{"schema":"rootlight.typescript_package_context/1",
                "directories":[],"absent":[],"files":inventory,"sha256":compiler_seal}
        });
        fixture.validate();
        Self {
            document: fixture.document,
            receiver,
            calls: [sites[1].clone(), sites[3].clone()],
            bare: sites[6].clone(),
            producer,
            request,
            response,
        }
    }

    fn attach(&self, mut document: NormalizedIrDocument, response: &Value) -> NormalizedIrDocument {
        remove_capture(&mut document);
        let provider = self.producer.build_context.digest();
        for (kind, packet) in [
            (TypeScriptProgramCaptureKind::Request, &self.request),
            (TypeScriptProgramCaptureKind::Response, response),
        ] {
            let text = serde_json::to_string(packet).unwrap();
            document.extensions.push(
                rootlight_ir::new_typescript_program_capture_envelope(
                    document.repository,
                    document.generation,
                    self.producer.id,
                    provider,
                    &TypeScriptProgramCaptureChunk {
                        kind,
                        provider,
                        packet_hash: content_hash(text.as_bytes()),
                        packet_bytes: text.len(),
                        index: 0,
                        text,
                    },
                )
                .unwrap(),
            );
        }
        document
    }
}

fn remove_capture(document: &mut NormalizedIrDocument) {
    document
        .extensions
        .retain(|row| row.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE);
}

fn apply(document: NormalizedIrDocument) -> NormalizedIrDocument {
    ResolutionEngine::default()
        .apply_document(
            document,
            ResolverFactContext::new(content_hash(b"package-global-resolver")),
            &Cancellation::new(),
        )
        .unwrap()
}

fn package_endpoint(document: &NormalizedIrDocument) -> Option<&EntityRecord> {
    document
        .entities
        .iter()
        .find(|row| row.kind == EntityKind::ExternalSymbol)
}

#[test]
fn compiler_package_global_reference_has_no_runtime_dispatch() {
    let fixture = PackageFixture::new(2);
    let input = fixture.attach(fixture.document.clone(), &fixture.response);
    let output = apply(input.clone());
    let endpoint = package_endpoint(&output).expect("exact package declaration");
    let capture_rows: Vec<_> = output
        .provenance
        .iter()
        .filter(|row| row.rule.as_deref() == Some(CAPTURE_RULE))
        .collect();
    let [capture] = capture_rows.as_slice() else {
        panic!("one shared configured capture proof")
    };
    let mut capture_parents: Vec<_> = output
        .extensions
        .iter()
        .filter(|row| row.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        .map(|row| FactRef::Fact(row.id))
        .collect();
    capture_parents.push(FactRef::Fact(fixture.producer.id));
    capture_parents.sort_unstable();
    assert_eq!(capture.derivation_parents, capture_parents);
    assert_eq!(output.files, fixture.document.files);
    assert_eq!(endpoint.canonical_name, CHECK);
    assert_eq!(
        endpoint.qualified_name,
        format!("{PRIMARY_PACKAGE}::{CHECK}")
    );
    assert!(endpoint.evidence.source.is_none() && endpoint.container.is_none());
    assert!(
        endpoint.flags.contains(&EntityFlag::External)
            && endpoint.flags.contains(&EntityFlag::Synthetic)
    );
    assert_eq!(
        output
            .entities
            .iter()
            .filter(|row| row.kind == EntityKind::ExternalSymbol)
            .count(),
        1
    );
    let endpoint_provenance = output
        .provenance
        .iter()
        .find(|row| row.id == endpoint.provenance)
        .unwrap();
    let [anchor] = endpoint_provenance.input_sources.as_slice() else {
        panic!("one local endpoint anchor")
    };
    assert!(endpoint_provenance.evidence_sources.is_empty());
    assert_eq!(
        endpoint_provenance.derivation_parents,
        [FactRef::File(anchor.span().file())]
    );
    let claim = output
        .extensions
        .iter()
        .find(|row| row.provenance == endpoint_provenance.id)
        .unwrap();
    assert_eq!(
        rootlight_ir::decode_symbol_identity_claim_envelope(claim)
            .unwrap()
            .derived_symbol(),
        endpoint.id
    );
    assert_eq!(claim.evidence.source.as_ref(), Some(anchor));

    for call in &fixture.calls {
        assert!(output.occurrences.contains(call));
        let reference = output
            .occurrences
            .iter()
            .find(|row| row.role == OccurrenceRole::Reference && row.source == call.source)
            .unwrap();
        assert_eq!(reference.enclosing, call.enclosing);
        let reference_proof = output
            .provenance
            .iter()
            .find(|row| row.id == reference.provenance)
            .unwrap();
        let mut expected_parents = [
            FactRef::Entity(endpoint.id),
            FactRef::Fact(call.provenance),
            FactRef::Fact(capture.id),
        ];
        expected_parents.sort_unstable();
        assert_eq!(reference_proof.derivation_parents, expected_parents);
        assert_eq!(reference_proof.input_sources.len(), 2);
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved {
                symbol: endpoint.id
            }
        );
        assert!(output.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(reference.id)
                && edge.object == RelationEndpoint::Entity(endpoint.id)
                && edge.predicate == RelationPredicate::RefersTo
                && edge.evidence.source.as_ref() == Some(&call.source)
        }));
        assert!(
            !output
                .relations
                .iter()
                .any(|edge| edge.subject == RelationEndpoint::Occurrence(call.id))
        );
    }
    assert!(
        !output
            .relations
            .iter()
            .any(|edge| edge.object == RelationEndpoint::Entity(endpoint.id)
                && edge.predicate != RelationPredicate::RefersTo)
    );
    assert!(output.occurrences.contains(&fixture.receiver));
    assert!(output.relations.contains(&fixture.document.relations[0]));
    assert!(
        !output
            .occurrences
            .iter()
            .any(|row| row.source == fixture.bare.source
                && match &row.target {
                    OccurrenceTarget::Resolved { symbol } => *symbol == endpoint.id,
                    OccurrenceTarget::Candidates { symbols, .. } => symbols.contains(&endpoint.id),
                    OccurrenceTarget::Unresolved { .. } => false,
                })
    );

    let reported = ResolutionEngine::default()
        .apply(
            input,
            ResolverFactContext::new(content_hash(b"package-global-resolver")),
            &Cancellation::new(),
        )
        .unwrap();
    assert_eq!(reported.document, output);
    assert_eq!(
        reported
            .batch
            .decisions
            .iter()
            .filter(|row| matches!(
        row.outcome, ResolutionOutcome::Resolved { symbol, .. } if symbol == endpoint.id))
            .count(),
        2
    );
    assert_eq!(
        package_endpoint(&apply(output.clone())).unwrap().id,
        endpoint.id
    );
}

#[test]
fn compiler_package_global_reference_accepts_current_project_source_pair() {
    let fixture = PackageFixture::new(2);
    let mut project = fixture.document.clone();
    let file = project
        .files
        .iter_mut()
        .find(|file| file.id == fixture.calls[0].file)
        .unwrap();
    let original_provenance = file.provenance;
    let file_source = file.evidence.source.clone().unwrap();
    let project_binary = content_hash(b"typescript-project-semantics");
    let mut producer = project.provenance[0].clone();
    producer.producer_kind = ProducerKind::Derivation;
    producer.producer =
        ProducerIdentity::new("rootlight-project-semantics", "0.1.0", project_binary).unwrap();
    producer.binary_digest = project_binary;
    producer.frontend_version = Some("rootlight-project-structural-v1".to_owned());
    producer.tier = AnalysisTier::TierB;
    producer.input_sources = vec![file_source.clone()];
    producer.evidence_sources = vec![file_source];
    producer.rule = Some("rootlight.project-structural.v1".to_owned());
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    file.provenance = producer.id;
    project
        .entities
        .iter_mut()
        .find(|entity| Some(entity.id) == fixture.calls[0].enclosing)
        .unwrap()
        .provenance = producer.id;
    for occurrence in &mut project.occurrences {
        if fixture
            .calls
            .iter()
            .any(|call| call.source == occurrence.source)
        {
            occurrence.provenance = producer.id;
            occurrence.id = rootlight_ir::derive_occurrence_record_id(occurrence).unwrap();
        }
    }
    project.provenance.push(producer);
    let input = fixture.attach(project, &fixture.response);

    let engine = ResolutionEngine::default();
    let context = ResolverFactContext::new(content_hash(b"package-global-resolver"));
    let cancellation = Cancellation::new();
    let resolve = |document| {
        let (output, estimate) = engine
            .apply_document_bounded(document, context, &cancellation)
            .unwrap();
        assert!(estimate.fits());
        output
    };
    let output = resolve(input.clone());
    let endpoint = package_endpoint(&output).expect("project source has an exact package binding");
    assert!(endpoint.evidence.source.is_none());
    for native in &fixture.calls {
        let call = input
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::CallSite && site.source == native.source)
            .unwrap();
        assert!(output.occurrences.contains(call));
        let reference = output
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::Reference && site.source == call.source)
            .unwrap();
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved {
                symbol: endpoint.id
            }
        );
        assert_eq!(reference.enclosing, call.enclosing);
        assert_eq!(
            output
                .relations
                .iter()
                .filter(|edge| edge.subject == RelationEndpoint::Occurrence(reference.id))
                .map(|edge| (edge.predicate, edge.object))
                .collect::<Vec<_>>(),
            [(
                RelationPredicate::RefersTo,
                RelationEndpoint::Entity(endpoint.id)
            )]
        );
        assert!(
            !output
                .relations
                .iter()
                .any(|edge| edge.subject == RelationEndpoint::Occurrence(call.id))
        );
    }
    assert_eq!(resolve(output.clone()), output);

    let mut foreign_file_authority = input;
    foreign_file_authority
        .files
        .iter_mut()
        .find(|file| file.id == fixture.calls[0].file)
        .unwrap()
        .provenance = original_provenance;
    assert!(package_endpoint(&resolve(foreign_file_authority)).is_none());
}

#[test]
fn package_global_proofs_fail_closed_for_stale_conflicting_and_unavailable_programs() {
    let fixture = PackageFixture::new(2);
    let input = fixture.attach(fixture.document.clone(), &fixture.response);
    let strong = apply(input);
    let endpoint = package_endpoint(&strong).unwrap().id;
    let old_capture = strong
        .provenance
        .iter()
        .find(|row| row.rule.as_deref() == Some(CAPTURE_RULE))
        .unwrap()
        .id;
    for mutate in [
        |packet: &mut Value| {
            packet["programs"][1]
                .as_object_mut()
                .unwrap()
                .remove("package_global_calls");
        },
        |packet: &mut Value| {
            packet["programs"][1]["package_global_calls"][0]["target"]["path"] =
                json!(OTHER_PACKAGE);
        },
        |packet: &mut Value| {
            packet["lookups"][6]["sha256"] = json!("aa".repeat(32));
        },
        |packet: &mut Value| {
            packet["programs"][0]["source_files"][1]["origin"] = json!("compiler_library");
        },
        |packet: &mut Value| {
            packet["programs"][0]["configuration_diagnostics"] = json!([{"category":"error"}]);
        },
        |packet: &mut Value| {
            packet["programs"][1]["configuration_lookup_end"] = json!(7);
        },
    ] {
        let mut response = fixture.response.clone();
        mutate(&mut response);
        let next = apply(fixture.attach(strong.clone(), &response));
        assert!(!next.provenance.iter().any(|row| row.id == old_capture));
        // A disagreement at one site can leave the other exact endpoint in use.
        assert!(
            !next
                .occurrences
                .iter()
                .any(|row| row.source == fixture.calls[0].source
                    && row.target == OccurrenceTarget::Resolved { symbol: endpoint })
        );
        assert!(next.relations.contains(&fixture.document.relations[0]));
    }
    let mut unavailable = strong.clone();
    remove_capture(&mut unavailable);
    let next = apply(unavailable);
    assert!(package_endpoint(&next).is_none());
    assert!(
        !next
            .provenance
            .iter()
            .any(|row| row.rule.as_deref() == Some(CAPTURE_RULE))
    );
    assert!(
        !next
            .relations
            .iter()
            .any(|edge| edge.object == RelationEndpoint::Entity(endpoint))
    );
    assert!(next.relations.contains(&fixture.document.relations[0]));

    let mut non_applicable = fixture.response.clone();
    non_applicable["programs"][1]["source_files"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    non_applicable["programs"][1]
        .as_object_mut()
        .unwrap()
        .remove("package_global_calls");
    assert_eq!(
        package_endpoint(&apply(
            fixture.attach(fixture.document.clone(), &non_applicable)
        ))
        .unwrap()
        .id,
        endpoint
    );
}

#[test]
fn package_global_rejects_receiver_and_competing_native_or_foreign_sites() {
    let fixture = PackageFixture::new(1);
    let mut competing = fixture.document.clone();
    let mut producer = competing.provenance[0].clone();
    producer.producer =
        ProducerIdentity::new("unrelated-typescript-adapter", "1", producer.binary_digest).unwrap();
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    competing.provenance.push(producer.clone());
    let mut duplicate = fixture.calls[0].clone();
    duplicate.provenance = producer.id;
    duplicate.id = rootlight_ir::derive_occurrence_record_id(&duplicate).unwrap();
    competing.occurrences.push(duplicate);
    let second = competing
        .occurrences
        .iter_mut()
        .find(|row| row.id == fixture.calls[1].id)
        .unwrap();
    second.provenance = producer.id;
    second.id = rootlight_ir::derive_occurrence_record_id(second).unwrap();
    assert!(package_endpoint(&apply(fixture.attach(competing, &fixture.response))).is_none());
    let mut receiver = fixture.response.clone();
    let start = usize::try_from(fixture.receiver.source.span().start_byte()).unwrap();
    let mut row = receiver["programs"][0]["package_global_calls"][0].clone();
    row["call"] = json!({"start":start,"end":start+7});
    row["callee"] = json!({"start":start,"end":start+5});
    receiver["programs"][0]["package_global_calls"] = json!([row]);
    let refused = apply(fixture.attach(fixture.document.clone(), &receiver));
    assert!(package_endpoint(&refused).is_none());
    assert!(refused.occurrences.contains(&fixture.receiver));
    assert!(refused.relations.contains(&fixture.document.relations[0]));
}

#[test]
fn package_global_selection_respects_bounded_work_and_cancellation() {
    let fixture = PackageFixture::new(1);
    let input = fixture.attach(fixture.document.clone(), &fixture.response);
    let context = ResolverFactContext::new(content_hash(b"package-global-resolver"));
    let cancellation = Cancellation::new();
    let (complete, estimate) = ResolutionEngine::default()
        .apply_document_bounded(input.clone(), context, &cancellation)
        .unwrap();
    assert!(estimate.fits());
    assert!(package_endpoint(&complete).is_some());
    let exact =
        ResolutionEngine::new(ResolutionLimits::with_work_limit(256, estimate.required).unwrap());
    let (with_exact_budget, exact_estimate) = exact
        .apply_document_bounded(input.clone(), context, &cancellation)
        .unwrap();
    assert!(exact_estimate.fits());
    let endpoint = package_endpoint(&complete).unwrap().id;
    assert_eq!(package_endpoint(&with_exact_budget).unwrap().id, endpoint);
    for call in &fixture.calls {
        assert!(with_exact_budget.occurrences.contains(call));
        let reference = with_exact_budget
            .occurrences
            .iter()
            .find(|row| row.role == OccurrenceRole::Reference && row.source == call.source)
            .unwrap();
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved { symbol: endpoint }
        );
        assert!(with_exact_budget.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(reference.id)
                && edge.object == RelationEndpoint::Entity(endpoint)
                && edge.predicate == RelationPredicate::RefersTo
        }));
    }
    let short = ResolutionEngine::new(ResolutionLimits::with_work_limit(256, 1).unwrap());
    let (bounded, short_estimate) = short
        .apply_document_bounded(complete, context, &cancellation)
        .unwrap();
    assert!(!short_estimate.fits());
    assert!(package_endpoint(&bounded).is_none());
    assert!(bounded.relations.contains(&fixture.document.relations[0]));
    cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        exact.apply_document(input, context, &cancellation),
        Err(ResolutionError::Cancelled(_))
    ));
}
