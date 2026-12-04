//! Collect direct writes and earlier-name uses within one authored transcript.

use std::collections::{HashMap, HashSet};

use crate::query_pack::{doctest_formals, python_written_identifier_load};

use super::{
    AdapterError, Cancellation, Node, Origin, Projection, PythonDoctestNamespace, QueryCandidate,
    SinkError, StructuralRole, in_transcript_scope, scopes, try_reserve_cancellable,
};

type NameKey = [u8; 32];

struct Binding {
    name: Origin,
    callable: bool,
    depth: usize,
    writes: usize,
}

struct WrittenFunction {
    key: NameKey,
    name: Origin,
    extent: Origin,
    depth: usize,
    formals: Vec<QueryCandidate>,
}

struct Use {
    key: NameKey,
    site: Origin,
    depth: usize,
}

struct Load {
    written: Use,
    scopes: Vec<scopes::Scope>,
}

#[derive(Default)]
pub(super) struct Locals {
    first_example: Option<usize>,
    bindings: HashMap<NameKey, Binding>,
    functions: Vec<WrittenFunction>,
    updates: Vec<Use>,
    uses: Vec<Load>,
}

impl Locals {
    pub(super) fn record_example_start(&mut self, start: usize) {
        self.first_example.get_or_insert(start);
    }

    pub(super) fn record_use(
        &mut self,
        node: Node<'_>,
        source: &Projection,
        bytes: &[u8],
        depth: usize,
        scope_work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        if self.bindings.is_empty() || node.kind() != "identifier" {
            return Ok(());
        }
        let Some((key, site)) = exact_name(node, source, bytes, cancellation)? else {
            return Ok(());
        };
        if !self.bindings.contains_key(&key) || !python_written_identifier_load(node, cancellation)?
        {
            return Ok(());
        }
        let scopes = if in_transcript_scope(node, true, cancellation)? {
            Vec::new()
        } else {
            let scopes = scopes::comprehensions(node, source, depth, scope_work, cancellation)?;
            if scopes.is_empty() {
                return Ok(());
            }
            scopes
        };
        self.uses
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.uses.push(Load {
            written: Use { key, site, depth },
            scopes,
        });
        Ok(())
    }

    pub(super) fn record_writes(
        &mut self,
        root: Node<'_>,
        source: &Projection,
        bytes: &[u8],
        depth: usize,
        scope_work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        let mut cursor = root.walk();
        for statement in root.named_children(&mut cursor) {
            cancellation.check()?;
            let function = if statement.kind() == "decorated_definition" {
                statement.child_by_field_name("definition")
            } else {
                Some(statement)
            };
            if let Some(function) = function.filter(|node| {
                node.kind() == "function_definition"
                    && node.child_by_field_name("type_parameters").is_none()
            }) && let Some(name) = function.child_by_field_name("name")
            {
                if function == statement {
                    self.insert(name, source, bytes, true, depth, cancellation)?;
                }
                if let Some((key, name)) = exact_name(name, source, bytes, cancellation)?
                    && let Some(extent) = source.origin(function.byte_range())
                    && let Some(formals) =
                        project_formals(function, source, bytes, depth, scope_work, cancellation)?
                {
                    // This lexical scope belongs to the written body. The separate
                    // transcript binding must prove which callable a later prompt sees.
                    self.functions
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    self.functions.push(WrittenFunction {
                        key,
                        name,
                        extent,
                        depth,
                        formals,
                    });
                }
            }
            if statement.kind() != "expression_statement" {
                continue;
            }
            let mut expression = statement.named_child(0);
            while let Some(assignment) = expression.filter(|node| node.kind() == "assignment") {
                cancellation.check()?;
                if assignment.child_by_field_name("type").is_some() {
                    break;
                }
                expression = assignment.child_by_field_name("right");
                if expression.is_some()
                    && let Some(name) = assignment
                        .child_by_field_name("left")
                        .filter(|node| node.kind() == "identifier")
                {
                    self.insert(name, source, bytes, false, depth, cancellation)?;
                }
            }
        }
        Ok(())
    }

    fn insert(
        &mut self,
        name: Node<'_>,
        source: &Projection,
        bytes: &[u8],
        callable: bool,
        depth: usize,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some((key, name)) = exact_name(name, source, bytes, cancellation)? else {
            return Ok(());
        };
        self.bindings
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        let binding = self.bindings.entry(key).or_insert(Binding {
            name,
            callable,
            depth,
            writes: 0,
        });
        if !callable {
            binding.writes = binding.writes.saturating_add(1);
            if binding.name.start != name.start {
                self.updates
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                self.updates.push(Use {
                    key,
                    site: name,
                    depth: depth + 1,
                });
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        changed: &PythonDoctestNamespace,
        doc: Node<'_>,
        depth: usize,
        first_row: usize,
        candidates: &mut Vec<QueryCandidate>,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        let calls_end = candidates.len();
        let mut bindings = self.bindings;
        bindings.retain(|key, binding| {
            let count = if binding.callable { 1 } else { binding.writes };
            changed.has_written_count(*key, count)
        });
        let Some(first) = self.first_example else {
            return Ok(());
        };
        let mut written_calls = HashSet::new();
        written_calls
            .try_reserve(self.uses.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        let mut function_names = HashSet::new();
        function_names
            .try_reserve(self.functions.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        let capture_count = self
            .uses
            .len()
            .saturating_mul(3)
            .saturating_add(self.uses.iter().fold(0usize, |total, load| {
                total.saturating_add(load.scopes.len().saturating_mul(3))
            }))
            .saturating_add(bindings.len().saturating_mul(3))
            .saturating_add(self.functions.iter().fold(0usize, |total, function| {
                total
                    .saturating_add(2)
                    .saturating_add(function.formals.len())
            }))
            .saturating_add(self.updates.len().saturating_mul(2))
            .saturating_add(2);
        try_reserve_cancellable(
            candidates,
            capture_count,
            cancellation,
            "python-doctest-bindings",
        )?;
        candidates.extend([
            candidate(
                Origin {
                    start: doc.start_byte(),
                    end: doc.end_byte(),
                },
                depth,
                StructuralRole::Declaration,
                "python.doctest_namespace",
            ),
            candidate(
                Origin {
                    start: first,
                    end: doc.end_byte(),
                },
                depth + 1,
                StructuralRole::ScopeType,
                "python.doctest_body",
            ),
        ]);
        for mut function in self.functions {
            cancellation.check()?;
            if !function_names.insert(function.name.start) {
                continue;
            }
            let name_syntax = if bindings.get(&function.key).is_some_and(|binding| {
                binding.callable && binding.name.start == function.name.start
            }) {
                "python.doctest_binding_name"
            } else {
                "python.doctest_function_scope_name"
            };
            candidates.extend([
                candidate(
                    function.extent,
                    function.depth,
                    StructuralRole::Declaration,
                    "python.doctest_function",
                ),
                candidate(
                    function.name,
                    function.depth + 1,
                    StructuralRole::Definition,
                    name_syntax,
                ),
            ]);
            candidates.append(&mut function.formals);
        }
        for binding in bindings.values() {
            cancellation.check()?;
            if binding.callable && function_names.contains(&binding.name.start) {
                continue;
            }
            let declaration = if binding.callable {
                "python.doctest_function"
            } else {
                "python.doctest_variable"
            };
            candidates.extend([
                candidate(
                    binding.name,
                    binding.depth,
                    StructuralRole::Declaration,
                    declaration,
                ),
                candidate(
                    binding.name,
                    binding.depth + 1,
                    StructuralRole::Definition,
                    "python.doctest_binding_name",
                ),
            ]);
            if !binding.callable {
                candidates.push(candidate(
                    binding.name,
                    binding.depth + 1,
                    StructuralRole::Reference,
                    "python.doctest_write",
                ));
            }
        }
        for update in self.updates {
            cancellation.check()?;
            let Some(binding) = bindings
                .get(&update.key)
                .filter(|binding| !binding.callable && binding.name.end <= update.site.start)
            else {
                continue;
            };
            candidates.extend([
                candidate(
                    update.site,
                    update.depth,
                    StructuralRole::Reference,
                    "python.doctest_repeated_write",
                ),
                candidate(
                    Origin {
                        start: binding.name.start,
                        end: update.site.end,
                    },
                    update.depth,
                    StructuralRole::Signature,
                    "python.scope_target_before",
                ),
            ]);
        }
        for Load {
            written: usage,
            scopes,
        } in self.uses
        {
            cancellation.check()?;
            let Some(binding) = bindings
                .get(&usage.key)
                .filter(|binding| binding.name.end <= usage.site.start)
            else {
                continue;
            };
            let proof = Origin {
                start: binding.name.start,
                end: usage.site.end,
            };
            let nested = !scopes.is_empty();
            let labels = if nested {
                (
                    "python.doctest_nested_reference",
                    "python.doctest_nested_value_read",
                )
            } else {
                ("python.doctest_reference", "python.doctest_value_read")
            };
            for scope in scopes {
                cancellation.check()?;
                candidates.extend(scope.candidates());
            }
            candidates.extend([
                candidate(usage.site, usage.depth, StructuralRole::Reference, labels.0),
                candidate(usage.site, usage.depth, StructuralRole::Reference, labels.1),
                candidate(
                    proof,
                    usage.depth,
                    StructuralRole::Signature,
                    "python.scope_target_before",
                ),
            ]);
            if binding.callable && !nested {
                written_calls.insert((usage.site.start, usage.site.end));
            }
        }
        for call in &mut candidates[first_row..calls_end] {
            cancellation.check()?;
            if call.role == StructuralRole::Call && written_calls.contains(&(call.start, call.end))
            {
                call.syntax = "python.doctest_local_callee";
                call.required = true;
            }
        }
        Ok(())
    }
}

fn project_formals(
    function: Node<'_>,
    source: &Projection,
    bytes: &[u8],
    depth: usize,
    scope_work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Vec<QueryCandidate>>, AdapterError> {
    let Some(proof) = doctest_formals(function, &source.code, scope_work, cancellation)? else {
        return Ok(None);
    };
    let Some(body) = source.origin(proof.body.byte_range()) else {
        return Ok(None);
    };
    let mut output = Vec::new();
    let count = proof
        .definitions
        .len()
        .saturating_mul(2)
        .saturating_add(proof.reads.len().saturating_mul(3))
        .saturating_add(1);
    try_reserve_cancellable(&mut output, count, cancellation, "python-doctest-formals")?;
    output.push(candidate(
        body,
        depth + 2,
        StructuralRole::ScopeType,
        "python.function_body",
    ));
    for parameter in proof.definitions {
        cancellation.check()?;
        let Some((_, name)) = exact_name(parameter, source, bytes, cancellation)? else {
            return Ok(None);
        };
        output.extend([
            candidate(
                name,
                depth + 2,
                StructuralRole::Declaration,
                "python.doctest_parameter",
            ),
            candidate(
                name,
                depth + 3,
                StructuralRole::Definition,
                "python.doctest_parameter_name",
            ),
        ]);
    }
    for (usage, parameter) in proof.reads {
        cancellation.check()?;
        let (Some((_, site)), Some((_, name))) = (
            exact_name(usage, source, bytes, cancellation)?,
            exact_name(parameter, source, bytes, cancellation)?,
        ) else {
            return Ok(None);
        };
        output.extend([
            candidate(
                site,
                depth + 3,
                StructuralRole::Reference,
                "python.doctest_nested_formal_reference",
            ),
            candidate(
                site,
                depth + 3,
                StructuralRole::Reference,
                "python.doctest_nested_formal_read",
            ),
            candidate(
                Origin {
                    start: name.start,
                    end: site.end,
                },
                depth + 3,
                StructuralRole::Signature,
                "python.scope_target_before",
            ),
        ]);
    }
    Ok(Some(output))
}

fn exact_name(
    node: Node<'_>,
    source: &Projection,
    raw: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<(NameKey, Origin)>, AdapterError> {
    let Some(origin) = source.origin(node.byte_range()) else {
        return Ok(None);
    };
    let written = &source.code[node.byte_range()];
    if raw.get(origin.start..origin.end) != Some(written) {
        return Ok(None);
    }
    Ok(PythonDoctestNamespace::binding_key(written, cancellation)?.map(|key| (key, origin)))
}

pub(super) fn candidate(
    origin: Origin,
    depth: usize,
    role: StructuralRole,
    syntax: &'static str,
) -> QueryCandidate {
    QueryCandidate {
        start: origin.start,
        end: origin.end,
        role,
        syntax,
        required: true,
        native_depth: depth,
    }
}
