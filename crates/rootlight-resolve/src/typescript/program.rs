//! Common admission of the exact Programs in a retained TypeScript capture.
//! Families apply their own configuration predicates and observation rules after
//! sharing the source, member and ordered lookup witnesses.

use super::{compiler::CaptureJson, property::package_context};
use crate::ResolutionError;
use rootlight_cancel::Cancellation;
use rootlight_ids::FileId;
use rootlight_ir::{FileRecord, SourceRef, SourceSpan};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const PROJECT: &str = "/__rootlight_project__/";

pub(super) struct Frame<'a> {
    pub(super) inputs: BTreeMap<String, (&'a str, FileId)>,
    pub(super) programs: Vec<Program<'a>>,
    pub(super) package: package_context::Context<'a>,
}

pub(super) struct Program<'a> {
    pub(super) packet: &'a Value,
    pub(super) members: BTreeSet<FileId>,
    pub(super) reads: BTreeSet<FileId>,
    pub(super) package_members: BTreeSet<&'a str>,
    pub(super) package_reads: BTreeSet<&'a str>,
    pub(super) valid: bool,
    pub(super) configurations: Vec<SourceRef>,
    // A current compiler-library read is allowed by property proofs during
    // configuration. UMD and export binding families require project-only reads.
    pub(super) library_config_read: bool,
}

pub(super) struct AliasFrame<'frame, 'packet> {
    pub(super) inputs: &'frame BTreeMap<String, (&'packet str, FileId)>,
    pub(super) programs: Vec<AliasProgram<'frame, 'packet>>,
}

pub(super) struct AliasProgram<'frame, 'packet> {
    pub(super) packet: &'packet Value,
    pub(super) members: &'frame BTreeSet<FileId>,
    pub(super) reads: &'frame BTreeSet<FileId>,
    pub(super) valid: bool,
    pub(super) configurations: &'frame [SourceRef],
    pub(super) library_config_read: bool,
}

/// Moves the paid project admission out of the borrowed compiler frame.
pub(super) struct AliasAdmission(Vec<AdmittedProjectProgram>);

struct AdmittedProjectProgram {
    members: BTreeSet<FileId>,
    reads: BTreeSet<FileId>,
    valid: bool,
    configurations: Vec<SourceRef>,
    library_config_read: bool,
}

impl AliasAdmission {
    pub(super) fn frame<'frame, 'packet>(
        &'frame self,
        json: &'packet CaptureJson,
        inputs: &'frame BTreeMap<String, (&'packet str, FileId)>,
    ) -> Option<AliasFrame<'frame, 'packet>> {
        // The cached capture owns the same immutable JSON that admitted these
        // Programs. The response order is the authority for the Program mask.
        let packets = json.response["programs"].as_array()?;
        if self.0.len() != packets.len() {
            return None;
        }
        let programs = self
            .0
            .iter()
            .zip(packets)
            .map(|(admitted, packet)| AliasProgram {
                packet,
                members: &admitted.members,
                reads: &admitted.reads,
                valid: admitted.valid,
                configurations: &admitted.configurations,
                library_config_read: admitted.library_config_read,
            })
            .collect();
        Some(AliasFrame { inputs, programs })
    }
}

impl<'a> Frame<'a> {
    pub(super) fn aliases(&self) -> AliasFrame<'_, 'a> {
        let programs = self
            .programs
            .iter()
            .map(|program| AliasProgram {
                packet: program.packet,
                members: &program.members,
                reads: &program.reads,
                valid: program.valid,
                configurations: &program.configurations,
                library_config_read: program.library_config_read,
            })
            .collect();
        AliasFrame {
            inputs: &self.inputs,
            programs,
        }
    }

    pub(super) fn into_alias_admission(self) -> AliasAdmission {
        AliasAdmission(
            self.programs
                .into_iter()
                .map(|program| AdmittedProjectProgram {
                    members: program.members,
                    reads: program.reads,
                    valid: program.valid,
                    configurations: program.configurations,
                    library_config_read: program.library_config_read,
                })
                .collect(),
        )
    }

    pub(super) fn build(
        json: &'a CaptureJson,
        files: &BTreeMap<FileId, &FileRecord>,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, ResolutionError> {
        let Some(inputs) = inputs(&json.request, files) else {
            return Ok(None);
        };
        let Some((programs, package)) = programs(json, &inputs, files, cancellation)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            inputs,
            programs,
            package,
        }))
    }
}

/// Accounts for estimation before the standalone alias Program walk.
pub(super) fn reserve_late_work(
    json: &CaptureJson,
    budget: &mut crate::engine::ResolutionWorkBudget,
) -> Result<bool, ResolutionError> {
    let Some(programs) = json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(false);
    };
    budget.consume_many(programs.len())?;
    if let Some(package) = json.request.get("package_context") {
        for field in ["directories", "files"] {
            if let Some(rows) = package[field].as_array() {
                budget.consume_many(rows.len())?;
            }
        }
    }
    let Some(required) = work(json) else {
        return Ok(false);
    };
    budget.consume_many(required)?;
    Ok(true)
}

pub(super) fn work(json: &CaptureJson) -> Option<usize> {
    let request = &json.request;
    let programs = json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)?;
    let lookups = json.lookups()?;
    let mut work = request["libraries"]
        .as_array()?
        .len()
        .checked_add(package_context::work(request)?)?;
    for program in programs {
        let start = number(&program["lookup_start"])?;
        let end = number(&program["lookup_end"])?;
        let length = end.checked_sub(start).filter(|_| end <= lookups.len())?;
        let members = program["source_files"]
            .as_array()
            .filter(|rows| rows.len() <= 8192)?
            .len();
        work = work.checked_add(length)?.checked_add(members)?;
    }
    Some(work)
}

pub(super) fn inputs<'a>(
    request: &'a Value,
    files: &BTreeMap<FileId, &FileRecord>,
) -> Option<BTreeMap<String, (&'a str, FileId)>> {
    let rows = request["sources"]
        .as_array()
        .filter(|rows| rows.len() == files.len())?;
    let paths = files
        .values()
        .map(|file| (file.path.as_str(), *file))
        .collect::<BTreeMap<_, _>>();
    let mut inputs = BTreeMap::new();
    for row in rows {
        let path = row["path"].as_str()?;
        let file = paths.get(path)?;
        if row["file_id"] != file.id.to_string()
            || row["content_hash"] != file.content_hash.to_string()
            || inputs
                .insert(format!("{PROJECT}{path}"), (row["text"].as_str()?, file.id))
                .is_some()
        {
            return None;
        }
    }
    Some(inputs)
}

type Programs<'a> = (Vec<Program<'a>>, package_context::Context<'a>);

fn programs<'a>(
    json: &'a super::compiler::CaptureJson,
    inputs: &BTreeMap<String, (&str, FileId)>,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<Programs<'a>>, ResolutionError> {
    let (request, response) = (&json.request, &json.response);
    let Some(rows) = response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(None);
    };
    let Some(trace) = json.lookups() else {
        return Ok(None);
    };
    let Some(libs) = request["libraries"]
        .as_array()
        .filter(|rows| rows.len() <= 512)
    else {
        return Ok(None);
    };
    let mut libraries = BTreeMap::new();
    for library in libs {
        let Some(path) = library["path"].as_str() else {
            return Ok(None);
        };
        let Some(hash) = library["content_hash"].as_str() else {
            return Ok(None);
        };
        if libraries
            .insert(format!("/__rootlight_tool__/{path}"), hash)
            .is_some()
        {
            return Ok(None);
        }
    }
    let Some(package) =
        package_context::Context::new(request, response, inputs, &libraries, cancellation)?
    else {
        return Ok(None);
    };
    let Some(requested) = request["profiles"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(None);
    };
    let mut ids = BTreeSet::new();
    let mut output = Vec::new();
    for program in rows {
        cancellation.check()?;
        let Some(id) = program["id"].as_str().filter(|id| ids.insert(*id)) else {
            return Ok(None);
        };
        let Some(member_rows) = program["source_files"]
            .as_array()
            .filter(|rows| rows.len() <= 8192)
        else {
            return Ok(None);
        };
        let mut members = BTreeSet::new();
        let mut external = BTreeSet::new();
        for member in member_rows {
            cancellation.check()?;
            let Some(path) = member["path"].as_str() else {
                return Ok(None);
            };
            if member["origin"] == "project" {
                let Some((_, file)) = inputs.get(path) else {
                    return Ok(None);
                };
                if member["file_id"] != file.to_string()
                    || member["content_hash"] != files[file].content_hash.to_string()
                    || !members.insert(*file)
                {
                    return Ok(None);
                }
            } else if member["origin"] == "compiler_library" {
                if !libraries
                    .get(path)
                    .is_some_and(|hash| member["content_hash"] == *hash)
                {
                    return Ok(None);
                }
            } else if member["origin"] == "package_context" {
                if !package.member(member) || !external.insert(path) {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        let Some(start) = number(&program["lookup_start"]) else {
            return Ok(None);
        };
        let Some(end) = number(&program["lookup_end"]) else {
            return Ok(None);
        };
        let Some(config_end) = number(&program["configuration_lookup_end"])
            .filter(|value| start <= *value && *value <= end)
        else {
            return Ok(None);
        };
        let Some(lookups) = trace.range(start, end) else {
            return Ok(None);
        };
        let mut valid = true;
        let mut library_config_read = false;
        let mut configurations = BTreeSet::new();
        let mut reads = BTreeSet::new();
        let mut package_reads = BTreeSet::new();
        for (offset, lookup) in lookups.enumerate() {
            cancellation.check()?;
            if lookup["outcome"] == "not_admitted" || !package.lookup(lookup) {
                valid = false;
            }
            if lookup["operation"] != "read_file" || lookup["outcome"] != "present" {
                continue;
            }
            let Some(path) = lookup["path"].as_str() else {
                return Ok(None);
            };
            if let Some((_, file)) = inputs.get(path) {
                if lookup["content_hash"] != files[file].content_hash.to_string() {
                    valid = false;
                }
                if start + offset < config_end {
                    configurations.insert(*file);
                } else {
                    reads.insert(*file);
                }
            } else if package.read(lookup) {
                if start + offset < config_end {
                    valid = false;
                } else if external.contains(path) {
                    package_reads.insert(path);
                }
            } else if libraries
                .get(path)
                .is_some_and(|hash| lookup["content_hash"] == *hash)
            {
                library_config_read |= start + offset < config_end;
            } else {
                valid = false;
            }
        }
        if !program["effective_options"].is_object()
            || !program["configuration_diagnostics"]
                .as_array()
                .is_some_and(|rows| !rows.iter().any(|row| row["category"] == "error"))
            || !requested
                .iter()
                .any(|row| row["id"] == id && row["config_path"] == program["config_path"])
            || !program["config_path"]
                .as_str()
                .and_then(|path| inputs.get(&format!("{PROJECT}{path}")))
                .is_some_and(|(_, file)| configurations.contains(file))
        {
            valid = false;
        }
        let configurations = configurations
            .into_iter()
            .map(|id| {
                let file = files[&id];
                Ok(SourceRef::new(
                    file.repository,
                    file.generation,
                    SourceSpan::new(id, 0, file.byte_length)
                        .map_err(|_| ResolutionError::CountOverflow)?,
                    file.content_hash,
                    None,
                ))
            })
            .collect::<Result<Vec<_>, ResolutionError>>()?;
        output.push(Program {
            packet: program,
            members,
            reads,
            package_members: external,
            package_reads,
            valid,
            configurations,
            library_config_read,
        });
    }
    let expected = requested
        .iter()
        .map(|row| row["id"].as_str())
        .collect::<Option<BTreeSet<_>>>();
    if requested.len() != ids.len() || expected.as_ref() != Some(&ids) {
        return Ok(None);
    }
    Ok(Some((output, package)))
}

fn number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FactId, GenerationId, RepositoryId, content_hash};
    use rootlight_ir::FactEvidence;
    use serde_json::json;

    fn file(index: u8, path: &str, text: &str) -> FileRecord {
        FileRecord {
            id: FileId::from_bytes([index; 20]),
            repository: RepositoryId::from_bytes([4; 16]),
            generation: GenerationId::from_bytes([5; 20]),
            path: path.to_owned(),
            path_locator: None,
            content_hash: content_hash(text.as_bytes()),
            byte_length: u64::try_from(text.len()).unwrap(),
            language: "typescript".to_owned(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: FactId::from_bytes([6; 20]),
            evidence: FactEvidence {
                source: None,
                derivation: Vec::new(),
            },
        }
    }

    #[test]
    fn program_frame_flags_authenticated_library_configuration_reads_for_the_consumer() {
        let body_text = "export const value = 1;";
        let config = file(1, "tsconfig.json", "{}");
        let body = file(2, "main.ts", body_text);
        let files = BTreeMap::from([(config.id, &config), (body.id, &body)]);
        let sources = [(&config, "{}"), (&body, body_text)].map(|(file, text)| {
            json!({"path": file.path, "file_id": file.id.to_string(),
                "content_hash": file.content_hash.to_string(), "text": text})
        });
        let request = json!({
            "sources": sources,
            "profiles": [{"id": "selected", "config_path": "tsconfig.json"}],
            "libraries": [{"path": "lib/lib.es5.d.ts", "content_hash": "library-hash"}],
        });
        for (config_end, library_hash, valid, library_config_read) in [
            (1, "library-hash", true, false),
            (2, "library-hash", true, true),
            (2, "stale-library-hash", false, false),
            (0, "library-hash", false, false),
        ] {
            let response = json!({
                "programs": [{
                    "id": "selected", "config_path": "tsconfig.json",
                    "effective_options": {"noEmit": false}, "configuration_diagnostics": [],
                    "configuration_lookup_end": config_end, "lookup_start": 0, "lookup_end": 3,
                    "source_files": [{
                        "path": "/__rootlight_project__/main.ts", "origin": "project",
                        "file_id": body.id.to_string(), "content_hash": body.content_hash.to_string(),
                    }, {
                        "path": "/__rootlight_tool__/lib/lib.es5.d.ts", "origin": "compiler_library",
                        "content_hash": "library-hash",
                    }],
                }],
                "lookups": [{
                    "operation": "read_file", "path": "/__rootlight_project__/tsconfig.json",
                    "outcome": "present", "content_hash": config.content_hash.to_string(),
                }, {
                    "operation": "read_file", "path": "/__rootlight_tool__/lib/lib.es5.d.ts",
                    "outcome": "present", "content_hash": library_hash,
                }, {
                    "operation": "read_file", "path": "/__rootlight_project__/main.ts",
                    "outcome": "present", "content_hash": body.content_hash.to_string(),
                }],
            });
            let cancellation = Cancellation::new();
            let json = CaptureJson::parse(
                &serde_json::to_vec(&request).unwrap(),
                &serde_json::to_vec(&response).unwrap(),
                &cancellation,
            )
            .unwrap()
            .unwrap();
            assert_eq!(work(&json), Some(6));
            let frame = Frame::build(&json, &files, &cancellation).unwrap().unwrap();
            let [program] = frame.programs.as_slice() else {
                panic!("expected one exact Program")
            };
            assert_eq!(program.valid, valid);
            assert_eq!(program.library_config_read, library_config_read);
            assert_eq!(program.members, BTreeSet::from([body.id]));
            assert!(program.reads.contains(&body.id));
            assert_eq!(
                program
                    .configurations
                    .iter()
                    .map(|fact| fact.span().file())
                    .collect::<Vec<_>>(),
                if config_end == 0 {
                    Vec::new()
                } else {
                    vec![config.id]
                },
            );
        }
    }
}
