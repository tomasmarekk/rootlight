//! Retained package data can complete a selected Program without becoming native IR.
//! Typed ingress owns directory/outcome and text-SHA validation; this bounded index
//! rechecks its exact packet echo and keeps external reads out of project identity.

use super::*;
use rootlight_ir::{
    MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS, MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS,
    is_typescript_negative_virtual_lookup_path,
};

#[cfg(test)]
mod tests;

const SCHEMA: &str = "rootlight.typescript_package_context/1";
const OCCUPANCY_SCHEMA: &str = "rootlight.typescript_package_context/2";

enum EntryKind {
    File,
    Directory,
}

struct File<'a> {
    kind: &'a str,
    hash: &'a str,
    sha256: &'a str,
    text: &'a str,
}

pub(in crate::typescript) struct Context<'a> {
    files: BTreeMap<&'a str, File<'a>>,
    directories: BTreeSet<&'a str>,
    occupancy_entries: BTreeMap<&'a str, BTreeMap<&'a str, EntryKind>>,
    virtual_realpaths: BTreeSet<&'a str>,
    seal: Option<String>,
}

pub(in crate::typescript) fn work(request: &Value) -> Option<usize> {
    let Some(context) = request.get("package_context") else {
        return Some(0);
    };
    let directories = context["directories"]
        .as_array()
        .filter(|r| r.len() <= 1024)?;
    let absent = context["absent"].as_array().filter(|r| r.len() <= 4096)?;
    let files = context["files"].as_array().filter(|r| r.len() <= 1024)?;
    let mut entries = 0usize;
    for directory in directories {
        entries = entries.checked_add(
            directory["entries"]
                .as_array()
                .filter(|r| r.len() <= 4096)?
                .len(),
        )?;
        if entries > 8192 {
            return None;
        }
    }
    let realpaths = match context.get("virtual_realpaths") {
        Some(paths) => paths.as_array().filter(|paths| paths.len() <= 8192)?.len(),
        None => 0,
    };
    let mut work = directories
        .len()
        .checked_add(absent.len())?
        .checked_add(entries)?
        .checked_add(realpaths)?;
    for file in files {
        let text = file["text"].as_str().filter(|s| s.len() <= 1024 * 1024)?;
        work = work
            .checked_add(2)?
            .checked_add(text.len().div_ceil(4096))?;
    }
    Some(work)
}

impl<'a> Context<'a> {
    pub(in crate::typescript) fn new(
        request: &'a Value,
        response: &Value,
        inputs: &BTreeMap<String, (&str, FileId)>,
        libraries: &BTreeMap<String, &str>,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, ResolutionError> {
        let Some(input) = request.get("package_context") else {
            return Ok(response.get("package_context").is_none().then(|| Self {
                files: BTreeMap::new(),
                directories: BTreeSet::new(),
                occupancy_entries: BTreeMap::new(),
                virtual_realpaths: BTreeSet::new(),
                seal: None,
            }));
        };
        let result = &response["package_context"];
        let Some(seal) = result["sha256"].as_str().filter(|s| digest(s)) else {
            return Ok(None);
        };
        let occupancy = input["schema"] == OCCUPANCY_SCHEMA;
        let realpaths = input.get("virtual_realpaths");
        let optional = usize::from(realpaths.is_some());
        if work(request).is_none()
            || input.as_object().is_none_or(|r| r.len() != 4 + optional)
            || result.as_object().is_none_or(|r| r.len() != 5 + optional)
            || (input["schema"] != SCHEMA && !occupancy)
            || (realpaths.is_some() && !occupancy)
            || result.get("virtual_realpaths") != realpaths
            || result["schema"] != input["schema"]
            || result["directories"] != input["directories"]
            || result["absent"] != input["absent"]
        {
            return Ok(None);
        }
        let lookup_maximum = if request["lookup_encoding"] == "interned"
            && response["lookup_encoding"] == "interned"
        {
            MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS
        } else {
            MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS
        };
        let Some(lookup_limit) = request["limits"]["max_lookups"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=lookup_maximum).contains(n))
        else {
            return Ok(None);
        };
        let Some(lookups) = response["lookups"]
            .as_array()
            .filter(|r| r.len() <= lookup_limit)
        else {
            return Ok(None);
        };
        let Some(programs) = response["programs"].as_array().filter(|r| r.len() <= 16) else {
            return Ok(None);
        };
        let mut next = 0usize;
        for program in programs {
            cancellation.check()?;
            if program["lookup_start"].as_u64() != u64::try_from(next).ok() {
                return Ok(None);
            }
            let Some(end) = program["lookup_end"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| next <= *n && *n <= lookups.len())
            else {
                return Ok(None);
            };
            next = end;
        }
        if next != lookups.len() {
            return Ok(None);
        }
        let mut directories = BTreeSet::new();
        let mut occupancy_entries = BTreeMap::new();
        let Some(rows) = input["directories"].as_array() else {
            return Ok(None);
        };
        for row in rows {
            cancellation.check()?;
            let Some(path) = row["path"].as_str().filter(|p| package_path(p)) else {
                return Ok(None);
            };
            if row["complete"] != true || !directories.insert(path) {
                return Ok(None);
            }
            if occupancy {
                let mut names = BTreeMap::new();
                let Some(entries) = row["entries"].as_array() else {
                    return Ok(None);
                };
                for entry in entries {
                    cancellation.check()?;
                    let Some(name) = entry["name"].as_str().filter(|name| {
                        !matches!(*name, "" | "." | "..")
                            && !name.contains(['/', '\\', ':'])
                            && !name.chars().any(char::is_control)
                            && path
                                .len()
                                .checked_add(name.len())
                                .is_some_and(|len| len < 4097)
                    }) else {
                        return Ok(None);
                    };
                    let kind = match entry["kind"].as_str() {
                        Some("file") => EntryKind::File,
                        Some("directory") => EntryKind::Directory,
                        _ => return Ok(None),
                    };
                    if entry.as_object().is_none_or(|r| r.len() != 2)
                        || names.insert(name, kind).is_some()
                    {
                        return Ok(None);
                    }
                }
                occupancy_entries.insert(path, names);
            }
        }
        let mut virtual_realpaths = BTreeSet::new();
        if let Some(paths) = realpaths {
            let Some(paths) = paths.as_array() else {
                return Ok(None);
            };
            let mut previous = "";
            for entry in paths {
                cancellation.check()?;
                let Some(path) = entry.as_str().filter(|path| package_path(path)) else {
                    return Ok(None);
                };
                let Some((parent, name)) = path.rsplit_once('/') else {
                    return Ok(None);
                };
                if previous.encode_utf16().cmp(path.encode_utf16()).is_ge()
                    || !matches!(
                        occupancy_entries
                            .get(parent)
                            .and_then(|names| names.get(name)),
                        Some(EntryKind::File)
                    )
                {
                    return Ok(None);
                }
                previous = path;
                virtual_realpaths.insert(path);
            }
        }
        let Some(rows) = input["files"].as_array() else {
            return Ok(None);
        };
        let Some(echo) = result["files"].as_array().filter(|r| r.len() == rows.len()) else {
            return Ok(None);
        };
        let mut files = BTreeMap::new();
        for (row, echoed) in rows.iter().zip(echo) {
            cancellation.check()?;
            let Some((path, kind, text, hash, sha256)) = row["path"]
                .as_str()
                .zip(row["kind"].as_str())
                .zip(row["text"].as_str())
                .zip(row["content_hash"].as_str())
                .zip(row["sha256"].as_str())
                .map(|((((p, k), t), h), s)| (p, k, t, h, s))
            else {
                return Ok(None);
            };
            let category = match kind {
                "metadata" => path.ends_with("/package.json"),
                "declaration" => [".d.ts", ".d.mts", ".d.cts"]
                    .iter()
                    .any(|s| path.ends_with(s)),
                _ => false,
            };
            if row.as_object().is_none_or(|r| r.len() != 5)
                || echoed.as_object().is_none_or(|r| r.len() != 5)
                || !package_path(path)
                || !category
                || !digest(sha256)
                || hash.is_empty()
                || hash.len() > 256
                || hash.contains('\0')
                || inputs.contains_key(path)
                || libraries.contains_key(path)
                || directories.contains(path)
                || echoed["path"] != path
                || echoed["kind"] != kind
                || echoed["content_hash"] != hash
                || echoed["sha256"] != sha256
                || echoed["bytes"].as_u64() != u64::try_from(text.len()).ok()
                || files
                    .insert(
                        path,
                        File {
                            kind,
                            hash,
                            sha256,
                            text,
                        },
                    )
                    .is_some()
            {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            files,
            directories,
            occupancy_entries,
            virtual_realpaths,
            seal: Some(seal.to_owned()),
        }))
    }

    pub(in crate::typescript) fn declaration(
        &self,
        path: &str,
    ) -> Option<(&'a str, &'a str, &'a str)> {
        let file = self
            .files
            .get(path)
            .filter(|file| file.kind == "declaration")?;
        Some((file.text, file.hash, file.sha256))
    }

    pub(in crate::typescript) fn member(&self, member: &Value) -> bool {
        member["path"]
            .as_str()
            .and_then(|p| self.files.get(p))
            .is_some_and(|file| {
                file.kind == "declaration"
                    && member.get("file_id").is_none()
                    && member["content_hash"] == file.hash
                    && member["sha256"] == file.sha256
            })
    }

    pub(in crate::typescript) fn lookup(&self, lookup: &Value) -> bool {
        let path = lookup["path"].as_str();
        // The compiler can probe a written module specifier as a missing virtual
        // name. Keep these observations out of file identities and path mappings.
        let colon_probe = path.is_some_and(|p| p.contains(':'));
        if colon_probe
            && (!path.is_some_and(is_typescript_negative_virtual_lookup_path)
                || lookup["outcome"] != "known_absent"
                || !matches!(
                    lookup["operation"].as_str(),
                    Some("file_exists" | "directory_exists")
                )
                || lookup.get("content_hash").is_some()
                || lookup.get("sha256").is_some())
        {
            return false;
        }
        let package_probe = colon_probe && path.is_some_and(package_scope);
        let listed_only = path
            .filter(|p| !self.directories.contains(p))
            .and_then(|p| {
                let (parent, name) = p.rsplit_once('/')?;
                self.occupancy_entries.get(parent)?.get(name)
            });
        if lookup.get("origin").is_none() {
            return lookup.get("context_digest").is_none()
                && lookup.get("sha256").is_none()
                && !package_probe
                && listed_only.is_none()
                && !path.is_some_and(|p| self.files.contains_key(p));
        }
        if lookup["origin"] != "package_context"
            || !self
                .seal
                .as_ref()
                .is_some_and(|s| lookup["context_digest"] == *s)
            || !(package_probe || path.is_some_and(package_path))
            || !matches!(
                lookup["operation"].as_str(),
                Some(
                    "read_file"
                        | "file_exists"
                        | "directory_exists"
                        | "get_directories"
                        | "read_directory"
                        | "realpath"
                )
            )
        {
            return false;
        }
        if let Some(file) = lookup["path"].as_str().and_then(|p| self.files.get(p)) {
            return if matches!(
                lookup["operation"].as_str(),
                Some("read_file" | "file_exists" | "realpath")
            ) {
                lookup["outcome"] == "present"
                    && lookup["content_hash"] == file.hash
                    && lookup["sha256"] == file.sha256
            } else {
                lookup["outcome"] == "known_absent"
                    && lookup.get("content_hash").is_none()
                    && lookup.get("sha256").is_none()
            };
        }
        if let Some(kind) = listed_only {
            let outcome = match (kind, lookup["operation"].as_str()) {
                (EntryKind::File, Some("file_exists")) => "present",
                (EntryKind::File, Some("directory_exists")) => "known_absent",
                (EntryKind::File, Some("realpath"))
                    if path.is_some_and(|path| self.virtual_realpaths.contains(path)) =>
                {
                    "present"
                }
                _ => "not_admitted",
            };
            return lookup["outcome"] == outcome
                && lookup.get("content_hash").is_none()
                && lookup.get("sha256").is_none();
        }
        match lookup["outcome"].as_str() {
            Some("present") => {
                lookup["path"]
                    .as_str()
                    .is_some_and(|p| self.directories.contains(p))
                    && lookup.get("content_hash").is_none()
                    && lookup.get("sha256").is_none()
                    && !matches!(
                        lookup["operation"].as_str(),
                        Some("read_file" | "file_exists")
                    )
            }
            Some("known_absent" | "not_admitted") => {
                lookup.get("content_hash").is_none() && lookup.get("sha256").is_none()
            }
            _ => false,
        }
    }

    pub(in crate::typescript) fn read(&self, lookup: &Value) -> bool {
        lookup["operation"] == "read_file"
            && lookup["outcome"] == "present"
            && lookup["origin"] == "package_context"
            && lookup["path"]
                .as_str()
                .is_some_and(|p| self.files.contains_key(p))
            && self.lookup(lookup)
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn package_path(path: &str) -> bool {
    path.len() <= 4097
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path
            .strip_prefix('/')
            .is_some_and(|p| !p.split('/').any(|s| matches!(s, "" | "." | "..")))
        && package_scope(path)
}

fn package_scope(path: &str) -> bool {
    path == "/node_modules"
        || path.starts_with("/node_modules/")
        || path
            .strip_prefix(PROJECT)
            .is_some_and(|p| p.split('/').any(|s| s == "node_modules"))
}
