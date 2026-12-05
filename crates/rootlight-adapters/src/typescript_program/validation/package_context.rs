//! Explicit package snapshots correlate lookup availability without project identity.
//! Complete inventories and exact absences are data supplied by a separate source
//! owner; hashing their bytes does not authenticate physical acquisition or freshness.

use super::*;
use rootlight_crypto::Sha256;
use rootlight_unicode::{normalize_nfc, uppercase};
use std::cmp::Ordering;

use TypeScriptProgramPackageEntryKind as EntryKind;
use TypeScriptProgramPackageFileKind as FileKind;

pub(super) struct Context<'a> {
    directories: BTreeMap<&'a str, &'a TypeScriptProgramPackageDirectory>,
    entries: BTreeMap<String, EntryKind>,
    absent: BTreeMap<&'a str, EntryKind>,
    files: BTreeMap<&'a str, &'a TypeScriptProgramPackageFile>,
    host_directories: BTreeSet<String>,
    pub(super) inventory: TypeScriptProgramPackageContextInventory,
}

#[derive(Serialize)]
struct DirectorySeal<'a> {
    complete: bool,
    entries: &'a [TypeScriptProgramPackageEntry],
}

#[derive(Serialize)]
struct InventorySeal<'a> {
    schema: &'a str,
    directories: &'a [TypeScriptProgramPackageDirectory],
    absent: &'a [TypeScriptProgramPackageAbsence],
    files: &'a [TypeScriptProgramPackageFileInventory],
    #[serde(skip_serializing_if = "Option::is_none")]
    virtual_realpaths: Option<&'a [String]>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        request: &'a TypeScriptProgramRequest,
        base: &Inventory<'a>,
        captured_sources: bool,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, TypeScriptProgramError> {
        let Some(input) = &request.package_context else {
            return Ok(None);
        };
        cancellation.check()?;
        if input.schema != TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_SCHEMA
            && input.schema != TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA
        {
            return Err(TypeScriptProgramError::Schema);
        }
        if input.directories.len() > 1024 || input.absent.len() > 4096 || input.files.len() > 1024 {
            return Err(TypeScriptProgramError::Limit);
        }
        // Context shares the original packet ceiling, including inventory names
        // and seals. Streaming avoids allocating a second complete request.
        serialized_digest(request, cancellation)?;
        ordered(input.directories.iter().map(|row| row.path.as_str()))?;
        ordered(input.absent.iter().map(|row| row.path.as_str()))?;
        ordered(input.files.iter().map(|row| row.path.as_str()))?;
        let mut directories = BTreeMap::new();
        let mut entries = BTreeMap::new();
        let mut absent = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut claims = BTreeMap::new();
        let mut entry_count = 0usize;
        let mut total_bytes = request
            .sources
            .iter()
            .map(|row| row.text.len())
            .chain(request.libraries.iter().map(|row| row.text.len()))
            .try_fold(0usize, |n, bytes| {
                n.checked_add(bytes).ok_or(TypeScriptProgramError::Limit)
            })?;
        let mut original_files = BTreeSet::new();
        for path in base.files.keys() {
            cancellation.check()?;
            if !original_files.insert(alias(path)) {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        for row in &input.directories {
            cancellation.check()?;
            package_path(&row.path)?;
            claim(&mut claims, &row.path, Some(EntryKind::Directory))?;
            if !row.complete || row.entries.len() > 4096 {
                return Err(TypeScriptProgramError::Limit);
            }
            entry_count = entry_count
                .checked_add(row.entries.len())
                .filter(|n| *n <= 8192)
                .ok_or(TypeScriptProgramError::Limit)?;
            let mut previous = "";
            let mut names = BTreeSet::new();
            for entry in &row.entries {
                cancellation.check()?;
                relative(&entry.name)?;
                let full = format!("{}/{}", row.path, entry.name);
                package_path(&full)?;
                if entry.name.contains('/')
                    || js_compare(previous, &entry.name) != Ordering::Less
                    || !names.insert(alias(&entry.name))
                {
                    return Err(TypeScriptProgramError::Path);
                }
                previous = &entry.name;
                entries.insert(full, entry.kind);
            }
            let expected = serialized_digest(
                &DirectorySeal {
                    complete: true,
                    entries: &row.entries,
                },
                cancellation,
            )?;
            if !valid_digest(&row.sha256) || row.sha256 != expected {
                return Err(TypeScriptProgramError::Identity);
            }
            directories.insert(row.path.as_str(), row);
        }
        for row in &input.absent {
            cancellation.check()?;
            package_path(&row.path)?;
            claim(&mut claims, &row.path, None)?;
            absent.insert(row.path.as_str(), row.kind);
        }
        let mut all_files = original_files.clone();
        for row in &input.files {
            cancellation.check()?;
            package_path(&row.path)?;
            claim(&mut claims, &row.path, Some(EntryKind::File))?;
            if match row.kind {
                FileKind::Metadata => basename(&row.path) != "package.json",
                FileKind::Declaration => ![".d.ts", ".d.mts", ".d.cts"]
                    .iter()
                    .any(|suffix| row.path.ends_with(suffix)),
            } {
                return Err(TypeScriptProgramError::Path);
            }
            if row.content_hash.is_empty()
                || row.content_hash.len() > 256
                || row.content_hash.contains('\0')
            {
                return Err(TypeScriptProgramError::Identity);
            }
            source_text(&row.text, &mut total_bytes)?;
            if !valid_digest(&row.sha256) || hex(Sha256::digest(row.text.as_bytes())) != row.sha256
            {
                return Err(TypeScriptProgramError::Identity);
            }
            if row.kind == FileKind::Metadata {
                let metadata: Value =
                    serde_json::from_str(&row.text).map_err(TypeScriptProgramError::Json)?;
                if !metadata.is_object() {
                    return Err(TypeScriptProgramError::Source);
                }
                metadata_depth(&metadata, 0, cancellation)?;
            }
            if !all_files.insert(alias(&row.path)) {
                return Err(TypeScriptProgramError::Identity);
            }
            files.insert(row.path.as_str(), row);
        }
        let mut project_directories = BTreeSet::from([PROJECT_ROOT.to_owned()]);
        let mut project_aliases = BTreeMap::from([(alias(PROJECT_ROOT), PROJECT_ROOT.to_owned())]);
        for row in &request.sources {
            let mut current = format!("{PROJECT_ROOT}/{}", row.path);
            while let Some(parent) = parent(&current) {
                if project_directories.insert(parent.to_owned()) {
                    project_aliases.insert(alias(parent), parent.to_owned());
                }
                if parent == PROJECT_ROOT {
                    break;
                }
                current = parent.to_owned();
            }
        }
        let mut listed = BTreeSet::new();
        for (path, kind) in &entries {
            cancellation.check()?;
            let key = alias(path);
            if !listed.insert(key.clone())
                || claims.get(&key).is_some_and(|(original, claimed)| {
                    *original != path.as_str() || *claimed != Some(*kind)
                })
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        for path in directories.keys() {
            let key = alias(path);
            if all_files.contains(&key)
                || project_aliases
                    .get(&key)
                    .is_some_and(|original| original.as_str() != *path)
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        for (path, kind) in &absent {
            let key = alias(path);
            if all_files.contains(&key)
                || (*kind == EntryKind::Directory && project_aliases.contains_key(&key))
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        for (path, kind) in directories
            .keys()
            .map(|path| (*path, EntryKind::Directory))
            .chain(files.keys().map(|path| (*path, EntryKind::File)))
        {
            cancellation.check()?;
            let parent = parent(path).ok_or(TypeScriptProgramError::Path)?;
            // A private template carries package data before project sources
            // establish the directory of a declared nested package root.
            let deferred_project_parent = !captured_sources
                && parent
                    .strip_prefix(PROJECT_PREFIX)
                    .is_some_and(|relative| relative.split('/').all(|part| part != "node_modules"));
            if directories.contains_key(parent) {
                if entries.get(path) != Some(&kind) {
                    return Err(TypeScriptProgramError::Identity);
                }
            } else if path != "/node_modules"
                && !(kind == EntryKind::Directory
                    && basename(path) == "node_modules"
                    && (project_directories.contains(parent) || deferred_project_parent))
            {
                return Err(TypeScriptProgramError::Identity);
            }
            for ancestor in ancestors(path) {
                if absent.contains_key(ancestor) {
                    return Err(TypeScriptProgramError::Identity);
                }
            }
        }
        for (path, kind) in &entries {
            if absent.contains_key(path.as_str())
                || directories.contains_key(path.as_str()) && *kind != EntryKind::Directory
                || files.contains_key(path.as_str()) && *kind != EntryKind::File
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        for path in base.files.keys() {
            cancellation.check()?;
            let mut child = path.as_str();
            while let Some(ancestor) = parent(child) {
                if directories.contains_key(ancestor)
                    && entries.get(child)
                        != Some(&if child == path {
                            EntryKind::File
                        } else {
                            EntryKind::Directory
                        })
                {
                    return Err(TypeScriptProgramError::Identity);
                }
                child = ancestor;
            }
            if ancestors(path).any(|ancestor| absent.contains_key(ancestor)) {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        if let Some(paths) = &input.virtual_realpaths {
            if input.schema != TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA {
                return Err(TypeScriptProgramError::Schema);
            }
            if paths.len() > 8192 {
                return Err(TypeScriptProgramError::Limit);
            }
            ordered(paths.iter().map(String::as_str))?;
            for path in paths {
                cancellation.check()?;
                package_path(path)?;
                if entries.get(path) != Some(&EntryKind::File) {
                    return Err(TypeScriptProgramError::Identity);
                }
            }
        }
        let file_inventory = input
            .files
            .iter()
            .map(|row| TypeScriptProgramPackageFileInventory {
                path: row.path.clone(),
                kind: row.kind,
                bytes: row.text.len(),
                content_hash: row.content_hash.clone(),
                sha256: row.sha256.clone(),
            })
            .collect::<Vec<_>>();
        let digest = serialized_digest(
            &InventorySeal {
                schema: &input.schema,
                directories: &input.directories,
                absent: &input.absent,
                files: &file_inventory,
                virtual_realpaths: input.virtual_realpaths.as_deref(),
            },
            cancellation,
        )?;
        let inventory = TypeScriptProgramPackageContextInventory {
            schema: input.schema.clone(),
            directories: input.directories.clone(),
            absent: input.absent.clone(),
            files: file_inventory,
            virtual_realpaths: input.virtual_realpaths.clone(),
            sha256: digest,
        };
        // The fixed host derives tool directories only from actual libraries;
        // legacy validation's implicit tool roots must not create context lookups.
        let mut host_directories = BTreeSet::new();
        for path in base.files.keys() {
            let mut child = path.as_str();
            while child != PROJECT_ROOT && child != TOOL_ROOT {
                let ancestor = parent(child).ok_or(TypeScriptProgramError::Path)?;
                host_directories.insert(ancestor.to_owned());
                child = ancestor;
            }
        }
        host_directories.extend(directories.keys().map(|path| (*path).to_owned()));
        Ok(Some(Self {
            directories,
            entries,
            absent,
            files,
            host_directories,
            inventory,
        }))
    }

    pub(super) fn declaration_text(&self, path: &str) -> Option<&'a str> {
        self.files
            .get(path)
            .copied()
            .filter(|file| file.kind == FileKind::Declaration)
            .map(|file| file.text.as_str())
    }

    pub(super) fn insert(
        &self,
        inventory: &mut Inventory<'a>,
    ) -> Result<(), TypeScriptProgramError> {
        for (&path, &row) in &self.files {
            if inventory
                .files
                .insert(
                    path.to_owned(),
                    Input {
                        text: &row.text,
                        file_id: None,
                        hash: &row.content_hash,
                        sha256: Some(&row.sha256),
                        origin: TypeScriptProgramOrigin::PackageContext,
                    },
                )
                .is_some()
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        inventory
            .directories
            .extend(self.directories.keys().map(|path| (*path).to_owned()));
        Ok(())
    }

    fn outcome(
        &self,
        lookup: &TypeScriptProgramLookup,
        inventory: &Inventory<'_>,
    ) -> Option<TypeScriptProgramLookupOutcome> {
        use TypeScriptProgramLookupOutcome as Outcome;
        let path = lookup.path.as_str();
        if inventory
            .files
            .get(path)
            .is_some_and(|input| input.origin != TypeScriptProgramOrigin::PackageContext)
        {
            return None;
        }
        let directory = directory_operation(lookup.operation);
        let real = lookup.operation == TypeScriptProgramLookupOperation::Realpath;
        if self.files.contains_key(path) {
            return Some(if directory && !real {
                Outcome::KnownAbsent
            } else {
                Outcome::Present
            });
        }
        if self.directories.contains_key(path) {
            return Some(if directory || real {
                Outcome::Present
            } else {
                Outcome::KnownAbsent
            });
        }
        if let Some(kind) = self.entries.get(path) {
            use TypeScriptProgramLookupOperation as Operation;
            let outcome = match (self.inventory.schema.as_str(), kind, lookup.operation) {
                (
                    TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA,
                    EntryKind::File,
                    Operation::FileExists,
                ) => Outcome::Present,
                (
                    TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA,
                    EntryKind::File,
                    Operation::DirectoryExists,
                ) => Outcome::KnownAbsent,
                (
                    TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA,
                    EntryKind::File,
                    Operation::Realpath,
                ) if self
                    .inventory
                    .virtual_realpaths
                    .as_ref()
                    .is_some_and(|paths| {
                        paths
                            .binary_search_by(|entry| js_compare(entry, path))
                            .is_ok()
                    }) =>
                {
                    Outcome::Present
                }
                _ => Outcome::NotAdmitted,
            };
            return Some(outcome);
        }
        if !real
            && self.absent.get(path)
                == Some(&if directory {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                })
        {
            return Some(Outcome::KnownAbsent);
        }
        let mut child = path;
        while let Some(ancestor) = parent(child) {
            if self.absent.get(ancestor) == Some(&EntryKind::Directory) {
                return Some(Outcome::KnownAbsent);
            }
            if self.directories.contains_key(ancestor) {
                return Some(match self.entries.get(child) {
                    None => Outcome::KnownAbsent,
                    Some(EntryKind::File) if child != path => Outcome::KnownAbsent,
                    Some(_) => Outcome::NotAdmitted,
                });
            }
            child = ancestor;
        }
        None
    }

    pub(super) fn lookup(
        &self,
        lookup: &TypeScriptProgramLookup,
        inventory: &Inventory<'_>,
    ) -> Result<(), TypeScriptProgramError> {
        use TypeScriptProgramLookupOutcome as Outcome;
        let input = inventory.files.get(&lookup.path);
        let context = self.outcome(lookup, inventory);
        let real = lookup.operation == TypeScriptProgramLookupOperation::Realpath;
        let directory = self.host_directories.contains(&lookup.path);
        let occupied = if directory_operation(lookup.operation) {
            directory
        } else {
            input.is_some()
        };
        let expected = context.unwrap_or_else(|| {
            if occupied || real && directory {
                Outcome::Present
            } else if !real
                && (lookup.path == PROJECT_ROOT || lookup.path.starts_with(PROJECT_PREFIX))
                && !lookup.path.split('/').any(|part| part == "node_modules")
            {
                Outcome::KnownAbsent
            } else {
                Outcome::NotAdmitted
            }
        });
        let hash = (expected == Outcome::Present)
            .then_some(input)
            .flatten()
            .map(|input| input.hash);
        let sha256 = context
            .is_some()
            .then_some(hash)
            .flatten()
            .and_then(|_| input.and_then(|input| input.sha256));
        if lookup.outcome != expected
            || lookup.content_hash.as_deref() != hash
            || lookup.origin != context.map(|_| TypeScriptProgramLookupOrigin::PackageContext)
            || lookup.context_digest.as_deref() != context.map(|_| self.inventory.sha256.as_str())
            || lookup.sha256.as_deref() != sha256
        {
            return Err(TypeScriptProgramError::Lookup);
        }
        Ok(())
    }
}

fn directory_operation(operation: TypeScriptProgramLookupOperation) -> bool {
    matches!(
        operation,
        TypeScriptProgramLookupOperation::DirectoryExists
            | TypeScriptProgramLookupOperation::GetDirectories
            | TypeScriptProgramLookupOperation::ReadDirectory
    )
}

fn package_path(path: &str) -> Result<(), TypeScriptProgramError> {
    absolute(path)?;
    if path == "/"
        || path.ends_with('/')
        || !(path == "/node_modules"
            || path.starts_with("/node_modules/")
            || path
                .strip_prefix(PROJECT_PREFIX)
                .is_some_and(|tail| tail.split('/').any(|part| part == "node_modules")))
    {
        return Err(TypeScriptProgramError::Path);
    }
    Ok(())
}

fn ordered<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), TypeScriptProgramError> {
    let mut previous = "";
    for path in paths {
        package_path(path)?;
        if js_compare(previous, path) != Ordering::Less {
            return Err(TypeScriptProgramError::Path);
        }
        previous = path;
    }
    Ok(())
}

pub(super) fn js_compare(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn alias(path: &str) -> String {
    // The driver uses NFC followed by full uppercase, not Unicode case folding.
    uppercase(&normalize_nfc(path))
}

fn claim<'a>(
    claims: &mut BTreeMap<String, (&'a str, Option<EntryKind>)>,
    path: &'a str,
    kind: Option<EntryKind>,
) -> Result<(), TypeScriptProgramError> {
    if claims.insert(alias(path), (path, kind)).is_some() {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

fn parent(path: &str) -> Option<&str> {
    let (parent, _) = path.rsplit_once('/')?;
    if path == "/" {
        None
    } else {
        Some(if parent.is_empty() { "/" } else { parent })
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| parent(path)).take_while(|path| *path != "/")
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn metadata_depth(
    value: &Value,
    depth: usize,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if depth > MAX_OPTIONS_DEPTH {
        return Err(TypeScriptProgramError::Limit);
    }
    match value {
        Value::Array(values) => {
            for value in values {
                metadata_depth(value, depth + 1, cancellation)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                metadata_depth(value, depth + 1, cancellation)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn hex(bytes: [u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    output
}

struct DigestWriter<'a> {
    hasher: Sha256,
    bytes: usize,
    cancellation: &'a Cancellation,
    limited: bool,
}

impl Write for DigestWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.cancellation
            .check()
            .map_err(|_| io::Error::other("cancelled package inventory"))?;
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .filter(|bytes| *bytes <= TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES)
            .ok_or_else(|| {
                self.limited = true;
                io::Error::other("package inventory limit")
            })?;
        self.hasher.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_digest(
    value: &impl Serialize,
    cancellation: &Cancellation,
) -> Result<String, TypeScriptProgramError> {
    let mut writer = DigestWriter {
        hasher: Sha256::new(),
        bytes: 0,
        cancellation,
        limited: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(hex(writer.hasher.finalize())),
        Err(error) => {
            cancellation.check()?;
            if writer.limited {
                Err(TypeScriptProgramError::Limit)
            } else {
                Err(TypeScriptProgramError::Json(error))
            }
        }
    }
}
