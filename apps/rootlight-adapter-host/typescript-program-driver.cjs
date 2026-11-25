/* Snapshot-only TypeScript program collection for the adapter tool bundle.
 * Repository text is data. The fixed compiler is loaded only by the CLI;
 * collectProgram receives it explicitly and never uses the operating-system host.
 */
'use strict';

const path = require('node:path').posix;
const { createHash } = require('node:crypto');
const PROJECT = '/__rootlight_project__';
const TOOL = '/__rootlight_tool__';
const MAX_INPUT = 16 * 1024 * 1024;
const HARD = { max_lookups: 100000, max_output_bytes: 16 * 1024 * 1024,
  max_program_files: 8192, max_programs: 16 };
const MAX_INTERNED_LOOKUPS = 131072;
const MAX_EXPANDED_LOOKUP_BYTES = 32 * 1024 * 1024;
const MAX_PACKAGE_GLOBAL_CALLS = 8192;
const MAX_ALIASED_IMPORTS = 4096;
const MAX_ALIASED_IMPORT_DECLARATIONS = 64;
const MAX_DIRECT_IMPORT_STATEMENT_BYTES = 64 * 1024;

class ProgramFailure extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

function demand(condition, code, message) {
  if (!condition) throw new ProgramFailure(code, message);
}

function object(value, keys, name) {
  demand(value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)), 'invalid_request', name + ' must be an object');
  demand(Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)),
    'invalid_request', name + ' has unknown or missing fields');
}

function string(value, maximum, name) {
  demand(typeof value === 'string' && value.length > 0 && Buffer.byteLength(value) <= maximum
    && !value.includes('\0'), 'invalid_request', name + ' is invalid');
}

function relative(value) {
  string(value, 4096, 'path');
  demand(!/[\x00-\x1f\x7f]/.test(value) && !value.includes('\\') && !value.includes(':') && !value.startsWith('/')
    && value.split('/').every(part => part && part !== '.' && part !== '..'),
  'invalid_request', 'paths must be canonical relative POSIX paths');
  return value;
}

function jsonData(value, depth = 0) {
  demand(depth <= 32, 'invalid_request', 'JSON nesting exceeds its bound');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return;
  if (typeof value === 'number') {
    demand(Number.isFinite(value), 'invalid_request', 'nonfinite JSON number'); return;
  }
  demand(typeof value === 'object', 'invalid_request', 'non-JSON option value');
  if (Array.isArray(value)) { for (const entry of value) jsonData(entry, depth + 1); return; }
  demand([Object.prototype, null].includes(Object.getPrototypeOf(value)), 'invalid_request', 'non-JSON option object');
  for (const entry of Object.values(value)) jsonData(entry, depth + 1);
}

function validate(request) {
  object(request, ['schema', 'request_id', 'compiler', 'profiles', 'sources', 'libraries', 'limits',
    ...['package_context', 'lookup_encoding'].filter(key => request !== null && typeof request === 'object' && Object.hasOwn(request, key))], 'request');
  demand(request.schema === 'rootlight.typescript_program_request/1', 'invalid_request', 'unsupported request schema');
  demand(!Object.hasOwn(request, 'lookup_encoding') || request.lookup_encoding === 'interned',
    'invalid_request', 'unsupported lookup encoding');
  string(request.request_id, 256, 'request_id');
  object(request.compiler, ['version', 'bundle_digest'], 'compiler');
  demand(request.compiler.version === '4.9.5', 'compiler_identity', 'only the admitted TypeScript 4.9.5 compiler is supported');
  string(request.compiler.bundle_digest, 256, 'bundle_digest');
  object(request.limits, Object.keys(HARD), 'limits');
  for (const [key, legacyMaximum] of Object.entries(HARD)) {
    const maximum = key === 'max_lookups' && request.lookup_encoding === 'interned' ? MAX_INTERNED_LOOKUPS : legacyMaximum;
    demand(Number.isSafeInteger(request.limits[key]) && request.limits[key] > 0 && request.limits[key] <= maximum,
      'invalid_request', 'invalid ' + key);
  }
  demand(Array.isArray(request.profiles) && request.profiles.length > 0 && request.profiles.length <= 16,
    'invalid_request', 'profiles exceed their bound');
  demand(request.profiles.length <= request.limits.max_programs, 'program_limit', 'program limit exceeded');
  const names = new Set();
  for (const profile of request.profiles) {
    object(profile, ['id', 'config_path', 'options_overrides'], 'profile');
    string(profile.id, 256, 'profile id'); relative(profile.config_path);
    demand(!names.has(profile.id), 'invalid_request', 'duplicate profile id'); names.add(profile.id);
    demand(profile.options_overrides && !Array.isArray(profile.options_overrides)
      && typeof profile.options_overrides === 'object', 'invalid_request', 'options_overrides must be an object');
    jsonData(profile.options_overrides);
  }
  demand(Array.isArray(request.sources) && request.sources.length <= 4096
    && Array.isArray(request.libraries) && request.libraries.length <= 512, 'input_limit', 'file inventory exceeds its bound');
  const files = new Map();
  const folded = new Set();
  let total = 0;
  for (const [rows, origin, root] of [[request.sources, 'project', PROJECT], [request.libraries, 'compiler_library', TOOL]]) {
    for (const row of rows) {
      object(row, origin === 'project' ? ['path', 'text', 'file_id', 'content_hash'] : ['path', 'text', 'content_hash'], 'source');
      relative(row.path); string(row.content_hash, 256, 'content_hash');
      if (origin === 'project') string(row.file_id, 256, 'file_id');
      else demand(row.path.startsWith('lib/') && row.path.endsWith('.d.ts'), 'invalid_request', 'compiler libraries must be lib/*.d.ts');
      demand(typeof row.text === 'string' && Buffer.byteLength(row.text) <= 1024 * 1024
        && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(row.text),
      'input_limit', 'source text is oversized or not Unicode scalar text');
      total += Buffer.byteLength(row.text);
      const filename = root + '/' + row.path;
      const key = filename.normalize('NFC').toUpperCase();
      demand(!folded.has(key), 'invalid_request', 'duplicate or case-colliding source path');
      folded.add(key); files.set(filename, { ...row, origin });
    }
  }
  if (Object.hasOwn(request, 'package_context')) {
    const context = packageContext(request.package_context, files, folded);
    total += context.totalBytes;
    Object.defineProperty(files, 'packageContext', { value: context });
  }
  demand(total <= MAX_INPUT, 'input_limit', 'source workspace exceeds its byte bound');
  for (const profile of request.profiles) {
    demand(files.has(PROJECT + '/' + profile.config_path), 'invalid_request', 'selected config is not admitted');
  }
  demand(Buffer.byteLength(JSON.stringify(request)) <= MAX_INPUT, 'input_limit', 'request packet exceeds its byte bound');
  return files;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function packagePath(value) {
  string(value, 4096, 'package context path');
  demand(value.startsWith('/') && !value.endsWith('/') && !/[\x00-\x1f\x7f-\x9f\\:]/u.test(value)
    && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)
    && value.slice(1).split('/').every(part => part && part !== '.' && part !== '..'),
  'invalid_request', 'package context path is not canonical');
  demand(value === '/node_modules' || value.startsWith('/node_modules/')
    || value.startsWith(PROJECT + '/') && value.slice(PROJECT.length + 1).split('/').includes('node_modules'),
  'invalid_request', 'package context path is outside the virtual package scope');
  return value;
}

function packageContext(input, files, folded) {
  const fileOccupancy = input?.schema === 'rootlight.typescript_package_context/2';
  const keys = ['schema', 'directories', 'absent', 'files'];
  if (fileOccupancy && Object.hasOwn(input, 'virtual_realpaths')) keys.push('virtual_realpaths');
  object(input, keys, 'package context');
  demand(fileOccupancy || input.schema === 'rootlight.typescript_package_context/1',
    'invalid_request', 'unsupported package context schema');
  for (const [key, maximum] of [['directories', 1024], ['absent', 4096], ['files', 1024]]) {
    demand(Array.isArray(input[key]) && input[key].length <= maximum,
      'input_limit', 'package context ' + key + ' exceeds its bound');
  }
  const directories = new Map(), entries = new Map(), absent = new Map(), admitted = new Map();
  const claimed = new Map();
  let entryCount = 0, totalBytes = 0;
  const claim = (filename, kind) => {
    const key = filename.normalize('NFC').toUpperCase();
    demand(!claimed.has(key), 'invalid_request', 'duplicate or case-colliding package context path');
    claimed.set(key, { path: filename, kind });
  };
  const ordered = (rows, select) => {
    let previous = '';
    for (const row of rows) {
      demand(row !== null && typeof row === 'object' && !Array.isArray(row), 'invalid_request', 'package inventory row must be an object');
      const current = select(row);
      demand(previous < current, 'invalid_request', 'package context inventories must be strictly path ordered');
      previous = current;
    }
  };
  ordered(input.directories, row => packagePath(row.path));
  ordered(input.absent, row => packagePath(row.path));
  ordered(input.files, row => packagePath(row.path));
  for (const row of input.directories) {
    object(row, ['path', 'complete', 'entries', 'sha256'], 'package directory witness');
    const filename = packagePath(row.path); claim(filename, 'directory');
    demand(row.complete === true && Array.isArray(row.entries) && row.entries.length <= 4096,
      'invalid_request', 'package directory needs an explicit complete bounded inventory');
    entryCount += row.entries.length;
    demand(entryCount <= 8192, 'input_limit', 'package directory entries exceed their bound');
    const names = new Set();
    let previous = '';
    for (const entry of row.entries) {
      object(entry, ['name', 'kind'], 'package directory entry');
      relative(entry.name);
      packagePath(filename + '/' + entry.name);
      demand(!entry.name.includes('/') && ['file', 'directory'].includes(entry.kind)
        && previous < entry.name, 'invalid_request', 'package entries must be unique ordered direct children');
      const key = entry.name.normalize('NFC').toUpperCase();
      demand(!names.has(key), 'invalid_request', 'case-colliding package directory entries');
      names.add(key); previous = entry.name;
      entries.set(filename + '/' + entry.name, entry.kind);
    }
    demand(typeof row.sha256 === 'string' && /^[a-f0-9]{64}$/.test(row.sha256)
      && row.sha256 === sha256(JSON.stringify({ complete: true, entries: row.entries.map(entry => ({ name: entry.name, kind: entry.kind })) })),
    'invalid_request', 'package directory inventory digest differs');
    directories.set(filename, row);
  }
  for (const row of input.absent) {
    object(row, ['path', 'kind'], 'package absence witness');
    const filename = packagePath(row.path); claim(filename, 'absent');
    demand(['file', 'directory'].includes(row.kind), 'invalid_request', 'package absence kind is invalid');
    absent.set(filename, row.kind);
  }
  for (const row of input.files) {
    object(row, ['path', 'kind', 'text', 'content_hash', 'sha256'], 'package file');
    const filename = packagePath(row.path); claim(filename, 'file');
    demand(row.kind === 'metadata' && path.basename(filename) === 'package.json'
      || row.kind === 'declaration' && /\.d\.(?:ts|mts|cts)$/.test(filename),
    'invalid_request', 'package context admits only package.json metadata and declaration files');
    string(row.content_hash, 256, 'package file content hash');
    demand(typeof row.text === 'string' && Buffer.byteLength(row.text) <= 1024 * 1024
      && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(row.text),
    'input_limit', 'package text is oversized or not Unicode scalar text');
    demand(typeof row.sha256 === 'string' && /^[a-f0-9]{64}$/.test(row.sha256)
      && sha256(Buffer.from(row.text, 'utf8')) === row.sha256, 'invalid_request', 'package file text digest differs');
    if (row.kind === 'metadata') {
      let metadata;
      try { metadata = JSON.parse(row.text); } catch { throw new ProgramFailure('invalid_request', 'package metadata is not JSON'); }
      demand(metadata && typeof metadata === 'object' && !Array.isArray(metadata), 'invalid_request', 'package metadata must be an object');
      jsonData(metadata);
    }
    const key = filename.normalize('NFC').toUpperCase();
    demand(!folded.has(key), 'invalid_request', 'package data collides with an existing admitted source');
    folded.add(key); totalBytes += Buffer.byteLength(row.text);
    const value = { ...row, origin: 'package_context' };
    admitted.set(filename, value);
  }
  const knownProjectDirectories = new Set([PROJECT]);
  for (const [filename, row] of files) {
    if (row.origin !== 'project') continue;
    for (let current = path.dirname(filename); current !== PROJECT; current = path.dirname(current)) {
      knownProjectDirectories.add(current);
    }
  }
  const projectDirectoryNames = new Map([...knownProjectDirectories].map(filename => [filename.normalize('NFC').toUpperCase(), filename]));
  const listedNames = new Map();
  for (const [filename, kind] of entries) {
    const key = filename.normalize('NFC').toUpperCase();
    demand(!listedNames.has(key), 'invalid_request', 'case-colliding package directory paths');
    listedNames.set(key, filename);
    const captured = claimed.get(key);
    if (captured) demand(captured.path === filename && captured.kind === kind,
      'invalid_request', 'package entry conflicts with a captured or absent path');
  }
  for (const [filename] of directories) {
    const key = filename.normalize('NFC').toUpperCase();
    demand(!folded.has(key) && (!projectDirectoryNames.has(key) || projectDirectoryNames.get(key) === filename),
      'invalid_request', 'package directory collides with an admitted file or directory');
  }
  for (const [filename, kind] of absent) {
    const key = filename.normalize('NFC').toUpperCase();
    demand(!folded.has(key) && (kind !== 'directory' || !projectDirectoryNames.has(key)),
      'invalid_request', 'package absence conflicts with admitted project data');
  }
  for (const [filename, row] of [...directories, ...admitted]) {
    if (directories.has(filename)) demand(!files.has(filename), 'invalid_request', 'package directory conflicts with an admitted file');
    const parent = path.dirname(filename);
    if (directories.has(parent)) demand(entries.get(filename) === (admitted.has(filename) ? 'file' : 'directory'),
      'invalid_request', 'captured package child is absent or has another kind in its complete parent');
    else demand(filename === '/node_modules' || path.basename(filename) === 'node_modules'
      && knownProjectDirectories.has(parent) && directories.has(filename),
    'invalid_request', 'captured package child has no admitted directory witness');
    for (let ancestor = filename; ancestor !== '/'; ancestor = path.dirname(ancestor)) {
      demand(!absent.has(ancestor), 'invalid_request', 'present package entry conflicts with an absence witness');
    }
  }
  for (const [filename, kind] of entries) {
    demand(!absent.has(filename), 'invalid_request', 'listed package child conflicts with absence');
    if (directories.has(filename)) demand(kind === 'directory', 'invalid_request', 'package child kind differs');
    if (admitted.has(filename)) demand(kind === 'file', 'invalid_request', 'package child kind differs');
  }
  for (const [filename] of files) {
    let child = filename;
    for (let parent = path.dirname(child); parent !== child; child = parent, parent = path.dirname(parent)) {
      if (directories.has(parent)) demand(entries.get(child) === (child === filename ? 'file' : 'directory'),
        'invalid_request', 'complete package witness omits an already admitted source or directory');
    }
    for (let ancestor = filename; ancestor !== '/'; ancestor = path.dirname(ancestor)) {
      demand(!absent.has(ancestor), 'invalid_request', 'admitted source conflicts with package absence');
    }
  }
  const virtualRealpaths = new Set();
  if (Object.hasOwn(input, 'virtual_realpaths')) {
    demand(Array.isArray(input.virtual_realpaths), 'invalid_request', 'virtual realpaths must be a list');
    demand(input.virtual_realpaths.length <= 8192, 'input_limit', 'virtual realpaths exceed their bound');
    let previous = '';
    for (const value of input.virtual_realpaths) {
      const filename = packagePath(value);
      demand(previous < filename && entries.get(filename) === 'file',
        'invalid_request', 'virtual realpaths need exact ordered file listings');
      virtualRealpaths.add(filename);
      previous = filename;
    }
  }
  const inventory = { schema: input.schema,
    directories: input.directories.map(row => ({ path: row.path, complete: true,
      entries: row.entries.map(entry => ({ name: entry.name, kind: entry.kind })), sha256: row.sha256 })),
    absent: input.absent.map(row => ({ path: row.path, kind: row.kind })),
    files: input.files.map(row => ({ path: row.path, kind: row.kind, bytes: Buffer.byteLength(row.text),
      content_hash: row.content_hash, sha256: row.sha256 })) };
  if (Object.hasOwn(input, 'virtual_realpaths')) inventory.virtual_realpaths = [...virtualRealpaths];
  inventory.sha256 = sha256(JSON.stringify(inventory));
  for (const [filename, row] of admitted) files.set(filename, row);
  return { directories, entries, absent, admitted, inventory, totalBytes, fileOccupancy, virtualRealpaths };
}

function probePath(value) {
  demand(typeof value === 'string' && !value.includes('\0') && !/^[A-Za-z]:/.test(value),
    'unsupported_path', 'compiler requested an unsupported path');
  const result = path.resolve(PROJECT, value.replace(/\\/g, '/'));
  demand(Buffer.byteLength(result) <= 4096, 'unsupported_path', 'compiler path exceeds its bound');
  return result;
}

function makeHost(ts, files, result, limits, accounting) {
  const directories = new Map();
  for (const filename of files.keys()) {
    if (files.get(filename).origin === 'package_context') continue;
    let child = filename;
    while (child !== PROJECT && child !== TOOL) {
      const parent = path.dirname(child);
      if (!directories.has(parent)) directories.set(parent, { files: new Set(), directories: new Set() });
      directories.get(parent)[child === filename ? 'files' : 'directories'].add(path.basename(child));
      child = parent;
    }
  }
  const context = files.packageContext;
  if (context) {
    // Virtual /node_modules has no admitted physical parent. Only supplied
    // directory witnesses may extend the host; never walk toward filesystem '/'.
    for (const [filename, row] of context.directories) {
      directories.set(filename, { files: new Set(row.entries.filter(entry => entry.kind === 'file').map(entry => entry.name)),
        directories: new Set(row.entries.filter(entry => entry.kind === 'directory').map(entry => entry.name)) });
      const parent = directories.get(path.dirname(filename));
      if (parent) parent.directories.add(path.basename(filename));
    }
  }
  function contextOutcome(operation, filename, directory, real) {
    if (!context) return undefined;
    if (files.has(filename) && files.get(filename).origin !== 'package_context') return undefined;
    if (context.admitted.has(filename)) return directory && !real ? 'known_absent' : 'present';
    if (context.directories.has(filename)) return directory || real ? 'present' : 'known_absent';
    const listed = context.entries.get(filename);
    if (listed !== undefined) {
      // A complete parent can attest file occupancy without admitting the body or a canonical path.
      if (context.fileOccupancy && listed === 'file') {
        if (operation === 'file_exists') return 'present';
        if (operation === 'directory_exists') return 'known_absent';
        if (operation === 'realpath' && context.virtualRealpaths.has(filename)) return 'present';
      }
      return 'not_admitted';
    }
    const ownAbsence = context.absent.get(filename);
    if (ownAbsence && !real && (directory ? ownAbsence === 'directory' : ownAbsence === 'file')) return 'known_absent';
    let child = filename;
    for (let parent = path.dirname(child); parent !== child; child = parent, parent = path.dirname(parent)) {
      if (context.absent.get(parent) === 'directory') return 'known_absent';
      if (context.directories.has(parent)) {
        const kind = context.entries.get(child);
        if (kind === undefined || kind === 'file' && child !== filename) return 'known_absent';
        return 'not_admitted';
      }
    }
    return undefined;
  }
  function absent(filename) {
    return (filename === PROJECT || filename.startsWith(PROJECT + '/')) && !filename.split('/').includes('node_modules')
      ? 'known_absent' : 'not_admitted';
  }
  function lookup(operation, value, directory = false, real = false) {
    demand(result.lookups.length < limits.max_lookups, 'lookup_limit', 'compiler lookup limit exceeded');
    const filename = probePath(value);
    const file = files.get(filename);
    const admittedOutcome = contextOutcome(operation, filename, directory, real);
    const present = admittedOutcome === undefined ? directory ? directories.has(filename) : !!file
      : admittedOutcome === 'present';
    const outcome = admittedOutcome ?? (present || (real && directories.has(filename)) ? 'present' : real ? 'not_admitted' : absent(filename));
    const row = { operation, path: filename, outcome };
    if (file && outcome === 'present') row.content_hash = file.content_hash;
    if (admittedOutcome !== undefined) {
      row.origin = 'package_context'; row.context_digest = context.inventory.sha256;
      if (file && outcome === 'present') row.sha256 = file.sha256;
    }
    accounting.lookup(row); result.lookups.push(row);
    return { filename, present, file };
  }
  const host = {
    useCaseSensitiveFileNames: true,
    getCurrentDirectory: () => PROJECT,
    fileExists: value => lookup('file_exists', value).present,
    readFile: value => lookup('read_file', value).file?.text,
    directoryExists: value => lookup('directory_exists', value, true).present,
    getDirectories(value) {
      const selected = lookup('get_directories', value, true);
      return selected.present ? [...directories.get(selected.filename).directories].sort() : [];
    },
    realpath(value) { return lookup('realpath', value, false, true).filename; },
    readDirectory(value, extensions, excludes, includes, depth) {
      const selected = lookup('read_directory', value, true);
      if (!selected.present) return [];
      return ts.matchFiles(selected.filename, extensions, excludes, includes, true, PROJECT, depth,
        directory => {
          const current = lookup('read_directory', directory, true);
          const entries = current.present ? directories.get(current.filename) : undefined;
          return entries ? { files: [...entries.files].sort(), directories: [...entries.directories].sort() }
            : { files: [], directories: [] };
        }, host.realpath);
    },
    onUnRecoverableConfigFileDiagnostic: () => {},
    trace: () => {},
  };
  return host;
}

function optionView(options) {
  const result = {};
  for (const [key, value] of Object.entries(options)) {
    if (key !== 'configFile' && value !== undefined) result[key] = value;
  }
  jsonData(result);
  return JSON.parse(JSON.stringify(result));
}

function diagnostic(ts, value) {
  const message = ts.flattenDiagnosticMessageText(value.messageText, '\n');
  demand(Buffer.byteLength(message) <= 8192 && !message.includes('\0'),
    'output_limit', 'compiler diagnostic exceeds its bound');
  return { code: value.code, category: ts.DiagnosticCategory[value.category].toLowerCase(), message };
}

function sameLookupTrace(lookups, previous, start, end) {
  if (previous.end - previous.start !== end - start) return false;
  for (let offset = 0; offset < end - start; offset++) {
    const a = lookups[previous.start + offset];
    const b = lookups[start + offset];
    if (a.operation !== b.operation || a.path !== b.path || a.outcome !== b.outcome
      || a.content_hash !== b.content_hash || a.origin !== b.origin || a.context_digest !== b.context_digest
      || a.sha256 !== b.sha256) return false;
  }
  return true;
}

function supportedOptions(ts, options) {
  demand(!options.plugins?.length && ![ts.ModuleResolutionKind.Node16, ts.ModuleResolutionKind.NodeNext].includes(options.moduleResolution),
    'unsupported_options', 'compiler plugins and mode-dependent module resolution are not supported');
}

function moduleSites(ts, source) {
  const sites = [];
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    let literal;
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) literal = node.moduleSpecifier;
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) literal = node.moduleReference.expression;
    else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) literal = node.argument.literal;
    else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword
      || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) literal = node.arguments[0];
    if (literal && ts.isStringLiteralLike(literal)) sites.push({ node, literal });
    ts.forEachChild(node, child => { pending.push(child); });
  }
  return sites.sort((a, b) => a.literal.pos - b.literal.pos);
}

function importedKeys(ts, source, checker, imports, members, files, append) {
  if (source.parseDiagnostics?.length) return;
  const importer = probePath(source.fileName);
  const censuses = new Map();
  // Duplicate ambient constants can still expose one checker declaration. Keep
  // the complete raw declaration census as an independent ambiguity barrier.
  const declarationCount = (owner, name) => {
    if (!censuses.has(owner)) {
      const counts = new Map();
      const nodes = [owner];
      while (nodes.length) {
        const node = nodes.pop();
        if (ts.isIdentifier(node) && ts.isDeclarationName(node)) {
          counts.set(node.text, (counts.get(node.text) || 0) + 1);
        }
        ts.forEachChild(node, child => { nodes.push(child); });
      }
      censuses.set(owner, counts);
    }
    return censuses.get(owner).get(name) || 0;
  };
  const range = (node, owner = source) => ({
    start: Buffer.byteLength(owner.text.slice(0, node.getStart(owner, false)), 'utf8'),
    end: Buffer.byteLength(owner.text.slice(0, node.end), 'utf8'),
  });
  const pending = [source];
  while (pending.length) {
    const property = pending.pop();
    ts.forEachChild(property, child => { pending.push(child); });
    if (!ts.isPropertySignature(property) || !property.type || !ts.isComputedPropertyName(property.name)
      || !ts.isIdentifier(property.name.expression)) continue;
    const key = property.name.expression;
    const alias = checker.getSymbolAtLocation(key);
    if (!alias || !(alias.flags & ts.SymbolFlags.Alias) || alias.declarations?.length !== 1
      || !(checker.getTypeAtLocation(key).flags & ts.TypeFlags.UniqueESSymbol)) continue;
    const specifier = alias.declarations[0];
    if (!ts.isImportSpecifier(specifier) || specifier.getSourceFile() !== source
      || !ts.isNamedImports(specifier.parent) || !ts.isImportClause(specifier.parent.parent)) continue;
    const statement = specifier.parent.parent.parent;
    if (!ts.isImportDeclaration(statement) || statement.parent !== source
      || !ts.isStringLiteralLike(statement.moduleSpecifier)
      || !(source.imports || []).includes(statement.moduleSpecifier)) continue;
    const imported = specifier.propertyName || specifier.name;
    if (!ts.isIdentifier(imported) || key.getText(source) !== key.text
      || specifier.name.getText(source) !== specifier.name.text || imported.getText(source) !== imported.text
      || Buffer.byteLength(key.text) > 256 || Buffer.byteLength(imported.text) > 256
      || key.text.includes('\0') || imported.text.includes('\0')
      || key.text !== specifier.name.text || declarationCount(source, key.text) !== 1) continue;
    const targetSymbol = checker.getAliasedSymbol(alias);
    if (!targetSymbol || targetSymbol.declarations?.length !== 1) continue;
    const declaration = targetSymbol.declarations[0];
    if (!ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name)
      || declaration.initializer || declaration.name.text !== imported.text
      || !declaration.type || !ts.isTypeOperatorNode(declaration.type)
      || declaration.type.operator !== ts.SyntaxKind.UniqueKeyword
      || declaration.type.type.kind !== ts.SyntaxKind.SymbolKeyword) continue;
    const list = declaration.parent;
    const exported = list.parent;
    const targetSource = declaration.getSourceFile();
    if (!ts.isVariableDeclarationList(list) || !(list.flags & ts.NodeFlags.Const)
      || list.declarations.length !== 1 || !ts.isVariableStatement(exported)
      || exported.parent !== targetSource || targetSource.parseDiagnostics?.length
      || declarationCount(targetSource, imported.text) !== 1
      || !exported.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)
      || !exported.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword)
      || declaration.name.getText(targetSource) !== imported.text
      || declaration.type.getText(targetSource) !== 'unique symbol') continue;
    const targetPath = probePath(targetSource.fileName);
    if (files.get(targetPath)?.origin !== 'project' || !members.has(targetPath)
      || targetPath === importer || !targetSource.symbol
      || checker.getExportsOfModule(targetSource.symbol).find(symbol => symbol.name === imported.text) !== targetSymbol) continue;
    const statementRange = range(statement);
    const observed = imports.filter(row => row.importer === importer && row.compiler_import
      && row.statement_start === statementRange.start && row.statement_end === statementRange.end
      && row.literal === statement.moduleSpecifier.text && row.target === targetPath);
    if (observed.length !== 1) continue;
    // TypeScript consumes the member separator; the native property's FULL
    // witness ends with its annotation and excludes that optional semicolon.
    const propertyRange = range(property);
    propertyRange.end = range(property.type).end;
    append('imported_keys', { importer, property: propertyRange, bracketed_name: range(property.name),
      key_use: range(key), import_statement: statementRange, import_specifier: range(specifier),
      import_local_name: range(specifier.name), imported_name_span: range(imported), local_name: key.text,
      imported_name: imported.text, module: statement.moduleSpecifier.text,
      target: { path: targetPath, declaration: range(declaration, targetSource),
        name: range(declaration.name, targetSource), annotation: range(declaration.type, targetSource) } });
  }
}

function ambientSymbol(ts, identifier, checker, members, files) {
  const plain = (node, name) => ts.isIdentifier(node) && node.text === name
    && node.getText(node.getSourceFile()) === name;
  const library = node => {
    const owner = node.getSourceFile();
    const filename = probePath(owner.fileName);
    return owner.isDeclarationFile && !owner.parseDiagnostics?.length && members.has(filename)
      && files.get(filename)?.origin === 'compiler_library';
  };
  if (!plain(identifier, 'Symbol')) return undefined;
  const symbol = checker.getSymbolAtLocation(identifier);
  const declarations = symbol?.declarations || [];
  const variables = declarations.filter(ts.isVariableDeclaration);
  // The global value symbol also merges authenticated interface Symbol parts.
  if (variables.length !== 1 || symbol.valueDeclaration !== variables[0]
    || declarations.some(node => !library(node) || (node !== variables[0]
      && (!ts.isInterfaceDeclaration(node) || !plain(node.name, 'Symbol') || !ts.isSourceFile(node.parent))))) return undefined;
  const variable = variables[0];
  if (!library(variable) || !plain(variable.name, 'Symbol') || variable.initializer
    || !variable.type || !ts.isTypeReferenceNode(variable.type)
    || !plain(variable.type.typeName, 'SymbolConstructor') || variable.type.typeArguments?.length
    || !ts.isVariableDeclarationList(variable.parent) || (variable.parent.flags & ts.NodeFlags.BlockScoped)
    || !ts.isVariableStatement(variable.parent.parent) || !ts.isSourceFile(variable.parent.parent.parent)
    || !variable.parent.parent.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword)) return undefined;
  const type = checker.getTypeAtLocation(identifier);
  const constructor = checker.getSymbolAtLocation(variable.type.typeName);
  if (!constructor || type.symbol !== constructor || !constructor.declarations?.length
    || constructor.declarations.some(node => !library(node) || !ts.isInterfaceDeclaration(node)
      || !plain(node.name, 'SymbolConstructor') || !ts.isSourceFile(node.parent))) return undefined;
  return { variable, type, constructor, symbol };
}

function computedObjectProperties(ts, source) {
  if (source.parseDiagnostics?.length) return [];
  const pending = [source];
  const sites = [];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (ts.isPropertyAssignment(node) && ts.isObjectLiteralExpression(node.parent)
      && ts.isComputedPropertyName(node.name)) sites.push(node);
  }
  return sites.sort((a, b) => a.pos - b.pos);
}

// Library identity stays external to project FileIds. The checker must select
// both the global constructor variable and its exact readonly unique member.
function libraryKeys(ts, source, checker, members, files, append, sites) {
  const sourcePath = probePath(source.fileName);
  const range = (node, owner = node.getSourceFile()) => ({
    start: Buffer.byteLength(owner.text.slice(0, node.getStart(owner, false)), 'utf8'),
    end: Buffer.byteLength(owner.text.slice(0, node.end), 'utf8'),
  });
  const plain = (node, name) => ts.isIdentifier(node) && node.text === name
    && node.getText(node.getSourceFile()) === name;
  const library = node => {
    const owner = node.getSourceFile(), filename = probePath(owner.fileName);
    return owner.isDeclarationFile && !owner.parseDiagnostics?.length && members.has(filename)
      && files.get(filename)?.origin === 'compiler_library';
  };
  const witness = (declaration, annotation) => ({ path: probePath(declaration.getSourceFile().fileName),
    declaration: range(declaration), name: range(declaration.name), annotation: range(annotation) });
  for (const property of sites) {
    const access = property.name.expression;
    if (!ts.isPropertyAccessExpression(access) || access.questionDotToken
      || !plain(access.expression, 'Symbol') || !ts.isIdentifier(access.name)
      || !/^[$A-Z_a-z][$0-9A-Z_a-z]*$/.test(access.name.text)
      || Buffer.byteLength(access.name.text) > 256 || !plain(access.name, access.name.text)) continue;
    const receiver = ambientSymbol(ts, access.expression, checker, members, files);
    const member = checker.getSymbolAtLocation(access.name);
    if (!receiver || member?.declarations?.length !== 1) continue;
    const declaration = member.declarations[0];
    if (!ts.isPropertySignature(declaration) || !library(declaration)
      || !plain(declaration.name, access.name.text) || declaration.questionToken || !declaration.type
      || !declaration.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ReadonlyKeyword)
      || !ts.isTypeOperatorNode(declaration.type) || declaration.type.operator !== ts.SyntaxKind.UniqueKeyword
      || declaration.type.type.kind !== ts.SyntaxKind.SymbolKeyword
      || declaration.type.getText(declaration.getSourceFile()) !== 'unique symbol'
      || !ts.isInterfaceDeclaration(declaration.parent) || !plain(declaration.parent.name, 'SymbolConstructor')
      || !ts.isSourceFile(declaration.parent.parent)) continue;
    if (checker.getSymbolAtLocation(declaration.parent.name) !== receiver.constructor
      || checker.getPropertyOfType(receiver.type, access.name.text) !== member
      || !(checker.getTypeAtLocation(access).flags & ts.TypeFlags.UniqueESSymbol)
      || !(checker.getTypeOfSymbolAtLocation(member, access).flags & ts.TypeFlags.UniqueESSymbol)) continue;
    const target = witness(declaration, declaration.type);
    target.declaration.end = target.annotation.end;
    append('library_keys', { source: sourcePath, property: range(property), bracketed_name: range(property.name),
      receiver: range(access.expression), member: range(access.name), name: access.name.text,
      receiver_target: witness(receiver.variable, receiver.variable.type), target });
  }
}

function localKeys(ts, source, checker, members, files, append, sites) {
  sites = sites.filter(property => ts.isIdentifier(property.name.expression));
  if (!sites.length) return;
  const range = (node, owner = node.getSourceFile()) => ({
    start: Buffer.byteLength(owner.text.slice(0, node.getStart(owner, false)), 'utf8'),
    end: Buffer.byteLength(owner.text.slice(0, node.end), 'utf8'),
  });
  const plain = node => ts.isIdentifier(node) && node.getText(node.getSourceFile()) === node.text
    && Buffer.byteLength(node.text) <= 256 && !/[\x00-\x1f\x7f-\x9f\\]/u.test(node.text);
  const bindingScope = node => {
    let scope = ts.getEnclosingBlockScopeContainer(node);
    if (ts.isVariableDeclaration(node) && !ts.isCatchClause(node.parent)
      && !(ts.getCombinedNodeFlags(node) & ts.NodeFlags.BlockScoped)) {
      while (scope && !ts.isFunctionLike(scope) && !ts.isSourceFile(scope) && !ts.isModuleDeclaration(scope)) {
        scope = ts.getEnclosingBlockScopeContainer(scope);
      }
    }
    if (scope && ts.isBlock(scope) && ((ts.isFunctionLike(scope.parent) && scope.parent.body === scope)
      || ts.isCatchClause(scope.parent))) scope = scope.parent;
    return scope;
  };
  const bindings = new Map(), writes = new Set();
  const write = node => {
    if (ts.isIdentifier(node)) {
      const symbol = checker.getSymbolAtLocation(node);
      if (symbol) writes.add(symbol);
    } else if (ts.isPropertyAccessExpression(node)) {
      const symbol = checker.getSymbolAtLocation(node.name);
      if (symbol) writes.add(symbol);
    } else if (ts.isElementAccessExpression(node)) {
      const symbol = checker.getSymbolAtLocation(node.argumentExpression);
      if (symbol) writes.add(symbol);
    } else if (ts.isParenthesizedExpression(node) || ts.isSpreadElement(node) || ts.isSpreadAssignment(node)) {
      write(node.expression);
    } else if (ts.isArrayLiteralExpression(node)) {
      for (const element of node.elements) write(element);
    } else if (ts.isObjectLiteralExpression(node)) {
      for (const property of node.properties) {
        if (ts.isPropertyAssignment(property)) write(property.initializer);
        else if (ts.isShorthandPropertyAssignment(property)) {
          const symbol = checker.getShorthandAssignmentValueSymbol(property);
          if (symbol) writes.add(symbol);
        }
        else if (ts.isSpreadAssignment(property)) write(property.expression);
      }
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) write(node.left);
  };
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (ts.isBinaryExpression(node) && ts.isAssignmentOperator(node.operatorToken.kind)) write(node.left);
    else if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node))
      && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator)) write(node.operand);
    else if (ts.isForOfStatement(node) || ts.isForInStatement(node)) write(node.initializer);
    else if (ts.isDeleteExpression(node)) write(node.expression);
    const name = node.name;
    if (!name || !ts.isIdentifier(name) || ![
      ts.SyntaxKind.VariableDeclaration, ts.SyntaxKind.Parameter, ts.SyntaxKind.BindingElement,
      ts.SyntaxKind.FunctionDeclaration, ts.SyntaxKind.ClassDeclaration, ts.SyntaxKind.EnumDeclaration,
      ts.SyntaxKind.ImportClause, ts.SyntaxKind.ImportSpecifier, ts.SyntaxKind.NamespaceImport,
      ts.SyntaxKind.ImportEqualsDeclaration,
    ].includes(node.kind)) continue;
    const scope = bindingScope(node);
    if (!scope) continue;
    if (!bindings.has(scope)) bindings.set(scope, new Map());
    const names = bindings.get(scope);
    names.set(name.text, (names.get(name.text) || 0) + 1);
  }
  for (const property of sites) {
    const key = property.name.expression;
    if (!plain(key)) continue;
    const symbol = checker.getSymbolAtLocation(key), type = checker.getTypeAtLocation(key);
    if (symbol?.declarations?.length !== 1 || writes.has(symbol)
      || !(type.flags & ts.TypeFlags.UniqueESSymbol) || type.symbol !== symbol) continue;
    const declaration = symbol.declarations[0];
    if (!ts.isVariableDeclaration(declaration) || declaration.getSourceFile() !== source
      || !plain(declaration.name) || declaration.name.text !== key.text || declaration.type
      || symbol.valueDeclaration !== declaration || checker.getSymbolAtLocation(declaration.name) !== symbol
      || !ts.isVariableDeclarationList(declaration.parent) || !(declaration.parent.flags & ts.NodeFlags.Const)
      || bindings.get(bindingScope(declaration))?.get(key.text) !== 1) continue;
    const initializer = declaration.initializer;
    if (!initializer || !ts.isCallExpression(initializer) || initializer.questionDotToken
      || initializer.typeArguments?.length || !plain(initializer.expression)
      || initializer.expression.text !== 'Symbol') continue;
    const receiver = ambientSymbol(ts, initializer.expression, checker, members, files);
    if (!receiver || writes.has(receiver.symbol)) continue;
    const variable = receiver.variable;
    append('local_keys', { source: probePath(source.fileName), property: range(property), bracketed_name: range(property.name),
      key_use: range(key), name: key.text, declaration: range(declaration), declaration_name: range(declaration.name),
      initializer: range(initializer), callee: range(initializer.expression), receiver_target: {
        path: probePath(variable.getSourceFile().fileName), declaration: range(variable),
        name: range(variable.name), annotation: range(variable.type) } });
  }
}

function ownClassInstanceAccess(ts, access, owner) {
  for (let current = access.parent; current; current = current.parent) {
    if (ts.isClassLike(current)) return current === owner;
    if (ts.isFunctionDeclaration(current) || ts.isFunctionExpression(current)
      || ts.isClassStaticBlockDeclaration(current)) return false;
    if (ts.isMethodDeclaration(current) || ts.isGetAccessorDeclaration(current)
      || ts.isSetAccessorDeclaration(current)) {
      if (!ts.isClassLike(current.parent)
        || (ts.getCombinedModifierFlags(current) & ts.ModifierFlags.Static)) return false;
    }
    if (ts.isPropertyDeclaration(current)
      && (ts.getCombinedModifierFlags(current) & ts.ModifierFlags.Static)) return false;
  }
  return false;
}

// Only an original Class member symbol grants slot authority. A parameter property
// also introduces a distinct lexical symbol at the same written name.
function classPropertyDeclaration(ts, access, checker, receiver, plain) {
  const directThis = access.expression.kind === ts.SyntaxKind.ThisKeyword;
  if (!receiver || receiver.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Union
    | ts.TypeFlags.Intersection | ts.TypeFlags.Never)
    || !(ts.isIdentifier(access.expression) || directThis)) return null;
  let instance = receiver;
  if (receiver.flags & ts.TypeFlags.TypeParameter) {
    if (!directThis || !ts.isThisTypeParameter(receiver)) return null;
    instance = checker.getBaseConstraintOfType(receiver);
  }
  if (!instance || !(instance.flags & ts.TypeFlags.Object)
    || !(instance.objectFlags & ts.ObjectFlags.Reference)
    || !(instance.symbol?.flags & ts.SymbolFlags.Class)) return null;
  const symbol = checker.getSymbolAtLocation(access.name);
  if (!symbol || !(symbol.flags & ts.SymbolFlags.Property) || symbol.declarations?.length !== 1) return null;
  if (symbol.flags & ts.SymbolFlags.Transient) {
    const flags = ts.getCheckFlags(symbol);
    if (!(flags & ts.CheckFlags.Instantiated)
      || flags & (ts.CheckFlags.Synthetic | ts.CheckFlags.Mapped | ts.CheckFlags.ReverseMapped)
      || symbol.syntheticOrigin || symbol.leftSpread || symbol.rightSpread) return null;
  }
  const roots = checker.getRootSymbols(symbol);
  if (roots.length !== 1) return null;
  const root = roots[0];
  if (!(root.flags & ts.SymbolFlags.Property) || root.flags & ts.SymbolFlags.Transient
    || root.declarations?.length !== 1) return null;
  const declaration = root.declarations[0];
  if (symbol.declarations[0] !== declaration || (symbol !== root && symbol.target !== root)) return null;
  const parameter = ts.isParameter(declaration);
  if ((!parameter && !ts.isPropertyDeclaration(declaration)) || !plain(declaration.name)
    || declaration.name.text !== access.name.text) return null;
  if (parameter && (declaration.dotDotDotToken || !ts.isConstructorDeclaration(declaration.parent)
    || !ts.isParameterPropertyDeclaration(declaration, declaration.parent))) return null;
  const owner = parameter ? declaration.parent.parent : declaration.parent;
  if (!ts.isClassDeclaration(owner) || !owner.name || !plain(owner.name)
    || checker.getSymbolAtLocation(owner.name) !== instance.symbol || root.parent !== instance.symbol) return null;
  if (parameter) {
    const [lexical, field] = checker.getSymbolsOfParameterPropertyDeclaration(declaration, declaration.name.text);
    if (lexical === field || root !== field) return null;
    return { declaration, kind: 'parameter_property' };
  }
  const ownInstance = directThis
    ? ownClassInstanceAccess(ts, access, owner)
    : plain(access.expression) && instance.symbol.valueDeclaration === owner
      && instance.symbol.declarations?.length === 1 && instance.symbol.declarations[0] === owner;
  if (!ownInstance || (ts.getCombinedModifierFlags(declaration) & ts.ModifierFlags.Static)
    || root.valueDeclaration !== declaration
    || instance.symbol.members?.get(declaration.name.escapedText) !== root
    || checker.getSymbolAtLocation(declaration.name) !== root) return null;
  const source = access.getSourceFile();
  const separator = source.text.slice(access.expression.end, access.name.getStart(source, false));
  if (separator.trim() !== '.' || separator.includes('\uFEFF')) return null;
  // The parser's Field extent excludes the class-body separator.
  const last = declaration.initializer ?? declaration.type ?? declaration.exclamationToken
    ?? declaration.questionToken ?? declaration.name;
  const declarationSource = declaration.getSourceFile();
  if (last.end === declaration.name.end
    && declaration.getStart(declarationSource, false) === declaration.name.getStart(declarationSource, false)) return null;
  return { declaration, end: last.end, kind: directThis ? 'property_declaration' : 'instance_property_declaration' };
}

// Count constituent membership before any root deduplication: two leaves can
// expose the same original symbol without making it transient in TypeScript.
function singleIntersectionProperty(ts, receiver, checker, symbol, name, members, files) {
  if (!Array.isArray(receiver.types) || receiver.types.length < 2 || receiver.types.length > 16
    || !(symbol.flags & ts.SymbolFlags.Property) || checker.getPropertyOfType(receiver, name) !== symbol) return false;
  const roots = checker.getRootSymbols(symbol);
  if (roots.length !== 1 || roots[0] !== symbol) return false;
  let contributors = 0;
  for (const part of receiver.types) {
    if (!(part.flags & ts.TypeFlags.Object)
      || part.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Union
        | ts.TypeFlags.Intersection | ts.TypeFlags.TypeParameter | ts.TypeFlags.Never)
      || part.objectFlags & (ts.ObjectFlags.Mapped | ts.ObjectFlags.ReverseMapped | ts.ObjectFlags.Instantiated
        | ts.ObjectFlags.ObjectLiteral | ts.ObjectFlags.FreshLiteral | ts.ObjectFlags.EvolvingArray)
      || part.target?.objectFlags & (ts.ObjectFlags.Mapped | ts.ObjectFlags.ReverseMapped)
      || part.typeArguments?.length || part.aliasTypeArguments?.length
      || checker.getIndexInfosOfType(part).length) return false;
    const declarations = part.symbol?.declarations;
    if (declarations?.length !== 1
      || !(ts.isTypeLiteralNode(declarations[0]) || ts.isInterfaceDeclaration(declarations[0]))) return false;
    const owner = declarations[0].getSourceFile(), path = probePath(owner.fileName);
    if (declarations[0].typeParameters?.length || declarations[0].heritageClauses?.length || owner.parseDiagnostics?.length
      || !members.has(path) || files.get(path)?.origin !== 'project') return false;
    const candidate = checker.getPropertyOfType(part, name);
    if (candidate && (++contributors !== 1 || candidate !== symbol)) return false;
  }
  return contributors === 1 && checker.getSymbolAtLocation(symbol.declarations[0].name) === symbol;
}

// A fixed tuple slot can keep its written property through a homomorphic map.
// Require the same root and property type before using it for navigation.
function literalTupleProperty(ts, access, checker, receiver, symbol, declaration) {
  const indexed = access.expression;
  if (!ts.isElementAccessExpression(indexed) || ts.isOptionalChain(access) || ts.isOptionalChain(indexed)
    || !indexed.argumentExpression || !ts.isNumericLiteral(indexed.argumentExpression)
    || !ts.isTypeLiteralNode(declaration.parent) || !ts.isTupleTypeNode(declaration.parent.parent)
    || declaration.questionToken
    || symbol.flags !== (ts.SymbolFlags.Property | ts.SymbolFlags.Transient)
    || ts.getCheckFlags(symbol) !== ts.CheckFlags.Mapped
    || !(receiver.flags & ts.TypeFlags.Object) || !(receiver.objectFlags & ts.ObjectFlags.Mapped)
    || receiver.objectFlags & ts.ObjectFlags.ReverseMapped || symbol.mappedType !== receiver
    || symbol.keyType !== symbol.nameType) return false;
  const source = access.getSourceFile();
  const selector = indexed.argumentExpression.getText(source);
  const separator = source.text.slice(indexed.end, access.name.getStart(source, false));
  if (!/^(0|[1-9][0-9]*)$/.test(selector) || separator.trim() !== '.' || separator.includes('\uFEFF')) return false;
  const tuple = checker.getTypeAtLocation(indexed.expression);
  const index = Number(selector);
  if (!checker.isTupleType(tuple) || tuple.target?.combinedFlags !== ts.ElementFlags.Required
    || index >= tuple.target.fixedLength || checker.getTypeArguments(tuple)[index] !== receiver
    || checker.getApparentType(receiver) !== receiver || checker.getIndexInfosOfType(receiver).length
    || checker.getPropertyOfType(receiver, access.name.text) !== symbol) return false;
  const roots = checker.getRootSymbols(symbol);
  const root = roots[0];
  return roots.length === 1 && root === symbol.syntheticOrigin && root.flags === ts.SymbolFlags.Property
    && root.valueDeclaration === declaration && root.declarations?.length === 1
    && root.declarations[0] === declaration && checker.getSymbolAtLocation(declaration.name) === root
    && checker.getTypeOfSymbolAtLocation(symbol, access.name) === checker.getTypeOfSymbolAtLocation(root, declaration.name);
}

// A property declaration identifies a source slot, not the callable value stored in it.
function propertyBindings(ts, source, checker, options, members, files, append) {
  if (options.noEmit !== true || source.parseDiagnostics?.length) return;
  const sourcePath = probePath(source.fileName);
  const range = (node, owner = source, end = node.end) => ({
    start: Buffer.byteLength(owner.text.slice(0, node.getStart(owner, false)), 'utf8'),
    end: Buffer.byteLength(owner.text.slice(0, end), 'utf8'),
  });
  const plain = node => ts.isIdentifier(node) && node.getText(node.getSourceFile()) === node.text
    && Buffer.byteLength(node.text) <= 256 && !/[\x00-\x1f\x7f-\x9f\\]/u.test(node.text);
  const pending = [source];
  const accesses = [];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (ts.isPropertyAccessExpression(node)) accesses.push(node);
  }
  for (const access of accesses.sort((a, b) => a.pos - b.pos)) {
    if (access.questionDotToken || !plain(access.name)) continue;
    const receiver = checker.getTypeAtLocation(access.expression);
    const classProperty = classPropertyDeclaration(ts, access, checker, receiver, plain);
    if (classProperty) {
      const { declaration, end, kind } = classProperty;
      const owner = declaration.getSourceFile();
      const targetPath = probePath(owner.fileName);
      if (!members.has(targetPath) || files.get(targetPath)?.origin !== 'project'
        || owner.parseDiagnostics?.length) continue;
      if (append('property_bindings', { source: sourcePath, access: range(access), receiver: range(access.expression),
        member: range(access.name), name: access.name.text, kind,
        target: { path: targetPath, declaration: range(declaration, owner, end), name: range(declaration.name, owner) } }) === false) return;
      continue;
    }
    if (!receiver || receiver.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Union
      | ts.TypeFlags.TypeParameter | ts.TypeFlags.Never)) continue;
    const symbol = checker.getSymbolAtLocation(access.name);
    if (!symbol || symbol.declarations?.length !== 1) continue;
    const declaration = symbol.declarations[0];
    if (!ts.isPropertySignature(declaration) || !declaration.type || !plain(declaration.name)
      || declaration.name.text !== access.name.text) continue;
    if (symbol.flags & ts.SymbolFlags.Transient
      && !literalTupleProperty(ts, access, checker, receiver, symbol, declaration)) continue;
    if (receiver.flags & ts.TypeFlags.Intersection
      && !singleIntersectionProperty(ts, receiver, checker, symbol, access.name.text, members, files)) continue;
    const owner = declaration.getSourceFile();
    const targetPath = probePath(owner.fileName);
    if (!members.has(targetPath) || files.get(targetPath)?.origin !== 'project'
      || owner.parseDiagnostics?.length) continue;
    const declarationRange = range(declaration, owner);
    declarationRange.end = range(declaration.type, owner).end;
    if (append('property_bindings', { source: sourcePath, access: range(access), receiver: range(access.expression),
      member: range(access.name), name: access.name.text, kind: 'property_signature',
      target: { path: targetPath, declaration: declarationRange, name: range(declaration.name, owner) } }) === false) return;
  }
}

// Checker-selected JSX declarations are observations under this selected program,
// not factory calls or proof that the source satisfies every JSX type constraint.
// Unset JSX still exposes source bindings; its compiler diagnostics remain intact.
function jsxBindings(ts, source, checker, options, members, files, append) {
  if ((options.jsx !== undefined && options.jsx !== ts.JsxEmit.Preserve)
    || options.noEmit !== true || source.parseDiagnostics?.length) return;
  const sourcePath = probePath(source.fileName);
  const range = (node, owner = source) => ({
    start: Buffer.byteLength(owner.text.slice(0, node.getStart(owner, false)), 'utf8'),
    end: Buffer.byteLength(owner.text.slice(0, node.end), 'utf8'),
  });
  const plain = node => ts.isIdentifier(node) && node.getText(node.getSourceFile()) === node.text
    && Buffer.byteLength(node.text) <= 256 && !/[\x00-\x1f\x7f-\x9f\\]/u.test(node.text);
  const bindings = new Map();
  const pending = [source];
  const sites = [];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxElement(node)) sites.push(node);
    const name = node.name;
    if (!name || !ts.isIdentifier(name) || ![
      ts.SyntaxKind.VariableDeclaration, ts.SyntaxKind.Parameter, ts.SyntaxKind.BindingElement,
      ts.SyntaxKind.FunctionDeclaration, ts.SyntaxKind.ClassDeclaration, ts.SyntaxKind.EnumDeclaration,
      ts.SyntaxKind.ImportClause, ts.SyntaxKind.ImportSpecifier, ts.SyntaxKind.NamespaceImport,
      ts.SyntaxKind.ImportEqualsDeclaration,
    ].includes(node.kind)) continue;
    let scope = ts.getEnclosingBlockScopeContainer(node);
    if (ts.isVariableDeclaration(node) && !ts.isCatchClause(node.parent)
      && !(ts.getCombinedNodeFlags(node) & ts.NodeFlags.BlockScoped)) {
      while (scope && !ts.isFunctionLike(scope) && !ts.isSourceFile(scope) && !ts.isModuleDeclaration(scope)) {
        scope = ts.getEnclosingBlockScopeContainer(scope);
      }
    }
    if (!scope) continue;
    if (!bindings.has(scope)) bindings.set(scope, new Map());
    const names = bindings.get(scope);
    names.set(name.text, (names.get(name.text) || 0) + 1);
  }
  // Raw rejected declarations still count, but equal names in different lexical
  // scopes remain independent. Checker symbols alone can hide a rejected duplicate.
  for (const element of sites.sort((a, b) => a.pos - b.pos)) {
    const opening = ts.isJsxElement(element) ? element.openingElement : element;
    const tag = opening.tagName;
    if (!plain(tag)) continue;
    const symbol = checker.getSymbolAtLocation(tag);
    if (!symbol || symbol.declarations?.length !== 1) continue;
    if (ts.isJsxElement(element) && (!plain(element.closingElement.tagName)
      || element.closingElement.tagName.text !== tag.text
      || checker.getSymbolAtLocation(element.closingElement.tagName) !== symbol)) continue;
    const declaration = symbol.declarations[0];
    const owner = declaration.getSourceFile();
    const targetPath = probePath(owner.fileName);
    if (!members.has(targetPath) || files.get(targetPath)?.origin !== 'project'
      || owner.parseDiagnostics?.length || !declaration.name || !plain(declaration.name)
      || declaration.name.text !== tag.text) continue;
    let kind;
    if (ts.isIntrinsicJsxName(tag.text)) {
      const intrinsic = checker.getJsxIntrinsicTagNamesAt(opening).filter(value => value.name === tag.text);
      // Mapped/inherited intrinsic properties retain their original declaration.
      // An index-signature fallback names IntrinsicElements itself and is refused.
      if (intrinsic.length !== 1 || intrinsic[0] !== symbol || !ts.isPropertySignature(declaration)
        || !declaration.type) continue;
      kind = 'intrinsic';
    } else {
      if (!ts.isVariableDeclaration(declaration) || targetPath !== sourcePath
        || !ts.isVariableDeclarationList(declaration.parent)
        || !(declaration.parent.flags & ts.NodeFlags.Const)
        || bindings.get(ts.getEnclosingBlockScopeContainer(declaration))?.get(tag.text) !== 1) continue;
      kind = 'component';
    }
    const declarationRange = range(declaration, owner);
    // Native property_signature FULL excludes its optional member separator.
    if (kind === 'intrinsic') declarationRange.end = range(declaration.type, owner).end;
    append('jsx_bindings', { source: sourcePath, element: range(element), tag: range(tag), kind, name: tag.text,
      target: { path: targetPath, declaration: declarationRange, name: range(declaration.name, owner) } });
  }
}



function umdAliases(ts, program) {
  const aliases = new Map();
  for (const source of program.getSourceFiles()) {
    if (!source.isDeclarationFile || !ts.isExternalModule(source)) continue;
    for (const statement of source.statements) {
      if (!ts.isNamespaceExportDeclaration(statement)) continue;
      const name = statement.name.text;
      // A single checker declaration can hide competing UMD export statements.
      aliases.set(name, aliases.has(name) ? null : statement);
    }
  }
  return aliases;
}

function plainCompilerIdentifier(ts, node) {
  return Boolean(node && ts.isIdentifier(node) && node.getText(node.getSourceFile()) === node.text
    && Buffer.byteLength(node.text) <= 256 && !/[\x00-\x1f\x7f-\x9f\\]/u.test(node.text));
}

function compilerUtf8Range(node, file = node.getSourceFile()) {
  return {
    start: Buffer.byteLength(file.text.slice(0, node.getStart(file, false)), 'utf8'),
    end: Buffer.byteLength(file.text.slice(0, node.end), 'utf8'),
  };
}

function compilerNamedDeclaration(node) {
  return { declaration: compilerUtf8Range(node), name: compilerUtf8Range(node.name) };
}

function compilerErrorsBySource(ts, diagnostics) {
  const bySource = new Map();
  for (const error of diagnostics) {
    if (error.category !== ts.DiagnosticCategory.Error || !error.file) continue;
    if (!bySource.has(error.file)) bySource.set(error.file, []);
    const start = error.start ?? 0;
    const end = error.start === undefined ? Infinity : start + Math.max(error.length ?? 0, 1);
    bySource.get(error.file).push({ start, end });
  }
  for (const [source, errors] of bySource) {
    const ranges = [];
    for (const error of errors.sort((left, right) => left.start - right.start)) {
      const previous = ranges.at(-1);
      if (previous && previous.end >= error.start) previous.end = Math.max(previous.end, error.end);
      else ranges.push(error);
    }
    bySource.set(source, ranges);
  }
  return bySource;
}

function compilerSpanHasError(node, errors) {
  if (!errors?.length) return false;
  const start = node.getStart(node.getSourceFile(), false);
  let first = 0;
  let last = errors.length;
  while (first < last) {
    const middle = Math.floor((first + last) / 2);
    if (errors[middle].end <= start) first = middle + 1;
    else last = middle;
  }
  return first < errors.length && errors[first].start < node.end;
}

function aliasedDeclarationKind(ts, node) {
  switch (node.kind) {
    case ts.SyntaxKind.InterfaceDeclaration: return 'interface';
    case ts.SyntaxKind.VariableDeclaration: return 'variable';
    case ts.SyntaxKind.FunctionDeclaration: return 'function';
    case ts.SyntaxKind.ClassDeclaration: return 'class';
    case ts.SyntaxKind.TypeAliasDeclaration: return 'type_alias';
    case ts.SyntaxKind.EnumDeclaration: return 'enum';
    default: return undefined;
  }
}

function aliasedImportDeclaration(ts, node, name, moduleSymbol, physicalModule, members, files, errorsBySource) {
  const owner = node.getSourceFile();
  const path = probePath(owner.fileName);
  const kind = aliasedDeclarationKind(ts, node);
  if (!kind || !members.has(path) || files.get(path)?.origin !== 'project' || owner.parseDiagnostics?.length
    || !plainCompilerIdentifier(ts, node.name) || node.name.text !== name
    || compilerSpanHasError(node.name, errorsBySource.get(owner))) return undefined;
  let statement = node;
  if (ts.isVariableDeclaration(node)) {
    if (!ts.isVariableDeclarationList(node.parent) || !ts.isVariableStatement(node.parent.parent)) return undefined;
    statement = node.parent.parent;
  }
  if (path === physicalModule) {
    if (statement.parent !== owner) return undefined;
  } else {
    const block = statement.parent;
    const augmentation = block.parent;
    if (!ts.isModuleBlock(block) || !augmentation || !ts.isModuleDeclaration(augmentation)
      || !ts.isStringLiteral(augmentation.name) || !ts.isExternalModuleAugmentation(augmentation)
      || !moduleSymbol.declarations?.includes(augmentation)) return undefined;
  }
  return { path, kind, ...compilerNamedDeclaration(node) };
}

function directAugmentationStatement(ts, source, node, clause) {
  const statement = node.getText(source);
  if (clause.isTypeOnly || node.assertClause || statement.length > MAX_DIRECT_IMPORT_STATEMENT_BYTES
    || !/^[\x09-\x0d\x20-\x7e]+$/u.test(statement)) return false;
  const writtenIdentifier = name => plainCompilerIdentifier(ts, name) && /^[A-Za-z_$][A-Za-z_$0-9]*$/u.test(name.text);
  // This optional family shares the ingress's bounded written named-list grammar.
  // More general compiler-valid imports keep their ordinary packet observations.
  return (!clause.name || writtenIdentifier(clause.name)) && clause.namedBindings.elements.every(specifier =>
    !specifier.isTypeOnly && writtenIdentifier(specifier.name)
      && (!specifier.propertyName || writtenIdentifier(specifier.propertyName)));
}

function directAugmentationDeclarations(selected, declarations, module, reads) {
  const witnessed = new Set(declarations.map(declaration => declaration.path));
  if (witnessed.size !== module.symbol_declaration_files.length
    || !module.symbol_declaration_files.every(path => witnessed.has(path))) return false;
  return selected.every((node, index) => {
    const row = declarations[index];
    const source = node.getSourceFile();
    if (reads.get(row.path) !== source) return false;
    const start = node.getStart(source, false);
    const nameStart = node.name.getStart(source, false);
    switch (row.kind) {
      case 'interface':
        return source.text[node.end - 1] === '}'
          && /^(?:(?:export|declare|default|abstract|async|const)[\x09-\x0d ]+)*interface[\x09-\x0d ]+$/u
            .test(source.text.slice(start, nameStart));
      case 'variable':
        return row.path === module.target && start === nameStart
          && /^[\x09-\x0d ]*(?:[:=!]|$)/u.test(source.text.slice(node.name.end, node.end));
      default:
        return false;
    }
  });
}

function* namedImportBindings(ts, source, node, literal, importedModule, checker, members, files,
  errorsBySource, unaliasedAugmentationReads = undefined) {
  if (!ts.isImportDeclaration(node) || node.parent !== source || source.parseDiagnostics?.length
    || !/\.(?:[cm]?ts|tsx)$/u.test(source.fileName) || !/^(?:\.\/|\.\.\/)/u.test(literal.text)
    || !importedModule.compiler_import || importedModule.lookup_start === importedModule.lookup_end
    || files.get(importedModule.target)?.origin !== 'project'
    || compilerSpanHasError(literal, errorsBySource.get(source))) return;
  const clause = node.importClause;
  if (!clause?.namedBindings || !ts.isNamedImports(clause.namedBindings)) return;
  const unaliasedAugmentation = unaliasedAugmentationReads !== undefined;
  if (unaliasedAugmentation && (unaliasedAugmentationReads.get(importedModule.importer) !== source
    || !directAugmentationStatement(ts, source, node, clause))) return;
  const moduleSymbol = checker.getSymbolAtLocation(literal);
  if (!moduleSymbol) return;

  for (const specifier of clause.namedBindings.elements) {
    const local = specifier.name;
    if (unaliasedAugmentation && (specifier.propertyName || clause.isTypeOnly || specifier.isTypeOnly)) continue;
    const imported = unaliasedAugmentation ? local : specifier.propertyName;
    if (!plainCompilerIdentifier(ts, imported) || !plainCompilerIdentifier(ts, local)
      || compilerSpanHasError(specifier, errorsBySource.get(source))) continue;
    const alias = checker.getSymbolAtLocation(local);
    if (!alias || !(alias.flags & ts.SymbolFlags.Alias) || alias.declarations?.length !== 1
      || alias.declarations[0] !== specifier) continue;
    const selected = checker.getAliasedSymbol(alias).declarations;
    if (!selected?.length || selected.length > MAX_ALIASED_IMPORT_DECLARATIONS) continue;
    const declarations = selected.map(declaration => aliasedImportDeclaration(ts, declaration, imported.text,
      moduleSymbol, importedModule.target, members, files, errorsBySource));
    // A partially supported declaration set gives no authority over a merged name.
    if (declarations.some(declaration => !declaration)
      || !declarations.some(declaration => declaration.path === importedModule.target)) continue;
    if (unaliasedAugmentation) {
      if (!directAugmentationDeclarations(selected, declarations, importedModule, unaliasedAugmentationReads)) continue;
      const physical = importedModule.target;
      const interfaces = declarations.filter(declaration => declaration.kind === 'interface');
      if (!interfaces.some(declaration => declaration.path === physical)
        || !interfaces.some(declaration => declaration.path !== physical)
        || declarations.some(declaration => declaration.path !== physical && declaration.kind !== 'interface')) continue;
      // A parser name can survive a rejected augmentation header or member.
      // The unaliased witness needs the actual augmenting statement and module literal.
      if (selected.some(declaration => {
        const owner = declaration.getSourceFile();
        if (probePath(owner.fileName) === physical) return false;
        const augmentation = declaration.parent.parent;
        return compilerSpanHasError(declaration, errorsBySource.get(owner))
          || compilerSpanHasError(augmentation.name, errorsBySource.get(owner));
      })) continue;
    }
    declarations.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0)
      || left.declaration.start - right.declaration.start || left.declaration.end - right.declaration.end);
    if (declarations.some((declaration, index) => index && declaration.path === declarations[index - 1].path
      && declaration.declaration.start === declarations[index - 1].declaration.start
      && declaration.declaration.end === declarations[index - 1].declaration.end)) continue;
    yield { importer: importedModule.importer, statement: compilerUtf8Range(node),
      module_literal: compilerUtf8Range(literal), specifier: compilerUtf8Range(specifier),
      imported: compilerUtf8Range(imported), local: compilerUtf8Range(local), imported_name: imported.text,
      local_name: local.text, module: literal.text, physical_module: importedModule.target,
      type_only: clause.isTypeOnly || specifier.isTypeOnly, declarations };
  }
}

function directAugmentationLookup(imported, result) {
  if (imported.symbol_declaration_files.length <= 1 || !imported.target) return false;
  let selected = false;
  for (let offset = imported.lookup_start; offset < imported.lookup_end; offset++) {
    const lookup = result.lookups[offset];
    if (!lookup || lookup.outcome === 'not_admitted') return false;
    selected ||= lookup.path === imported.target && lookup.outcome === 'present'
      && (lookup.operation === 'file_exists' || lookup.operation === 'read_file');
  }
  return selected;
}

function exportEqualsBinding(ts, source, checker, errors) {
  if (!source.isDeclarationFile || !ts.isExternalModule(source) || source.parseDiagnostics?.length) return null;
  const assignments = source.statements.filter(ts.isExportAssignment);
  if (assignments.length !== 1 || !assignments[0].isExportEquals) return null;
  const statement = assignments[0];
  const operand = statement.expression;
  if (!plainCompilerIdentifier(ts, operand)) return null;
  const symbol = checker.getSymbolAtLocation(operand);
  if (!symbol || (symbol.flags & ts.SymbolFlags.Alias) || symbol.declarations?.length !== 2) return null;
  const value = symbol.valueDeclaration;
  const namespace = symbol.declarations.find(ts.isModuleDeclaration);
  if (!value || !ts.isClassDeclaration(value) || !symbol.declarations.includes(value)
    || value.parent !== source || !namespace?.body || !ts.isModuleBlock(namespace.body) || namespace.parent !== source
    || !plainCompilerIdentifier(ts, value.name) || !plainCompilerIdentifier(ts, namespace.name)
    || operand.text !== value.name.text || operand.text !== namespace.name.text) return null;
  if ([statement, value, namespace].some(node => compilerSpanHasError(node, errors))) return null;

  const row = {
    source: probePath(source.fileName), statement: compilerUtf8Range(statement), operand: compilerUtf8Range(operand),
    name: operand.text, target: compilerNamedDeclaration(value), namespace: compilerNamedDeclaration(namespace),
  };
  return { row, symbol };
}

function umdTypeBindings(ts, source, checker, aliases, members, files, append) {
  if (source.parseDiagnostics?.length) return;
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (!ts.isTypeReferenceNode(node) || !ts.isQualifiedName(node.typeName)) continue;
    const qualified = node.typeName;
    if (!plainCompilerIdentifier(ts, qualified.left) || !plainCompilerIdentifier(ts, qualified.right)) continue;
    const alias = aliases.get(qualified.left.text);
    if (!alias || !plainCompilerIdentifier(ts, alias.name)) continue;
    const qualifier = checker.getSymbolAtLocation(qualified.left);
    if (!qualifier || !(qualifier.flags & ts.SymbolFlags.Alias)
      || qualifier.declarations?.length !== 1 || qualifier.declarations[0] !== alias) continue;
    const provider = alias.getSourceFile();
    const targetPath = probePath(provider.fileName);
    if (provider.parseDiagnostics?.length || !members.has(targetPath) || files.get(targetPath)?.origin !== 'project') continue;
    const assignments = provider.statements.filter(ts.isExportAssignment);
    if (assignments.length !== 1 || !assignments[0].isExportEquals || !plainCompilerIdentifier(ts, assignments[0].expression)) continue;
    const assignment = assignments[0];
    const exported = checker.getAliasedSymbol(qualifier);
    if (!exported || checker.getSymbolAtLocation(assignment.expression) !== exported
      || exported.declarations?.length !== 2) continue;
    const namespace = exported.declarations.find(ts.isModuleDeclaration);
    const namedClass = exported.declarations.find(ts.isClassDeclaration);
    if (!namespace || !namedClass?.name || namespace.parent !== provider || namedClass.parent !== provider
      || !plainCompilerIdentifier(ts, namespace.name) || !plainCompilerIdentifier(ts, namedClass.name)) continue;
    const terminal = checker.getSymbolAtLocation(qualified.right);
    if (terminal?.declarations?.length !== 1) continue;
    const definition = terminal.declarations[0];
    if (!ts.isTypeAliasDeclaration(definition) || !plainCompilerIdentifier(ts, definition.name)
      || !ts.isModuleBlock(definition.parent) || definition.parent.parent !== namespace
      || definition.name.text !== qualified.right.text) continue;
    if (!append({
      source: probePath(source.fileName), qualified: compilerUtf8Range(qualified), qualifier: compilerUtf8Range(qualified.left),
      member: compilerUtf8Range(qualified.right), name: qualified.right.text,
      target: { path: targetPath, ...compilerNamedDeclaration(definition) }, namespace: compilerNamedDeclaration(namespace),
      export_assignment: { declaration: compilerUtf8Range(assignment), name: compilerUtf8Range(assignment.expression) },
      global_alias: compilerNamedDeclaration(alias),
    })) return;
  }
}

function umdConstructorAliases(ts, aliases, providers, checker, errorsBySource) {
  const eligible = new Map();
  for (const [name, declaration] of aliases ?? []) {
    if (!declaration || !plainCompilerIdentifier(ts, declaration.name)) continue;
    const provider = declaration.getSourceFile();
    const value = providers.get(provider);
    if (!value || compilerSpanHasError(declaration, errorsBySource.get(provider))) continue;
    const symbol = checker.getSymbolAtLocation(declaration.name);
    if (!symbol || !(symbol.flags & ts.SymbolFlags.Alias) || symbol.declarations?.length !== 1
      || symbol.declarations[0] !== declaration || checker.getAliasedSymbol(symbol) !== value) continue;
    eligible.set(name, { symbol, target: { path: probePath(provider.fileName), ...compilerNamedDeclaration(declaration) } });
  }
  return eligible;
}

function umdConstructorAliasBindings(ts, source, checker, aliases, errors, append) {
  if (source.isDeclarationFile || source.parseDiagnostics?.length
    || (source.scriptKind !== ts.ScriptKind.TS && source.scriptKind !== ts.ScriptKind.TSX)) return;
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    ts.forEachChild(node, child => { pending.push(child); });
    if (!ts.isNewExpression(node) || !plainCompilerIdentifier(ts, node.expression)) continue;
    const callee = node.expression;
    const alias = aliases.get(callee.text);
    if (!alias || checker.getSymbolAtLocation(callee) !== alias.symbol || compilerSpanHasError(node, errors)) continue;
    if (!append({ source: probePath(source.fileName), construction: compilerUtf8Range(node),
      callee: compilerUtf8Range(callee), name: callee.text, target: alias.target })) return;
  }
}

function packageGlobalVariable(ts, callee, checker, members, files, errorsBySource) {
  const symbol = checker.getSymbolAtLocation(callee);
  if (symbol?.flags !== ts.SymbolFlags.BlockScopedVariable || symbol.declarations?.length !== 1) return null;
  const declaration = symbol.valueDeclaration;
  if (declaration !== symbol.declarations[0] || !ts.isVariableDeclaration(declaration)
    || !plainCompilerIdentifier(ts, declaration.name) || declaration.name.text !== callee.text
    || !declaration.type || declaration.initializer || checker.getSymbolAtLocation(declaration.name) !== symbol) return null;
  const source = declaration.getSourceFile();
  const targetPath = probePath(source.fileName);
  const input = files.get(targetPath);
  if (input?.origin !== 'package_context' || input.kind !== 'declaration' || !members.has(targetPath)
    || !source.isDeclarationFile || !ts.isExternalModule(source) || source.parseDiagnostics?.length
    || compilerSpanHasError(declaration, errorsBySource.get(source))) return null;
  const list = declaration.parent;
  const statement = list.parent;
  if (!ts.isVariableDeclarationList(list) || !(list.flags & ts.NodeFlags.Const)
    || !ts.isVariableStatement(statement) || !ts.isModuleBlock(statement.parent)) return null;
  const scope = statement.parent.parent;
  // A global augmentation makes this name visible outside the defining package module.
  if (!ts.isModuleDeclaration(scope) || !(scope.flags & ts.NodeFlags.GlobalAugmentation)
    || scope.parent !== source || !scope.modifiers?.some(token => token.kind === ts.SyntaxKind.DeclareKeyword)) return null;
  return { path: targetPath, ...compilerNamedDeclaration(declaration) };
}

function* packageGlobalCalls(ts, program, checker, members, files, errorsBySource) {
  for (const source of program.getSourceFiles()) {
    const sourcePath = probePath(source.fileName);
    if (files.get(sourcePath).origin !== 'project' || source.isDeclarationFile || source.parseDiagnostics?.length
      || (source.scriptKind !== ts.ScriptKind.TS && source.scriptKind !== ts.ScriptKind.TSX)) continue;
    const pending = [source];
    while (pending.length) {
      const node = pending.pop();
      ts.forEachChild(node, child => { pending.push(child); });
      if (!ts.isCallExpression(node) || node.questionDotToken || !plainCompilerIdentifier(ts, node.expression)
        || compilerSpanHasError(node, errorsBySource.get(source))) continue;
      const callee = node.expression;
      const target = packageGlobalVariable(ts, callee, checker, members, files, errorsBySource);
      if (target) yield { source: sourcePath, call: compilerUtf8Range(node, source),
        callee: compilerUtf8Range(callee, source), name: callee.text, target };
    }
  }
}

function vueTemplateProver() {
  function only(rows = []) {
    return rows.length === 1 ? rows[0] : undefined;
  }

  function identifier(ts, node) {
    return plainCompilerIdentifier(ts, node);
  }

  function literalRange(ts, node) {
    if (!node || !ts.isStringLiteral(node)) return;
    const written = node.getText();
    const interior = written.slice(1, -1);
    if (!['"', "'"].includes(written[0]) || written.at(-1) !== written[0]
        || interior !== node.text || !interior || /[\\\0\r\n\u2028\u2029]/u.test(interior)) return;
    const quoted = compilerUtf8Range(node);
    return { quoted, interior: { start: quoted.start + 1, end: quoted.end - 1 } };
  }

  function frame(env, source) {
    if (!source || source.isDeclarationFile || source.parseDiagnostics?.length) return false;
    const file = env.files.get(source.fileName);
    return file?.origin === 'project' && file.text === source.text
      && env.program.getSourceFile(source.fileName) === source;
  }

  function approved(env, source, expected) {
    if (!frame(env, source)) return false;
    let digest = env.digests.get(source);
    if (digest === undefined) {
      digest = sha256(source.text);
      env.digests.set(source, digest);
    }
    return digest === expected;
  }

  function selectedModule(env, declaration) {
    const { ts, checker, program, resolutions } = env;
    const specifier = declaration.moduleSpecifier;
    if (!literalRange(ts, specifier)) return;
    const owner = declaration.getSourceFile();
    if (!(owner.imports || []).includes(specifier)) return;
    const trace = resolutions.get(owner.fileName + '\0' + specifier.text);
    if (!trace?.consistent || trace.start >= trace.end || !trace.target) return;
    const source = program.getSourceFile(trace.target);
    const symbol = checker.getSymbolAtLocation(specifier);
    if (!frame(env, source) || only(symbol?.declarations) !== source) return;
    return { source, symbol };
  }

  function defaultImport(env, symbol) {
    const { ts, checker } = env;
    const clause = only(symbol?.declarations);
    if (!clause || !ts.isImportClause(clause) || clause.isTypeOnly || clause.namedBindings
        || !identifier(ts, clause.name) || !ts.isImportDeclaration(clause.parent)
        || clause.parent.parent !== clause.getSourceFile()
        || !(symbol.flags & ts.SymbolFlags.Alias) || checker.getSymbolAtLocation(clause.name) !== symbol) return;
    return selectedModule(env, clause.parent);
  }

  function defaultExport(env, selected) {
    const { ts, checker } = env;
    const statement = only(selected.source.statements.filter(ts.isExportAssignment));
    if (!statement || statement.isExportEquals) return;
    const symbol = only(checker.getExportsOfModule(selected.symbol).filter(row => row.name === 'default'));
    if (symbol && only(symbol.declarations) === statement) return { statement, symbol };
  }

  function propertyAccess(ts, node, name) {
    return node && ts.isPropertyAccessExpression(node) && !node.questionDotToken
      && identifier(ts, node.name) && node.name.text === name;
  }

  function mountedLiteral(ts, construction) {
    if (!identifier(ts, construction.expression) || construction.typeArguments?.length) return;
    const options = only(construction.arguments);
    if (!options || !ts.isObjectLiteralExpression(options)) return;
    const member = construction.parent;
    if (!propertyAccess(ts, member, '$mount') || member.expression !== construction) return;
    const mount = member.parent;
    if (!ts.isCallExpression(mount) || mount.expression !== member || mount.questionDotToken
        || mount.typeArguments?.length || mount.arguments.length !== 0) return;
    const values = new Map();
    for (const property of options.properties) {
      if (!ts.isPropertyAssignment(property) || !identifier(ts, property.name)
          || !['data', 'template'].includes(property.name.text) || values.has(property.name.text)) return;
      values.set(property.name.text, property);
    }
    if (values.has('data') && !ts.isObjectLiteralExpression(values.get('data').initializer)) return;
    const property = values.get('template');
    const literal = property?.initializer;
    const spans = literalRange(ts, literal);
    if (!spans || !literal.text.startsWith('<') || !literal.text.endsWith('>')) return;
    return { property, ...spans };
  }

  function compilerInstall(env, runtime, exported, approval) {
    const { ts, checker } = env;
    const expression = exported.statement.expression;
    const receiver = ts.isAsExpression(expression) ? expression.expression : expression;
    if (!identifier(ts, receiver)) return;
    const receiverSymbol = checker.getSymbolAtLocation(receiver);
    if (!defaultImport(env, receiverSymbol)) return;
    const installs = [];
    for (const statement of runtime.statements) {
      if (!ts.isExpressionStatement(statement) || !ts.isBinaryExpression(statement.expression)) continue;
      const { left, right, operatorToken } = statement.expression;
      if (operatorToken.kind === ts.SyntaxKind.EqualsToken && propertyAccess(ts, left, '$mount')
          && propertyAccess(ts, left.expression, 'prototype')
          && checker.getSymbolAtLocation(left.expression.expression) === receiverSymbol) installs.push({ statement, right });
    }
    const install = only(installs);
    if (!install || !ts.isFunctionExpression(install.right)) return;

    const pending = [install.right.body];
    const calls = [];
    let remaining = 2048;
    while (pending.length) {
      if (--remaining < 0) return;
      const node = pending.pop();
      ts.forEachChild(node, child => { pending.push(child); });
      if (!ts.isCallExpression(node) || node.questionDotToken || !identifier(ts, node.expression)) continue;
      const alias = checker.getSymbolAtLocation(node.expression);
      const binding = only(alias?.declarations);
      if (!binding || !ts.isImportSpecifier(binding) || binding.isTypeOnly || !ts.isNamedImports(binding.parent)
          || !identifier(ts, binding.name) || (binding.propertyName && !identifier(ts, binding.propertyName))
          || !(alias.flags & ts.SymbolFlags.Alias) || checker.getSymbolAtLocation(binding.name) !== alias) continue;
      const clause = binding.parent.parent;
      if (!ts.isImportClause(clause) || clause.isTypeOnly || !ts.isImportDeclaration(clause.parent)
          || clause.parent.parent !== runtime) continue;
      const target = selectedModule(env, clause.parent);
      if (!target || !approved(env, target.source, approval.compiler)) continue;
      const exportedName = binding.propertyName?.text ?? binding.name.text;
      if (exportedName !== 'compileToFunctions') continue;
      const resolved = checker.getAliasedSymbol(alias);
      const declaration = only(resolved?.declarations);
      const exportSymbol = only(checker.getExportsOfModule(target.symbol).filter(row => row.name === exportedName));
      const specifier = only(exportSymbol?.declarations);
      if (!declaration || !ts.isBindingElement(declaration) || declaration.getSourceFile() !== target.source
          || !specifier || !ts.isExportSpecifier(specifier) || specifier.getSourceFile() !== target.source
          || checker.getImmediateAliasedSymbol(alias) !== exportSymbol || checker.getAliasedSymbol(exportSymbol) !== resolved) continue;
      calls.push({ statement: install.statement, declaration, target });
    }
    return only(calls);
  }

  function hasApprovedEntry(env, source, approval) {
    const { ts, checker } = env;
    for (const statement of source.statements) {
      if (!ts.isImportDeclaration(statement) || !statement.importClause?.name) continue;
      const entry = defaultImport(env, checker.getSymbolAtLocation(statement.importClause.name));
      if (entry && approved(env, entry.source, approval.entry)) return true;
    }
    return false;
  }

  function prove(env, construction, approval) {
    const { ts, checker } = env;
    const source = construction.getSourceFile();
    const template = mountedLiteral(ts, construction);
    if (!template) return;
    const alias = checker.getSymbolAtLocation(construction.expression);
    const entry = defaultImport(env, alias);
    if (!entry || !approved(env, entry.source, approval.entry)) return;
    const entryExport = defaultExport(env, entry);
    if (!entryExport || checker.getImmediateAliasedSymbol(alias) !== entryExport.symbol
        || !identifier(ts, entryExport.statement.expression)) return;
    const inner = checker.getSymbolAtLocation(entryExport.statement.expression);
    const runtime = defaultImport(env, inner);
    if (!runtime || !approved(env, runtime.source, approval.runtime)) return;
    const runtimeExport = defaultExport(env, runtime);
    if (!runtimeExport || checker.getAliasedSymbol(alias) !== runtimeExport.symbol
        || checker.getAliasedSymbol(inner) !== runtimeExport.symbol) return;
    let install = env.installs.get(runtime.source);
    if (install === undefined) {
      install = compilerInstall(env, runtime.source, runtimeExport, approval) ?? null;
      env.installs.set(runtime.source, install);
    }
    if (!install) return;
    const paths = [source, entry.source, runtime.source, install.target.source].map(item => item.fileName);
    if (new Set(paths).size !== paths.length || paths.some(filename => !env.reads.has(filename))) return;
    return {
      source: paths[0],
      construction: compilerUtf8Range(construction),
      callee: compilerUtf8Range(construction.expression),
      property: compilerUtf8Range(template.property.name),
      literal: template.quoted,
      interior: template.interior,
      entry: { path: paths[1], span: compilerUtf8Range(entryExport.statement) },
      runtime_installer: { path: paths[2], span: compilerUtf8Range(install.statement) },
      compiler: { path: paths[3], span: compilerUtf8Range(install.declaration) },
    };
  }
  return { frame, hasApprovedEntry, prove };
}

function vueTemplateCollector(approval, maximumBytes) {
  object(approval, ['entry', 'runtime', 'compiler'], 'host Vue template approval');
  const digests = Object.values(approval);
  demand(digests.every(value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value))
    && new Set(digests).size === digests.length, 'invalid_request', 'invalid host Vue template approval');
  const approved = Object.freeze({ ...approval });
  const { frame, hasApprovedEntry, prove } = vueTemplateProver();
  const sections = [];
  const maximumRows = 4096;
  const maximumSpanBytes = 64 * 1024;
  let remainingBytes = maximumBytes;
  let complete = true;

  function discard() {
    sections.length = 0;
    complete = false;
  }

  function collect(ts, program, checker, files, resolutions, lookups, result) {
    if (!complete) return;
    const presentRead = lookup => lookup.operation === 'read_file' && lookup.outcome === 'present';
    let configurationRead = false;
    for (let index = result.lookup_start; index < result.configuration_lookup_end; index++) {
      const lookup = lookups[index];
      configurationRead ||= lookup.path === PROJECT + '/' + result.config_path && presentRead(lookup);
    }
    const rows = [];
    sections.push({ result, rows });
    if (!configurationRead) return;
    const reads = new Set();
    for (let index = result.configuration_lookup_end; index < result.lookup_end; index++) {
      if (presentRead(lookups[index])) reads.add(lookups[index].path);
    }
    const env = { ts, program, checker, files, resolutions, reads, digests: new WeakMap(), installs: new WeakMap() };
    let remainingNodes = 256 * 1024;
    for (const source of program.getSourceFiles()) {
      if (!/\.(?:ts|tsx|mts|cts)$/.test(source.fileName) || !frame(env, source) || !reads.has(source.fileName)
          || !hasApprovedEntry(env, source, approved)) continue;
      const pending = [source];
      while (pending.length) {
        if (--remainingNodes < 0) return discard();
        const node = pending.pop();
        ts.forEachChild(node, child => { pending.push(child); });
        if (!ts.isNewExpression(node)) continue;
        const row = prove(env, node, approved);
        if (!row) continue;
        const spans = [row.construction, row.callee, row.property, row.literal, row.interior,
          row.entry.span, row.runtime_installer.span, row.compiler.span];
        if (spans.some(span => span.end <= span.start || span.end - span.start > maximumSpanBytes)) continue;
        remainingBytes -= Buffer.byteLength(JSON.stringify(row)) + 1;
        if (rows.length >= maximumRows || remainingBytes < 0) return discard();
        rows.push(row);
      }
    }
    rows.sort((left, right) => left.source < right.source ? -1 : left.source > right.source ? 1
      : left.literal.start - right.literal.start);
    const callees = new Set();
    let previous;
    for (const row of rows) {
      const callee = row.source + '\0' + row.callee.start;
      if (callees.has(callee) || (previous?.source === row.source && previous.literal.end > row.literal.start)) return discard();
      callees.add(callee);
      previous = row;
    }
  }

  function append(packet) {
    if (!complete || !sections.some(section => section.rows.length)) return;
    const applicable = new Map();
    const votes = new Map();
    const key = row => row.source + '\0' + row.callee.start;
    for (const { result, rows } of sections) {
      for (const source of result.source_files) {
        if (source.origin === 'project') applicable.set(source.path, (applicable.get(source.path) ?? 0) + 1);
      }
      for (const row of rows) {
        const fields = JSON.stringify(row);
        const vote = votes.get(key(row));
        if (!vote) votes.set(key(row), { fields, count: 1, conflict: false });
        else {
          vote.count++;
          vote.conflict ||= vote.fields !== fields;
        }
      }
    }
    const admitted = sections.map(({ result, rows }) => ({ result, rows: rows.filter(row => {
      const vote = votes.get(key(row));
      return !vote.conflict && vote.count === applicable.get(row.source);
    }) })).filter(section => section.rows.length);
    // Legacy optional sections have already spent their share of the final wire budget.
    const cost = admitted.reduce((total, { rows }) => total + Buffer.byteLength(JSON.stringify(rows))
      + Buffer.byteLength(',"vue_template_witnesses":'), 0);
    if (cost + Buffer.byteLength(JSON.stringify(packet)) > maximumBytes) return;
    for (const { result, rows } of admitted) result.vue_template_witnesses = rows;
  }

  return { collect, append };
}

/** Collect one immutable compiler program per profile, without filesystem or emit.
 * @param {object} ts The separately authenticated TypeScript 4.9.5 implementation.
 * @param {object} request A bounded typescript_program_request/1 packet, optionally
 * carrying reviewed data-only package_context witnesses with independent custody.
 * @param {object} [vueTemplateApproval] Reviewed Vue source digests supplied by
 * the host outside the request packet.
 * @returns {object} Complete compiler_program_only result with actual lookup traces.
 * @throws {Error} A typed .code failure for invalid input or exhausted admission.
 */
function collectProgram(ts, request, vueTemplateApproval = undefined) {
  const files = validate(request);
  const vueTemplates = vueTemplateApproval === undefined ? undefined
    : vueTemplateCollector(vueTemplateApproval, request.limits.max_output_bytes);
  demand(ts && ts.version === '4.9.5', 'compiler_identity', 'compiler implementation version differs');
  const result = { schema: 'rootlight.typescript_program_result/1', request_id: request.request_id,
    compiler_version: ts.version, bundle_digest: request.compiler.bundle_digest, programs: [], lookups: [], scope: 'compiler_program_only' };
  if (files.packageContext) result.package_context = files.packageContext.inventory;
  const interned = request.lookup_encoding === 'interned';
  const lookupIndices = [];
  const lookupOrdinals = new Map();
  let expandedLookupBytes = 2;
  if (interned) {
    result.lookup_encoding = 'interned';
    result.lookup_rows = [];
  }
  const limits = request.limits;
  let bytes = Buffer.byteLength(JSON.stringify(result));
  let pendingBytes = 0;
  let currentProgram = null;
  let propertiesDisabled = false;

  const umdTypeSections = [];
  let umdTypeBytes = 0;
  let umdTypesComplete = true;
  function collectUmdTypes(program, checker, aliases, members, programResult) {
    if (!umdTypesComplete || !aliases?.size) return;
    const rows = [];
    for (const source of program.getSourceFiles()) {
      if (!umdTypesComplete || files.get(probePath(source.fileName)).origin !== 'project') continue;
      umdTypeBindings(ts, source, checker, aliases, members, files, row => {
        const bytes = Buffer.byteLength(JSON.stringify(row)) + (rows.length ? 1 : Buffer.byteLength(',"umd_type_bindings":[]'));
        if (rows.length >= 4096 || umdTypeBytes + bytes > limits.max_output_bytes) {
          umdTypesComplete = false;
          umdTypeSections.length = 0;
          return false;
        }
        rows.push(row);
        umdTypeBytes += bytes;
        return true;
      });
    }
    if (umdTypesComplete && rows.length) {
      rows.sort((left, right) => (left.source < right.source ? -1 : left.source > right.source ? 1 : 0)
        || left.member.start - right.member.start);
      umdTypeSections.push({ program: programResult, rows });
    }
  }


  const exportEqualsSections = [];
  let exportEqualsBytes = 0;
  let exportEqualsComplete = true;
  function collectExportEquals(program, checker, errorsBySource, programResult) {
    if (!exportEqualsComplete) return;
    const providers = new Map();
    const rows = [];
    for (const source of program.getSourceFiles()) {
      if (files.get(probePath(source.fileName)).origin !== 'project') continue;
      const binding = exportEqualsBinding(ts, source, checker, errorsBySource.get(source));
      if (!binding) continue;
      const { row, symbol } = binding;
      const bytes = Buffer.byteLength(JSON.stringify(row))
        + (rows.length ? 1 : Buffer.byteLength(',"export_equals_bindings":[]'));
      if (rows.length >= 4096 || exportEqualsBytes + bytes > limits.max_output_bytes) {
        exportEqualsComplete = false;
        exportEqualsSections.length = 0;
        return;
      }
      rows.push(row);
      providers.set(source, symbol);
      exportEqualsBytes += bytes;
    }
    if (rows.length) {
      rows.sort((left, right) => left.source < right.source ? -1 : left.source > right.source ? 1 : 0);
      exportEqualsSections.push({ program: programResult, rows });
    }
    return providers;
  }

  const umdConstructorSections = [];
  let umdConstructorBytes = 0;
  let umdConstructorsComplete = true;
  function collectUmdConstructorAliases(program, checker, aliases, providers, errorsBySource, programResult) {
    if (!umdConstructorsComplete || !aliases?.size || !providers?.size) return;
    const eligible = umdConstructorAliases(ts, aliases, providers, checker, errorsBySource);
    if (!eligible.size) return;
    const rows = [];
    for (const source of program.getSourceFiles()) {
      if (files.get(probePath(source.fileName)).origin !== 'project') continue;
      umdConstructorAliasBindings(ts, source, checker, eligible, errorsBySource.get(source), row => {
        const bytes = Buffer.byteLength(JSON.stringify(row))
          + (rows.length ? 1 : Buffer.byteLength(',"umd_constructor_alias_bindings":[]'));
        if (rows.length >= 4096 || umdConstructorBytes + bytes > limits.max_output_bytes) {
          umdConstructorsComplete = false;
          umdConstructorSections.length = 0;
          return false;
        }
        rows.push(row);
        umdConstructorBytes += bytes;
        return true;
      });
      if (!umdConstructorsComplete) return;
    }
    if (rows.length) {
      rows.sort((left, right) => (left.source < right.source ? -1 : left.source > right.source ? 1 : 0)
        || left.callee.start - right.callee.start);
      umdConstructorSections.push({ program: programResult, rows });
    }
  }

  const packageGlobalSections = [];
  let packageGlobalBytes = 0;
  function collectPackageGlobalCalls(program, checker, members, errorsBySource, programResult) {
    const rows = [];
    let sectionBytes = Buffer.byteLength(',"package_global_calls":[]');
    for (const row of packageGlobalCalls(ts, program, checker, members, files, errorsBySource)) {
      const rowBytes = Buffer.byteLength(JSON.stringify(row)) + (rows.length ? 1 : 0);
      if (rows.length >= MAX_PACKAGE_GLOBAL_CALLS
        || packageGlobalBytes + sectionBytes + rowBytes > limits.max_output_bytes) return;
      rows.push(row);
      sectionBytes += rowBytes;
    }
    if (rows.length) {
      rows.sort((left, right) => (left.source < right.source ? -1 : left.source > right.source ? 1 : 0)
        || left.callee.start - right.callee.start);
      packageGlobalSections.push({ program: programResult, rows, bytes: sectionBytes });
      packageGlobalBytes += sectionBytes;
    }
  }

  const aliasedImportSections = [];
  let aliasedImportRows = 0;
  let aliasedImportBytes = 0;
  let aliasedImportsComplete = true;
  const unaliasedAugmentationSections = [];
  let unaliasedAugmentationRows = 0;
  let unaliasedAugmentationBytes = 0;
  let unaliasedAugmentationsComplete = true;

  const propertyBytes = program => Array.isArray(program.property_bindings)
    ? Buffer.byteLength(JSON.stringify(program.property_bindings)) + Buffer.byteLength(',"property_bindings":') : 0;
  const discardProperties = () => {
    // Optional property authority must not starve already supported observations.
    // An absent section is unproved, never an exhaustive empty property inventory.
    for (const program of result.programs) {
      bytes -= propertyBytes(program); delete program.property_bindings;
    }
    if (currentProgram) {
      pendingBytes -= propertyBytes(currentProgram); delete currentProgram.property_bindings;
    }
    propertiesDisabled = true;
  };
  const check = () => {
    if (!interned && bytes + pendingBytes > limits.max_output_bytes && !propertiesDisabled) discardProperties();
    demand(bytes + pendingBytes <= limits.max_output_bytes, 'output_limit', 'compiler output limit exceeded');
  };
  const accounting = { lookup(row) {
    const literal = JSON.stringify(row);
    const rowBytes = Buffer.byteLength(literal);
    const separator = result.lookups.length ? 1 : 0;
    if (interned) {
      expandedLookupBytes += rowBytes + separator;
      demand(expandedLookupBytes <= MAX_EXPANDED_LOOKUP_BYTES, 'lookup_limit', 'expanded compiler lookup JSON exceeds its bound');
      let ordinal = lookupOrdinals.get(literal);
      if (ordinal === undefined) {
        ordinal = result.lookup_rows.length;
        lookupOrdinals.set(literal, ordinal);
        result.lookup_rows.push(row);
        bytes += rowBytes + (ordinal ? 1 : 0);
      }
      lookupIndices.push(ordinal);
      bytes += String(ordinal).length + separator;
    } else bytes += rowBytes + separator;
    check();
  } };
  check();
  try {
    for (const profile of request.profiles) {
      const start = result.lookups.length;
      const host = makeHost(ts, files, result, limits, accounting);
      const config = PROJECT + '/' + profile.config_path;
      const overrides = ts.convertCompilerOptionsFromJson(profile.options_overrides, path.dirname(config), config);
      demand(overrides.errors.length === 0, 'unsupported_options', 'invalid compiler option overrides');
      const parsed = ts.getParsedCommandLineOfConfigFile(config, overrides.options, host);
      demand(parsed !== undefined, 'invalid_request', 'selected config could not be parsed');
      supportedOptions(ts, parsed.options);
      const configurationLookupEnd = result.lookups.length;
      let configurationRead = false;
      for (let offset = start; !configurationRead && offset < configurationLookupEnd; offset++) {
        const row = result.lookups[offset];
        configurationRead = row.path === config && row.operation === 'read_file' && row.outcome === 'present';
      }
      const roots = parsed.fileNames.map(probePath);
      demand(roots.every(filename => filename.startsWith(PROJECT + '/')), 'unsupported_path', 'explicit roots must belong to the project snapshot');
      const programResult = { id: profile.id, config_path: profile.config_path, effective_options: optionView(parsed.options),
        root_files: roots, source_files: [], imports: [], imported_keys: [], jsx_bindings: [], library_keys: [], local_keys: [], property_bindings: [],
        diagnostics: [], lookup_start: start, lookup_end: 0,
        configuration_lookup_end: configurationLookupEnd,
        configuration_diagnostics: parsed.errors.map(value => diagnostic(ts, value)) };
      if (propertiesDisabled) delete programResult.property_bindings;
      currentProgram = programResult;
      pendingBytes = Buffer.byteLength(JSON.stringify(programResult)) + (result.programs.length ? 1 : 0); check();
      const append = (key, row) => {
        if (key === 'property_bindings') {
          if (propertiesDisabled) return false;
          if (programResult.property_bindings.length >= 4096) {
            demand(!interned, 'output_limit', 'property binding count exceeds its bound');
            discardProperties(); return false;
          }
          pendingBytes += Buffer.byteLength(JSON.stringify(row)) + (programResult[key].length ? 1 : 0);
          programResult[key].push(row); check();
          return !propertiesDisabled;
        }
        if (key === 'jsx_bindings') demand(programResult.jsx_bindings.length < 4096,
          'output_limit', 'JSX binding count exceeds its bound');
        if (key === 'library_keys') demand(programResult.library_keys.length < 4096,
          'output_limit', 'library key count exceeds its bound');
        if (key === 'local_keys') demand(programResult.local_keys.length < 4096,
          'output_limit', 'local key count exceeds its bound');
        pendingBytes += Buffer.byteLength(JSON.stringify(row)) + (programResult[key].length ? 1 : 0); check();
        programResult[key].push(row);
      };
      const parsedFiles = new Map();
      const resolutions = new Map();
      const compilerHost = { ...host, useCaseSensitiveFileNames: () => true, getCanonicalFileName: value => value,
        getNewLine: () => parsed.options.newLine === ts.NewLineKind.CarriageReturnLineFeed ? '\r\n' : '\n',
        getDefaultLibLocation: () => TOOL + '/lib',
        getDefaultLibFileName: options => TOOL + '/lib/' + ts.getDefaultLibFileName(options),
        getEnvironmentVariable: () => '',
        writeFile: () => { throw new ProgramFailure('emit_forbidden', 'compiler emission is forbidden'); },
        getSourceFile(filename, languageVersion) {
          filename = probePath(filename);
          if (parsedFiles.has(filename)) return parsedFiles.get(filename);
          const text = host.readFile(filename);
          if (text === undefined) return undefined;
          demand(parsedFiles.size < limits.max_program_files, 'program_file_limit', 'compiler program file limit exceeded');
          const source = ts.createSourceFile(filename, text, languageVersion, true);
          parsedFiles.set(filename, source); return source;
        },
        getParsedCommandLine(filename) {
          const command = ts.getParsedCommandLineOfConfigFile(filename, {}, host);
          if (command) supportedOptions(ts, command.options);
          return command;
        },
        resolveModuleNames(names, containingFile, reused, redirected, options) {
          supportedOptions(ts, options);
          return names.map(name => {
            const lookupStart = result.lookups.length;
            const resolved = ts.resolveModuleName(name, containingFile, options, host, undefined, redirected).resolvedModule;
            const target = resolved ? probePath(resolved.resolvedFileName) : undefined;
            const key = probePath(containingFile) + '\0' + name;
            const previous = resolutions.get(key);
            if (previous) {
              previous.consistent = previous.consistent && previous.target === target
                && sameLookupTrace(result.lookups, previous, lookupStart, result.lookups.length);
            } else resolutions.set(key, { target, start: lookupStart, end: result.lookups.length, consistent: true });
            return resolved;
          });
        },
        resolveTypeReferenceDirectives(names, containingFile, redirected, options, mode) {
          return names.map(name => ts.resolveTypeReferenceDirective(typeof name === 'string' ? name : name.fileName,
            containingFile, options, host, redirected, undefined, mode).resolvedTypeReferenceDirective);
        },
      };
      const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options,
        projectReferences: parsed.projectReferences, host: compilerHost });
      const diagnostics = [...parsed.errors, ...ts.getPreEmitDiagnostics(program)];
      const errorsBySource = compilerErrorsBySource(ts, diagnostics);
      const members = new Set(program.getSourceFiles().map(source => probePath(source.fileName)));
      demand(members.size <= limits.max_program_files, 'program_file_limit', 'compiler program file limit exceeded');
      for (const filename of [...members].sort()) {
        const entry = files.get(filename);
        demand(entry, 'compiler_failure', 'compiler returned a source outside the snapshot');
        const row = { path: filename, origin: entry.origin, content_hash: entry.content_hash };
        if (entry.origin === 'project') row.file_id = entry.file_id;
        if (entry.origin === 'package_context') row.sha256 = entry.sha256;
        append('source_files', row);
      }
      const checker = program.getTypeChecker();
      const aliasedImports = [];
      let aliasedSectionBytes = Buffer.byteLength(',"aliased_import_bindings":[]');
      const unaliasedAugmentations = [];
      let unaliasedSectionBytes = Buffer.byteLength(',"unaliased_augmented_import_bindings":[]');
      const validConfiguration = !parsed.errors.some(error => error.category === ts.DiagnosticCategory.Error);
      for (const source of program.getSourceFiles()) {
        const filename = probePath(source.fileName);
        if (files.get(filename).origin !== 'project') continue;
        const compilerImports = new Set(source.imports || []);
        for (const { node, literal } of moduleSites(ts, source)) {
          const trace = resolutions.get(filename + '\0' + literal.text);
          const symbol = checker.getSymbolAtLocation(literal);
          const declarations = [...new Set((symbol?.declarations || []).map(declaration => probePath(declaration.getSourceFile().fileName)))].sort();
          demand(declarations.every(file => members.has(file)), 'compiler_failure', 'compiler symbol declaration escaped the program');
          const offset = position => Buffer.byteLength(source.text.slice(0, position), 'utf8');
          const compilerImport = compilerImports.has(literal) && (!trace || trace.consistent)
            && !(ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require');
          const row = { importer: filename, statement_start: offset(node.getStart(source, false)), statement_end: offset(node.end),
            literal_start: offset(literal.getStart(source, false)), literal_end: offset(literal.end), literal: literal.text,
            compiler_import: compilerImport,
            side_effect_only: compilerImport && ts.isImportDeclaration(node) && node.importClause === undefined,
            symbol_declaration_files: declarations, lookup_start: trace ? trace.start : result.lookups.length,
            lookup_end: trace ? trace.end : result.lookups.length };
          if (trace?.target && members.has(trace.target)) row.target = trace.target;
          append('imports', row);
          if (aliasedImportsComplete && validConfiguration) {
            for (const binding of namedImportBindings(ts, source, node, literal, row, checker, members, files, errorsBySource)) {
              const rowBytes = Buffer.byteLength(JSON.stringify(binding)) + (aliasedImports.length ? 1 : 0);
              if (aliasedImportRows + aliasedImports.length >= MAX_ALIASED_IMPORTS
                || aliasedImportBytes + aliasedSectionBytes + rowBytes > limits.max_output_bytes) {
                aliasedImportsComplete = false;
                aliasedImportSections.length = 0;
                break;
              }
              aliasedImports.push(binding);
              aliasedSectionBytes += rowBytes;
            }
          }
          if (unaliasedAugmentationsComplete && configurationRead && validConfiguration && directAugmentationLookup(row, result)) {
            for (const binding of namedImportBindings(ts, source, node, literal, row, checker, members,
              files, errorsBySource, parsedFiles)) {
              const rowBytes = Buffer.byteLength(JSON.stringify(binding)) + (unaliasedAugmentations.length ? 1 : 0);
              if (unaliasedAugmentationRows + unaliasedAugmentations.length >= MAX_ALIASED_IMPORTS
                || unaliasedAugmentationBytes + unaliasedSectionBytes + rowBytes > limits.max_output_bytes) {
                unaliasedAugmentationsComplete = false;
                unaliasedAugmentationSections.length = 0;
                break;
              }
              unaliasedAugmentations.push(binding);
              unaliasedSectionBytes += rowBytes;
            }
          }
        }
        importedKeys(ts, source, checker, programResult.imports, members, files, append);
        jsxBindings(ts, source, checker, parsed.options, members, files, append);
        if (!propertiesDisabled) propertyBindings(ts, source, checker, parsed.options, members, files, append);
        const computedProperties = computedObjectProperties(ts, source);
        libraryKeys(ts, source, checker, members, files, append, computedProperties);
        localKeys(ts, source, checker, members, files, append, computedProperties);
      }
      if (aliasedImportsComplete && aliasedImports.length) {
        aliasedImports.sort((left, right) => (left.importer < right.importer ? -1 : left.importer > right.importer ? 1 : 0)
          || left.imported.start - right.imported.start);
        aliasedImportSections.push({ program: programResult, rows: aliasedImports });
        aliasedImportRows += aliasedImports.length;
        aliasedImportBytes += aliasedSectionBytes;
      }
      if (unaliasedAugmentationsComplete && unaliasedAugmentations.length) {
        unaliasedAugmentations.sort((left, right) => (left.importer < right.importer ? -1 : left.importer > right.importer ? 1 : 0)
          || left.imported.start - right.imported.start);
        unaliasedAugmentationSections.push({ program: programResult, rows: unaliasedAugmentations });
        unaliasedAugmentationRows += unaliasedAugmentations.length;
        unaliasedAugmentationBytes += unaliasedSectionBytes;
      }
      const aliases = (umdTypesComplete || (umdConstructorsComplete && exportEqualsComplete)) && umdAliases(ts, program);
      collectUmdTypes(program, checker, aliases, members, programResult);
      if (exportEqualsComplete || files.packageContext) {
        if (exportEqualsComplete) {
          const providers = collectExportEquals(program, checker, errorsBySource, programResult);
          collectUmdConstructorAliases(program, checker, aliases, providers, errorsBySource, programResult);
        }
        if (files.packageContext) collectPackageGlobalCalls(program, checker, members, errorsBySource, programResult);
      }
      for (const value of diagnostics) append('diagnostics', diagnostic(ts, value));
      programResult.lookup_end = result.lookups.length;
      if (vueTemplates) vueTemplates.collect(ts, program, checker, files, resolutions, result.lookups, programResult);
      // Empty optional property sections establish no positive declaration proof.
      // Omitting them preserves existing exact-byte contracts for other families.
      if (programResult.property_bindings?.length === 0) delete programResult.property_bindings;
      pendingBytes = 0;
      bytes += Buffer.byteLength(JSON.stringify(programResult)) + (result.programs.length ? 1 : 0);
      result.programs.push(programResult); currentProgram = null; check();
    }
    // Trace comparison and interval recording operate on literal observations throughout collection.
    if (interned) result.lookups = lookupIndices;
    let coreBytes = Buffer.byteLength(JSON.stringify(result));
    if (umdTypesComplete && coreBytes + umdTypeBytes <= limits.max_output_bytes) {
      for (const section of umdTypeSections) section.program.umd_type_bindings = section.rows;
      coreBytes += umdTypeBytes;
    }
    // Optional export authority yields to all previously supported sections.
    if (exportEqualsComplete && coreBytes + exportEqualsBytes <= limits.max_output_bytes) {
      for (const section of exportEqualsSections) section.program.export_equals_bindings = section.rows;
      // A constructor alias row relies on its provider's same-Program export witness.
      coreBytes += exportEqualsBytes;
      if (umdConstructorsComplete && coreBytes + umdConstructorBytes <= limits.max_output_bytes) {
        for (const section of umdConstructorSections) section.program.umd_constructor_alias_bindings = section.rows;
        coreBytes += umdConstructorBytes;
      }
    }
    // Only whole positive sections establish authority, so exhausted Programs leave no prefix.
    for (const section of packageGlobalSections) {
      if (coreBytes + section.bytes > limits.max_output_bytes) continue;
      section.program.package_global_calls = section.rows;
      coreBytes += section.bytes;
    }
    // Named-import authority yields to every existing section and never emits a clipped prefix.
    if (aliasedImportsComplete && coreBytes + aliasedImportBytes <= limits.max_output_bytes) {
      for (const section of aliasedImportSections) section.program.aliased_import_bindings = section.rows;
    }
    if (vueTemplates) vueTemplates.append(result);
    // This proof cannot remove earlier sections to make room or claim a clipped prefix.
    if (unaliasedAugmentationsComplete && unaliasedAugmentationRows
      && aliasedImportRows + unaliasedAugmentationRows <= MAX_ALIASED_IMPORTS
      && Buffer.byteLength(JSON.stringify(result)) + unaliasedAugmentationBytes <= limits.max_output_bytes) {
      for (const section of unaliasedAugmentationSections) section.program.unaliased_augmented_import_bindings = section.rows;
    }
    demand(Buffer.byteLength(JSON.stringify(result)) <= limits.max_output_bytes, 'output_limit', 'compiler output limit exceeded');
    return result;
  } catch (error) {
    if (error instanceof ProgramFailure) throw error;
    const failure = new ProgramFailure('compiler_failure', 'compiler program collection failed');
    Object.defineProperty(failure, 'cause', { value: error });
    throw failure;
  }
}

module.exports = { collectProgram };

if (require.main === module) {
  let input = [];
  let length = 0;
  let failed = false;
  let requestId = '';
  function reviewedVueCompilerApproval(args) {
    if (args.length === 0) return undefined;
    const [mode, ...digests] = args;
    if (mode !== '--rootlight-reviewed-vue-compiler' || digests.length !== 3
        || !digests.every(digest => digest.length === 64 && /^[0-9a-f]{64}$/.test(digest))) {
      throw new ProgramFailure('invalid_request', 'invalid reviewed Vue compiler arguments');
    }
    const [entry, runtime, compiler] = digests;
    return { entry, runtime, compiler };
  }
  function failure(error) {
    if (failed) return;
    failed = true;
    process.stdout.write(JSON.stringify({ schema: 'rootlight.typescript_program_failure/1', request_id: requestId,
      code: error instanceof ProgramFailure ? error.code : 'invalid_request',
      message: error instanceof ProgramFailure ? error.message : 'request could not be decoded' }) + '\n');
    process.exitCode = 1;
  }
  process.stdin.on('data', chunk => {
    length += chunk.length;
    if (length > MAX_INPUT) { input = []; failure(new ProgramFailure('input_limit', 'request packet exceeds its byte bound')); }
    else if (!failed) input.push(chunk);
  });
  process.stdin.on('error', () => failure(new ProgramFailure('invalid_request', 'request input failed')));
  process.stdin.on('end', () => {
    if (failed) return;
    try {
      const request = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(input)));
      if (typeof request.request_id === 'string' && Buffer.byteLength(request.request_id) <= 256) requestId = request.request_id;
      const approval = reviewedVueCompilerApproval(process.argv.slice(2));
      let ts;
      try { ts = require('./compiler/lib/typescript.js'); }
      catch { throw new ProgramFailure('compiler_identity', 'fixed compiler bundle is unavailable'); }
      const result = approval === undefined ? collectProgram(ts, request) : collectProgram(ts, request, approval);
      process.stdout.write(JSON.stringify(result) + (result.lookup_encoding === 'interned' ? '' : '\n'));
    } catch (error) { failure(error); }
  });
}
