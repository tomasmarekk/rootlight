/* Explicit package snapshots are data-only context for the pinned compiler.
 * Directory witnesses distinguish absence from omitted data; neither this suite
 * nor collector execution grants native or source-owner authentication.
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { collectProgram } = require('../typescript-program-driver.cjs');
const ts = require(path.join(process.env.ROOTLIGHT_TEST_TYPESCRIPT_COMPILER_DIR, 'lib/typescript.js'));
assert.equal(ts.version, '4.9.5');
const PROJECT = '/__rootlight_project__';
const ROOT = PROJECT + '/node_modules';
const sha = value => createHash('sha256').update(value).digest('hex');
const order = (a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0;

function directory(filename, entries = []) {
  entries = entries.map(([name, kind]) => ({ name, kind })).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  return { path: filename, complete: true, entries, sha256: sha(JSON.stringify({ complete: true, entries })) };
}

function file(filename, text, kind = 'declaration') {
  return { path: filename, kind, text, content_hash: 'source-owner-correlation:' + filename, sha256: sha(Buffer.from(text)) };
}

function context(directories = [], files = [], absent = [{ path: '/node_modules', kind: 'directory' }]) {
  return { schema: 'rootlight.typescript_package_context/1', directories: directories.sort(order),
    absent: absent.sort(order), files: files.sort(order) };
}

function packet(main, options = {}, filename = 'main.ts') {
  const entries = { 'tsconfig.json': JSON.stringify({ compilerOptions: {
    noLib: true, noEmit: true, module: 'esnext', moduleResolution: 'node', types: [], ...options }, files: [filename] }),
    [filename]: main };
  return { schema: 'rootlight.typescript_program_request/1', request_id: 'package-context-control',
    compiler: { version: '4.9.5', bundle_digest: 'fixed-compiler-prerequisite-only' },
    profiles: [{ id: 'selected', config_path: 'tsconfig.json', options_overrides: {} }],
    sources: Object.entries(entries).map(([name, text]) => ({ path: name, text, file_id: 'source:' + name, content_hash: 'project:' + name })),
    libraries: [], limits: { max_lookups: 10000, max_output_bytes: 4 * 1024 * 1024, max_program_files: 256, max_programs: 4 } };
}

function collect(request) {
  const original = ts.sys;
  ts.sys = new Proxy({}, { get(_target, key) {
    if (key === 'newLine') return '\n';
    throw new Error('ambient filesystem is forbidden');
  } });
  try { return collectProgram(ts, request); } finally { ts.sys = original; }
}

function packageFiles(ambient) {
  const root = ROOT + '/@types', pkg = root + '/competing';
  return context([directory(ROOT, [['@types', 'directory']]), directory(root, [['competing', 'directory']]),
    directory(pkg, [['index.d.ts', 'file']])], [file(pkg + '/index.d.ts', ambient)]);
}

const SLOT = 'interface Slot { build: (value: number) => number } declare const receiver: Slot; receiver.build(1);';

test('package global calls retain exact lexical ownership and UTF-8 spans', () => {
  const source = '// 座標\n'
    + "import { moduleOnly as alias } from 'competing';\n"
    + "launch(1);\n"
    + "function shadow(launch: (value: number) => number) { launch(2); }\n"
    + "launch?.(3); new launch(4); (launch)(5);\n"
    + "const receiver = { launch }; receiver.launch(6); receiver['launch'](7);\n"
    + "launch('wrong'); alias(8); mutable(9); launch(10);";
  const ambient = '// 日本語\nexport declare const moduleOnly: (value: number) => number;\n'
    + 'declare global { const launch: (value: number) => number; let mutable: (value: number) => number; }';
  const request = packet(source, { types: ['competing'] }, 'main.tsx');
  request.package_context = packageFiles(ambient);
  const result = collect(request);
  const program = result.programs[0];
  const targetPath = ROOT + '/@types/competing/index.d.ts';
  const span = (text, token) => {
    const start = Buffer.byteLength(text.slice(0, text.indexOf(token)));
    return { start, end: start + Buffer.byteLength(token) };
  };
  const name = span(ambient, 'launch');
  const target = { path: targetPath, declaration: span(ambient, 'launch: (value: number) => number'), name };
  const call = token => {
    const range = span(source, token);
    return { source: PROJECT + '/main.tsx', call: range,
      callee: { start: range.start, end: range.start + Buffer.byteLength('launch') }, name: 'launch', target };
  };
  assert.deepEqual(program.package_global_calls, [call('launch(1)'), call('launch(10)')]);
  const member = program.source_files.find(row => row.path === targetPath);
  assert.equal(member.origin, 'package_context');
  const read = result.lookups.find(row => row.path === targetPath && row.operation === 'read_file');
  assert.equal(read.outcome, 'present');
  assert.equal(read.sha256, member.sha256);
  assert.equal(read.context_digest, result.package_context.sha256);
  assert.ok(program.diagnostics.some(row => row.code === 2345));
});

test('package global calls omit ambiguous, unavailable, and malformed bindings', () => {
  const request = packet('launch(1);', { types: ['competing'] });
  const valid = 'export {}; declare global { const launch: (value: number) => void; }';
  request.package_context = packageFiles(valid);
  assert.equal(collect(request).programs[0].package_global_calls.length, 1);
  for (const ambient of [
    'export declare const launch: (value: number) => void;',
    'declare const launch: (value: number) => void;',
    'export {}; declare global { const launch: (value: number) => void; const launch: (v: number) => void; }',
  ]) {
    request.package_context = packageFiles(ambient);
    assert.equal(collect(request).programs[0].package_global_calls, undefined);
  }
  delete request.package_context;
  assert.equal(collect(request).programs[0].package_global_calls, undefined);
  request.package_context = packageFiles(valid);
  request.sources[1].text += ' const malformed = ;';
  assert.equal(collect(request).programs[0].package_global_calls, undefined);
});

test('package global calls yield to the existing compiler packet at the byte limit', () => {
  const request = packet('launch(1);', { types: ['competing'] });
  request.lookup_encoding = 'interned';
  request.package_context = packageFiles('export {}; declare global { const launch: (value: number) => void; }');
  const core = collect(request);
  const fullBytes = Buffer.byteLength(JSON.stringify(core));
  assert.equal(core.programs[0].package_global_calls.length, 1);
  delete core.programs[0].package_global_calls;
  // Core accounting reserves the property section until empty sections are removed.
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(core))
    + Buffer.byteLength(',"property_bindings":[]');
  assert.ok(request.limits.max_output_bytes < fullBytes);
  assert.deepEqual(collect(request), core);
});

test('package global calls conserve an independent Program when a section exhausts its row bound', () => {
  const request = packet('launch(1);\n'.repeat(8192), { types: ['competing'] });
  request.package_context = packageFiles('export {}; declare global { const launch: (value: number) => void; }');
  const config = JSON.parse(request.sources[0].text);
  config.files = ['other.ts'];
  request.sources.push(
    { path: 'other-config.json', text: JSON.stringify(config), file_id: 'source:other-config.json',
      content_hash: 'project:other-config.json' },
    { path: 'other.ts', text: 'launch(3);', file_id: 'source:other.ts', content_hash: 'project:other.ts' },
  );
  request.profiles.push({ id: 'independent', config_path: 'other-config.json', options_overrides: {} });
  const bounded = collect(request);
  assert.equal(bounded.programs[0].package_global_calls.length, 8192);
  assert.equal(bounded.programs[1].package_global_calls.length, 1);
  request.sources[1].text += 'launch(2);';
  const exceeded = collect(request);
  assert.equal(exceeded.programs[0].package_global_calls, undefined);
  assert.deepEqual(exceeded.programs[1].package_global_calls, bounded.programs[1].package_global_calls);
});

test('omitted context preserves NotAdmitted; explicit absent branches produce known absence', () => {
  const request = packet("import { missing } from 'unavailable-package'; " + SLOT, {}, 'src/main.ts');
  const original = collect(request);
  assert.equal(Object.hasOwn(original, 'package_context'), false);
  assert.ok(original.lookups.some(row => row.outcome === 'not_admitted'));
  assert.ok(original.lookups.every(row => !Object.hasOwn(row, 'origin')));
  request.package_context = context([], [], [
    { path: '/node_modules', kind: 'directory' }, { path: ROOT, kind: 'directory' },
    { path: PROJECT + '/src/node_modules', kind: 'directory' }]);
  const admitted = collect(request);
  assert.ok(admitted.lookups.some(row => row.outcome === 'known_absent' && row.origin === 'package_context'));
  assert.equal(admitted.lookups.filter(row => row.outcome === 'not_admitted').length, 0);
  assert.equal(admitted.programs[0].imports[0].target, undefined);
  assert.deepEqual(admitted.programs[0].source_files, original.programs[0].source_files);
  assert.deepEqual(collect(structuredClone(request)), admitted);
});

test('complete empty type directory is present; listed but uncaptured directory stays NotAdmitted', () => {
  const request = packet(SLOT);
  const configuration = JSON.parse(request.sources[0].text); delete configuration.compilerOptions.types;
  request.sources[0].text = JSON.stringify(configuration);
  request.package_context = context([directory(ROOT, [['@types', 'directory']]), directory(ROOT + '/@types')]);
  const empty = collect(request);
  assert.ok(empty.lookups.some(row => row.path === ROOT + '/@types' && row.operation === 'get_directories' && row.outcome === 'present'));
  assert.equal(empty.lookups.filter(row => row.outcome === 'not_admitted').length, 0);
  assert.equal(empty.programs[0].property_bindings.length, 1);
  request.package_context.directories.pop();
  const omitted = collect(request);
  assert.ok(omitted.lookups.some(row => row.path === ROOT + '/@types' && row.outcome === 'not_admitted'));
  assert.deepEqual(omitted.package_context.directories[0].entries, [{ name: '@types', kind: 'directory' }]);
});

test('present package metadata and declarations keep distinct origin and exact hash inventory', () => {
  const pkg = ROOT + '/reviewed-package';
  const metadata = JSON.stringify({ name: 'reviewed-package', types: 'index.d.ts',
    scripts: { prepare: 'globalThis.__packageContextExecuted = true; throw new Error("never execute")' } });
  const request = packet("import { service } from 'reviewed-package'; service.build(1);");
  request.package_context = context([directory(ROOT, [['reviewed-package', 'directory']]),
    directory(pkg, [['index.d.ts', 'file'], ['package.json', 'file'], ['runtime.js', 'file']])],
  [file(pkg + '/package.json', metadata, 'metadata'), file(pkg + '/index.d.ts',
    'export interface Service { build: (value: number) => number } export declare const service: Service;')]);
  const result = collect(request), program = result.programs[0];
  assert.equal(globalThis.__packageContextExecuted, undefined);
  const declaration = program.source_files.find(row => row.origin === 'package_context');
  assert.equal(declaration.path, pkg + '/index.d.ts');
  assert.equal(declaration.sha256, request.package_context.files.find(row => row.path === declaration.path).sha256);
  assert.equal(Object.hasOwn(declaration, 'file_id'), false);
  assert.equal(program.imports[0].target, declaration.path);
  assert.equal(program.property_bindings, undefined, 'package declarations never acquire project Field authority');
  const read = result.lookups.find(row => row.path === pkg + '/package.json' && row.operation === 'read_file');
  assert.equal(read.outcome, 'present'); assert.equal(read.origin, 'package_context');
  assert.equal(read.sha256, sha(metadata)); assert.equal(read.context_digest, result.package_context.sha256);
  const inventory = structuredClone(result.package_context); delete inventory.sha256;
  assert.equal(result.package_context.sha256, sha(JSON.stringify(inventory)));
  const unadmitted = structuredClone(request);
  unadmitted.sources[1].text = "import 'reviewed-package/runtime.js';";
  const unavailable = collect(unadmitted);
  assert.ok(unavailable.lookups.some(row => row.path === pkg + '/runtime.js' && row.outcome === 'not_admitted'));
  assert.equal(unavailable.programs[0].source_files.some(row => row.path.endsWith('/runtime.js')), false);
  assert.equal(unavailable.package_context.directories.find(row => row.path === pkg).entries.length, 3);
});

test('interned lookups preserve complete literal rows and intervals across selected programs', () => {
  const pkg = ROOT + '/witness';
  const metadata = file(pkg + '/package.json', '{"types":"index.d.ts"}', 'metadata');
  const declaration = file(pkg + '/index.d.ts', 'export declare const observed: number;');
  const request = packet("import { observed } from 'witness'; import 'unavailable'; export { observed };");
  request.profiles.push({ ...request.profiles[0], id: 'second' });
  request.package_context = context([directory(ROOT, [['witness', 'directory']]),
    directory(pkg, [['index.d.ts', 'file'], ['package.json', 'file']])], [metadata, declaration]);

  const literal = collect(request);
  const { lookup_encoding: encoding, lookup_rows: rows, lookups: ordinals, ...body } =
    collect({ ...request, lookup_encoding: 'interned' });
  assert.equal(encoding, 'interned');
  const distinct = [...new Map(literal.lookups.map(row => [JSON.stringify(row), row])).values()];
  assert.deepEqual(rows, distinct);
  assert.ok(rows.length < ordinals.length);
  assert.ok(ordinals.every(ordinal => Number.isInteger(ordinal) && ordinal >= 0 && ordinal < rows.length));
  assert.deepEqual({ ...body, lookups: ordinals.map(ordinal => rows[ordinal]) }, literal);

  const seal = literal.package_context.sha256;
  for (const input of [metadata, declaration]) {
    assert.ok(rows.some(row => row.path === input.path && row.operation === 'read_file'));
    assert.deepEqual(rows.find(row => row.path === input.path && row.operation === 'read_file'), {
      operation: 'read_file', path: input.path, outcome: 'present', content_hash: input.content_hash,
      origin: 'package_context', context_digest: seal, sha256: input.sha256,
    });
  }
  assert.ok(rows.some(row => row.origin === 'package_context' && row.context_digest === seal
    && row.outcome === 'known_absent' && !Object.hasOwn(row, 'content_hash') && !Object.hasOwn(row, 'sha256')));
  assert.deepEqual(rows.find(row => row.path === PROJECT + '/main.ts' && row.operation === 'read_file'), {
    operation: 'read_file', path: PROJECT + '/main.ts', outcome: 'present', content_hash: 'project:main.ts',
  });
});

test('ambient competing declarations suppress strict property selection; unrelated ambient context preserves it', () => {
  const request = packet(SLOT, { types: ['competing'] });
  request.package_context = packageFiles('interface Unrelated { other: number }');
  const independent = collect(request);
  assert.equal(independent.programs[0].property_bindings.length, 1);
  assert.equal(independent.programs[0].property_bindings[0].target.path, PROJECT + '/main.ts');
  assert.equal(independent.lookups.filter(row => row.outcome === 'not_admitted').length, 0);
  request.package_context = packageFiles('interface Slot { build: (value: string) => string }');
  const competing = collect(request);
  assert.equal(competing.programs[0].property_bindings, undefined);
  assert.ok(competing.programs[0].source_files.some(row => row.origin === 'package_context'));
  assert.ok(competing.programs[0].diagnostics.some(row => row.code === 2717));
});

test('declaration forms d.mts and d.cts are data-only package members', () => {
  const pkg = ROOT + '/forms';
  const request = packet("/// <reference path='./node_modules/forms/entry.d.mts' />\n"
    + "/// <reference path='./node_modules/forms/entry.d.cts' />\nexport const value = 1;");
  request.package_context = context([directory(ROOT, [['forms', 'directory']]),
    directory(pkg, [['entry.d.cts', 'file'], ['entry.d.mts', 'file']])],
  [file(pkg + '/entry.d.mts', 'export declare const first: number;'), file(pkg + '/entry.d.cts', 'export declare const second: number;')]);
  const members = collect(request).programs[0].source_files.filter(row => row.origin === 'package_context');
  assert.deepEqual(members.map(row => row.path), [pkg + '/entry.d.cts', pkg + '/entry.d.mts']);
});

test('metadata relative parent paths resolve only within the explicitly admitted virtual inventory', () => {
  const pkg = ROOT + '/reviewed-package', shared = ROOT + '/shared';
  const request = packet("import { value } from 'reviewed-package'; export const observed = value;");
  request.package_context = context([directory(ROOT, [['reviewed-package', 'directory'], ['shared', 'directory']]),
    directory(pkg, [['package.json', 'file']]), directory(shared, [['index.d.ts', 'file']])],
  [file(pkg + '/package.json', '{"types":"../shared/index.d.ts"}', 'metadata'),
    file(shared + '/index.d.ts', 'export declare const value: number;')]);
  assert.equal(collect(request).programs[0].imports[0].target, shared + '/index.d.ts');
});

test('contradictory or malformed context is refused before compiler observation', () => {
  const pkg = ROOT + '/package';
  const valid = context([directory(ROOT, [['package', 'directory']]), directory(pkg, [['index.d.ts', 'file']])],
    [file(pkg + '/index.d.ts', 'export declare const value: number;')]);
  const mutations = [
    value => { value.schema = 'other'; }, value => { value.unknown = true; },
    value => { delete value.directories[0].complete; }, value => { value.directories[0].complete = false; },
    value => { value.directories[0].sha256 = '0'.repeat(64); },
    value => { value.files[0].sha256 = '0'.repeat(64); },
    value => { value.absent.push({ path: pkg, kind: 'directory' }); },
    value => { value.absent.push({ path: ROOT, kind: 'directory' }); },
    value => { value.directories.push(structuredClone(value.directories[0])); },
    value => { value.files[0].path = '/physical/node_modules/package/index.d.ts'; },
    value => { value.files[0].path = ROOT + '/package/../index.d.ts'; },
    value => { value.files[0].path = ROOT + '/package\\index.d.ts'; },
    value => { value.files[0].path = pkg + '/index.js'; },
    value => { value.files[0] = file(pkg + '/package.json', '{broken', 'metadata');
      value.directories[1] = directory(pkg, [['package.json', 'file']]); },
    value => { value.files[0] = file(pkg + '/package.json', '[]', 'metadata');
      value.directories[1] = directory(pkg, [['package.json', 'file']]); },
    value => { value.directories[1] = directory(pkg, [['index.d.ts', 'directory']]); },
    value => { value.directories[1] = directory(pkg); },
    value => { value.files.push({ ...value.files[0], path: pkg + '/INDEX.d.ts' });
      value.directories[1] = directory(pkg, [['INDEX.d.ts', 'file'], ['index.d.ts', 'file']]); },
    value => { value.directories[1] = directory(pkg, [['é', 'file'], ['e\u0301', 'file']]); value.files = []; },
    value => { value.directories[1] = directory(pkg, [[String.fromCharCode(0x85), 'directory']]); value.files = []; },
    value => { value.directories[1] = directory(pkg, [[String.fromCharCode(0xd800), 'directory']]); value.files = []; },
    value => { value.directories[1] = directory(pkg, [['x'.repeat(4090), 'directory']]); value.files = []; },
    value => { value.files[0].text = 'x'.repeat(1024 * 1024 + 1); },
    value => { value.files = Array(1025).fill(null); },
    value => { value.directories = [null]; }, value => { value.files = [null]; },
  ];
  assert.equal(mutations.length, 26);
  for (const mutate of mutations) {
    const request = packet(SLOT); request.package_context = structuredClone(valid); mutate(request.package_context);
    assert.throws(() => collect(request), error => ['invalid_request', 'input_limit'].includes(error.code));
  }
});

test('context inventory and trace bytes obey unchanged output and program-member caps', () => {
  const request = packet(SLOT); request.package_context = packageFiles('interface Unrelated { other: number }');
  const baseline = collect(request);
  const core = structuredClone(baseline); for (const program of core.programs) delete program.property_bindings;
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(core));
  assert.deepEqual(collect(request), core);
  request.limits.max_output_bytes--;
  assert.throws(() => collect(request), error => error.code === 'output_limit');
  const bounded = packet(SLOT, { types: ['competing'] }); bounded.package_context = request.package_context;
  bounded.limits.max_program_files = 1;
  assert.throws(() => collect(bounded), error => error.code === 'program_file_limit');
});

test('complete witnesses cannot erase admitted descendants or collide with their case variants', () => {
  const request = packet(SLOT);
  request.sources.push({ path: 'node_modules/package/deep/existing.d.ts', text: 'export interface Existing {}',
    file_id: 'existing', content_hash: 'existing' });
  request.package_context = context([directory(ROOT)]);
  assert.throws(() => collect(request), error => error.code === 'invalid_request');
  request.package_context = context([], [], [{ path: ROOT + '/PACKAGE', kind: 'directory' }]);
  assert.throws(() => collect(request), error => error.code === 'invalid_request');
  request.package_context = context([], [], [{ path: ROOT + '/package/deep/EXISTING.d.ts', kind: 'file' }]);
  assert.throws(() => collect(request), error => error.code === 'invalid_request');
  const partial = packet(SLOT);
  partial.package_context = context([directory(ROOT, [['PACKAGE', 'directory']])], [],
    [{ path: ROOT + '/package', kind: 'directory' }]);
  assert.throws(() => collect(partial), error => error.code === 'invalid_request');
});

test('listed JavaScript occupancy preserves v1 and does not admit realpath or file bytes in v2', () => {
  const pkg = ROOT + '/occupancy', runtime = pkg + '/runtime.js';
  const request = packet("import { value } from 'occupancy'; export const observed = value;",
    { allowJs: true, maxNodeModuleJsDepth: 1 });
  request.package_context = context([directory(ROOT, [['occupancy', 'directory']]),
    directory(pkg, [['package.json', 'file'], ['runtime.js', 'file']])],
  [file(pkg + '/package.json', '{"main":"runtime.js"}', 'metadata')]);
  const original = collect(request);
  assert.ok(original.lookups.some(row => row.path === runtime && row.operation === 'file_exists'
    && row.outcome === 'not_admitted'));
  assert.equal(original.package_context.schema, 'rootlight.typescript_package_context/1');

  request.package_context.schema = 'rootlight.typescript_package_context/2';
  const revised = collect(request);
  const trace = revised.lookups.filter(row => row.path === runtime);
  assert.equal(revised.package_context.schema, request.package_context.schema);
  assert.notEqual(revised.package_context.sha256, original.package_context.sha256);
  for (const [operation, outcome] of [['file_exists', 'present'], ['directory_exists', 'known_absent'],
    ['realpath', 'not_admitted'], ['read_file', 'not_admitted']]) {
    assert.ok(trace.some(row => row.operation === operation && row.outcome === outcome), operation);
  }
  assert.ok(trace.every(row => row.origin === 'package_context'
    && row.context_digest === revised.package_context.sha256
    && !Object.hasOwn(row, 'content_hash') && !Object.hasOwn(row, 'sha256')));
  assert.equal(revised.programs[0].source_files.some(row => row.path === runtime), false);
  assert.equal(revised.programs[0].imports[0].target, undefined);
});

test('exact virtual realpaths are sealed and do not grant sibling or body availability', () => {
  const first = ROOT + '/first', second = ROOT + '/second';
  const runtime = first + '/runtime.js', unrelated = second + '/runtime.js';
  const request = packet("import 'first'; import 'second';", { allowJs: true, maxNodeModuleJsDepth: 1 });
  const metadata = name => file(name + '/package.json', '{"main":"runtime.js"}', 'metadata');
  request.package_context = context([directory(ROOT, [['first', 'directory'], ['second', 'directory']]),
    ...[first, second].map(name => directory(name, [['package.json', 'file'], ['runtime.js', 'file']]))],
  [metadata(first), metadata(second)]);
  request.package_context.schema = 'rootlight.typescript_package_context/2';
  const omitted = collect(request);
  assert.equal(Object.hasOwn(omitted.package_context, 'virtual_realpaths'), false);
  assert.ok(omitted.lookups.some(row => row.path === runtime
    && row.operation === 'realpath' && row.outcome === 'not_admitted'));

  request.package_context.virtual_realpaths = [runtime];
  const result = collect(request);
  assert.deepEqual(result.package_context.virtual_realpaths, [runtime]);
  assert.notEqual(result.package_context.sha256, omitted.package_context.sha256);
  const inventory = structuredClone(result.package_context);
  delete inventory.sha256;
  assert.equal(result.package_context.sha256, sha(JSON.stringify(inventory)));
  for (const [filename, outcome] of [[runtime, 'present'], [unrelated, 'not_admitted']]) {
    const row = result.lookups.find(row => row.path === filename && row.operation === 'realpath');
    assert.deepEqual(row, { operation: 'realpath', path: filename, outcome,
      origin: 'package_context', context_digest: result.package_context.sha256 });
    assert.ok(result.lookups.some(row => row.path === filename && row.operation === 'read_file'
      && row.outcome === 'not_admitted'));
  }
  assert.deepEqual(result.programs[0].source_files, omitted.programs[0].source_files);
  assert.ok(result.programs[0].source_files.every(row => row.origin !== 'package_context'));

  for (const paths of [null, [runtime, runtime], [unrelated, runtime], [first],
    [first + '/RUNTIME.js'], [first + '/missing.js'], [{ path: runtime }]]) {
    const forged = structuredClone(request);
    forged.package_context.virtual_realpaths = paths;
    assert.throws(() => collect(forged), error => error.code === 'invalid_request');
  }
  const legacy = structuredClone(request);
  legacy.package_context.schema = 'rootlight.typescript_package_context/1';
  legacy.package_context.virtual_realpaths = [];
  assert.throws(() => collect(legacy), error => error.code === 'invalid_request');
});
