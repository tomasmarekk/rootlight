/* Actual pinned-compiler regressions for snapshot-only program collection.
 * The prerequisite path belongs to the test harness, never to a program request.
 * Fixtures are compiler inputs and must not become executable repository code.
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { collectProgram } = require('../typescript-program-driver.cjs');

const compilerDirectory = process.env.ROOTLIGHT_TEST_TYPESCRIPT_COMPILER_DIR;
assert.ok(compilerDirectory, 'set the explicit authenticated TypeScript compiler prerequisite');
const compilerPath = path.join(compilerDirectory, 'lib', 'typescript.js');
const ts = require(compilerPath);
assert.equal(ts.version, '4.9.5');
const PROJECT = '/__rootlight_project__/';
const TOOL = '/__rootlight_tool__/';

function packet(entries, options = {}) {
  const sources = Object.entries(entries).map(([filename, text]) => ({ path: filename, text,
    file_id: 'file:' + filename, content_hash: 'snapshot:' + filename }));
  return { schema: 'rootlight.typescript_program_request/1', request_id: 'actual-compiler-test',
    compiler: { version: '4.9.5', bundle_digest: 'authenticated-test-prerequisite' },
    profiles: [{ id: 'selected', config_path: 'tsconfig.json', options_overrides: {} }],
    sources, libraries: [], limits: { max_lookups: 10000, max_output_bytes: 4 * 1024 * 1024,
      max_program_files: 256, max_programs: 4 }, ...options };
}

function configuration(extra = {}) {
  return JSON.stringify({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noLib: true, types: [] }, ...extra });
}

function simple() {
  return packet({ 'tsconfig.json': configuration({ files: ['src/main.ts'] }),
    'src/main.ts': "import { value } from '../outside/dep'; export const observed = value;",
    'outside/dep.ts': 'export const value = 1;' });
}

test('inherits selected configuration and admits imported files outside include without evaluation', () => {
  const request = packet({
    'base.json': configuration({ include: ['src'] }),
    'tsconfig.json': JSON.stringify({ extends: './base.json', files: ['src/main.ts'], include: [] }),
    'src/main.ts': "globalThis.__rootlightExecuted = true; throw new Error('never execute'); import { value } from '../outside/dep';",
    'outside/dep.ts': 'export const value = 1;',
    'unused.ts': 'throw new Error("not selected");',
    'package.json': '{"scripts":{"prepare":"must not execute"}}',
  });
  request.profiles[0].options_overrides = { noEmit: true, target: 'es2020' };
  const saved = ts.sys;
  ts.sys = new Proxy({}, { get() { throw new Error('operating-system compiler host is forbidden'); } });
  let result;
  try { result = collectProgram(ts, request); } finally { ts.sys = saved; }
  assert.equal(globalThis.__rootlightExecuted, undefined);
  const program = result.programs[0];
  assert.equal(result.scope, 'compiler_program_only');
  assert.equal(program.effective_options.noEmit, true);
  assert.equal(program.effective_options.target, ts.ScriptTarget.ES2020);
  assert.deepEqual(program.root_files, [PROJECT + 'src/main.ts']);
  assert.deepEqual(program.source_files.map(row => row.path), [PROJECT + 'outside/dep.ts', PROJECT + 'src/main.ts']);
  assert.equal(program.imports[0].target, PROJECT + 'outside/dep.ts');
  assert.deepEqual(program.imports[0].symbol_declaration_files, [PROJECT + 'outside/dep.ts']);
  assert.ok(result.lookups.some(row => row.path === PROJECT + 'base.json' && row.operation === 'read_file'
    && row.outcome === 'present' && row.content_hash === 'snapshot:base.json'));
  assert.equal(program.lookup_start, 0);
  assert.equal(program.lookup_end, result.lookups.length);
  assert.deepEqual(program.configuration_diagnostics, []);
  assert.ok(program.lookup_start < program.configuration_lookup_end);
  assert.ok(program.configuration_lookup_end <= program.imports[0].lookup_start);
});

test('separates missing and unadmitted config inheritance from import resolution and semantic errors', () => {
  for (const inherited of ['./missing-base.json', 'unadmitted-config/tsconfig.json']) {
    const request = packet({
      'tsconfig.json': configuration({ extends: inherited, files: ['main.ts'] }),
      'main.ts': "import { value } from './dep'; const invalid: number = 'unrelated';",
      'dep.ts': 'export const value = 1;',
    });
    const result = collectProgram(ts, request);
    const program = result.programs[0];
    assert.ok(program.configuration_diagnostics.some(row => row.category === 'error'));
    const configurationTrace = result.lookups.slice(program.lookup_start, program.configuration_lookup_end);
    assert.ok(configurationTrace.some(row => row.outcome === (inherited.startsWith('.') ? 'known_absent' : 'not_admitted')));
    const imported = program.imports[0];
    assert.equal(imported.target, PROJECT + 'dep.ts');
    assert.equal(imported.compiler_import, true);
    assert.ok(imported.lookup_start >= program.configuration_lookup_end);
    assert.ok(!result.lookups.slice(imported.lookup_start, imported.lookup_end).some(row => row.outcome === 'not_admitted'));
  }
  const request = simple();
  request.sources.find(row => row.path === 'src/main.ts').text += "\nconst invalid: number = 'unrelated';";
  const program = collectProgram(ts, request).programs[0];
  assert.deepEqual(program.configuration_diagnostics, []);
  assert.ok(program.diagnostics.some(row => row.code === 2322));
});

test('does not lend an ESM trace to shadowed require and recognizes compiler import forms', () => {
  const request = packet({
    'tsconfig.json': configuration({ compilerOptions: { module: 'commonjs', moduleResolution: 'node', noLib: true, types: [] }, files: ['main.ts'] }),
    'main.ts': "import { value } from './dep'; function shadow(require: (name: string) => void) { require('./dep'); }\n"
      + "import alias = require('./dep'); const later = import('./dep');",
    'dep.ts': 'export const value = 1;',
  });
  const program = collectProgram(ts, request).programs[0];
  assert.equal(program.imports.length, 4);
  assert.deepEqual(program.imports.map(row => row.compiler_import), [true, false, true, true]);
  assert.deepEqual(program.imports.map(row => row.side_effect_only), [false, false, false, false]);
  assert.equal(program.imports[0].lookup_start, program.imports[1].lookup_start);
  assert.equal(program.imports[0].lookup_end, program.imports[1].lookup_end);
  assert.deepEqual(program.imports[1].symbol_declaration_files, []);
  assert.equal(program.imports[0].target, PROJECT + 'dep.ts');
});

test('observes side effect script imports without inventing a checker module symbol', () => {
  const request = packet({
    'tsconfig.json': configuration({ files: ['main.ts'] }),
    'main.ts': "import './script';",
    'script.ts': 'globalThis.__rootlightSideEffectExecuted = true;',
  });
  const result = collectProgram(ts, request);
  const imported = result.programs[0].imports[0];
  assert.equal(imported.compiler_import, true);
  assert.equal(imported.side_effect_only, true);
  assert.equal(imported.target, PROJECT + 'script.ts');
  assert.deepEqual(imported.symbol_declaration_files, []);
  assert.ok(imported.lookup_start < imported.lookup_end);
  assert.equal(globalThis.__rootlightSideEffectExecuted, undefined);
});

test('keeps repeated resolution dependencies and refuses unequal traces as compiler import witnesses', () => {
  for (const addLookup of [false, true]) {
    let calls = 0;
    const compiler = { ...ts,
      resolveModuleName(...args) {
        calls++;
        const result = ts.resolveModuleName(...args);
        if (addLookup && calls === 2) args[3].fileExists('/unadmitted-repeat/dependency');
        return result;
      },
      createProgram(options) {
        options.host.resolveModuleNames(['../outside/dep'], PROJECT + 'src/main.ts', undefined, undefined, options.options);
        return ts.createProgram(options);
      },
    };
    const result = collectProgram(compiler, simple());
    assert.ok(calls >= 2);
    const imported = result.programs[0].imports[0];
    assert.equal(imported.target, PROJECT + 'outside/dep.ts');
    assert.equal(imported.compiler_import, !addLookup);
    assert.equal(result.lookups.some(row => row.path === '/unadmitted-repeat/dependency' && row.outcome === 'not_admitted'), addLookup);
  }
});

test('retains exact normalized UTF8 statement and quoted escaped-literal boundaries', () => {
  const prefix = '// Ž🙂 Unicode prefix\n';
  const statement = "import { value } from './d\\u0065p';";
  const text = prefix + statement + '\nexport const result = value;';
  const request = packet({ 'tsconfig.json': configuration({ files: ['main.ts'] }),
    'main.ts': text, 'dep.ts': 'export const value = 1;' });
  const row = collectProgram(ts, request).programs[0].imports[0];
  const bytes = Buffer.from(text);
  assert.equal(row.statement_start, Buffer.byteLength(prefix));
  assert.equal(row.statement_end, Buffer.byteLength(prefix + statement));
  assert.equal(bytes.subarray(row.literal_start, row.literal_end).toString(), "'./d\\u0065p'");
  assert.equal(row.literal, './dep');
  assert.equal(row.target, PROJECT + 'dep.ts');
});

test('reports compiler symbol declarations separately from a physical module match', () => {
  const request = packet({
    'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noLib: true,
      types: [], baseUrl: '.', paths: { chosen: ['physical.ts'] } }, files: ['main.ts', 'ambient.d.ts'] }),
    'main.ts': "import { value } from 'chosen'; export const observed = value;",
    'physical.ts': 'export const value = "physical";',
    'ambient.d.ts': 'declare module "chosen" { export const value: 123; }',
  });
  const program = collectProgram(ts, request).programs[0];
  assert.equal(program.imports[0].target, PROJECT + 'physical.ts');
  assert.deepEqual(program.imports[0].symbol_declaration_files, [PROJECT + 'ambient.d.ts']);
});

function directAugmentationFixture(overrides = {}, roots = ['main.ts', 'augment.ts']) {
  return packet({
    'tsconfig.json': configuration({ files: roots }),
    'main.ts': "import { Event, Event as Borrowed, ordinary } from './event';",
    'event.ts': 'export interface Event { present: boolean; } export const ordinary = 1;',
    'augment.ts': "import './event'; declare module './event' { interface Event { extra: boolean; } }",
    ...overrides,
  });
}

test('proves only a complete same-token direct augmentation and preserves the alias budget', () => {
  const request = directAugmentationFixture();
  const packet = collectProgram(ts, request);
  const [program] = packet.programs;
  const [proof] = program.unaliased_augmented_import_bindings;
  const [alias] = program.aliased_import_bindings;
  assert.equal(proof.importer, PROJECT + 'main.ts');
  assert.equal(proof.physical_module, PROJECT + 'event.ts');
  assert.equal(proof.module, './event');
  assert.equal(proof.type_only, false);
  assert.equal(proof.imported_name, 'Event');
  assert.equal(proof.local_name, 'Event');
  assert.deepEqual(proof.imported, { start: 9, end: 14 });
  assert.deepEqual(proof.imported, proof.local);
  assert.deepEqual(proof.specifier, proof.local);
  assert.equal(alias.imported_name, 'Event');
  assert.equal(alias.local_name, 'Borrowed');
  assert.deepEqual(proof.declarations, alias.declarations);
  assert.deepEqual(proof.declarations.map(row => [row.path, row.kind]), [
    [PROJECT + 'augment.ts', 'interface'], [PROJECT + 'event.ts', 'interface'],
  ]);
  for (const declaration of proof.declarations) {
    const text = request.sources.find(source => PROJECT + source.path === declaration.path).text;
    assert.equal(text.slice(declaration.name.start, declaration.name.end), 'Event');
  }
  const legacy = structuredClone(packet);
  delete legacy.programs[0].unaliased_augmented_import_bindings;
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(legacy));
  assert.deepEqual(collectProgram(ts, request), legacy);
  request.lookup_encoding = 'interned';
  request.limits.max_output_bytes = 1024 * 1024;
  const interned = collectProgram(ts, request);
  assert.deepEqual(interned.programs, packet.programs);
  assert.deepEqual(interned.lookups.map(index => interned.lookup_rows[index]), packet.lookups);
});

test('withholds same-token augmentation for stale, partial, and indirect evidence', () => {
  const cases = [
    directAugmentationFixture({}, ['main.ts']),
    directAugmentationFixture({ 'augment.ts':
      "import './event'; declare module './event' { interface Other { extra: boolean; } }" }),
    directAugmentationFixture({ 'main.ts': "import { Event } from './barrel';",
      'barrel.ts': "export { Event } from './event';" }),
    directAugmentationFixture({ 'main.ts': "import type { Event } from './event';" }),
    directAugmentationFixture({ 'main.ts': "import { Missing } from './event';" }),
    directAugmentationFixture({ 'augment.ts':
      "import './event'; declare module './event' { interface Event { extra: Missing; } }" }),
  ];
  for (const request of cases) {
    const [program] = collectProgram(ts, request).programs;
    assert.equal(program.unaliased_augmented_import_bindings, undefined);
  }
});

test('withholds a direct augmentation with an unadmitted lookup in the selected trace', () => {
  const compiler = {
    ...ts,
    resolveModuleName(moduleName, importer, options, host, ...rest) {
      if (moduleName === './event') host.fileExists('/unadmitted-direct-augmentation/extra.ts');
      return ts.resolveModuleName(moduleName, importer, options, host, ...rest);
    },
  };
  const packet = collectProgram(compiler, directAugmentationFixture());
  const [program] = packet.programs;
  const selected = program.imports.find(row => row.importer === PROJECT + 'main.ts');
  assert.equal(selected.target, PROJECT + 'event.ts');
  assert.ok(packet.lookups.slice(selected.lookup_start, selected.lookup_end)
    .some(row => row.outcome === 'not_admitted'));
  assert.equal(program.unaliased_augmented_import_bindings, undefined);
});

test('unsupported authored direct imports preserve ordinary imports and other proofs', () => {
  const unsupported = [
    "import { Event } from './event' assert { type: 'json' };",
    "import { Event, type Other } from './event';",
    "import { Event, \\u006frdinary } from './event';",
    "import { Event /* λ */ } from './event';",
    `import { Event /* ${'x'.repeat(65536)} */ } from './event';`,
  ];
  for (const statement of unsupported) {
    const request = directAugmentationFixture({
      'main.ts': `${statement}\nimport { Model } from './model';`,
      'event.ts': 'export interface Event { present: boolean; } export interface Other {} export const ordinary = 1;',
      'model.ts': 'export interface Model {}',
      'model-augment.ts': "import './model'; declare module './model' { interface Model { extra: string; } }",
    }, ['main.ts', 'augment.ts', 'model-augment.ts']);
    const [program] = collectProgram(ts, request).programs;
    const ordinary = program.imports.find(row => row.importer === PROJECT + 'main.ts' && row.literal === './event');
    assert.equal(ordinary.target, PROJECT + 'event.ts');
    assert.deepEqual(program.unaliased_augmented_import_bindings.map(row => row.imported_name), ['Model']);
  }
});

test('a module-wide extra witness or physical class withholds only direct augmentation', () => {
  const cases = [
    directAugmentationFixture({
      'event.ts': 'export interface Event {} export interface Other {} export const ordinary = 1;',
      'other-augment.ts': "import './event'; declare module './event' { interface Other { other: string; } }",
    }, ['main.ts', 'augment.ts', 'other-augment.ts']),
    directAugmentationFixture({
      'event.ts': 'export class Event {} export interface Event {} export const ordinary = 1;',
    }),
  ];
  for (const request of cases) {
    const [program] = collectProgram(ts, request).programs;
    assert.equal(program.unaliased_augmented_import_bindings, undefined);
    assert.equal(program.imports.find(row => row.importer === PROJECT + 'main.ts').target, PROJECT + 'event.ts');
    assert.deepEqual(program.aliased_import_bindings.map(row => row.local_name), ['Borrowed']);
  }
});

test('direct augmentation does not trust an unrecorded config or declaration body', () => {
  const request = directAugmentationFixture({ 'main.ts': "import { Event } from './event';" });
  const input = path => request.sources.find(source => PROJECT + source.path === path).text;
  const missingConfigRead = {
    ...ts,
    getParsedCommandLineOfConfigFile(config, options, host) {
      return ts.getParsedCommandLineOfConfigFile(config, options, {
        ...host, readFile: filename => filename === config ? input(config) : host.readFile(filename),
      });
    },
  };
  const missingAugmentationRead = {
    ...ts,
    createProgram(options) {
      const expected = PROJECT + 'augment.ts';
      const host = options.host;
      return ts.createProgram({ ...options, host: {
        ...host,
        getSourceFile(filename, languageVersion, ...args) {
          if (filename === expected) return ts.createSourceFile(filename, input(expected), languageVersion, true);
          return host.getSourceFile(filename, languageVersion, ...args);
        },
      } });
    },
  };
  for (const [compiler, missing] of [[missingConfigRead, PROJECT + 'tsconfig.json'],
    [missingAugmentationRead, PROJECT + 'augment.ts']]) {
    const packet = collectProgram(compiler, request);
    assert.ok(!packet.lookups.some(row => row.path === missing && row.operation === 'read_file'));
    const [program] = packet.programs;
    assert.equal(program.imports.find(row => row.importer === PROJECT + 'main.ts').target, PROJECT + 'event.ts');
    assert.ok(program.source_files.some(row => row.path === PROJECT + 'augment.ts'));
    assert.equal(program.unaliased_augmented_import_bindings, undefined);
  }
});

test('retains module augmentation declarations alongside the exact physical import target', () => {
  const request = packet({
    'tsconfig.json': configuration({ files: ['main.ts', 'augment.ts'] }),
    'event.ts': 'export interface Event { value: number; }',
    'augment.ts': "import './event'; declare module './event' { interface Event { extra: boolean; } }",
    'main.ts': "import type { Event } from './event'; const event: Event = { value: 1, extra: true }; export const observed: boolean = event.extra;",
  });
  const result = collectProgram(ts, request);
  const program = result.programs[0];
  assert.deepEqual(program.configuration_diagnostics, []);
  assert.deepEqual(program.source_files.find(row => row.path === PROJECT + 'augment.ts'), {
    path: PROJECT + 'augment.ts', origin: 'project', content_hash: 'snapshot:augment.ts', file_id: 'file:augment.ts',
  });
  assert.ok(!program.diagnostics.some(row => row.code === 2322 || row.code === 2339));
  for (const importer of ['main.ts', 'augment.ts']) {
    const imported = program.imports.find(row => row.importer === PROJECT + importer);
    assert.ok(imported);
    assert.equal(imported.compiler_import, true);
    assert.equal(imported.target, PROJECT + 'event.ts');
    assert.deepEqual(imported.symbol_declaration_files, [PROJECT + 'augment.ts', PROJECT + 'event.ts']);
    assert.ok(program.configuration_lookup_end <= imported.lookup_start);
    assert.ok(imported.lookup_start < imported.lookup_end && imported.lookup_end <= program.lookup_end);
    const trace = result.lookups.slice(imported.lookup_start, imported.lookup_end);
    assert.ok(trace.every(row => row.outcome !== 'not_admitted'));
    assert.ok(trace.some(row => row.path === PROJECT + 'event.ts' && row.outcome === 'present'
      && row.content_hash === 'snapshot:event.ts'));
  }
});

test('observes exact imported unique-symbol keys for type imports and renamed aliases', () => {
  const main = "// λ😀 prefix\nimport type { Token } from './keys'; import { type Token as Renamed } from './keys';\n"
    + 'export type First = { [Token]?: true; }; export type Second = { [Renamed]?: never };';
  const target = 'export declare const Token: unique symbol;';
  const result = collectProgram(ts, packet({
    'tsconfig.json': configuration({ files: ['main.ts'] }), 'main.ts': main, 'keys.ts': target,
  }));
  const program = result.programs[0];
  assert.equal(program.imported_keys.length, 2);
  const slice = (text, range) => Buffer.from(text).subarray(range.start, range.end).toString();
  for (const key of program.imported_keys) {
    assert.equal(key.importer, PROJECT + 'main.ts');
    assert.equal(key.imported_name, 'Token');
    assert.ok(['Token', 'Renamed'].includes(key.local_name));
    assert.equal(slice(main, key.key_use), key.local_name);
    assert.equal(slice(main, key.bracketed_name), '[' + key.local_name + ']');
    assert.equal(slice(main, key.import_local_name), key.local_name);
    assert.equal(slice(main, key.imported_name_span), 'Token');
    assert.equal(slice(main, key.import_specifier), key.local_name === 'Token' ? 'Token' : 'type Token as Renamed');
    assert.equal(slice(main, key.property), key.local_name === 'Token' ? '[Token]?: true' : '[Renamed]?: never');
    assert.equal(key.module, './keys');
    assert.equal(key.target.path, PROJECT + 'keys.ts');
    assert.equal(slice(target, key.target.declaration), 'Token: unique symbol');
    assert.equal(slice(target, key.target.name), 'Token');
    assert.equal(slice(target, key.target.annotation), 'unique symbol');
    assert.ok(program.imports.some(row => row.statement_start === key.import_statement.start
      && row.statement_end === key.import_statement.end && row.compiler_import && row.target === key.target.path));
  }
});

test('refuses imported key observations for unsupported declarations, shadowing and re-exports', () => {
  for (const target of [
    'export declare let Token: unique symbol;',
    'export declare const Token: symbol;',
    "export const Token: unique symbol = Symbol('key');",
    'declare const Token: unique symbol; export { Token };',
    'export declare const Token: unique symbol; export declare const Token: unique symbol;',
  ]) {
    const result = collectProgram(ts, packet({ 'tsconfig.json': configuration({ files: ['main.ts'] }),
      'main.ts': "import type { Token } from './keys'; export type Shape = { [Token]?: true };", 'keys.ts': target }));
    assert.deepEqual(result.programs[0].imported_keys, [], target);
  }
  for (const main of [
    "import { Token } from './keys'; function shadow(Token: symbol) { type Shape = { [Token]?: true }; }",
    "import { Token } from './keys'; import { Token } from './keys'; export type Shape = { [Token]?: true };",
    "import * as Keys from './keys'; export type Shape = { [Keys.Token]?: true };",
    "import type { Token } from './barrel'; export type Shape = { [Token]?: true };",
  ]) {
    const result = collectProgram(ts, packet({ 'tsconfig.json': configuration({ files: ['main.ts'] }),
      'main.ts': main, 'keys.ts': 'export declare const Token: unique symbol;',
      'barrel.ts': "export { Token } from './keys';" }));
    assert.deepEqual(result.programs[0].imported_keys, [], main);
  }
});

test('bounds imported key names to the retained proof byte limit', () => {
  for (const [localBytes, importedBytes, expected] of [[256, 256, 1], [257, 256, 0], [256, 257, 0]]) {
    const local = 'L' + 'a'.repeat(localBytes - 1);
    const imported = 'R' + 'b'.repeat(importedBytes - 1);
    const main = `import type { ${imported} as ${local} } from './keys'; export type Shape = { readonly [${local}]?: true; };`;
    const result = collectProgram(ts, packet({ 'tsconfig.json': configuration({ files: ['main.ts'] }),
      'main.ts': main,
      'keys.ts': `export declare const ${imported}: unique symbol;` }));
    const observations = result.programs[0].imported_keys;
    assert.equal(observations.length, expected);
    if (expected) {
      assert.equal(Buffer.byteLength(observations[0].local_name), localBytes);
      assert.equal(Buffer.byteLength(observations[0].imported_name), importedBytes);
      assert.equal(Buffer.from(main).subarray(observations[0].property.start, observations[0].property.end).toString(),
        `readonly [${local}]?: true`);
    }
  }
});

test('keeps conflicting selected-program key targets separate for consumer refusal', () => {
  const request = packet({ 'tsconfig.json': configuration({ files: ['main.ts'] }),
    'main.ts': "import type { Token } from 'chosen'; export type Shape = { [Token]?: true };",
    'first.ts': 'export declare const Token: unique symbol;',
    'second.ts': 'export declare const Token: unique symbol;' });
  request.profiles = ['first', 'second'].map(name => ({ id: name, config_path: 'tsconfig.json',
    options_overrides: { baseUrl: '.', paths: { chosen: [name + '.ts'] } } }));
  const result = collectProgram(ts, request);
  assert.deepEqual(result.programs.map(program => program.imported_keys.map(key => key.target.path)),
    [[PROJECT + 'first.ts'], [PROJECT + 'second.ts']]);
});

const JSX_DECLARATIONS = 'interface IntrinsicElementAttributes { div: { id?: string }; input: {}; button: {} }\n'
  + 'type NativeElements = { [K in keyof IntrinsicElementAttributes]: IntrinsicElementAttributes[K] };\n'
  + 'declare namespace JSX { interface Element {} interface IntrinsicElements extends NativeElements { [name: string]: any } }';

function jsxPacket(main, extra = {}, overrides = {}) {
  return packet({
    'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noLib: true,
      types: [], jsx: 'preserve', noEmit: true, ...overrides }, files: ['main.tsx', 'jsx.d.ts'] }),
    'main.tsx': main, 'jsx.d.ts': JSX_DECLARATIONS, ...extra,
  });
}

test('observes inherited JSX intrinsic properties and distinct lexical component declarations without runtime execution', () => {
  const main = 'export {}; const div = 123; const Foo = () => null; const a = <div id="a"/>; const b = <Foo/>;\n'
    + '{ const Foo = () => null; const c = <Foo></Foo>; }';
  const request = jsxPacket(main);
  const program = collectProgram(ts, request).programs[0];
  const rows = program.jsx_bindings;
  assert.equal(rows.length, 3);
  const slice = (text, range) => Buffer.from(text).subarray(range.start, range.end).toString();
  assert.deepEqual(rows.map(row => [row.kind, row.name]), [['intrinsic', 'div'], ['component', 'Foo'], ['component', 'Foo']]);
  assert.equal(rows[0].target.path, PROJECT + 'jsx.d.ts');
  assert.equal(slice(JSX_DECLARATIONS, rows[0].target.declaration), 'div: { id?: string }');
  assert.equal(slice(JSX_DECLARATIONS, rows[0].target.name), 'div');
  assert.notDeepEqual(rows[1].target.declaration, rows[2].target.declaration);
  assert.equal(slice(main, rows[2].element), '<Foo></Foo>');
  for (const row of rows) {
    assert.equal(row.source, PROJECT + 'main.tsx');
    assert.equal(slice(main, row.tag), row.name);
    assert.ok(!Object.hasOwn(row, 'factory') && !Object.hasOwn(row, 'calls'));
  }
});

test('keeps JSX source bindings with an unset JSX option while retaining compiler diagnostics', () => {
  const main = 'export {}; const Foo = () => null; const a = <Foo/>; const b = <div/>;';
  const preserve = collectProgram(ts, jsxPacket(main)).programs[0];
  const unset = collectProgram(ts, jsxPacket(main, {}, { jsx: undefined })).programs[0];
  assert.equal(preserve.effective_options.jsx, ts.JsxEmit.Preserve);
  assert.equal(unset.effective_options.jsx, undefined);
  assert.deepEqual(unset.jsx_bindings, preserve.jsx_bindings);
  assert.equal(unset.jsx_bindings.length, 2);
  assert.ok(!preserve.diagnostics.some(row => row.code === 17004));
  assert.ok(unset.diagnostics.some(row => row.code === 17004));
});

test('refuses ambiguous, imported, nonconstant and unsupported JSX tag targets without lexical intrinsic fallback', () => {
  const refusers = [
    'export {}; const Foo = () => null; const Foo = () => null; const a = <Foo/>;',
    'export {}; let Foo = () => null; const a = <Foo/>;',
    'export {}; var Foo = () => null; const a = <Foo/>;',
    'export {}; function Foo() { return null; } const a = <Foo/>;',
    'export {}; function outer(Foo: any) { return <Foo/>; }',
    'export {}; const a = <Missing/>;',
    'export {}; const notDeclared = () => null; const a = <notDeclared/>;',
    'export {}; const Foo = () => null; const a = <Foo.Member/>;',
    'export {}; const Foo = () => null; const a = <Foo></Missing>;',
    'export {}; const F\\u006fo = () => null; const a = <Foo/>;',
    "import { Foo } from './other'; const a = <Foo/>;",
  ];
  for (const main of refusers) {
    assert.deepEqual(collectProgram(ts, jsxPacket(main, { 'other.ts': 'export const Foo = () => null;' }))
      .programs[0].jsx_bindings, [], main);
  }
  for (const options of [{ noEmit: false }, { jsx: 'react' }]) {
    assert.deepEqual(collectProgram(ts, jsxPacket('const Foo = () => null; const a = <Foo/>;', {}, options))
      .programs[0].jsx_bindings, []);
  }
  const noNamespace = jsxPacket('export {}; const div = () => null; const a = <div/>;', { 'jsx.d.ts': 'export {};' });
  assert.deepEqual(collectProgram(ts, noNamespace).programs[0].jsx_bindings, []);
});

test('preserves normalized Unicode JSX ranges and enforces canonical name byte limits', () => {
  const source = '\uFEFF// λ🙂 inert prefix\nexport {}; const Δ = () => null; const view = <Δ/>;';
  // Program packets carry decoded scalar text even when the original source was UTF-16.
  for (const text of [source, Buffer.from(source, 'utf16le').toString('utf16le')]) {
    const row = collectProgram(ts, jsxPacket(text)).programs[0].jsx_bindings[0];
    assert.ok(row);
    const slice = range => Buffer.from(text).subarray(range.start, range.end).toString();
    assert.equal(slice(row.element), '<Δ/>');
    assert.equal(slice(row.tag), 'Δ');
    assert.equal(slice(row.target.name), 'Δ');
    assert.equal(slice(row.target.declaration), 'Δ = () => null');
    assert.equal(row.tag.start, Buffer.byteLength(text.slice(0, text.indexOf('<Δ/>') + 1)));
  }
  for (const bytes of [256, 257]) {
    const name = 'F' + 'o'.repeat(bytes - 1);
    const rows = collectProgram(ts, jsxPacket(`export {}; const ${name} = () => null; const a = <${name}/>;`))
      .programs[0].jsx_bindings;
    assert.equal(rows.length, bytes === 256 ? 1 : 0);
  }
});

test('enforces exact JSX output admission and an explicit per-program row limit', () => {
  const main = 'export {}; const Foo = () => null; const a = <Foo/>; const b = <div/>;';
  const baseline = collectProgram(ts, jsxPacket(main));
  const exact = jsxPacket(main);
  exact.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(baseline));
  assert.deepEqual(collectProgram(ts, exact), baseline);
  exact.limits.max_output_bytes--;
  assert.throws(() => collectProgram(ts, exact), error => error.code === 'output_limit');
  const oversized = jsxPacket('export {}; const Foo = () => null; ' + '(<Foo/>);'.repeat(4097));
  oversized.limits.max_output_bytes = 16 * 1024 * 1024;
  assert.throws(() => collectProgram(ts, oversized), error => error.code === 'output_limit');
});

test('keeps missing dependencies and outside-root probes not admitted', () => {
  const request = packet({
    'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noLib: true,
      types: ['node'] }, files: ['main.ts'] }),
    'main.ts': "import 'unadmitted-package'; import './missing'; import '/outside/capture';",
  });
  const result = collectProgram(ts, request);
  assert.ok(result.lookups.some(row => row.path.includes('/node_modules') && row.outcome === 'not_admitted'));
  assert.ok(result.lookups.some(row => (row.path === '/outside' || row.path.startsWith('/outside/')) && row.outcome === 'not_admitted'));
  assert.ok(result.lookups.some(row => row.path === PROJECT + 'missing.ts' && row.outcome === 'known_absent'));
  assert.ok(result.programs[0].imports.every(row => row.target === undefined));
  assert.ok(result.programs[0].diagnostics.some(row => row.category === 'error'));
  assert.ok(result.lookups.filter(row => row.outcome !== 'present').every(row => !Object.hasOwn(row, 'content_hash')));
});

test('keeps missing explicit roots in the selected program with negative evidence', () => {
  const result = collectProgram(ts, packet({ 'tsconfig.json': configuration({ files: ['missing.ts'] }) }));
  assert.deepEqual(result.programs[0].root_files, [PROJECT + 'missing.ts']);
  assert.deepEqual(result.programs[0].source_files, []);
  assert.ok(result.programs[0].diagnostics.some(row => row.code === 6053));
  assert.ok(result.lookups.some(row => row.path === PROJECT + 'missing.ts' && row.outcome === 'known_absent'));
});

test('uses only supplied compiler declarations and preserves their distinct origin', () => {
  const text = fs.readFileSync(path.join(compilerDirectory, 'lib', 'lib.es5.d.ts'), 'utf8');
  const request = packet({ 'tsconfig.json': JSON.stringify({ compilerOptions: { lib: ['es5'], types: [] }, files: ['main.ts'] }),
    'main.ts': 'export const value: number = 1;' });
  request.libraries = [{ path: 'lib/lib.es5.d.ts', text, content_hash: 'admitted-lib-es5' }];
  const result = collectProgram(ts, request);
  const library = result.programs[0].source_files.find(row => row.origin === 'compiler_library');
  assert.deepEqual(library, { path: TOOL + 'lib/lib.es5.d.ts', origin: 'compiler_library', content_hash: 'admitted-lib-es5' });
  assert.ok(result.lookups.some(row => row.path === library.path && row.outcome === 'present' && row.content_hash === library.content_hash));
});

test('records repeated imports and isolated profiles without inventing target equality', () => {
  const request = simple();
  request.sources.find(row => row.path === 'src/main.ts').text = "import {value} from '../outside/dep'; import {value as again} from '../outside/dep';";
  request.profiles.push({ id: 'second', config_path: 'tsconfig.json', options_overrides: { strict: true } });
  const result = collectProgram(ts, request);
  assert.equal(result.programs.length, 2);
  assert.equal(result.programs[0].lookup_end, result.programs[1].lookup_start);
  assert.equal(result.programs[1].lookup_end, result.lookups.length);
  for (const program of result.programs) {
    assert.equal(program.imports.length, 2);
    for (const row of program.imports) {
      assert.equal(row.target, PROJECT + 'outside/dep.ts');
      assert.equal(row.compiler_import, true);
      assert.ok(program.lookup_start <= row.lookup_start && row.lookup_start <= row.lookup_end && row.lookup_end <= program.lookup_end);
    }
  }
});

test('enforces exact lookup/output limits and refuses program/file exhaustion without partial success', () => {
  const baseline = collectProgram(ts, simple());
  const exact = simple();
  exact.limits.max_lookups = baseline.lookups.length;
  exact.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(baseline));
  assert.deepEqual(collectProgram(ts, exact), baseline);
  for (const [key, value, code] of [
    ['max_lookups', baseline.lookups.length - 1, 'lookup_limit'],
    ['max_output_bytes', Buffer.byteLength(JSON.stringify(baseline)) - 1, 'output_limit'],
    ['max_program_files', 1, 'program_file_limit'],
  ]) {
    const request = simple(); request.limits[key] = value;
    assert.throws(() => collectProgram(ts, request), error => error.code === code);
  }
  const request = simple();
  request.profiles.push({ ...request.profiles[0], id: 'second' }); request.limits.max_programs = 1;
  assert.throws(() => collectProgram(ts, request), error => error.code === 'program_limit');
});

test('interned lookup admission bounds ordered occurrences and expanded JSON independently', () => {
  const request = simple();
  request.limits.max_lookups = 100_001;
  assert.throws(() => collectProgram(ts, request), { code: 'invalid_request' });
  request.limits.max_lookups = 100_000;
  for (const invalid of [null, true, 'literal', [], {}]) {
    assert.throws(() => collectProgram(ts, { ...request, lookup_encoding: invalid }),
      { code: 'invalid_request', message: 'unsupported lookup encoding' });
  }
  request.lookup_encoding = 'interned';
  request.limits.max_lookups = 131_072;
  assert.equal(collectProgram(ts, request).lookup_encoding, 'interned');
  request.limits.max_lookups++;
  assert.throws(() => collectProgram(ts, request), { code: 'invalid_request' });

  const filename = PROJECT + 'a'.repeat(3900);
  const row = { operation: 'file_exists', path: filename, outcome: 'known_absent' };
  const perLookup = Buffer.byteLength(JSON.stringify(row)) + 1;
  const fit = Math.floor((32 * 1024 * 1024 - 1) / perLookup);
  let attempted = 0;
  const repeating = Object.create(ts, {
    getParsedCommandLineOfConfigFile: { value: (_config, _options, host) => {
      while (attempted <= fit) {
        attempted++;
        assert.equal(host.fileExists(filename), false);
      }
      assert.fail('lookup limit accepted the over-bound occurrence');
    } },
  });

  request.limits.max_lookups = 3;
  assert.throws(() => collectProgram(repeating, request), { code: 'lookup_limit', message: 'compiler lookup limit exceeded' });
  assert.equal(attempted, 4);
  attempted = 0;
  request.limits.max_lookups = 131_072;
  assert.throws(() => collectProgram(repeating, request),
    { code: 'lookup_limit', message: 'expanded compiler lookup JSON exceeds its bound' });
  assert.equal(attempted, fit + 1);
});

test('rejects malformed packets, collisions, unknown options and compiler identity changes', () => {
  const cases = [
    request => { request.unrecognized = true; },
    request => { request.profiles[0].config_path = '../tsconfig.json'; },
    request => { request.sources.push({ ...request.sources[0], path: 'TSCONFIG.JSON' }); },
    request => { request.compiler.version = '5.9.3'; },
    request => { request.profiles[0].options_overrides = { unknownCompilerOption: true }; },
    request => { request.profiles[0].options_overrides = { plugins: [{ name: './must-not-load.cjs' }] }; },
  ];
  for (const mutate of cases) { const request = simple(); mutate(request); assert.throws(() => collectProgram(ts, request)); }
  assert.throws(() => collectProgram({ ...ts, version: '5.9.3' }, simple()), error => error.code === 'compiler_identity');
});

function libraryPacket(main, extra = {}) {
  const request = packet({
    'tsconfig.json': JSON.stringify({ compilerOptions: { lib: ['esnext'], types: [], noEmit: true },
      files: ['main.ts', ...Object.keys(extra)] }),
    'main.ts': main, ...extra,
  });
  request.libraries = fs.readdirSync(path.join(compilerDirectory, 'lib'))
    .filter(name => /^lib.*\.d\.ts$/.test(name)).map(name => ({ path: 'lib/' + name,
      text: fs.readFileSync(path.join(compilerDirectory, 'lib', name), 'utf8'), content_hash: 'admitted:' + name }));
  return request;
}

test('observes exact ambient library Symbol members and keeps duplicate written sites separate', () => {
  const names = ['asyncIterator', 'hasInstance', 'isConcatSpreadable', 'iterator', 'match', 'matchAll',
    'replace', 'search', 'species', 'split', 'toPrimitive', 'toStringTag', 'unscopables'];
  const source = 'export {}; const object = {'
    + [...names, 'iterator'].map(name => `[Symbol.${name}]: 1`).join(',') + '};';
  const request = libraryPacket(source);
  request.profiles.push({ ...request.profiles[0], id: 'second' });
  const result = collectProgram(ts, request);
  for (const program of result.programs) {
    assert.deepEqual(program.library_keys.map(row => row.name), [...names, 'iterator']);
    assert.equal(new Set(program.library_keys.map(row => row.property.start)).size, 14);
    for (const row of program.library_keys) {
      const slice = (text, range) => Buffer.from(text).subarray(range.start, range.end).toString();
      const receiver = request.libraries.find(item => TOOL + item.path === row.receiver_target.path);
      const target = request.libraries.find(item => TOOL + item.path === row.target.path);
      assert.equal(row.source, PROJECT + 'main.ts');
      assert.equal(slice(source, row.property), `[Symbol.${row.name}]: 1`);
      assert.equal(slice(source, row.bracketed_name), `[Symbol.${row.name}]`);
      assert.equal(slice(source, row.receiver), 'Symbol');
      assert.equal(slice(source, row.member), row.name);
      assert.equal(slice(receiver.text, row.receiver_target.declaration), 'Symbol: SymbolConstructor');
      assert.equal(slice(receiver.text, row.receiver_target.annotation), 'SymbolConstructor');
      assert.equal(slice(target.text, row.target.declaration), `readonly ${row.name}: unique symbol`);
      assert.equal(slice(target.text, row.target.name), row.name);
      assert.equal(slice(target.text, row.target.annotation), 'unique symbol');
      assert.ok([row.receiver_target.path, row.target.path].every(filename => program.source_files
        .some(member => member.path === filename && member.origin === 'compiler_library' && !member.file_id)));
    }
  }
  assert.deepEqual(result.programs[0].library_keys, result.programs[1].library_keys);
});

test('refuses project Symbol shadows and global constructor or Symbol augmentations', () => {
  const refusers = [
    'export {}; const Symbol = { iterator: 1 }; const object = {[Symbol.iterator]: 1};',
    'export {}; function run(Symbol: any) { return {[Symbol.iterator]: 1}; }',
    'declare var Symbol: SymbolConstructor; const object = {[Symbol.iterator]: 1};',
    'interface SymbolConstructor { readonly added: unique symbol; } const object = {[Symbol.iterator]: 1};',
    'interface Symbol { added: unknown; } const object = {[Symbol.iterator]: 1};',
    'export {}; declare global { interface SymbolConstructor { readonly added: unique symbol; } } '
      + 'const object = {[Symbol.iterator]: 1};',
  ];
  for (const main of refusers) {
    assert.deepEqual(collectProgram(ts, libraryPacket(main)).programs[0].library_keys, [], main);
  }
});

test('refuses ambiguous nonreadonly and nonunique library members without fallback', () => {
  for (const replacement of ['iterator: unique symbol;', 'readonly iterator: symbol;',
    'readonly iterator: unique symbol; readonly iterator: unique symbol;']) {
    const request = libraryPacket('const object = {[Symbol.iterator]: 1};');
    const library = request.libraries.find(row => row.path === 'lib/lib.es2015.iterable.d.ts');
    assert.ok(library.text.includes('readonly iterator: unique symbol;'));
    library.text = library.text.replace('readonly iterator: unique symbol;', replacement);
    assert.deepEqual(collectProgram(ts, request).programs[0].library_keys, [], replacement);
  }
  const missing = libraryPacket('const object = {[Symbol.iterator]: 1};');
  missing.libraries = missing.libraries.filter(row => row.path === 'lib/lib.es5.d.ts');
  assert.deepEqual(collectProgram(ts, missing).programs[0].library_keys, []);
});

test('restricts library keys to direct unescaped computed PropertyAssignments', () => {
  const source = String.raw`export {}; const object = {
    [Symbol.iterator](): void {}, [Symbol['iterator']]: 1, [(Symbol).iterator]: 1,
    [Symbol.iterator()]: 1, [Symbol?.iterator]: 1, [S\u0079mbol.iterator]: 1,
    [Symbol.iter\u0061tor]: 1, [Symbol.for]: 1, ['Symbol.iterator']: 1
  }; type Shape = { [Symbol.iterator]: unknown };`;
  assert.deepEqual(collectProgram(ts, libraryPacket(source)).programs[0].library_keys, []);
});

test('preserves Unicode physical ranges and exact library output admission', () => {
  const source = '\uFEFF/* λ🙂 */ const object = {[ Symbol /*receiver*/ . iterator ]: 1};';
  const request = libraryPacket(source);
  const baseline = collectProgram(ts, request);
  const row = baseline.programs[0].library_keys[0];
  assert.ok(row);
  assert.equal(Buffer.from(source).subarray(row.property.start, row.property.end).toString(),
    '[ Symbol /*receiver*/ . iterator ]: 1');
  assert.equal(row.receiver.start, Buffer.byteLength(source.slice(0, source.indexOf('Symbol'))));
  assert.notEqual(row.receiver.start, source.indexOf('Symbol'));
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(baseline));
  assert.deepEqual(collectProgram(ts, request), baseline);
  request.limits.max_output_bytes--;
  assert.throws(() => collectProgram(ts, request), error => error.code === 'output_limit');
  const oversized = libraryPacket('const object = {' + '[Symbol.iterator]:1,'.repeat(4097) + '};');
  oversized.limits.max_output_bytes = 16 * 1024 * 1024;
  assert.throws(() => collectProgram(ts, oversized), error => error.code === 'output_limit');
});

test('observes exact same-file Symbol const keys across captures closures and forward declarations', () => {
  const source = `export {}; const key = Symbol('root'); const first = {[key]: 1};
    function outer(){ const key = Symbol(); return () => ({[key]: 2}); }
    function forward(){ return {[later]: 3}; } const later = Symbol();`;
  const request = libraryPacket(source);
  request.profiles.push({ ...request.profiles[0], id: 'strict', options_overrides: { strict: true } });
  const result = collectProgram(ts, request);
  const rows = result.programs[0].local_keys;
  assert.deepEqual(rows.map(row => row.name), ['key', 'key', 'later']);
  assert.notDeepEqual(rows[0].declaration, rows[1].declaration);
  assert.ok(rows[2].property.start < rows[2].declaration.start, 'forward lexical captures are permitted');
  const text = range => Buffer.from(source).subarray(range.start, range.end).toString();
  for (const row of rows) {
    assert.equal(row.source, PROJECT + 'main.ts');
    assert.equal(text(row.bracketed_name), `[${row.name}]`);
    assert.equal(text(row.key_use), row.name);
    assert.equal(text(row.declaration_name), row.name);
    assert.equal(text(row.callee), 'Symbol');
    assert.ok(text(row.initializer).startsWith('Symbol('));
    assert.ok(text(row.declaration).startsWith(row.name + ' = Symbol('));
    assert.ok(result.programs[0].source_files.some(member => member.path === row.receiver_target.path
      && member.origin === 'compiler_library'));
  }
  assert.deepEqual(result.programs[1].local_keys, rows);
});

test('refuses every direct write to the selected Symbol key or ambient callee', () => {
  for (const write of [
    'key = Symbol();', 'key += 1;', 'key++;', '++key;', '[key] = values;',
    '({member: key} = values);', '({key} = values);', 'for (key of values) {}',
    'Symbol = other;', 'globalThis.Symbol = other;',
  ]) {
    const source = `export {}; const key = Symbol(); ${write} const object = {[key]: 1};`;
    assert.deepEqual(collectProgram(ts, libraryPacket(source)).programs[0].local_keys, [], write);
  }
  const unrelated = `export {}; const key = Symbol(); function f(key: any){key = 1;}
    const object = {[key]: 1};`;
  assert.equal(collectProgram(ts, libraryPacket(unrelated)).programs[0].local_keys.length, 1);
});

test('refuses local key shadows aliases duplicates annotations and nonlibrary Symbol receivers', () => {
  const refusers = [
    'export {}; let key = Symbol(); const object = {[key]:1};',
    'export {}; var key = Symbol(); const object = {[key]:1};',
    'export {}; const key: unique symbol = Symbol(); const object = {[key]:1};',
    'export {}; const key = Symbol(); const alias = key; const object = {[alias]:1};',
    'export {}; const key = Symbol.for("key"); const object = {[key]:1};',
    'export {}; const key = (Symbol)(); const object = {[key]:1};',
    'export {}; const key = (Symbol()); const object = {[key]:1};',
    'export {}; const key = Symbol?.(); const object = {[key]:1};',
    'export {}; const key = new Symbol(); const object = {[key]:1};',
    'export {}; const key = Symbol(); const key = Symbol(); const object = {[key]:1};',
    'export {}; const key = Symbol(); function key(){} const object = {[key]:1};',
    String.raw`export {}; const key = Symbol(); const k\u0065y = Symbol(); const object = {[key]:1};`,
    'export {}; const Symbol = () => 1; const key = Symbol(); const object = {[key]:1};',
    'export {}; function f(Symbol: any){const key = Symbol(); return {[key]:1};}',
    'export {}; const key = Symbol(); function f(key: any){return {[key]:1};}',
    "import {key} from './peer'; const object = {[key]:1};",
  ];
  for (const source of refusers) {
    assert.deepEqual(collectProgram(ts, libraryPacket(source, { 'peer.ts': 'export const key = Symbol();' }))
      .programs[0].local_keys, [], source);
  }
});

test('restricts local observations to direct bare computed object PropertyAssignments', () => {
  const source = String.raw`export {}; const key = Symbol();
    const object = {[key](){}, [(key)]:1, [key.description]:1, [k\u0065y]:1};
    type TypeShape = {[key]:unknown}; class C { [key]=1; }`;
  const result = collectProgram(ts, libraryPacket(source));
  assert.deepEqual(result.programs[0].local_keys, []);
  assert.deepEqual(result.programs[0].library_keys, []);
});

test('preserves decoded UTF8 local key ranges and independent same-name lexical bindings', () => {
  const source = '\uFEFF/* λ🙂 */ export {}; const κ = Symbol("label"); '
    + 'const first = {[ /*key*/ κ ]:1}; {const κ = Symbol(); const second = {[κ]:2};}';
  const rows = collectProgram(ts, libraryPacket(source)).programs[0].local_keys;
  assert.equal(rows.length, 2);
  assert.deepEqual(rows.map(row => row.name), ['κ', 'κ']);
  assert.notDeepEqual(rows[0].declaration, rows[1].declaration);
  for (const row of rows) {
    assert.equal(Buffer.from(source).subarray(row.key_use.start, row.key_use.end).toString(), 'κ');
    assert.equal(row.key_use.end - row.key_use.start, 2);
  }
  assert.notEqual(rows[0].key_use.start, source.indexOf('κ ]'));
});

test('enforces exact local key output bytes and the explicit row cap', () => {
  const source = 'export {}; const key = Symbol(); const object = {[key]:1};';
  const request = libraryPacket(source);
  const result = collectProgram(ts, request);
  assert.equal(result.programs[0].local_keys.length, 1);
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(result));
  assert.deepEqual(collectProgram(ts, request), result);
  request.limits.max_output_bytes--;
  assert.throws(() => collectProgram(ts, request), error => error.code === 'output_limit');
  const oversized = libraryPacket('const key = Symbol(); const objects = [' + '({[key]:1}),'.repeat(4097) + '];');
  oversized.limits.max_output_bytes = 16 * 1024 * 1024;
  assert.throws(() => collectProgram(ts, oversized), error => error.code === 'output_limit');
});

test('CLI uses fixed compiler layout and returns one typed JSON result or fatal failure', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'rootlight-typescript-driver-'));
  try {
    fs.mkdirSync(path.join(directory, 'compiler', 'lib'), { recursive: true });
    fs.copyFileSync(compilerPath, path.join(directory, 'compiler', 'lib', 'typescript.js'));
    fs.copyFileSync(path.join(__dirname, '..', 'typescript-program-driver.cjs'), path.join(directory, 'driver.cjs'));
    const request = simple();
    const result = spawnSync(process.execPath, [path.join(directory, 'driver.cjs')], { input: JSON.stringify(request), encoding: 'utf8', env: {} });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.equal(JSON.parse(result.stdout).schema, 'rootlight.typescript_program_result/1');
    assert.equal(Buffer.byteLength(result.stdout), 2641);
    assert.equal(createHash('sha256').update(result.stdout).digest('hex'), 'dfcba588a1950f6a8926b6fd689512c2c3bbfc1faa8374774ece780331b7f207');
    request.lookup_encoding = 'interned';
    const interned = spawnSync(process.execPath, [path.join(directory, 'driver.cjs')], { input: JSON.stringify(request), encoding: 'utf8', env: {} });
    assert.equal(interned.status, 0, interned.stderr);
    assert.equal(interned.stderr, '');
    const resultWithIndices = JSON.parse(interned.stdout);
    assert.equal(resultWithIndices.lookup_encoding, 'interned');
    assert.equal(interned.stdout, JSON.stringify(resultWithIndices));
    const failed = spawnSync(process.execPath, [path.join(directory, 'driver.cjs')], { input: '{broken', encoding: 'utf8', env: {} });
    assert.equal(failed.status, 1);
    assert.equal(failed.stderr, '');
    assert.equal(JSON.parse(failed.stdout).schema, 'rootlight.typescript_program_failure/1');
  } finally {
    assert.equal(path.dirname(path.resolve(directory)), path.resolve(os.tmpdir()));
    fs.rmSync(directory, { recursive: true });
  }
});


test('property declarations retain same-program Field slots beside call and index signatures', () => {
  const contract = '// λ😀\nexport interface Factory { (value: number): number; build: (value: number) => number; [key: string]: any }';
  const main = "// λ😀\nimport factory from './factory'; const result = factory.build(1); export function build(value: number) { return value }";
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noEmit: true, noLib: true, types: [] }, files: ['consumer.ts'] }),
    'contract.ts': contract, 'factory.ts': "import type { Factory } from './contract'; declare const factory: Factory; export default factory;", 'consumer.ts': main });
  const result = collectProgram(ts, request);
  const rows = result.programs[0].property_bindings;
  assert.equal(rows.length, 1);
  const row = rows[0];
  assert.equal(row.source, PROJECT + 'consumer.ts');
  assert.equal(row.kind, 'property_signature');
  assert.equal(row.name, 'build');
  assert.equal(row.target.path, PROJECT + 'contract.ts');
  assert.equal(Buffer.from(main).subarray(row.access.start, row.access.end).toString(), 'factory.build');
  assert.equal(Buffer.from(main).subarray(row.receiver.start, row.receiver.end).toString(), 'factory');
  assert.equal(Buffer.from(main).subarray(row.member.start, row.member.end).toString(), 'build');
  assert.equal(Buffer.from(contract).subarray(row.target.declaration.start, row.target.declaration.end).toString(), 'build: (value: number) => number');
  assert.notEqual(row.member.start, main.indexOf('factory.build') + 'factory.'.length);
  assert.deepEqual(Object.keys(row.target).sort(), ['declaration', 'name', 'path']);
  assert.equal(row.call_target, undefined, 'a property signature supplies no runtime implementation');
});

test('property proof observations follow renamed source and Unicode member identities', () => {
  const main = "// 😀 λ\nimport supply from './supply'; export const result = supply.製造(1)";
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noEmit: true, noLib: true, types: [] }, files: ['use.ts'] }),
    'api.ts': '// 😀\nexport interface Producer { 製造: (value: number) => number }',
    'supply.ts': "import type { Producer } from './api'; declare const supply: Producer; export default supply;", 'use.ts': main });
  const row = collectProgram(ts, request).programs[0].property_bindings[0];
  assert.equal(row.name, '製造'); assert.equal(row.target.path, PROJECT + 'api.ts');
  assert.equal(Buffer.from(main).subarray(row.member.start, row.member.end).toString(), '製造');
});

test('property observations refuse index fallback, unresolved, union, competing intersection and merged targets', () => {
  for (const declarations of [
    'interface Factory { [key: string]: (value: number) => number } declare const factory: Factory;',
    'declare const factory: any;',
    'declare const factory: unknown;',
    'interface A { build: (value: number) => number } interface B { build: (value: number) => number } declare const factory: A | B;',
    'interface A { build: (value: number) => number } interface B { build: (value: number) => number } declare const factory: A & B;',
    'interface Factory { build: (value: number) => number } interface Factory { build: (value: number) => number } declare const factory: Factory;',
  ]) {
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }),
      'main.ts': declarations + ' factory.build(1);' });
    assert.equal(collectProgram(ts, request).programs[0].property_bindings, undefined, declarations);
  }
});

test('property observations refuse transient mapped and instantiated symbols beside a direct field', () => {
  const main = 'interface Slot { build: (value: number) => number } '
    + 'interface Generic<T> { build: (value: T) => T } '
    + 'type Copy<T> = { [K in keyof T]: T[K] }; '
    + 'declare const direct: Slot; declare const mapped: Copy<Slot>; declare const instantiated: Generic<number>; '
    + 'direct.build(1); mapped.build(1); instantiated.build(1);';
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
  const rows = collectProgram(ts, request).programs[0].property_bindings;
  assert.equal(rows.length, 1);
  assert.equal(Buffer.from(main).subarray(rows[0].access.start, rows[0].access.end).toString(), 'direct.build');
});

test('fixed literal tuple selection retains only its single type-preserving written property', () => {
  const filename = 'main.ts';
  const main = [
    '// 😀',
    'interface Array<T> { readonly length: number; [n: number]: T }',
    'type Keep<T> = { [K in keyof T]: T[K] };',
    'type KeepTuple<T> = { [K in keyof T]: T[K] extends () => number ? T[K] : Keep<T[K]> };',
    'declare const tuple: KeepTuple<[number, string, { mark: number }, () => number]>;',
    'tuple[2].mark++; tuple[2].mark; tuple[3].mark;',
    'declare const index: 2; tuple[index].mark; tuple?.[2].mark; tuple[2]?.mark;',
    'tuple[0x2].mark; tuple[2]. /* separator */ mark;',
    'declare const array: Array<Keep<{ mark: number }>>; array[2].mark;',
    'declare const optional: KeepTuple<[number, string, { mark?: number }]>; optional[2].mark;',
    'declare const optionalSlot: KeepTuple<[number, string, { mark: number }?]>; optionalSlot[2].mark;',
    'declare const ambiguous: KeepTuple<[number, string, { mark: number } | { mark: number; extra: true }]>; ambiguous[2].mark;',
    'declare const unknown: KeepTuple<[number, string, unknown]>; unknown[2].mark;',
    'type TupleOf<T> = [number, string, { mark: T }];',
    'declare const generic: KeepTuple<TupleOf<number>>; generic[2].mark;',
    'type Show<T> = { [K in keyof T]: string }; type ShowTuple<T> = { [K in keyof T]: Show<T[K]> };',
    'declare const display: ShowTuple<[number, string, { mark: number }]>; display[2].mark;',
    "type Rename<T> = { [K in keyof T as K extends 'original' ? 'mark' : K]: T[K] };",
    'type RenameTuple<T> = { [K in keyof T]: Rename<T[K]> };',
    'declare const alias: RenameTuple<[number, string, { original: number }]>; alias[2].mark;',
    'declare const stacked: KeepTuple<KeepTuple<[number, string, { mark: number }]>>; stacked[2].mark;',
  ].join('\n');
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: {
    noEmit: true, noLib: true, strict: true, types: [],
  }, files: [filename] }), [filename]: main });
  const [program] = collectProgram(ts, request).programs;
  const bytes = Buffer.from(main);
  const declaration = bytes.indexOf('mark: number');
  const accessText = 'tuple[2].mark';
  const first = bytes.indexOf(accessText);
  const second = bytes.indexOf(accessText, first + accessText.length);
  assert.deepEqual(program.property_bindings, [first, second].map(start => ({ source: PROJECT + filename,
    kind: 'property_signature', name: 'mark', access: { start, end: start + 13 },
    receiver: { start, end: start + 8 }, member: { start: start + 9, end: start + 13 },
    target: { path: PROJECT + filename, declaration: { start: declaration, end: declaration + 12 },
      name: { start: declaration, end: declaration + 4 } },
  })));
  assert.ok(program.diagnostics.some(row => row.code === 2339
    && row.message === "Property 'mark' does not exist on type '() => number'."));

  const wrapped = Object.create(ts);
  Object.defineProperty(wrapped, 'createProgram', { value(...args) {
    const program = ts.createProgram(...args);
    const checker = program.getTypeChecker();
    const rootSymbols = checker.getRootSymbols;
    checker.getRootSymbols = symbol => {
      const roots = rootSymbols(symbol);
      return symbol.getName() === 'mark' && symbol.flags & ts.SymbolFlags.Transient ? [...roots, ...roots] : roots;
    };
    return program;
  } });
  assert.equal(collectProgram(wrapped, request).programs[0].property_bindings, undefined);
});

test('parameter properties retain whole declarations for Class this and direct instances', () => {
  for (const filename of ['main.ts', 'main.tsx']) {
    const main = '// λ😀\nclass Parcel { explicit = 1; '
      + 'constructor(public badge: number = 7, readonly stamp = false) {} '
      + 'read() { return this.badge; } mark() { return this.stamp; } } '
      + 'const parcel: Parcel = new Parcel(); parcel.badge; parcel.stamp; parcel.explicit; '
      + 'declare const erased: any; erased.badge; function local(badge: number) { return badge; }';
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: [filename] }), [filename]: main });
    const [program] = collectProgram(ts, request).programs;
    const rows = program.property_bindings || [];
    assert.deepEqual(rows.map(row => Buffer.from(main).subarray(row.access.start, row.access.end).toString()),
      ['this.badge', 'this.stamp', 'parcel.badge', 'parcel.stamp', 'parcel.explicit']);
    const declarations = { badge: 'public badge: number = 7', stamp: 'readonly stamp = false', explicit: 'explicit = 1' };
    for (const row of rows) {
      assert.equal(row.kind, row.name === 'explicit' ? 'instance_property_declaration' : 'parameter_property');
      assert.equal(row.source, PROJECT + filename);
      assert.equal(row.target.path, PROJECT + filename);
      const declaration = declarations[row.name];
      assert.equal(Buffer.from(main).subarray(row.target.declaration.start, row.target.declaration.end).toString(), declaration);
      assert.equal(Buffer.from(main).subarray(row.target.name.start, row.target.name.end).toString(), row.name);
      assert.equal(Buffer.from(main).subarray(row.member.start, row.member.end).toString(), row.name);
      assert.deepEqual(Object.keys(row.target).sort(), ['declaration', 'name', 'path']);
      assert.equal(row.call_target, undefined);
    }
    assert.deepEqual(program.configuration_diagnostics, []);
  }
});

test('parameter properties distinguish instantiated Class members from generic lexical parameters', () => {
  const main = 'class Capsule<T> { constructor(public value: T) {} read() { return this.value; } } '
    + 'declare const capsule: Capsule<number>; capsule.value; '
    + 'function constrained<T extends Capsule<number>>(item: T) { return item.value; }';
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
  const rows = collectProgram(ts, request).programs[0].property_bindings || [];
  assert.deepEqual(rows.map(row => Buffer.from(main).subarray(row.access.start, row.access.end).toString()),
    ['this.value', 'capsule.value']);
  assert.ok(rows.every(row => row.kind === 'parameter_property'));
  assert.ok(rows.every(row => Buffer.from(main).subarray(row.target.declaration.start, row.target.declaration.end).toString() === 'public value: T'));
});

test('direct own-this accesses retain the exact explicitly declared instance Field', () => {
  for (const filename of ['main.ts', 'main.tsx']) {
    const main = '// 😀 λ\nclass Meter<T> { static level = false; public level!: T; '
      + 'assign(next: T) { this.level = next; } read() { return (() => this.level)(); } '
      + 'static read() { return this.level; } '
      + 'lexical() { function local(this: Meter<T>) { return this.level; } return local; } '
      + 'computed() { return this["level"]; } optional() { return this?.level; } } '
      + 'class Child extends Meter<number> { inherited() { return this.level; } } '
      + 'declare const erased: any; erased.level;';
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: [filename] }),
      [filename]: main });
    const rows = collectProgram(ts, request).programs[0].property_bindings || [];
    const bytes = Buffer.from(main);
    const written = 'public level!: T';
    const declarationStart = bytes.indexOf(written);
    const assignmentStart = bytes.indexOf('this.level = next');
    const readStart = bytes.indexOf('this.level)()');
    assert.ok(declarationStart >= 0 && assignmentStart >= 0 && readStart >= 0);
    assert.deepEqual(rows, [assignmentStart, readStart].map(start => ({
      source: PROJECT + filename, access: { start, end: start + 10 },
      receiver: { start, end: start + 4 }, member: { start: start + 5, end: start + 10 },
      name: 'level', kind: 'property_declaration',
      target: { path: PROJECT + filename, declaration: { start: declarationStart, end: declarationStart + written.length },
        name: { start: declarationStart + 7, end: declarationStart + 12 } },
    })));
  }
});

test('typed identifier access observes the exact ordinary instance Field', () => {
  const main = [
    '// λ😀',
    'class Gauge { static sample = false; sample: number = 1; own() { return this.sample; } }',
    'const state: Gauge = new Gauge(); export const selected = state.sample;',
    'interface Shape { sample: number }',
    'declare const shaped: Shape; export const structural = shaped.sample;',
    'declare const erased: any; export const unchecked = erased.sample;',
    'type Copy<T> = { [K in keyof T]: T[K] };',
    'declare const mapped: Copy<Gauge>; export const copied = mapped.sample;',
    'class Other { sample: number = 2; otherOnly = true; }',
    'declare const ambiguous: Gauge | Other; export const choice = ambiguous.sample;',
    'export const staticValue = Gauge.sample;',
  ].join('\n');
  const request = packet({
    'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }),
    'main.ts': main,
  });
  const sys = ts.sys;
  ts.sys = new Proxy({}, { get() { throw new Error('operating-system compiler host is forbidden'); } });
  let program;
  try { [program] = collectProgram(ts, request).programs; } finally { ts.sys = sys; }
  assert.deepEqual(program.configuration_diagnostics, []);

  const bytes = Buffer.from(main);
  const access = (row) => bytes.subarray(row.access.start, row.access.end).toString();
  const byAccess = new Map((program.property_bindings || []).map(row => [access(row), row]));
  const span = (text, length = Buffer.byteLength(text)) => {
    const start = bytes.indexOf(text);
    assert.ok(start >= 0, text);
    return { start, end: start + length };
  };
  const observation = (receiver, target) => {
    const full = span(receiver + '.sample');
    return {
      source: PROJECT + 'main.ts', access: full,
      receiver: { start: full.start, end: full.start + receiver.length },
      member: { start: full.end - 'sample'.length, end: full.end },
      name: 'sample',
      target: { path: PROJECT + 'main.ts', declaration: target,
        name: { start: target.start, end: target.start + 'sample'.length } },
    };
  };
  const declaration = span('sample: number = 1');
  assert.deepEqual(byAccess.get('this.sample'), {
    ...observation('this', declaration), kind: 'property_declaration',
  });
  assert.deepEqual(byAccess.get('shaped.sample'), {
    ...observation('shaped', span('sample: number }', 'sample: number'.length)), kind: 'property_signature',
  });
  for (const excluded of ['erased.sample', 'mapped.sample', 'ambiguous.sample', 'Gauge.sample']) {
    assert.equal(byAccess.has(excluded), false, excluded);
  }

  const selected = byAccess.get('state.sample');
  assert.ok(selected, 'state.sample is missing its exact typed instance Field observation');
  assert.deepEqual(selected, {
    ...observation('state', declaration), kind: 'instance_property_declaration',
  });
});

test('typed identifier accesses retain cross-file concrete and ambient Field declarations', () => {
  const provider = '// λ😀\r\nexport class Concrete { public sample; }\r\n'
    + 'export declare class Ambient { sample: string; }\r\n';
  const main = '// 😀 β\nimport { Concrete, Ambient } from "./model";\n'
    + 'declare const concrete: Concrete; declare const ambient: Ambient;\n'
    + 'class Child extends Concrete { child = 1; } declare const inherited: Child;\n'
    + 'export const chosen = [concrete.sample, ambient.sample, inherited.sample];';
  const request = packet({
    'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }),
    'main.ts': main, 'model.ts': provider,
  });
  const [program] = collectProgram(ts, request).programs;
  assert.deepEqual(program.configuration_diagnostics, []);
  assert.ok(program.source_files.some(row => row.path === PROJECT + 'model.ts'));
  const callerBytes = Buffer.from(main), providerBytes = Buffer.from(provider);
  const expected = [['concrete', 'public sample', 7], ['ambient', 'sample: string', 0]].map(([receiver, written, offset]) => {
    const start = callerBytes.indexOf(receiver + '.sample'), declaration = providerBytes.indexOf(written);
    assert.ok(start >= 0 && declaration >= 0);
    const member = start + receiver.length + 1;
    return {
      source: PROJECT + 'main.ts', access: { start, end: member + 6 },
      receiver: { start, end: member - 1 }, member: { start: member, end: member + 6 },
      name: 'sample', kind: 'instance_property_declaration',
      target: { path: PROJECT + 'model.ts', declaration: { start: declaration, end: declaration + written.length },
        name: { start: declaration + offset, end: declaration + offset + 6 } },
    };
  });
  assert.deepEqual(program.property_bindings, expected);
});

test('parameter properties refuse any, mapped, union, intersection and unrelated class fields', () => {
  const main = 'class Parcel { constructor(public badge: number) {} } '
    + 'class Other { badge = 1; } type Copy<T> = { [K in keyof T]: T[K] }; '
    + 'declare const direct: Parcel; declare const erased: any; declare const mapped: Copy<Parcel>; '
    + 'declare const union: Parcel | Other; declare const intersection: Parcel & { extra: number }; '
    + 'declare const unrelated: Other; direct.badge; erased.badge; mapped.badge; union.badge; intersection.badge; unrelated.badge; '
    + "direct['badge']; direct?.badge;";
  let original;
  const observed = Object.create(ts);
  observed.createProgram = (...args) => { original = ts.createProgram(...args); return original; };
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
  const rows = collectProgram(observed, request).programs[0].property_bindings || [];
  assert.deepEqual(rows.map(row => [Buffer.from(main).subarray(row.access.start, row.access.end).toString(), row.kind]),
    [['direct.badge', 'parameter_property'], ['unrelated.badge', 'instance_property_declaration']]);
  const checker = original.getTypeChecker();
  const selected = new Map();
  const visit = node => {
    if (ts.isPropertyAccessExpression(node) && ['direct.badge', 'mapped.badge'].includes(node.getText()))
      selected.set(node.getText(), checker.getSymbolAtLocation(node.name));
    ts.forEachChild(node, visit);
  };
  visit(original.getSourceFile(PROJECT + 'main.ts'));
  assert.deepEqual(checker.getRootSymbols(selected.get('mapped.badge')),
    checker.getRootSymbols(selected.get('direct.badge')), 'a mapped symbol can share the same sole declaration root');
  assert.ok(ts.getCheckFlags(selected.get('mapped.badge')) & ts.CheckFlags.Mapped);
});

test('parameter properties reject synthetic equal-root symbols before accepting instance authority', () => {
  for (const refusal of ['mapped', 'reverse', 'synthetic', 'origin', 'detached']) {
    const main = 'class Parcel { constructor(public badge: number) {} } '
      + 'declare const direct: Parcel; declare const synthetic: Parcel; direct.badge; synthetic.badge;';
    const observed = Object.create(ts);
    let forged = 0;
    observed.createProgram = (...args) => {
      const original = ts.createProgram(...args), checker = original.getTypeChecker();
      const wrappedChecker = Object.create(checker), replacements = new Map();
      wrappedChecker.getSymbolAtLocation = node => {
        const symbol = checker.getSymbolAtLocation(node);
        if (!symbol || !ts.isPropertyAccessExpression(node.parent) || node.parent.name !== node
          || node.parent.getText() !== 'synthetic.badge') return symbol;
        const roots = checker.getRootSymbols(symbol);
        assert.equal(roots.length, 1);
        const flags = refusal === 'mapped' ? ts.CheckFlags.Mapped
          : refusal === 'reverse' ? ts.CheckFlags.ReverseMapped
            : refusal === 'synthetic' ? ts.CheckFlags.Synthetic : 0;
        const replacement = { ...symbol, flags: symbol.flags | ts.SymbolFlags.Transient,
          checkFlags: ts.CheckFlags.Instantiated | flags };
        if (refusal === 'origin') replacement.syntheticOrigin = roots[0];
        if (refusal === 'detached') replacement.target = undefined;
        replacements.set(replacement, roots); forged++;
        return replacement;
      };
      wrappedChecker.getRootSymbols = symbol => replacements.get(symbol) || checker.getRootSymbols(symbol);
      const wrapped = Object.create(original);
      wrapped.getTypeChecker = () => wrappedChecker;
      return wrapped;
    };
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
    const rows = collectProgram(observed, request).programs[0].property_bindings || [];
    assert.ok(forged > 0, refusal);
    assert.deepEqual(rows.map(row => Buffer.from(main).subarray(row.access.start, row.access.end).toString()), ['direct.badge'], refusal);
  }
});

test('property declarations remain separate in competing Programs over one physical consumer', () => {
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noEmit: true, noLib: true, types: [], baseUrl: '.', paths: { contract: ['a.ts'] } }, files: ['consumer.ts'] }),
    'consumer.ts': "import type { Factory } from 'contract'; declare const factory: Factory; factory.build(1);",
    'a.ts': 'export interface Factory { build: (value: number) => number }',
    'b.ts': 'export interface Factory { build: (value: number) => string }' });
  request.profiles = [{ id: 'first', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'second', config_path: 'tsconfig.json', options_overrides: { paths: { contract: ['b.ts'] } } }];
  const result = collectProgram(ts, request);
  assert.equal(result.programs[0].property_bindings.length, 1);
  assert.equal(result.programs[1].property_bindings.length, 1);
  assert.equal(result.programs[0].property_bindings[0].target.path, PROJECT + 'a.ts');
  assert.equal(result.programs[1].property_bindings[0].target.path, PROJECT + 'b.ts');
});


test('property packet quota retracts optional sections without starving module observations', () => {
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { module: 'esnext', moduleResolution: 'node', noEmit: true, noLib: true, types: [] }, files: ['consumer.ts'] }),
    'consumer.ts': "import type { Factory } from './contract'; declare const factory: Factory; factory.build(1);",
    'contract.ts': 'export interface Factory { build: (value: number) => number }' });
  request.profiles = [{ id: 'one', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'two', config_path: 'tsconfig.json', options_overrides: {} }];
  const full = collectProgram(ts, request); assert.equal(full.programs[0].property_bindings.length, 1);
  const core = structuredClone(full); for (const program of core.programs) delete program.property_bindings;
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(core));
  const bounded = collectProgram(ts, request);
  assert.deepEqual(bounded, core);
  assert.ok(bounded.programs.every(program => !Object.hasOwn(program, 'property_bindings')));
  assert.ok(bounded.programs.every(program => program.imports.length === 1));

  request.lookup_encoding = 'interned';
  request.limits.max_output_bytes = 16 * 1024 * 1024;
  const interned = collectProgram(ts, request);
  assert.deepEqual(interned.programs, full.programs);
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(interned));
  assert.deepEqual(collectProgram(ts, request), interned);
  const prior = structuredClone(interned);
  for (const program of prior.programs) delete program.project_type_references;
  request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(prior)) - 1;
  assert.throws(() => collectProgram(ts, request), { code: 'output_limit' });
});

test('property observation count exhaustion removes authority rather than publishing a prefix', () => {
  const main = 'interface Factory { build: (value: number) => number } declare const factory: Factory;\n'
    + 'factory.build(1);\n'.repeat(4097);
  const request = packet({ 'tsconfig.json': configuration({ compilerOptions: { noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
  const result = collectProgram(ts, request);
  assert.equal(result.programs.length, 1);
  assert.equal(result.programs[0].property_bindings, undefined);
  assert.deepEqual(result.programs[0].source_files.map(row => row.path), [PROJECT + 'main.ts']);
  assert.throws(() => collectProgram(ts, { ...request, lookup_encoding: 'interned' }),
    { code: 'output_limit', message: 'property binding count exceeds its bound' });
});
/* Tests for the optional compiler observation of a UMD-qualified type name.
 * Append to the actual driver suite to reuse the pinned checker and packet helpers.
 */

const UMD_CONSUMER = '// café 🧭\nexport {};\ntype Seen = PublicKit.Result;\nconst runtime = PublicKit;';
const UMD_KIT = 'declare namespace Kit { export type Result = "kit"; type Hidden = "ambient"; }\n'
  + 'declare class Kit {}\n';

function umdFixture(files) {
  return configuration({
    compilerOptions: { module: 'commonjs', moduleResolution: 'node', noEmit: true, noLib: true, types: [] },
    files,
  });
}

function umdSpan(text, excerpt) {
  const start = text.indexOf(excerpt);
  assert.notEqual(start, -1, excerpt);
  return {
    start: Buffer.byteLength(text.slice(0, start), 'utf8'),
    end: Buffer.byteLength(text.slice(0, start + excerpt.length), 'utf8'),
  };
}

function umdDeclaration(text, declaration, name) {
  const range = umdSpan(text, declaration);
  const leaf = umdSpan(declaration, name);
  return { declaration: range, name: { start: range.start + leaf.start, end: range.start + leaf.end } };
}

test('observes exact UMD-qualified TypeUse only in a Program with its declaration provider', () => {
  const provider = UMD_KIT + 'export = Kit;\nexport as namespace PublicKit;';
  const selected = packet({
    'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
    'without-provider.json': umdFixture(['consumer.ts']),
    'consumer.ts': UMD_CONSUMER,
    'provider.d.ts': provider,
  }, { profiles: [
    { id: 'with-provider', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'without-provider', config_path: 'without-provider.json', options_overrides: {} },
  ] });
  const programs = new Map(collectProgram(ts, selected).programs.map(program => [program.id, program]));
  const withProvider = programs.get('with-provider');
  const withoutProvider = programs.get('without-provider');
  assert.deepEqual(withProvider.umd_type_bindings, [{
    source: PROJECT + 'consumer.ts',
    qualified: umdSpan(UMD_CONSUMER, 'PublicKit.Result'),
    qualifier: umdSpan(UMD_CONSUMER, 'PublicKit'),
    member: umdSpan(UMD_CONSUMER, 'Result'),
    name: 'Result',
    target: { path: PROJECT + 'provider.d.ts', ...umdDeclaration(provider, 'export type Result = "kit";', 'Result') },
    namespace: umdDeclaration(provider, 'declare namespace Kit { export type Result = "kit"; type Hidden = "ambient"; }', 'Kit'),
    export_assignment: umdDeclaration(provider, 'export = Kit;', 'Kit'),
    global_alias: umdDeclaration(provider, 'export as namespace PublicKit;', 'PublicKit'),
  }]);
  assert.deepEqual(withProvider.configuration_diagnostics, []);
  assert.ok(withProvider.diagnostics.some(row => row.code === 2686));
  assert.ok(withProvider.source_files.some(row => row.path === PROJECT + 'provider.d.ts'));
  assert.ok(!withoutProvider.source_files.some(row => row.path === PROJECT + 'provider.d.ts'));
  assert.ok(!Object.hasOwn(withoutProvider, 'umd_type_bindings'));
});

test('follows the actual same-file export assignment to the UMD namespace', () => {
  const provider = UMD_KIT
    + 'declare namespace Other { export type Result = "selected"; }\n'
    + 'declare class Other {}\nexport = Other;\nexport as namespace PublicKit;';
  const request = packet({
    'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
    'alternate.json': umdFixture(['consumer.ts', 'alternate.d.ts']),
    'consumer.ts': 'type Seen = PublicKit.Result;',
    'provider.d.ts': provider,
    'alternate.d.ts': UMD_KIT + 'export = Kit; export as namespace PublicKit;',
  }, { profiles: [
    { id: 'first', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'alternate', config_path: 'alternate.json', options_overrides: {} },
  ] });
  const programs = new Map(collectProgram(ts, request).programs.map(program => [program.id, program]));
  const first = programs.get('first').umd_type_bindings;
  const alternate = programs.get('alternate').umd_type_bindings;
  assert.equal(first.length, 1);
  assert.equal(alternate.length, 1);
  assert.equal(first[0].target.path, PROJECT + 'provider.d.ts');
  assert.deepEqual(first[0].target.declaration, umdSpan(provider, 'export type Result = "selected";'));
  assert.deepEqual(first[0].namespace.declaration,
    umdSpan(provider, 'declare namespace Other { export type Result = "selected"; }'));
  assert.deepEqual(first[0].export_assignment, umdDeclaration(provider, 'export = Other;', 'Other'));
  assert.deepEqual(alternate[0].qualified, first[0].qualified);
  assert.deepEqual(alternate[0].target, {
    path: PROJECT + 'alternate.d.ts',
    ...umdDeclaration(UMD_KIT, 'export type Result = "kit";', 'Result'),
  });
});

test('withholds UMD qualification for a locally bound name or duplicate global provider', () => {
  const provider = UMD_KIT + 'export = Kit; export as namespace PublicKit;';
  const cases = [{
    files: ['consumer.ts', 'provider.d.ts'],
    'consumer.ts': 'export {}; declare namespace PublicKit { export type Result = "local"; } type Seen = PublicKit.Result;',
  }, {
    files: ['consumer.ts', 'provider.d.ts', 'competing.d.ts'],
    'consumer.ts': 'type Seen = PublicKit.Result;',
    'competing.d.ts': 'declare namespace Competing { export type Result = "competing"; } declare class Competing {} '
      + 'export = Competing; export as namespace PublicKit;',
  }];
  for (const { files, ...sources } of cases) {
    const request = packet({
      'tsconfig.json': umdFixture(files),
      'provider.d.ts': provider,
      ...sources,
    });
    assert.deepEqual(collectProgram(ts, request).programs[0].umd_type_bindings ?? [], []);
  }
});

test('UMD quota preserves the previously supported compiler packet in both lookup encodings', () => {
  for (const lookup_encoding of [undefined, 'interned']) {
    const request = packet({
      'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
      'consumer.ts': 'import type { Local } from "./ordinary"; type Seen = PublicKit.Hidden | Local;',
      'provider.d.ts': UMD_KIT + 'export = Kit; export as namespace PublicKit;',
      'ordinary.d.ts': 'export type Local = number;',
    }, lookup_encoding ? { lookup_encoding } : {});
    const full = collectProgram(ts, request);
    assert.deepEqual(full.programs[0].umd_type_bindings.map(row => row.name), ['Hidden']);
    assert.deepEqual(full.programs[0].imports.map(row => row.target), [PROJECT + 'ordinary.d.ts']);
    const core = structuredClone(full);
    delete core.programs[0].umd_type_bindings;
    delete core.programs[0].project_type_references;
    // Core accounting can still hold an empty property section while a Program is pending.
    const coreBytes = Buffer.byteLength(JSON.stringify(core), 'utf8');
    const pendingPropertyBytes = Buffer.byteLength(',"property_bindings":[]', 'utf8');
    request.limits.max_output_bytes = coreBytes + pendingPropertyBytes;
    assert.ok(request.limits.max_output_bytes < Buffer.byteLength(JSON.stringify(full), 'utf8'));
    assert.deepEqual(collectProgram(ts, request), core);
  }
});


const EXPORT_EQUALS_KIT = '// café 🧭\ndeclare namespace Kit { export type Result = string; }\n'
  + 'declare class Kit {}\nexport = Kit;';
const EXPORT_EQUALS_TOOL = 'declare class Tool {}\ndeclare namespace Tool { export type Result = number; }\n'
  + 'export = Tool;';

const EXPORT_EQUALS_NAMED_PROVIDER = '// café 🧭\ndeclare namespace Kit {\n'
  + '  export type Result = string;\n  export type Detail<T> = T;\n}\n'
  + 'declare class Kit {}\nexport = Kit;\nexport as namespace PublicKit;\n';
const EXPORT_EQUALS_NAMED_CONSUMER = "// α 🧭\nimport { Result, type Detail } from './provider';\n"
  + 'type Seen = Detail<Result>;\nconst invalid = Result;\n';

test('export-equals named types select immediate exported aliases in each configured project', () => {
  const provider = EXPORT_EQUALS_NAMED_PROVIDER;
  const consumer = EXPORT_EQUALS_NAMED_CONSUMER;
  const request = packet({
    'tsconfig.json': umdFixture(['consumer.ts']),
    'alternate.json': umdFixture(['consumer.ts']),
    'without-consumer.json': umdFixture(['provider.d.ts']),
    'consumer.ts': consumer,
    'provider.d.ts': provider,
  }, { profiles: [
    { id: 'selected', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'alternate', config_path: 'alternate.json', options_overrides: {} },
    { id: 'without-consumer', config_path: 'without-consumer.json', options_overrides: {} },
  ] });
  const [selected, alternate, absent] = collectProgram(ts, request).programs;
  const expected = [
    ['Result', 'export type Result = string;', false],
    ['Detail', 'export type Detail<T> = T;', true],
  ].map(([name, declaration, import_type_only]) => ({
    importer: PROJECT + 'consumer.ts',
    statement: umdSpan(consumer, "import { Result, type Detail } from './provider';"),
    module: umdSpan(consumer, "'./provider'"),
    imported: umdSpan(consumer, name),
    name,
    import_type_only,
    provider: PROJECT + 'provider.d.ts',
    target: umdDeclaration(provider, declaration, name),
  }));
  for (const program of [selected, alternate]) {
    assert.deepEqual(program.export_equals_named_type_bindings, expected);
    assert.deepEqual(program.export_equals_bindings.map(row => row.name), ['Kit']);
    assert.ok(program.diagnostics.some(row => row.code === 2693), 'a type alias never grants a runtime value');
  }
  assert.ok(!Object.hasOwn(absent, 'export_equals_named_type_bindings'));
});

test('export-equals named types withhold duplicate, mixed, and nonterminal routes', () => {
  const direct = "import { Result } from './provider'; export type Seen = Result;";
  const provider = EXPORT_EQUALS_NAMED_PROVIDER;
  const cases = [
    ['missing member', direct.replaceAll('Result', 'Missing'), provider, {}],
    ['duplicate import', direct.replace('{ Result }', '{ Result, Result }'), provider, {}],
    ['mixed unsupported import', direct.replace('{ Result }', '{ Result, Detail as Alternate }'), provider, {}],
    ['mixed unsupported alias kinds', direct.replace('{ Result }', '{ Result, ready }'),
      provider.replace('export type Detail<T> = T;', 'export const ready: number;'), {}],
    ['duplicate alias', direct, provider.replace('export type Result = string;', 'export type Result = string; export type Result = number;'), {}],
    ['competing namespace merge', direct, provider.replace('declare class', 'declare namespace Kit { export type Extra = string; }\ndeclare class'), {}],
    ['mixed export assignments', direct, provider + 'export default Kit;\n', {}],
    ['nonterminal selected provider', direct.replace('./provider', './barrel'), provider,
      { 'barrel.d.ts': "export type { Result } from './provider';" }],
    ['nested member', direct, provider.replace('export type Result = string;', 'export namespace Nested { export type Result = string; }'), {}],
    ['implicit ambient member', direct, provider.replace('export type Result', 'type Result'), {}],
    ['merged ambient module', direct.replaceAll('Result', 'Extra'), provider,
      { 'extension.d.ts': "import './provider'; declare module './provider' { export type Extra = number; }" }],
  ];
  for (const [name, consumer, source, extra] of cases) {
    const request = packet({
      'tsconfig.json': umdFixture(['consumer.ts', ...Object.keys(extra)]),
      'consumer.ts': consumer,
      'provider.d.ts': source,
      ...extra,
    });
    const [program] = collectProgram(ts, request).programs;
    assert.ok(!Object.hasOwn(program, 'export_equals_named_type_bindings'), name);
  }
});

test('export-equals named type quota leaves earlier fields byte-for-byte intact', () => {
  for (const lookup_encoding of [undefined, 'interned']) {
    const request = packet({
      'tsconfig.json': umdFixture(['consumer.ts']),
      'consumer.ts': EXPORT_EQUALS_NAMED_CONSUMER + 'type Qualified = PublicKit.Result;\nnew PublicKit();',
      'provider.d.ts': EXPORT_EQUALS_NAMED_PROVIDER,
    }, lookup_encoding ? { lookup_encoding } : {});
    const full = collectProgram(ts, request);
    assert.equal(full.programs[0].export_equals_named_type_bindings?.length, 2);
    const previous = structuredClone(full);
    delete previous.programs[0].export_equals_named_type_bindings;
    delete previous.programs[0].project_type_references;
    request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(previous))
      + Buffer.byteLength(',"property_bindings":[]');
    assert.ok(request.limits.max_output_bytes < Buffer.byteLength(JSON.stringify(full)));
    assert.equal(JSON.stringify(collectProgram(ts, request)), JSON.stringify(previous));
  }
});

test('export-equals observes the exact same-file Class value in each direct merge', () => {
  const request = packet({
    'tsconfig.json': umdFixture(['provider.d.ts', 'secondary.d.ts', 'plugin.d.ts', 'default.d.ts']),
    'provider.d.ts': EXPORT_EQUALS_KIT,
    'secondary.d.ts': EXPORT_EQUALS_TOOL,
    'plugin.d.ts': 'declare const Plugin: { install(): void }; export = Plugin;',
    'default.d.ts': EXPORT_EQUALS_KIT.replace('export = Kit;', 'export default Kit;'),
  });
  const [program] = collectProgram(ts, request).programs;
  assert.ok(!Object.hasOwn(program, 'umd_type_bindings'));
  for (const path of ['provider.d.ts', 'secondary.d.ts', 'plugin.d.ts', 'default.d.ts']) {
    assert.ok(program.source_files.some(row => row.path === PROJECT + path));
  }
  assert.deepEqual(program.export_equals_bindings, [
    {
      source: PROJECT + 'provider.d.ts',
      statement: umdSpan(EXPORT_EQUALS_KIT, 'export = Kit;'),
      operand: umdDeclaration(EXPORT_EQUALS_KIT, 'export = Kit;', 'Kit').name,
      name: 'Kit',
      target: umdDeclaration(EXPORT_EQUALS_KIT, 'declare class Kit {}', 'Kit'),
      namespace: umdDeclaration(EXPORT_EQUALS_KIT, 'declare namespace Kit { export type Result = string; }', 'Kit'),
    },
    {
      source: PROJECT + 'secondary.d.ts',
      statement: umdSpan(EXPORT_EQUALS_TOOL, 'export = Tool;'),
      operand: umdDeclaration(EXPORT_EQUALS_TOOL, 'export = Tool;', 'Tool').name,
      name: 'Tool',
      target: umdDeclaration(EXPORT_EQUALS_TOOL, 'declare class Tool {}', 'Tool'),
      namespace: umdDeclaration(EXPORT_EQUALS_TOOL, 'declare namespace Tool { export type Result = number; }', 'Tool'),
    },
  ]);
});

test('export-equals omits unselected, unmatched, escaped, wrapped, or mixed declarations', () => {
  const request = packet({
    'tsconfig.json': umdFixture(['rename.d.ts', 'escaped.d.ts', 'wrapped.d.ts', 'mixed.d.ts']),
    'unselected.d.ts': EXPORT_EQUALS_KIT,
    'rename.d.ts': EXPORT_EQUALS_KIT.replace('class Kit', 'class New'),
    'escaped.d.ts': EXPORT_EQUALS_KIT.replace('export = Kit;', String.raw`export = K\u0069t;`),
    'wrapped.d.ts': EXPORT_EQUALS_KIT.replace('export = Kit;', 'export = (Kit);'),
    'mixed.d.ts': EXPORT_EQUALS_KIT + '\nexport default Kit;',
  });
  const [program] = collectProgram(ts, request).programs;
  assert.equal(program.source_files.length, 4);
  assert.ok(!program.source_files.some(row => row.path === PROJECT + 'unselected.d.ts'));
  assert.ok(!Object.hasOwn(program, 'export_equals_bindings'));
});

test('export-equals quota preserves the core packet in literal and interned modes', () => {
  for (const lookup_encoding of [undefined, 'interned']) {
    const request = packet({
      'tsconfig.json': umdFixture(['provider.d.ts']),
      'provider.d.ts': EXPORT_EQUALS_KIT,
    }, lookup_encoding ? { lookup_encoding } : {});
    const full = collectProgram(ts, request);
    assert.deepEqual(full.programs[0].export_equals_bindings?.map(row => row.name), ['Kit']);
    const core = structuredClone(full);
    delete core.programs[0].export_equals_bindings;
    // The driver can count an empty property section while the Program is pending.
    request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(core))
      + Buffer.byteLength(',"property_bindings":[]');
    assert.ok(request.limits.max_output_bytes < Buffer.byteLength(JSON.stringify(full)));
    assert.deepEqual(collectProgram(ts, request), core);
  }
});

/* Tests for the source alias named by direct UMD constructor syntax.
 * Append to the actual driver suite to reuse its authenticated compiler fixture.
 */

const UMD_CONSTRUCTOR_PROVIDER = '// café 🧭\r\ndeclare namespace LocalKit { export type Result = string; }\r\n'
  + 'declare class LocalKit { constructor(value: string); constructor(value: number); }\r\n'
  + 'export = LocalKit;\r\nexport as namespace PublicKit;';
const UMD_CONSTRUCTOR_CONSUMER = '// α 🧭\nconst chosen = new PublicKit("text");\n'
  + 'type Observed = PublicKit.Result;';
const UMD_CONSTRUCTOR_CONTROLS = [
  'declare class Local { constructor(value: number); }',
  'function shadowed(PublicKit: typeof Local) { return new PublicKit(1); }',
  'const wrapped = new (PublicKit)("text");',
  'declare const object: { PublicKit: typeof PublicKit };',
  'const member = new object.PublicKit(1);',
  'const value = PublicKit;',
].join('\n');

test('UMD constructor alias observes the exact written alias in each admitting Program', () => {
  const admitted = umdFixture(['consumer.ts', 'provider.d.ts']);
  const request = packet({
    'tsconfig.json': admitted,
    'alternate.json': admitted,
    'without-provider.json': umdFixture(['consumer.ts']),
    'consumer.ts': UMD_CONSTRUCTOR_CONSUMER + '\n' + UMD_CONSTRUCTOR_CONTROLS,
    'provider.d.ts': UMD_CONSTRUCTOR_PROVIDER,
  }, { profiles: [
    { id: 'selected', config_path: 'tsconfig.json', options_overrides: {} },
    { id: 'alternate', config_path: 'alternate.json', options_overrides: {} },
    { id: 'without-provider', config_path: 'without-provider.json', options_overrides: {} },
  ] });
  const [selected, alternate, absent] = collectProgram(ts, request).programs;
  assert.deepEqual([selected.id, alternate.id, absent.id], ['selected', 'alternate', 'without-provider']);
  assert.ok(!absent.source_files.some(row => row.path === PROJECT + 'provider.d.ts'));
  assert.ok(!Object.hasOwn(absent, 'umd_constructor_alias_bindings'));
  const expected = [{
    source: PROJECT + 'consumer.ts',
    construction: umdSpan(UMD_CONSTRUCTOR_CONSUMER, 'new PublicKit("text")'),
    callee: umdSpan(UMD_CONSTRUCTOR_CONSUMER, 'PublicKit'),
    name: 'PublicKit',
    target: { path: PROJECT + 'provider.d.ts',
      ...umdDeclaration(UMD_CONSTRUCTOR_PROVIDER, 'export as namespace PublicKit;', 'PublicKit') },
  }];
  for (const program of [selected, alternate]) {
    assert.equal(program.export_equals_bindings[0].name, 'LocalKit');
    assert.equal(program.umd_type_bindings[0].name, 'Result');
    assert.deepEqual(program.umd_constructor_alias_bindings, expected);
  }
});

test('UMD constructor alias omits shadowed and indirect constructors and ordinary value uses', () => {
  const request = packet({
    'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
    'consumer.ts': UMD_CONSTRUCTOR_CONTROLS,
    'provider.d.ts': UMD_CONSTRUCTOR_PROVIDER,
  });
  const [program] = collectProgram(ts, request).programs;
  assert.equal(program.export_equals_bindings[0].name, 'LocalKit');
  assert.ok(!Object.hasOwn(program, 'umd_constructor_alias_bindings'));
});

test('UMD constructor alias quota preserves earlier compiler observations in both lookup encodings', () => {
  for (const lookup_encoding of [undefined, 'interned']) {
    const request = packet({
      'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
      'consumer.ts': UMD_CONSTRUCTOR_CONSUMER,
      'provider.d.ts': UMD_CONSTRUCTOR_PROVIDER,
    }, lookup_encoding ? { lookup_encoding } : {});
    const full = collectProgram(ts, request);
    assert.equal(full.programs[0].export_equals_bindings[0].name, 'LocalKit');
    assert.equal(full.programs[0].umd_type_bindings[0].name, 'Result');
    assert.deepEqual(full.programs[0].umd_constructor_alias_bindings?.map(row => row.name), ['PublicKit']);
    const core = structuredClone(full);
    delete core.programs[0].umd_constructor_alias_bindings;
    delete core.programs[0].project_type_references;
    // Core accounting can hold an empty property section while a Program is pending.
    request.limits.max_output_bytes = Buffer.byteLength(JSON.stringify(core))
      + Buffer.byteLength(',"property_bindings":[]');
    assert.ok(request.limits.max_output_bytes < Buffer.byteLength(JSON.stringify(full)));
    assert.deepEqual(collectProgram(ts, request), core);
  }
});

test('UMD constructor alias requires an unambiguous provider and a valid written construction', () => {
  for (const [consumer, extra, errorCode] of [
    ['const candidate = new PublicKit(true);', {}, 2769],
    ['export {}; const candidate = new PublicKit("text");', {}, 2686],
    ['const candidate = new PublicKit("text"); const broken = ;', {}, 1109],
    [UMD_CONSTRUCTOR_CONSUMER, { 'other.d.ts': UMD_CONSTRUCTOR_PROVIDER.replaceAll('LocalKit', 'OtherKit') }],
  ]) {
    const request = packet({
      'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts', ...Object.keys(extra)]),
      'consumer.ts': consumer,
      'provider.d.ts': UMD_CONSTRUCTOR_PROVIDER,
      ...extra,
    });
    const [program] = collectProgram(ts, request).programs;
    if (errorCode) assert.ok(program.diagnostics.some(row => row.code === errorCode));
    assert.ok(program.source_files.some(row => row.path === PROJECT + 'provider.d.ts'));
    for (const name of Object.keys(extra)) assert.ok(program.source_files.some(row => row.path === PROJECT + name));
    assert.ok(!Object.hasOwn(program, 'umd_constructor_alias_bindings'));
  }
});

test('UMD constructor alias retains an exact site beside an unrelated diagnostic', () => {
  const request = packet({
    'tsconfig.json': umdFixture(['consumer.ts', 'provider.d.ts']),
    'consumer.ts': UMD_CONSTRUCTOR_CONSUMER + '\nconst unrelated: number = "wrong";',
    'provider.d.ts': UMD_CONSTRUCTOR_PROVIDER,
  });
  const [program] = collectProgram(ts, request).programs;
  assert.ok(program.diagnostics.some(row => row.code === 2322));
  assert.deepEqual(program.umd_constructor_alias_bindings?.map(row => row.callee),
    [umdSpan(UMD_CONSTRUCTOR_CONSUMER, 'PublicKit')]);
});

test('single-contributor structural intersections preserve exact authored property ownership', () => {
  for (const filename of ['consumer.ts', 'consumer.tsx']) {
    for (const intersection of ['RenderOptions & { asBundle?: boolean }', '{ asBundle?: boolean } & RenderOptions']) {
      const contract = '// λ😀\nexport interface RenderOptions { inject?: boolean }';
      const main = `// π😀\nimport type { RenderOptions } from './contract';\n`
        + `export function inspect(options?: ${intersection}) {\n`
        + '  const flag = !!(options && options.asBundle);\n'
        + '  if (options) { delete options.asBundle; options.inject; }\n'
        + '  return flag;\n}';
      const request = packet({ 'tsconfig.json': configuration({ compilerOptions: {
        noEmit: true, noLib: true, types: [], strict: true }, files: [filename] }),
        'contract.ts': contract, [filename]: main });
      let program;
      const observed = { ...ts, createProgram(...args) { program = ts.createProgram(...args); return program; } };
      const result = collectProgram(observed, request);
      const rows = result.programs[0].property_bindings || [];
      assert.equal(rows.length, 3, intersection);
      const source = program.getSourceFile(PROJECT + filename), checker = program.getTypeChecker();
      const uses = [];
      const visit = node => { if (ts.isPropertyAccessExpression(node)) uses.push(node); ts.forEachChild(node, visit); };
      visit(source);
      for (const [index, node] of uses.entries()) {
        const symbol = checker.getSymbolAtLocation(node.name);
        const receiver = checker.getTypeAtLocation(node.expression);
        assert.ok(receiver.flags & ts.TypeFlags.Intersection);
        const contributors = receiver.types.map(part => checker.getPropertyOfType(part, node.name.text)).filter(Boolean);
        assert.deepEqual(contributors, [symbol]);
        assert.deepEqual(checker.getRootSymbols(symbol), [symbol]);
        const declaration = symbol.declarations[0];
        assert.equal(checker.getSymbolAtLocation(declaration.name), symbol);
        const row = rows[index];
        assert.equal(row.kind, 'property_signature');
        assert.equal(row.source, PROJECT + filename);
        assert.equal(row.name, node.name.text);
        const own = node.name.text === 'asBundle';
        const target = own ? main : contract;
        assert.equal(row.target.path, PROJECT + (own ? filename : 'contract.ts'));
        assert.equal(Buffer.from(target).subarray(row.target.declaration.start, row.target.declaration.end).toString(),
          own ? 'asBundle?: boolean' : 'inject?: boolean');
        assert.equal(Buffer.from(target).subarray(row.target.name.start, row.target.name.end).toString(), node.name.text);
        assert.equal(Buffer.from(main).subarray(row.access.start, row.access.end).toString(), node.getText(source));
        assert.equal(Buffer.from(main).subarray(row.member.start, row.member.end).toString(), node.name.text);
        assert.deepEqual(Object.keys(row).sort(), ['access', 'kind', 'member', 'name', 'receiver', 'source', 'target']);
      }
      assert.ok(uses.some(node => ts.isDeleteExpression(node.parent)));
      assert.ok(result.programs[0].diagnostics.every(row => row.code === 2318));
    }
  }
});

test('single-contributor intersections refuse competing and unsupported constituent domains', () => {
  const cases = [
    'interface A { slot?: number } interface B { slot?: number } declare const value: A & B;',
    'interface A { slot?: number } interface B { slot?: string } declare const value: A & B;',
    'interface A { slot?: number } interface B extends A { extra: number } declare const value: A & B;',
    'interface A { slot?: number } interface B { [key: string]: unknown } declare const value: A & B;',
    'interface A { slot?: number } interface B { [key: number]: unknown } declare const value: A & B;',
    'interface A { slot?: number } type Copy<T> = { [K in keyof T]: T[K] }; declare const value: A & Copy<{ extra: number }>;',
    'interface A { slot?: number } type Copy<T> = { [K in keyof T]: T[K] }; declare const value: Copy<A> & { extra: number };',
    'interface A { slot?: number } interface B<T> { extra: T } declare const value: A & B<number>;',
    'interface A { slot?: number } const other = { extra: 1 }; declare const value: A & typeof other;',
    'interface A { slot?: number } class B { private extra = 1 } declare const value: A & B;',
    'interface A { slot?: number } declare const value: A & any;',
    'interface A { slot?: number } interface B { extra: number } declare const value: A | B;',
    'interface A { slot?: number } interface A { other: number } declare const value: A & { extra: number };',
  ];
  for (const declarations of cases) {
    const main = declarations + ' value.slot;';
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: {
      noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
    const rows = collectProgram(ts, request).programs[0].property_bindings || [];
    assert.deepEqual(rows, [], declarations);
  }
});

test('single-contributor intersections refuse inherited member multiplicity', () => {
  for (const second of ['number', 'string']) {
    const main = 'interface A { slot?: number } interface B { slot?: ' + second + ' } '
      + 'interface C extends A, B {} declare const value: C & { extra: number }; value.slot;';
    const request = packet({ 'tsconfig.json': configuration({ compilerOptions: {
      noEmit: true, noLib: true, types: [] }, files: ['main.ts'] }), 'main.ts': main });
    const rows = collectProgram(ts, request).programs[0].property_bindings || [];
    assert.deepEqual(rows, [], main);
  }
});

test('written imports retain exact calls and constructions for direct immutable declarations', () => {
  const provider = '// λ\nexport function build(n: number) { return n; }\n' +
    'export class Frame { constructor(value: number) {} }';
  const consumer = "// λ\nimport { build as make, Frame as Box } from './lib';\n" +
    'export const value = make(1); export const box = new Box(7);\n' +
    'export function shadow(make: () => number) { return make(); }\n' +
    'export const other = make?.(2);';
  const sources = {
    'tsconfig.json': configuration({files: ['consumer.ts']}),
    'consumer.ts': consumer,
    'lib.ts': provider,
  };
  const slice = (text, range) => Buffer.from(text).subarray(range.start, range.end).toString();
  for (const encoding of [{}, { lookup_encoding: 'interned' }]) {
    const result = collectProgram(ts, packet(sources, encoding)).programs[0];
    const calls = result.direct_imported_function_calls;
    const constructions = result.direct_imported_class_constructions;
    assert.equal(calls.length, 1);
    assert.equal(constructions.length, 1);
    for (const [witness, callee, declaration] of [[calls[0], 'make', 'build'], [constructions[0], 'Box', 'Frame']]) {
      assert.equal(witness.source, PROJECT + 'consumer.ts');
      assert.equal(witness.target.path, PROJECT + 'lib.ts');
      assert.equal(slice(consumer, witness.callee), callee);
      assert.equal(slice(consumer, witness.import.local), callee);
      assert.equal(slice(provider, witness.target.name), declaration);
    }
    assert.equal(slice(consumer, calls[0].call), 'make(1)');
    assert.equal(slice(consumer, constructions[0].construction), 'new Box(7)');
  }
  for (const replacement of [
    provider + '\nbuild = n => n; Frame = class Other {};',
    "export { build, Frame } from './leaf';"
  ]) {
    const result = collectProgram(ts, packet({...sources, 'lib.ts': replacement, 'leaf.ts': provider})).programs[0];
    assert.equal(result.direct_imported_function_calls, undefined);
    if (replacement.startsWith('export {')) {
      const [witness] = result.direct_imported_class_constructions;
      assert.equal(witness.target.path, PROJECT + 'leaf.ts');
      assert.deepEqual(witness.reexports.map(hop => hop.path), [PROJECT + 'lib.ts']);
    } else {
      assert.equal(result.direct_imported_class_constructions, undefined);
    }
  }
});

test('default construction records share one written export route and reject reassigned targets', () => {
  const sources = {
    'tsconfig.json': configuration({files: ['consumer.ts']}),
    'consumer.ts': "import Start from './entry'; export const values = [new Start(), new Start()];",
    'entry.ts': "import Relay from './origin'; export default Relay;",
    'origin.ts': 'function Builder() {} export default (Builder as unknown as any);',
  };
  const observation = collectProgram(ts, packet(sources)).programs[0].default_function_constructions;
  assert.equal(observation.routes.length, 1);
  assert.equal(observation.sites.length, 2);
  assert.equal(observation.routes[0].target.path, PROJECT + 'origin.ts');
  assert.equal(observation.routes[0].target.name, 'Builder');
  assert.deepEqual(observation.sites.map(site => site.route), [0, 0]);
  const changed = collectProgram(ts, packet({...sources,
    'origin.ts': 'function Builder() {} Builder = function Other() {}; export default (Builder as any);',
  })).programs[0];
  assert.equal(changed.default_function_constructions, undefined);
});

test('a written public alias wins over an unrelated missing star in each applicable program', () => {
  const sources = {
    'tsconfig.json': configuration({ files: ['client.ts'] }),
    'client.ts': "/* λ */ import { Chosen, Missing } from './barrel'; type Use = Chosen;",
    'barrel.ts': "export { Terminal as Chosen } from './leaf'; export * from './absent';",
    'leaf.ts': 'export interface Terminal { value: boolean }',
  };
  for (const options of [{}, { lookup_encoding: 'interned' }]) {
    const result = collectProgram(ts, packet(sources, options));
    const rows = result.programs[0].explicit_named_interface_reexports;
    assert.equal(rows.length, 1);
    const [row] = rows;
    const bytes = (path, range) => Buffer.from(sources[path]).subarray(range.start, range.end).toString();
    assert.equal(bytes('client.ts', row.import.name), 'Chosen');
    assert.equal(bytes('barrel.ts', row.barrel.public), 'Chosen');
    assert.equal(bytes('barrel.ts', row.barrel.remote), 'Terminal');
    assert.equal(bytes('leaf.ts', row.target.name), 'Terminal');
    assert.equal(bytes('leaf.ts', row.target.declaration), sources['leaf.ts']);
  }
});

test('an explicit re-export with a competing name or merged terminal has no singleton proof', () => {
  const sources = {
    'tsconfig.json': configuration({ files: ['client.ts', 'augment.ts'] }),
    'client.ts': "import { T } from './barrel'; type Use = T;",
    'barrel.ts': "export { T } from './leaf'; export * from './absent';",
    'leaf.ts': 'export interface T { initial: boolean }',
    'augment.ts': 'export {};',
  };
  assert.equal(collectProgram(ts, packet(sources)).programs[0].explicit_named_interface_reexports.length, 1);
  for (const changes of [
    {'barrel.ts': sources['barrel.ts'] + " export { T } from './other';", 'other.ts': 'export interface T { other: string }'},
    {'augment.ts': "import './leaf'; declare module './leaf' { interface T { added: number } }"},
    {'leaf.ts': sources['leaf.ts'] + ' export interface T { merged: string }'},
  ]) {
    const result = collectProgram(ts, packet({...sources, ...changes}));
    assert.equal(result.programs[0].explicit_named_interface_reexports, undefined);
  }
});
test('wildcards select a unique ambient Function across closed relative branches', () => {
  const sources = {
    'tsconfig.json': configuration({files: ['src/client.ts']}),
    'src/client.ts': "import { echo } from './index'; export const read = echo;",
    'src/index.d.ts': "export * from './leaf'; export * from './peer'; export * from './missing';",
    'src/leaf.d.ts': 'export declare function echo(): void;',
    'src/peer.d.ts': 'export interface Peer {}',
  };
  for (const encoding of [{}, {lookup_encoding: 'interned'}]) {
    const [site] = collectProgram(ts, packet(sources, encoding)).programs[0].star_function_reexports;
    assert.equal(site.target.path, PROJECT + 'src/leaf.d.ts');
    assert.deepEqual(site.barrel.stars.map(branch => branch.target),
      [PROJECT + 'src/leaf.d.ts', PROJECT + 'src/peer.d.ts', undefined]);
    assert.equal(Buffer.from(sources['src/client.ts']).subarray(site.import.name.start, site.import.name.end).toString(), 'echo');
  }
  for (const changes of [
    {'src/peer.d.ts': 'export declare function echo(): string;'},
    {'src/missing.d.ts': 'export declare function echo(): string;'},
    {'src/leaf.d.ts': sources['src/leaf.d.ts'] + ' export declare function echo(n: number): void;'},
    {'src/index.d.ts': sources['src/index.d.ts'] + " export { Peer as echo } from './peer';"},
    {'src/peer.d.ts': "export * from './other'; export interface Peer {}"},
    {'src/client.ts': "import { echo as local } from './index'; export const read = local;"},
    {'src/client.ts': "import type { echo } from './index'; export type T = typeof echo;"},
  ]) {
    assert.equal(collectProgram(ts, packet({...sources, ...changes})).programs[0].star_function_reexports, undefined);
  }
});

test('explicit barrel imports preserve the complete physical Interface and its module augmentation', () => {
  const sources = {
    'tsconfig.json': configuration({ files: ['src/main.ts', 'src/extra.ts'] }),
    'src/main.ts': "import { Entry } from './barrel'; export type Use = Entry;",
    'src/barrel.d.ts': "export { Entry } from './physical'; export * from './unrelated';",
    'src/physical.d.ts': 'export interface Entry { before: number }',
    'src/extra.ts': "import './physical'; declare module './physical' { interface Entry { after: string } }",
  };
  const rows = changes => collectProgram(ts, packet({...sources, ...changes})).programs[0].explicit_augmented_interface_reexports;
  const [row] = rows({});
  assert.equal(row.physical_module, PROJECT + 'src/physical.d.ts');
  assert.deepEqual(row.declarations.map(declaration => [declaration.path, Boolean(declaration.augmentation)]),
    [[PROJECT + 'src/extra.ts', true], [PROJECT + 'src/physical.d.ts', false]]);
  const slice = (source, range) => Buffer.from(source).subarray(range.start, range.end).toString();
  assert.equal(slice(sources['src/extra.ts'], row.declarations[0].augmentation.literal), "'./physical'");
  for (const changes of [
    {'src/extra.ts': "import './physical';"},
    {'src/extra.ts': "import './other'; declare module './other' { interface Entry { after: string } }", 'src/other.d.ts': sources['src/physical.d.ts']},
    {'src/extra.ts': "import './physical'; declare module './physical' { namespace Other { interface Entry { after: string } } }"},
    {'src/barrel.d.ts': sources['src/barrel.d.ts'] + " export { Entry } from './other';", 'src/other.d.ts': sources['src/physical.d.ts']},
    {'src/barrel.d.ts': "export { Entry } from './missing';"},
    {'src/extra.ts': "import './physical';", 'src/physical.d.ts': sources['src/physical.d.ts'] + ' export interface Entry { after: string }'},
    {'src/main.ts': "import type { Entry } from './barrel'; export type Use = Entry;"},
    {'src/main.ts': "import { Entry as Local } from './barrel'; export type Use = Local;"},
  ]) assert.equal(rows(changes), undefined);
});

test('configured module paths can select an authored direct constructor in every applicable Program', () => {
  const sources = {
    'tsconfig.json': configuration({ files: ['app.ts'], compilerOptions: {
      target: 'esnext', module: 'esnext', moduleResolution: 'node', noLib: true, types: [], baseUrl: '.', paths: { 'checked/*': ['lib/*'] } } }),
    'app.ts': "import { Anchor } from 'checked/provider'; export const value = new Anchor();",
    'lib/provider.ts': 'export class Anchor { constructor() {} }',
  };
  const observe = (source, options) => collectProgram(ts, packet(source, options)).programs.map(program => program.direct_imported_class_constructions ?? []);
  const [[selected]] = observe(sources);
  assert.equal(selected.target.path, PROJECT + 'lib/provider.ts');
  assert.equal(selected.source, PROJECT + 'app.ts');
  assert.deepEqual(observe({...sources, 'lib/provider.ts': 'export declare class Anchor { constructor(); }'}), [[]]);
  const other = JSON.parse(sources['tsconfig.json']);
  other.compilerOptions.paths = { 'checked/*': ['elsewhere/*'] };
  assert.deepEqual(observe({...sources, 'other.json': JSON.stringify(other), 'elsewhere/provider.ts': sources['lib/provider.ts']}, {
    profiles: [{id:'first',config_path:'tsconfig.json',options_overrides:{}},{id:'second',config_path:'other.json',options_overrides:{}}]
  }), [[], []]);
});

test('constructor targets follow written runtime reexports and keep binding writes separate from property writes', () => {
  const config = configuration({ compilerOptions: { target:'esnext', module:'esnext',moduleResolution:'node', noLib:true,types:[]}, files:['caller.ts'] });
  const sources = {
    'tsconfig.json': config,
    'caller.ts': "import { Public as Use } from './entry'; export const chosen = new Use(1);",
    'entry.ts': "export { Middle as Public } from './forward';",
    'forward.ts': "export { Root as Middle } from './root';",
    'root.ts': 'export class Root { static state = 0; constructor(n: number) {} } Root.state = 1;',
  };
  const rows = changes => collectProgram(ts, packet({...sources,...changes})).programs[0].direct_imported_class_constructions ?? [];
  const [row] = rows({});
  assert.equal(row.target.path,PROJECT+'root.ts');
  assert.deepEqual(row.reexports.map(h=>h.path),[PROJECT+'entry.ts', PROJECT+'forward.ts']);
  const slice=(file,r)=>Buffer.from(sources[file]).subarray(r.start,r.end).toString();
  assert.equal(slice('entry.ts',row.reexports[0].public),'Public');
  assert.equal(slice('entry.ts',row.reexports[0].remote),'Middle');
  assert.equal(slice('forward.ts',row.reexports[1].remote),'Root');
  for(const changes of [
    {'caller.ts':"import type { Public as Use } from './entry'; export const chosen = new Use(1);"},
    {'caller.ts':"import { Public as Use } from './entry'; export function chosen(Use: any) { return new Use(1); }"},
    {'root.ts':sources['root.ts']+' Root = null as any;'},
    {'root.ts':sources['root.ts']+" eval('Root = null');"},
    {'entry.ts':"export type { Middle as Public } from './forward';"},
    {'entry.ts':"export { Middle as Public } from './forward'; export { Different as Public } from './other';",'other.ts':'export class Different { constructor(n: number) {} }'},
    {'forward.ts':"export { Public as Middle } from './entry';"},
  ]) assert.deepEqual(rows(changes),[]);
});

test('argument-type errors preserve the selected constructor while a diagnostic on its binding still declines', () => {
  const files = {
    'tsconfig.json': configuration({ compilerOptions: {target: 'esnext', module:'esnext', moduleResolution:'node',strict:true, noLib:true, types:[]}, files:['main.ts']}),
    'main.ts': "import { Item } from './item'; declare function accept(s: string): void; export const value = new Item('wrong'); accept(new Item(1));",
    'item.ts': 'export class Item { constructor(n: number) {} }',
  };
  const result=collectProgram(ts,packet(files));
  const classRows=result.programs[0].direct_imported_class_constructions;
  assert.equal(classRows.length,2);
  assert.ok(classRows.every(row=>row.target.path===PROJECT+'item.ts'));
  const damaged=collectProgram(ts,packet({...files,'main.ts':"import type { Item } from './item'; new Item(1);"}));
  assert.equal(damaged.programs[0].direct_imported_class_constructions,undefined);
});

test('project type uses require the complete authored symbol in every applicable Program', () => {
  const files = {
    'tsconfig.json': configuration({files:['src/use.ts','src/augment.ts']}),
    'src/leaf.ts': 'export interface RecordType { id:number } export class Key {}',
    'src/barrel.ts': "export {RecordType as Public, Key} from './leaf';",
    'src/augment.ts': "import './leaf'; declare module './leaf' { interface RecordType { extra:string } }",
    'src/use.ts': "import {Public as Alias,Key} from './barrel'; export type Both = Alias; export type Constructor = typeof Key; "
      + "export function local<Alias>(value:Alias) { return value; }",
  };
  const make = (files, secondRoot) => {
    const req=packet(files);
    if (secondRoot) req.profiles.push({id:'other', config_path:'other.json',options_overrides:{}});
    return collectProgram(ts,req).programs;
  };
  const source=files['src/use.ts'];
  const get = (program,start) => {
    const table=program.project_type_references;
    const row=table?.uses.find(u=>u.source===PROJECT+'src/use.ts' && u.site.start===start);
    return row&&{role:row.role,name:row.spelling,targets:row.targets.map(i=>table.declarations[i])};
  };
  const alias=source.indexOf('Alias;',source.indexOf('type Both')), key=source.indexOf('Key;',source.indexOf('typeof'));
  const [program]=make(files);
  const use=get(program,alias);
  assert.deepEqual([use.role,use.name],['type_use','Alias']);
  assert.deepEqual(use.targets.map(d=>[d.path,d.spelling,d.kind]),[
    [PROJECT+'src/augment.ts','RecordType','interface'],[PROJECT+'src/leaf.ts','RecordType','interface']]);
  assert.equal(get(program,key).role,'reference');
  assert.equal(get(program,source.indexOf('Alias)',source.indexOf('value:'))),undefined);
  const [one]=make({...files,'src/augment.ts':"import './leaf'"});
  assert.equal(get(one,alias).targets.length,1);
  const disagree=make({...files,'other.json':configuration({files:['src/use.ts']})},true);
  assert.ok(disagree.every(p=>!get(p,alias) && get(p,key).targets.length===1));
});

test('qualified type roles keep the namespace, terminal interface, and scoped shadows separate', () => {
  const source='export type A = UI.View; export function callback<UI>(arg:UI) { return arg; }';
  const files={'tsconfig.json':configuration({files:['scope.d.ts','use.ts']}),'use.ts':source,
    'scope.d.ts':'export {}; declare global { namespace UI { interface View { id:number } } }'};
  const [program]=collectProgram(ts,packet(files)).programs;
  const table=program.project_type_references;
  assert.deepEqual(table.uses.map(u=>[u.spelling,u.role,u.targets.map(i=>table.declarations[i].kind)]),
    [['UI','reference',['namespace']],['View','type_use',['interface']]]);
  const without=collectProgram(ts,packet({...files,'scope.d.ts':'export {}'})).programs[0];
  assert.equal(without.project_type_references,undefined);
});

test('ambient callee references keep exact declarations across configured views', () => {
  const source = 'export const result = schedule(1); schedule(); (schedule)?.(2); flush(); report();\n'
    + 'function shadow(schedule: () => void) { schedule(); }\n'
    + 'const receiver = { schedule() {} }; receiver.schedule();';
  const globals = 'declare function schedule(delay: number): number;';
  const augmentation = 'export {}; declare global { function flush(): void; const report: () => void; }';
  const files = {
    'tsconfig.json': configuration({ files: ['main.ts', 'globals.d.ts', 'augment.d.ts'] }),
    'main.ts': source,
    'globals.d.ts': globals,
    'augment.d.ts': augmentation,
  };
  const [original] = collectProgram(ts, packet(files)).programs;
  const table = original.project_ambient_call_references;
  const matches = table.uses.map(row => [
    row.role,
    row.spelling,
    source.slice(row.site.start, row.site.end),
    ...row.targets.map(index => table.declarations[index].path),
  ]);
  assert.deepEqual(matches, [
    ['reference', 'schedule', 'schedule', PROJECT + 'globals.d.ts'],
    ['reference', 'schedule', 'schedule', PROJECT + 'globals.d.ts'],
    ['reference', 'schedule', 'schedule', PROJECT + 'globals.d.ts'],
    ['reference', 'flush', 'flush', PROJECT + 'augment.d.ts'],
    ['reference', 'report', 'report', PROJECT + 'augment.d.ts'],
  ]);
  assert.equal(table.uses[0].site.start, source.indexOf('schedule(1)'));
  assert.equal(table.uses[1].site.start, source.indexOf('schedule();'));
  assert.equal(table.uses[2].site.start, source.indexOf('schedule)?.'));
  assert.equal(table.uses[3].site.start, source.indexOf('flush()'));
  assert.equal(table.uses[4].site.start, source.indexOf('report()'));
  assert.equal(table.declarations[table.uses[4].targets[0]].kind, 'constant');

  const request = packet({ ...files,
    'other.json': configuration({ files: ['main.ts', 'augment.d.ts'] }),
  });
  request.profiles.push({ id: 'other', config_path: 'other.json', options_overrides: {} });
  const disagreeing = collectProgram(ts, request).programs;
  for (const program of disagreeing) {
    assert.deepEqual(program.project_ambient_call_references.uses.map(row => row.spelling), ['flush', 'report']);
  }
  const withoutAmbient = collectProgram(ts, packet({ ...files,
    'globals.d.ts': 'export ' + globals,
    'augment.d.ts': 'export {};',
  })).programs[0];
  assert.equal(withoutAmbient.project_ambient_call_references, undefined);
});

test('a configured local overload selects the written body only for a checked call', () => {
  const declarations = 'export function choose(value: string): string;\n'
    + 'export function choose(value: number): number;\n';
  const implementation = 'export function choose(value: string | number) { return value; }\n';
  const uses = 'export const good = choose(2);\nexport const bad = choose(false);\n'
    + 'export function shadow(choose: () => number) { return choose(); }\n';
  const files = { 'tsconfig.json': configuration({ files: ['main.ts'] }),
    'main.ts': declarations + implementation + uses };
  const [program] = collectProgram(ts, packet(files)).programs;
  const table = program.project_local_overload_calls;
  const name = files['main.ts'].indexOf('choose(value: string | number)');
  const site = files['main.ts'].indexOf('choose(2)');
  assert.deepEqual(table.uses, [{ source: PROJECT + 'main.ts', site: { start: site, end: site + 6 },
    role: 'call_site', spelling: 'choose', targets: [0] }]);
  assert.deepEqual(table.declarations[0].name, { start: name, end: name + 6 });
  assert.equal(table.declarations[0].kind, 'function');
  assert.equal(table.declarations[0].path, PROJECT + 'main.ts');

  const disputed = collectProgram(ts, packet({ ...files,
    'main.ts': declarations + 'const touching = 1;\n' + implementation + uses,
  })).programs[0];
  assert.equal(disputed.project_local_overload_calls, undefined);
});

test('ambient receiver loads select the value side of a type-only namespace merge', () => {
  const source = "export const dot = token.value;\nexport const bracket = token['value'];\n"
    + 'export function shadow(token: {value: number}) { return token.value; }';
  const declaration = 'declare const token: { value: number };\n'
    + 'declare namespace token { interface Marker { key: string } }';
  const files = {
    'tsconfig.json': configuration({ files: ['globals.d.ts', 'entry.ts'] }),
    'globals.d.ts': declaration,
    'entry.ts': source,
  };
  const field = 'project_ambient_receiver_reads';
  const [configured] = collectProgram(ts, packet(files)).programs;
  assert.deepEqual(configured[field].uses.map(row => [row.role, row.site.start, row.targets]), [
    ['read', source.indexOf('token.value'), [0]],
    ['read', source.indexOf("token['value']"), [0]],
  ]);
  assert.deepEqual(configured[field].declarations.map(row => [row.kind, row.name.start, row.spelling]),
    [['constant', declaration.indexOf('token'), 'token']]);

  const disagreement = packet({ ...files, 'other.json': configuration({ files: ['entry.ts'] }) });
  disagreement.profiles.push({ id: 'other', config_path: 'other.json', options_overrides: {} });
  assert.ok(collectProgram(ts, disagreement).programs.every(program => !program[field]));
  const runtimeMember = declaration.replace('interface Marker { key: string }', 'const another: number;');
  assert.ok(collectProgram(ts, packet({ ...files, 'globals.d.ts': runtimeMember }))
    .programs.every(program => !program[field]));
});
