// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Generates TypeScript types from GPOHammer's JSON Schemas in src/schema/ (D7) into src/generated/.
//   npm run gen           write the files
//   npm run gen:check     fail if a file is out of date (for CI)
// The types are for reading and writing the files; checking a file is Ajv's job against the
// same schema (src/lib/schemas.ts), because the schema's if/then rules do not become types.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { compile } from 'json-schema-to-typescript'

const root = join(import.meta.dirname, '..')
const schemaDir = join(root, '..', 'src', 'schema')
const outDir = join(root, 'src', 'generated')
const check = process.argv.includes('--check')
const manifest = readFileSync(join(root, '..', 'src', 'GPOHammer.psd1'), 'utf8')
const moduleVersion = /ModuleVersion\s*=\s*'([^']+)'/.exec(manifest)?.[1]
if (!moduleVersion) throw new Error('no ModuleVersion in src/GPOHammer.psd1')

/** Each schema, the root type's name, and how its root is shaped for the generator. */
const targets = [
  {
    file: 'gpohammer.schema.json',
    out: 'declaration.ts',
    name: 'Declaration',
    // The schema picks a kind with if/then on `kind`, which generators cannot read;
    // the same three definitions as a union say the same thing to TypeScript.
    root: (s) => ({
      ...s,
      type: undefined,
      required: undefined,
      properties: undefined,
      allOf: undefined,
      additionalProperties: false,
      oneOf: [
        { $ref: '#/$defs/gpoDefinition' },
        { $ref: '#/$defs/wmiFilterDefinition' },
        { $ref: '#/$defs/linkOrder' },
      ],
    }),
  },
  { file: 'bindings.schema.json', out: 'bindings.ts', name: 'Bindings' },
  { file: 'gpo-blueprint.schema.json', out: 'blueprint.ts', name: 'GpoBlueprint' },
  { file: 'gpo-blueprint-import.schema.json', out: 'blueprint-import.ts', name: 'GpoBlueprintImport' },
  { file: 'gpo-blueprint-export.schema.json', out: 'blueprint-export.ts', name: 'GpoBlueprintExport' },
  { file: 'scopes.schema.json', out: 'scopes.ts', name: 'ScopesFile' },
  { file: 'teams.schema.json', out: 'teams.ts', name: 'TeamsFile' },
  { file: 'settings.schema.json', out: 'settings.ts', name: 'SettingsFile' },
  { file: 'watcher-tick.schema.json', out: 'watcher-tick.ts', name: 'WatcherTick' },
  { file: 'last-mirror.schema.json', out: 'last-mirror.ts', name: 'LastMirror' },
  { file: 'proposal.schema.json', out: 'proposal.ts', name: 'Proposal' },
  {
    file: 'last-apply.schema.json',
    out: 'last-apply.ts',
    name: 'LastApply',
    // Result carries the run result verbatim by the result schema's $id: use its generated type.
    imports: `import type { RunResultJson } from './result'\n`,
    root: (s) => ({
      ...s,
      properties: {
        ...s.properties,
        Result: { ...s.properties.Result, oneOf: [{ type: 'null' }, { tsType: 'RunResultJson' }] },
      },
    }),
  },
  { file: 'result.schema.json', out: 'result.ts', name: 'RunResultJson' },
  { file: 'settings-catalog.schema.json', out: 'settings-catalog.ts', name: 'SettingsCatalog' },
  {
    file: 'admx-catalog.schema.json',
    out: 'admx-catalog.ts',
    name: 'AdmxCatalogLine',
    // A line is the header or an entry (if/then/else on `kind`), and an element's fields depend
    // on its `type` (allOf of if/then). Both become unions the generator can read.
    root: (s) => ({
      $schema: s.$schema,
      $id: s.$id,
      description: s.description,
      oneOf: [{ $ref: '#/$defs/header' }, { $ref: '#/$defs/entry' }],
      $defs: {
        ...s.$defs,
        header: { ...s.$defs.header, title: 'AdmxCatalogHeader' },
        entry: { ...s.$defs.entry, if: undefined, then: undefined, title: 'AdmxCatalogEntry' },
        element: elementVariants(s.$defs.element),
      },
    }),
  },
]

/**
 * An ADMX catalog element as one variant per `type`: the shared fields, plus each if/then whose
 * `if` names that type. Read from the schema, so a new type or field in GPOHammer comes through.
 */
function elementVariants(element) {
  // unevaluatedProperties: false becomes additionalProperties: false on each variant.
  const { allOf = [], unevaluatedProperties: _closed, ...base } = element
  return {
    title: 'AdmxCatalogElement',
    description: base.description,
    oneOf: base.properties.type.enum.map((type) => {
      const thens = allOf.filter((c) => c.if?.properties?.type?.const === type).map((c) => c.then)
      return {
        type: 'object',
        additionalProperties: false,
        required: [...base.required, ...thens.flatMap((t) => t.required ?? [])],
        properties: {
          ...base.properties,
          type: { const: type },
          ...Object.assign({}, ...thens.map((t) => t.properties)),
        },
      }
    }),
  }
}

let stale = 0
mkdirSync(outDir, { recursive: true })

/** Writes a generated file, or in --check mode reports it when it differs. */
function emit(name, text) {
  const path = join(outDir, name)
  const old = existsSync(path) ? readFileSync(path, 'utf8') : ''
  if (old === text) return
  if (check) {
    console.error(`out of date: src/generated/${name}`)
    stale++
  } else {
    writeFileSync(path, text)
    console.log(`wrote src/generated/${name}`)
  }
}

for (const t of targets) {
  const schema = JSON.parse(readFileSync(join(schemaDir, t.file), 'utf8'))
  const banner =
    `// Generated by tooling/gen-types.mjs from src/schema/${t.file}` +
    ` (GPOHammer ${moduleVersion}). Do not edit; run npm run gen.\n/* eslint-disable */\n` +
    (t.imports ?? '')
  // The root type is named from the schema's title; give it the Studio's short name.
  const shaped = { ...(t.root ? t.root(schema) : schema), title: t.name }
  const ts = await compile(shaped, t.name, {
    bannerComment: banner,
    additionalProperties: false,
    unreachableDefinitions: false,
    strictIndexSignatures: true,
    format: true,
    style: { semi: false, singleQuote: true, printWidth: 120 },
  })
  emit(t.out, ts)
}

// The versions it was built against, so the app can check a saved report without loading the 2 MB catalog.
const catalog = JSON.parse(readFileSync(join(root, '..', 'src', 'catalog', 'settings-catalog.json'), 'utf8'))
emit(
  'versions.ts',
  `// Generated by tooling/gen-types.mjs from src/GPOHammer.psd1 and the catalog. Do not edit; run npm run gen.
` +
    `export const gpohammerVersion = '${moduleVersion}'
` +
    `export const catalogVersion = '${catalog.catalogVersion}'
`,
)
if (stale) {
  console.error('Run npm run gen and commit the result.')
  process.exit(1)
}
