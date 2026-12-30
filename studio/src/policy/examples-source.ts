// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Development only: the real files in examples/, read as if they were a clone of the policy repo,
// so the Studio can be built and screenshot without the folder picker. Loaded only when
// import.meta.env.DEV, so examples/ (real domain data) never reaches a production build.
import { examplesPath, listExampleFolders, listExamples } from './examples-layout'
import type { PolicySource } from './source'

// The glob only lists the files; their bytes are fetched from the dev server unchanged.
const files = Object.keys(import.meta.glob('/examples/**/*.{yaml,yml,json}', { query: '?url' })).map((f) => f.slice(1))

export const examplesSource: PolicySource = {
  name: 'examples',
  async list(dir) {
    return listExamples(files, dir)
  },
  async folders(dir) {
    return listExampleFolders(files, dir)
  },
  async read(path) {
    const file = examplesPath(path)
    if (!file || !files.includes(file)) return null
    const response = await fetch(`/${file}`)
    if (!response.ok) return null
    return new Uint8Array(await response.arrayBuffer())
  },
}
