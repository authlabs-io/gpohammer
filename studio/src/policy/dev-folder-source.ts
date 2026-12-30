// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Development only: the folder the dev server was started on (STUDIO_DEV_FOLDER), read and written
// through it, so saving can be tried without Edge's folder picker. Loaded only when
// import.meta.env.DEV; see vite.config.ts.
import type { PolicySource } from './source'

const at = (op: string, path: string) => `/__dev-folder/${op}?path=${encodeURIComponent(path)}`

export const devFolderSource: PolicySource = {
  name: 'dev folder',
  async list(dir) {
    return (await fetch(at('list', dir))).json()
  },
  async folders(dir) {
    return (await fetch(at('folders', dir))).json()
  },
  async read(path) {
    const response = await fetch(at('read', path))
    return response.ok ? new Uint8Array(await response.arrayBuffer()) : null
  },
  async write(path, text) {
    const response = await fetch(at('write', path), { method: 'PUT', body: text })
    if (!response.ok) throw new Error(`The dev server could not write ${path}.`)
  },
}
