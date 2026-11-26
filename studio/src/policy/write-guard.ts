// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Save never overwrites a file changed outside the Studio (decision 500 item 2).
//
// The Studio reads the clone once, and again only on Reload. If the clone changes underneath it (a
// branch switched, a file edited), a write from the stale copy would carry the other change away.
// guardWrites remembers each file's bytes as the Studio first read or last wrote them, and refuses
// a write or removal when the disk no longer holds them.
import type { PolicySource } from './source'

/** A file on disk is not the one the Studio loaded or last wrote. */
export class WriteConflict extends Error {
  readonly path: string
  constructor(path: string) {
    super(`${path} changed outside the Studio since it was loaded: reload to see it. Nothing was saved.`)
    this.name = 'WriteConflict'
    this.path = path
  }
}

const GUARDED = Symbol('guarded')
const RECORD = Symbol('record')

type Guarded = PolicySource & {
  [GUARDED]: (paths: string[]) => Promise<void>
  [RECORD]: () => Iterable<[string, Uint8Array | null]>
}

/** The watcher's and proposals' files under .gpohammer/ change outside the Studio by design. */
const isGuarded = (path: string) => !path.startsWith('.gpohammer/')

const same = (a: Uint8Array | null, b: Uint8Array | null) =>
  a === b || (!!a && !!b && a.length === b.length && a.every((x, i) => x === b[i]))

/**
 * The source, with writes and removals checked against what the Studio read. A path never read
 * must not exist on disk. Reads record a path once; a later read does not refresh it.
 */
export function guardWrites(source: PolicySource): PolicySource {
  const record = new Map<string, Uint8Array | null>()
  const check = async (path: string) => {
    if (!isGuarded(path)) return
    const disk = await source.read(path)
    if (!same(record.has(path) ? record.get(path)! : null, disk)) throw new WriteConflict(path)
  }
  const guarded: Guarded = {
    ...source,
    read: async (path) => {
      const bytes = await source.read(path)
      if (isGuarded(path) && !record.has(path)) record.set(path, bytes)
      return bytes
    },
    [RECORD]: () => record.entries(),
    [GUARDED]: async (paths) => {
      // Check every path before the caller writes any.
      for (const path of paths) await check(path)
    },
  }
  const write = source.write
  if (write) {
    guarded.write = async (path, text) => {
      await check(path)
      await write.call(source, path, text)
      if (isGuarded(path)) record.set(path, new TextEncoder().encode(text))
    }
  }
  const remove = source.remove
  if (remove) {
    guarded.remove = async (path) => {
      await check(path)
      await remove.call(source, path)
      if (isGuarded(path)) record.set(path, null)
    }
  }
  return guarded
}

/**
 * What the Studio read or last wrote, by path (null: the file was not there). A copy; empty on a
 * source that is not guarded. Read-only, for noticing a changed clone.
 */
export function loadedRecord(source: PolicySource): ReadonlyMap<string, Uint8Array | null> {
  const get = (source as Partial<Guarded>)[RECORD]
  return new Map(get ? get() : [])
}

/**
 * Throws WriteConflict when any of the paths changed outside the Studio, before a multi-file
 * write starts. Does nothing on a source that is not guarded.
 */
export async function assertUnchanged(source: PolicySource, paths: string[]): Promise<void> {
  const check = (source as Partial<Guarded>)[GUARDED]
  if (check) await check(paths)
}
