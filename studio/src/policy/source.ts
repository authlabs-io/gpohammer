// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Where the Studio reads the policy repo from (D26). Paths are repo-relative with forward slashes,
// as in the policy repo: `policy/gpos/<definition>.yaml`, `reports/gpos/<definition>.json`.
export interface PolicySource {
  /** What to call the source in the header: the folder's name, or "examples". */
  readonly name: string
  /** The names of the files directly in a folder; [] when the folder does not exist. */
  list(dir: string): Promise<string[]>
  /** The names of the folders directly in a folder; [] when it does not exist. Absent: not listed. */
  folders?(dir: string): Promise<string[]>
  /** A file's bytes, or null when it does not exist. */
  read(path: string): Promise<Uint8Array | null>
  /**
   * Writes a file's text as UTF-8, replacing what is there (D32). Absent when the source cannot be
   * written, as the examples cannot. Throws when the admin refuses write access.
   */
  write?(path: string, text: string): Promise<void>
  /**
   * Deletes a file; does nothing when it is not there. Absent when the source cannot be written,
   * as the examples cannot. Throws when the admin refuses write access.
   */
  remove?(path: string): Promise<void>
}

/** A file's text: UTF-8, any byte order mark dropped. */
export const decode = (bytes: Uint8Array) => new TextDecoder('utf-8').decode(bytes)

/**
 * Every file under a folder, at any depth: relative path with `/` to bytes. A source with no
 * folders() gives only the folder's own files. Empty when the folder does not exist.
 */
export async function readTree(source: PolicySource, dir: string): Promise<Map<string, Uint8Array>> {
  const tree = new Map<string, Uint8Array>()
  const walk = async (path: string, prefix: string) => {
    for (const name of await source.list(path)) {
      const bytes = await source.read(`${path}/${name}`)
      if (bytes) tree.set(`${prefix}${name}`, bytes)
    }
    for (const name of source.folders ? await source.folders(path) : [])
      await walk(`${path}/${name}`, `${prefix}${name}/`)
  }
  await walk(dir, '')
  return tree
}
