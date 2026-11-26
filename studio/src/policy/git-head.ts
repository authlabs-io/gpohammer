// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A clone's last commit, read for Propose (B9, D72): HEAD's branch and the files of its tree, from
// `.git` through the folder the admin picked. Never written. It reads loose objects and packs
// (index version 2) with their deltas, which is what `git clone`, `git commit` and `git gc` write.
import { decode, type PolicySource } from './source'

/** A clone's HEAD: its branch (null when detached), its commit (null before the first) and its files. */
export type GitHead = {
  branch: string | null
  /** The remote's default branch, from `refs/remotes/origin/HEAD`, else `main`. */
  defaultBranch: string
  commit: string | null
  /** True when `refs/remotes/origin/<branch>` exists (loose or packed); false when not, or when detached. */
  pushed: boolean
  /** Each file under the folders asked for, by repo path, to its blob's id. */
  files: Map<string, string>
  /** The same for `refs/remotes/origin/<defaultBranch>`; null when the clone has no such ref. */
  defaultFiles: Map<string, string> | null
}

/** The paths whose blob differs between this branch and the default branch (added or removed included). */
export function branchChanged(head: GitHead): Set<string> {
  const out = new Set<string>()
  if (!head.defaultFiles || head.branch === head.defaultBranch) return out
  for (const [path, id] of head.files) if (head.defaultFiles.get(path) !== id) out.add(path)
  for (const path of head.defaultFiles.keys()) if (!head.files.has(path)) out.add(path)
  return out
}

export type GitRead =
  { ok: true; head: GitHead; blob: (id: string) => Promise<Uint8Array> } | { ok: false; message: string }

type GitObject = { type: 'commit' | 'tree' | 'blob' | 'tag'; data: Uint8Array }

const TYPES = { 1: 'commit', 2: 'tree', 3: 'blob', 4: 'tag' } as const

export const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

async function inflate(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

/** Git's id for a file's bytes: the SHA-1 of `blob <size>\0` and the bytes. */
export async function blobId(bytes: Uint8Array): Promise<string> {
  const head = new TextEncoder().encode(`blob ${bytes.length}\0`)
  const all = new Uint8Array(head.length + bytes.length)
  all.set(head)
  all.set(bytes, head.length)
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-1', all)))
}

/** Applies a pack's delta to its base (git's pack-format: copy and insert instructions). */
export function applyDelta(base: Uint8Array, delta: Uint8Array): Uint8Array {
  let i = 0
  const varint = () => {
    let n = 0
    let shift = 0
    let c: number
    do {
      c = delta[i++]
      n |= (c & 0x7f) << shift
      shift += 7
    } while (c & 0x80)
    return n
  }
  if (varint() !== base.length) throw new Error('A delta does not fit its base.')
  const out = new Uint8Array(varint())
  let o = 0
  while (i < delta.length) {
    const op = delta[i++]
    if (op & 0x80) {
      let offset = 0
      let size = 0
      for (let b = 0; b < 4; b++) if (op & (1 << b)) offset |= delta[i++] << (8 * b)
      for (let b = 0; b < 3; b++) if (op & (0x10 << b)) size |= delta[i++] << (8 * b)
      if (size === 0) size = 0x10000
      out.set(base.subarray(offset >>> 0, (offset >>> 0) + size), o)
      o += size
    } else if (op) {
      out.set(delta.subarray(i, i + op), o)
      i += op
      o += op
    } else throw new Error('A delta has a reserved instruction.')
  }
  if (o !== out.length) throw new Error('A delta gave the wrong size.')
  return out
}

type Pack = { name: string; ids: Uint8Array; offsets: number[]; sorted: number[]; bytes?: Uint8Array }

function readIndex(name: string, idx: Uint8Array): Pack {
  const view = new DataView(idx.buffer, idx.byteOffset, idx.byteLength)
  if (view.getUint32(0) !== 0xff744f63 || view.getUint32(4) !== 2)
    throw new Error(`${name} is not a version 2 pack index.`)
  const count = view.getUint32(8 + 255 * 4)
  const idsAt = 8 + 256 * 4
  const offsetsAt = idsAt + count * 20 + count * 4
  const largeAt = offsetsAt + count * 4
  const offsets: number[] = []
  for (let k = 0; k < count; k++) {
    const small = view.getUint32(offsetsAt + k * 4)
    offsets.push(small & 0x80000000 ? Number(view.getBigUint64(largeAt + (small & 0x7fffffff) * 8)) : small)
  }
  return { name, ids: idx.subarray(idsAt, idsAt + count * 20), offsets, sorted: [...offsets].sort((a, b) => a - b) }
}

function findInPack(pack: Pack, id: string): number | undefined {
  let lo = 0
  let hi = pack.offsets.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    const here = hex(pack.ids.subarray(mid * 20, mid * 20 + 20))
    if (here === id) return pack.offsets[mid]
    if (here < id) lo = mid + 1
    else hi = mid - 1
  }
  return undefined
}

/** Reads the clone at the source's root. Never throws: what cannot be read is a message to show. */
export async function readGit(source: PolicySource, under: string[] = ['policy', 'requests']): Promise<GitRead> {
  const text = async (path: string) => {
    const b = await source.read(path)
    return b && decode(b)
  }
  const headText = await text('.git/HEAD')
  if (headText === null) {
    const dotGit = await source.read('.git')
    return {
      ok: false,
      message: dotGit
        ? 'This folder is a git worktree, whose git data is in another folder the Studio cannot reach. Open the main clone instead.'
        : `${source.name} is not a git clone: there is no .git folder at its root.`,
    }
  }

  let packs: Pack[] | undefined
  const loadPacks = async () => {
    if (packs) return packs
    packs = []
    for (const name of await source.list('.git/objects/pack')) {
      if (!name.endsWith('.idx')) continue
      const idx = await source.read(`.git/objects/pack/${name}`)
      if (idx) packs.push(readIndex(name, idx))
    }
    return packs
  }

  async function packObject(pack: Pack, offset: number): Promise<GitObject> {
    pack.bytes ??= (await source.read(`.git/objects/pack/${pack.name.replace(/\.idx$/, '.pack')}`)) ?? undefined
    const bytes = pack.bytes
    if (!bytes) throw new Error(`${pack.name}'s pack is missing.`)
    let i = offset
    let c = bytes[i++]
    const type = (c >> 4) & 7
    while (c & 0x80) c = bytes[i++]
    let base: GitObject | undefined
    if (type === 6) {
      c = bytes[i++]
      let back = c & 0x7f
      while (c & 0x80) {
        c = bytes[i++]
        back = ((back + 1) << 7) | (c & 0x7f)
      }
      base = await packObject(pack, offset - back)
    } else if (type === 7) {
      base = await object(hex(bytes.subarray(i, i + 20)))
      i += 20
    }
    // A pack's objects follow one another, so each one's data ends where the next begins.
    const next = pack.sorted.find((o) => o > offset) ?? bytes.length - 20
    const data = await inflate(bytes.subarray(i, next))
    if (base) return { type: base.type, data: applyDelta(base.data, data) }
    const name = TYPES[type as keyof typeof TYPES]
    if (!name) throw new Error(`An object in ${pack.name} has unknown type ${type}.`)
    return { type: name, data }
  }

  const cache = new Map<string, Promise<GitObject>>()
  function object(id: string): Promise<GitObject> {
    let got = cache.get(id)
    if (!got) {
      got = (async () => {
        const loose = await source.read(`.git/objects/${id.slice(0, 2)}/${id.slice(2)}`)
        if (loose) {
          const all = await inflate(loose)
          const nul = all.indexOf(0)
          const type = decode(all.subarray(0, nul)).split(' ')[0] as GitObject['type']
          return { type, data: all.subarray(nul + 1) }
        }
        for (const pack of await loadPacks()) {
          const at = findInPack(pack, id)
          if (at !== undefined) return packObject(pack, at)
        }
        throw new Error(`Git object ${id} is not in the clone.`)
      })()
      cache.set(id, got)
    }
    return got
  }

  async function resolve(ref: string): Promise<string | null> {
    const loose = await text(`.git/${ref}`)
    if (loose) {
      const t = loose.trim()
      return t.startsWith('ref: ') ? resolve(t.slice(5)) : t
    }
    const packed = (await text('.git/packed-refs')) ?? ''
    for (const line of packed.split('\n')) {
      const [id, name] = line.trim().split(' ')
      if (name === ref) return id
    }
    return null
  }

  try {
    const h = headText.trim()
    const branch = h.startsWith('ref: refs/heads/') ? h.slice('ref: refs/heads/'.length) : null
    const commit = h.startsWith('ref: ') ? await resolve(h.slice(5)) : h
    const originHead = (await text('.git/refs/remotes/origin/HEAD'))?.trim()
    const defaultBranch = originHead?.startsWith('ref: refs/remotes/origin/')
      ? originHead.slice('ref: refs/remotes/origin/'.length)
      : 'main'
    const filesOf = async (commitId: string) => {
      const files = new Map<string, string>()
      const c = await object(commitId)
      const tree = /^tree ([0-9a-f]{40})/.exec(decode(c.data))?.[1]
      if (!tree) throw new Error(`Commit ${commitId} has no tree.`)
      const walk = async (id: string, prefix: string, top: boolean) => {
        const t = (await object(id)).data
        let i = 0
        while (i < t.length) {
          const space = t.indexOf(0x20, i)
          const nul = t.indexOf(0, space)
          const mode = decode(t.subarray(i, space))
          const name = decode(t.subarray(space + 1, nul))
          const child = hex(t.subarray(nul + 1, nul + 21))
          i = nul + 21
          const path = prefix + name
          if (mode === '40000') {
            if (!top || under.includes(name)) await walk(child, `${path}/`, false)
          } else if (mode !== '160000' && !top) files.set(path, child)
        }
      }
      await walk(tree, '', true)
      return files
    }
    const files = commit ? await filesOf(commit) : new Map<string, string>()
    const pushed = branch !== null && (await resolve(`refs/remotes/origin/${branch}`)) !== null
    const defaultCommit = await resolve(`refs/remotes/origin/${defaultBranch}`)
    const defaultFiles = defaultCommit ? await filesOf(defaultCommit) : null
    return {
      ok: true,
      head: { branch, defaultBranch, commit, pushed, files, defaultFiles },
      blob: async (id) => (await object(id)).data,
    }
  } catch (e) {
    return {
      ok: false,
      message: `The clone's git data could not be read: ${e instanceof Error ? e.message : String(e)}`,
    }
  }
}
