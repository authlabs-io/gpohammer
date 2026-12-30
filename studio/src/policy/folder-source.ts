// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The browser's source: a clone of the policy repo the admin picks once (D26). The folder is
// remembered in IndexedDB; Edge asks again for access each session, on a click.
import type { PolicySource } from './source'

const notFound = (e: unknown) =>
  e instanceof DOMException && (e.name === 'NotFoundError' || e.name === 'TypeMismatchError')

export function folderSource(root: FileSystemDirectoryHandle): PolicySource {
  async function folder(path: string, create = false): Promise<FileSystemDirectoryHandle | null> {
    let dir = root
    for (const part of path.split('/').filter(Boolean)) {
      try {
        dir = await dir.getDirectoryHandle(part, create ? { create: true } : undefined)
      } catch (e) {
        if (notFound(e)) return null
        throw e
      }
    }
    return dir
  }

  return {
    name: root.name,
    async list(path) {
      const dir = await folder(path)
      if (!dir) return []
      const names: string[] = []
      for await (const [name, handle] of dir.entries()) if (handle.kind === 'file') names.push(name)
      return names.sort()
    },
    async folders(path) {
      const dir = await folder(path)
      if (!dir) return []
      const names: string[] = []
      for await (const [name, handle] of dir.entries()) if (handle.kind === 'directory') names.push(name)
      return names.sort()
    },
    async read(path) {
      const parts = path.split('/')
      const name = parts.pop()!
      const dir = await folder(parts.join('/'))
      if (!dir) return null
      try {
        const file = await (await dir.getFileHandle(name)).getFile()
        return new Uint8Array(await file.arrayBuffer())
      } catch (e) {
        if (notFound(e)) return null
        throw e
      }
    },
    async write(path, text) {
      if (!(await allowWrite(root))) throw new Error('Edge was not given permission to save to this folder.')
      const parts = path.split('/')
      const name = parts.pop()!
      // .gpohammer/ is GPOHammer's own local folder (proposals, D75), and requests/ holds blueprint
      // requests (GPOHammer decision 576): each is made when it is missing.
      const made = path.startsWith('.gpohammer/') || path.startsWith('requests/')
      const dir = await folder(parts.join('/'), made)
      if (!dir) throw new Error(`There is no ${parts.join('/')} folder to save ${name} into.`)
      const file = await (await dir.getFileHandle(name, { create: true })).createWritable()
      await file.write(new TextEncoder().encode(text))
      await file.close()
    },
    async remove(path) {
      if (!(await allowWrite(root))) throw new Error('Edge was not given permission to save to this folder.')
      const parts = path.split('/')
      const name = parts.pop()!
      const dir = await folder(parts.join('/'))
      if (!dir) return
      try {
        await dir.removeEntry(name)
      } catch (e) {
        if (!notFound(e)) throw e
      }
    },
  }
}

export const canPickFolder = () => typeof window !== 'undefined' && typeof window.showDirectoryPicker === 'function'

/** Asks the admin for the clone's folder. Throws AbortError when they cancel. */
export async function pickFolder(): Promise<FileSystemDirectoryHandle> {
  const handle = await window.showDirectoryPicker!({ id: 'policy-repo', mode: 'read' })
  await remember(handle)
  return handle
}

/** Read access to a remembered folder; asks only when needed, so call it from a click. */
export async function allowRead(handle: FileSystemDirectoryHandle): Promise<boolean> {
  if ((await handle.queryPermission({ mode: 'read' })) === 'granted') return true
  return (await handle.requestPermission({ mode: 'read' })) === 'granted'
}

/**
 * Write access, asked for on the first save: the folder is picked for reading only, so Edge asks
 * "Save changes?" once a session. Call it from a click.
 */
export async function allowWrite(handle: FileSystemDirectoryHandle): Promise<boolean> {
  if ((await handle.queryPermission({ mode: 'readwrite' })) === 'granted') return true
  return (await handle.requestPermission({ mode: 'readwrite' })) === 'granted'
}

/* The remembered folder. Storage can be blocked (a private window); then nothing is remembered. */

const DB = 'gpohammer-studio'
const STORE = 'folders'
const KEY = 'policy-repo'

function store(mode: IDBTransactionMode): Promise<IDBObjectStore> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1)
    open.onupgradeneeded = () => open.result.createObjectStore(STORE)
    open.onsuccess = () => resolve(open.result.transaction(STORE, mode).objectStore(STORE))
    open.onerror = () => reject(open.error)
  })
}

function done<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

export async function rememberedFolder(): Promise<FileSystemDirectoryHandle | undefined> {
  try {
    return await done<FileSystemDirectoryHandle | undefined>((await store('readonly')).get(KEY))
  } catch {
    return undefined
  }
}

async function remember(handle: FileSystemDirectoryHandle) {
  try {
    await done((await store('readwrite')).put(handle, KEY))
  } catch {
    // Not remembered: the admin picks the folder again next time.
  }
}

export async function forgetFolder() {
  try {
    await done((await store('readwrite')).delete(KEY))
  } catch {
    // Nothing to forget.
  }
}
