// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Saving a GPO definition into the folder the Studio opened (D32): the whole file (D2), only when it
// passes GPOHammer's schema, and only over the file the Studio read. Git is the admin's, for now.
import { checkGpoText } from './draft'
import { decode, type PolicySource } from './source'

export type SaveResult = { ok: true } | { ok: false; message: string }

/** GPOHammer writes LF, ending in one line break; a box's text is made to match. */
export const asFileText = (text: string) => text.replace(/\r\n?/g, '\n').replace(/\n*$/, '\n')

/** A check of a file's text as GPOHammer would read it. */
export type TextCheck = (text: string) => { ok: true } | { ok: false; message: string }

/**
 * Writes `text` to `path` when it is a valid GPO definition and the file on disk is still `read`
 * (the text the Studio loaded), so a change made outside the Studio is never written over.
 */
export const saveDefinition = (source: PolicySource, path: string, read: string, text: string) =>
  saveFile(source, path, read, text, checkGpoText)

/**
 * Writes `text` to `path` when `check` passes it and the file on disk is still `read`; with `read`
 * null, only when there is no file there yet (a scope's first link order file, D44).
 */
export async function saveFile(
  source: PolicySource,
  path: string,
  read: string | null,
  text: string,
  check: TextCheck,
): Promise<SaveResult> {
  if (!source.write) return { ok: false, message: `${source.name} is read only: open a clone's folder to save.` }
  const checked = check(text)
  if (!checked.ok) return { ok: false, message: checked.message }
  const now = await source.read(path)
  if (read === null) {
    if (now !== null)
      return { ok: false, message: `${path} is in the folder now. Read the folder again, and redo the change.` }
  } else if (now === null) return { ok: false, message: `${path} is no longer in the folder.` }
  else if (decode(now) !== read)
    return {
      ok: false,
      message: `${path} has changed on disk since the Studio read it. Copy your text, read the folder again, and redo the change.`,
    }
  try {
    await source.write(path, asFileText(text))
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : String(e) }
  }
  return { ok: true }
}
