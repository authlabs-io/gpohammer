// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A mirror folder (PRD-0038, decision 505): policy/gpohammer.yaml's `role`, and the last mirror run
// from .gpohammer/last-mirror.json. GPOHammer owns both files; the Studio reads them and never writes.
import type { LastMirror } from '@/generated/last-mirror'
import type { SettingsFile } from '@/generated/settings'
import { checkLastMirror } from '@/lib/schemas'
import type { PolicySource } from './source'
import { readChecked, type Read } from './working-mode'

/** Written by a mirror run beside the apply lock, not in policy/, which a run replaces whole. */
export const LAST_MIRROR_FILE = '.gpohammer/last-mirror.json'

export type Role = NonNullable<SettingsFile['role']>

/** The folder's role: manage when the file says so, leaves it out, or cannot be read. */
export const roleOf = (settings: Read<SettingsFile>): Role =>
  settings.state === 'ok' ? (settings.value.role ?? 'manage') : 'manage'

export const readLastMirror = (source: PolicySource): Promise<Read<LastMirror>> =>
  readChecked(source, LAST_MIRROR_FILE, JSON.parse, checkLastMirror, 'last-mirror')

/** The banner across the top of a mirror folder, always shown (decision 505 item 8). */
export const MIRROR_BANNER =
  'Mirror: GPMC changes the domain. Edits here are saved to disk but never reach the domain, ' +
  'and the next mirror run replaces them.'

/** What to do about a GPO the run could not read. */
export const MIRROR_FIX = 'Grant Domain Computers (or this computer) Read on the GPO in GPMC, Delegation tab.'

export type MirrorStatus =
  | { state: 'none'; headline: string }
  | { state: 'unreadable'; headline: string; message: string }
  | {
      state: 'ok'
      tone: 'ok' | 'warn' | 'bad'
      headline: string
      detail: string
      at: Date
      server: string | null
      unreadable: { id: string; kept: string }[]
      fix?: string
      notes: string[]
    }

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** What the last mirror run came to, in words. */
export function mirrorStatus(read: Read<LastMirror>): MirrorStatus {
  if (read.state === 'missing') return { state: 'none', headline: 'No mirror run yet' }
  if (read.state === 'unreadable')
    return { state: 'unreadable', headline: 'The last mirror run cannot be read', message: read.message }
  const last = read.value
  const unreadable = last.Unreadable.map((u) => ({ id: u.Id, kept: u.Definition || 'not kept' }))
  const base = { state: 'ok' as const, at: new Date(last.Time), server: last.Server, unreadable, notes: last.Note }
  if (last.Outcome === 'Refused')
    return {
      ...base,
      tone: 'bad',
      headline: 'Refused',
      detail: last.Refusal
        ? `GPOHammer refused to mirror (${last.Refusal.Category}): ${last.Refusal.Message}`
        : 'GPOHammer refused to mirror.',
    }
  const counts = `${plural(last.WrittenCount, 'file', 'files')} written, ${plural(last.RemovedCount, 'file', 'files')} removed.`
  const pushed =
    last.PushOutcome === 'PushFailed'
      ? ' The git push failed.'
      : last.PushOutcome === 'NoRemote'
        ? ' The folder has no git remote to push to.'
        : last.PushOutcome === 'Pushed'
          ? ' Pushed to the remote.'
          : ''
  const bad = unreadable.length > 0
  return {
    ...base,
    tone: bad || last.PushOutcome === 'PushFailed' ? 'warn' : 'ok',
    headline: bad ? `Mirrored, ${plural(unreadable.length, 'GPO', 'GPOs')} not read` : 'Mirrored',
    detail: counts + pushed,
    ...(bad ? { fix: MIRROR_FIX } : {}),
  }
}
