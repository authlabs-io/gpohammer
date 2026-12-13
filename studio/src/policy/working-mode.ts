// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// How GPOHammer runs on this folder (R15, D38, D55): policy/gpohammer.yaml's working mode, and in
// folder mode the watcher's last apply from policy/last-apply.json. GPOHammer owns both files; the
// Studio reads them and never writes them (docs/ways-of-working.md).
import type { ErrorObject } from 'ajv'
import { parse } from 'yaml'
import type { LastApply } from '@/generated/last-apply'
import type { Run } from '@/generated/result'
import type { SettingsFile } from '@/generated/settings'
import type { WatcherTick } from '@/generated/watcher-tick'
import { OLDER_RESULT_MESSAGE, checkLastApply, checkSettingsFile, checkWatcherTick, isOlderResult } from '@/lib/schemas'
import type { Problem } from './load'
import { decode, type PolicySource } from './source'

export const SETTINGS_FILE = 'policy/gpohammer.yaml'
export const LAST_APPLY_FILE = 'policy/last-apply.json'
/** Written by the watcher at the end of every tick, quiet ones included (R20, GPOHammer decision 430). */
export const WATCHER_TICK_FILE = '.gpohammer/watcher-tick.json'

export type WorkingMode = SettingsFile['workingMode']

/** A file GPOHammer owns, as read: missing, unreadable (with why), or valid. */
export type Read<T> =
  { state: 'missing' } | { state: 'unreadable'; message: string; errors?: ErrorObject[] } | { state: 'ok'; value: T }

export async function readChecked<T>(
  source: PolicySource,
  path: string,
  parseText: (text: string) => unknown,
  check: (data: unknown) => { ok: true; value: T } | { ok: false; errors: ErrorObject[] },
  schemaName: string,
): Promise<Read<T>> {
  const bytes = await source.read(path)
  if (!bytes) return { state: 'missing' }
  let data: unknown
  try {
    data = parseText(decode(bytes).replace(/^﻿/, ''))
  } catch (e) {
    return { state: 'unreadable', message: `This file cannot be read: ${(e as Error).message}` }
  }
  if (schemaName === 'last-apply' && isOlderResult((data as { Result?: unknown } | null)?.Result))
    return { state: 'unreadable', message: OLDER_RESULT_MESSAGE }
  const checked = check(data)
  return checked.ok
    ? { state: 'ok', value: checked.value }
    : {
        state: 'unreadable',
        message: `This file does not pass GPOHammer's ${schemaName} schema.`,
        errors: checked.errors,
      }
}

export const readSettings = (source: PolicySource) =>
  readChecked(source, SETTINGS_FILE, parse, checkSettingsFile, 'settings')

export const readLastApply = (source: PolicySource) =>
  readChecked(source, LAST_APPLY_FILE, JSON.parse, checkLastApply, 'last-apply')

export const readWatcherTick = (source: PolicySource): Promise<Read<WatcherTick>> =>
  readChecked(source, WATCHER_TICK_FILE, JSON.parse, checkWatcherTick, 'watcher-tick')

/** What a tick did, in words: the Working mode's Last check. */
export const TICK_WORDS: Record<WatcherTick['Outcome'], string> = {
  Quiet: 'nothing to apply',
  LockedOut: 'skipped, another apply was running',
  Applied: 'applied',
  Refused: 'apply refused',
  Failed: 'apply failed',
}

/** What the folder's two files say is wrong, as problems for the Problems page (D12). */
export function workingModeProblems(settings: Read<SettingsFile>, lastApply: Read<LastApply>): Problem[] {
  const problems: Problem[] = []
  if (settings.state === 'missing')
    problems.push({
      path: SETTINGS_FILE,
      message:
        'This folder has no settings file, so GPOHammer refuses to plan, apply or validate it. ' +
        `A senior admin makes it with GPOHammer: Set-SettingsFile -Path .\\policy -Domain <domain>.`,
    })
  if (settings.state === 'unreadable')
    problems.push({
      path: SETTINGS_FILE,
      message: `${settings.message} GPOHammer refuses to plan, apply or validate this folder until it is fixed.`,
      errors: settings.errors,
    })
  if (lastApply.state === 'unreadable')
    problems.push({ path: LAST_APPLY_FILE, message: lastApply.message, errors: lastApply.errors })
  if (lastApply.state !== 'missing' && settings.state === 'ok' && settings.value.workingMode !== 'folder')
    problems.push({
      path: LAST_APPLY_FILE,
      message:
        `The working mode is ${settings.value.workingMode}, where only the apply workflow applies, ` +
        'but a watcher has written its last apply here: something is applying this folder outside git. ' +
        'Turn that watcher off, or set the working mode to folder.',
    })
  return problems
}

/** Each mode as the Studio says it; the value itself is GPOHammer's word (decision 408). */
export const MODE_WORDS: Record<WorkingMode, { name: string; detail: string }> = {
  folder: {
    name: 'Folder',
    detail: 'Save is the change: the watcher applies the folder on its next check. There is no review and no git.',
  },
  'git-push': {
    name: 'Git, push to main',
    detail: "A commit pushed to main is applied by the policy repo's workflow, with no review.",
  },
  'git-pr': {
    name: 'Git, pull request',
    detail: 'A change is proposed as a pull request; merging it to main applies it.',
  },
}

/**
 * What a Save did and what happens next, in simple English (D56). In folder mode the watcher
 * applies the file; in a git mode, or with no settings file, committing it is the admin's.
 */
export function savedWords(path: string, sourceName: string, mode: WorkingMode | 'mirror' | undefined): string {
  if (mode === 'mirror') return `${path} is saved in ${sourceName}. It stays on disk: the next mirror run replaces it.`
  if (mode === 'folder')
    return (
      `${path} is saved in ${sourceName}. The watcher will apply it to the domain in about 10 minutes. ` +
      'The chip at the top of this page shows the result.'
    )
  return `${path} is saved in ${sourceName}. Nothing is committed. You commit the change with git.`
}

/** What Save does in this folder, for the folder chip's tooltip. */
export function saveTargetWords(sourceName: string, mode: WorkingMode | 'mirror' | undefined): string {
  if (mode === 'mirror')
    return `${sourceName}: Save writes files in this folder. They never reach the domain; the next mirror run replaces them.`
  if (mode === 'folder')
    return `${sourceName}: Save writes files in this folder. The watcher applies them to the domain.`
  return `${sourceName}: Save writes files in this folder. Nothing is committed or pushed. You do that with git.`
}

/**
 * An ISO 8601 duration in GPOHammer's terms, whole days and hours (`PT24H`, `P7D`, `P1DT12H`),
 * in words; the duration as written when it is not of that shape.
 */
export function durationWords(iso: string): string {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?)?$/.exec(iso)
  if (!m || (!m[1] && !m[2])) return iso
  const part = (n: string | undefined, unit: string) => (n && +n ? [`${+n} ${unit}${+n === 1 ? '' : 's'}`] : [])
  const words = [...part(m[1], 'day'), ...part(m[2], 'hour')]
  return words.length ? words.join(' ') : iso
}

/** What the watcher's last apply came to, for the status chip and the domain's Details tab. */
export type ApplyStatus = {
  tone: 'ok' | 'warn' | 'bad'
  /** Short: "Applied", "Refused". */
  headline: string
  /** One sentence or two: what happened and what to do. */
  detail: string
  /** When the apply ended. */
  at: Date
  refusal?: { category: string; message: string }
}

/** The watcher's trigger in words. */
export const TRIGGER_WORDS: Record<LastApply['Trigger'], string> = {
  Changed: 'the folder changed',
  Retry: 'the last apply of this content failed',
  Scheduled: 'the re-apply interval had passed',
}

export function applyStatus(last: LastApply): ApplyStatus {
  const at = new Date(last.FinishedAt)
  const why = `Applied because ${TRIGGER_WORDS[last.Trigger]}`
  if (last.Bug)
    return {
      tone: 'bad',
      headline: 'Apply failed',
      detail:
        `GPOHammer stopped with an error that is not a refusal (${last.Bug.Type}): ${last.Bug.Message} ` +
        'The watcher tries again on its next check. This is a bug to report to GPOHammer.',
      at,
    }
  const result = last.Result
  if (!result || result.Result !== 'Run')
    return { tone: 'bad', headline: 'No result', detail: 'The last apply wrote no run result.', at }
  const run = result as Run
  const writes = run.Write.length
  const changed = `${writes} change${writes === 1 ? '' : 's'} written`
  switch (run.Outcome) {
    case 'Applied':
      return { tone: 'ok', headline: 'Applied', detail: `${why}: ${changed} to the domain.`, at }
    case 'NoDrift':
      return { tone: 'ok', headline: 'Up to date', detail: `${why}: the domain already matched the folder.`, at }
    case 'PartialApply':
      return {
        tone: 'bad',
        headline: 'Partly applied',
        detail:
          `${why}: ${changed}, then it stopped with ${run.Remaining.length} left to do. ` +
          'The watcher tries again on its next check.',
        at,
        refusal: refusalOf(run),
      }
    case 'Refused':
      return {
        tone: 'bad',
        headline: 'Refused',
        detail: 'GPOHammer refused to apply the folder, and nothing was changed.',
        at,
        refusal: refusalOf(run),
      }
    default:
      return { tone: 'warn', headline: run.Outcome, detail: `${why}.`, at }
  }
}

const refusalOf = (run: Run) =>
  run.Refusal ? { category: run.Refusal.Category, message: run.Refusal.Message } : undefined

/** A time as the admin reads it: "10:42" today, else "12 Nov 10:42". */
export function whenWords(at: Date, now = new Date()): string {
  const time = at.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  return at.toDateString() === now.toDateString()
    ? time
    : `${at.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })} ${time}`
}

/**
 * The folder that holds policy/, from a run's Path (the policy folder as the run saw it), or '' when
 * the Path does not end in policy (GPOHammer decision 576).
 */
export function folderOfPolicy(policyPath: string): string {
  const m = /^(.*[^\\/])[\\/]policy[\\/]?$/i.exec(policyPath.trim())
  return m ? m[1] : ''
}

/**
 * A command to paste anywhere: it first moves to the folder that holds policy/, when its full path is
 * known, so relative paths such as -Path policy find the folder (GPOHammer decision 576).
 */
export function fromFolder(text: string, folder: string): string {
  const at = folder.trim()
  return at ? `Set-Location -LiteralPath '${at.replace(/'/g, "''")}'\n${text}` : text
}
