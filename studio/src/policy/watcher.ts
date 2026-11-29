// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Whether the watcher is looking after a folder-mode folder, and the commands that set it up (D56).
//
// GPOHammer has no register command (its decision 411 item 13): a server admin registers the watcher
// as a scheduled task once, elevated, from GPOHammer's pattern. The Studio cannot run that, so it
// says when the watcher looks missing and hands the admin the pattern's commands to copy.
//
// The Studio sees the watcher through two files. .gpohammer/watcher-tick.json is written at the end
// of every tick, quiet ones included (R20, GPOHammer v0.2.0), so a watcher that stopped shows within
// a few ticks (D66). policy/last-apply.json is written after every apply attempt: a Save is applied
// within one tick and a domain read. With no tick file (a watcher from before v0.2.0), a quiet
// folder is judged by its re-apply interval instead, so a stop shows only after an interval.
import type { LastApply } from '@/generated/last-apply'
import type { SettingsFile } from '@/generated/settings'
import type { WatcherTick } from '@/generated/watcher-tick'
import pattern from '../../../docs/patterns/watcher-task.ps1?raw'
import { durationWords, whenWords, type Read } from './working-mode'

/** The watcher's tick (GPOHammer's pattern) and a whole-domain read (160-211 s in its live probes). */
export const TICK_MINUTES = 5
/** How long after a Save the Studio waits for its apply: the next tick, then the domain read. */
export const SAVE_GRACE_MS = 10 * 60_000
/** How far past the re-apply interval a quiet folder may go before the watcher looks stopped. */
export const STOPPED_MARGIN_MS = 15 * 60_000
/**
 * How old the last tick may be before the watcher looks stopped: four ticks. A tick that applies
 * runs for a domain read, and Task Scheduler starts no tick while one runs, so the next can start
 * a whole tick late; the server's clock can differ from the browser's.
 */
export const TICK_STOPPED_MS = 4 * TICK_MINUTES * 60_000
/** Clocks differ: the server's StartedAt may read a little before the browser's Save. */
const SKEW_MS = 60_000

/** An ISO 8601 duration of whole days and hours (GPOHammer's `reapplyInterval`) in ms; null otherwise. */
export function durationMs(iso: string): number | null {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?)?$/.exec(iso)
  if (!m || (!m[1] && !m[2])) return null
  return (+(m[1] ?? 0) * 24 + +(m[2] ?? 0)) * 60 * 60_000
}

export type WatcherHealth =
  /** The last apply is recent enough, and covers the last Save. */
  | { state: 'ok' }
  /** No last apply at all: the watcher has never applied this folder. */
  | { state: 'not-set-up' }
  /** Saved, and the watcher still has time to apply it. */
  | { state: 'waiting'; savedAt: Date }
  /** Saved, and no apply has started since, well past when one should have. */
  | { state: 'not-applied'; savedAt: Date }
  /** No apply for longer than the re-apply interval: the watcher has stopped (no tick file). */
  | { state: 'stopped'; since: Date }
  /** No tick for several ticks: the watcher has stopped (R20). */
  | { state: 'not-checking'; since: Date }

/**
 * What the Studio can tell about the watcher: from its last tick and last apply, the folder's
 * re-apply interval, and when this page last saved a file under policy/ (none if it has not).
 */
export function watcherHealth(
  lastApply: Read<LastApply>,
  reapplyInterval: string,
  savedAt: Date | undefined,
  now: Date,
  tick: Read<WatcherTick> = { state: 'missing' },
): WatcherHealth {
  const sinceSave = savedAt ? now.getTime() - savedAt.getTime() : undefined
  // The ticks say whether the watcher runs: a recent one proves it, an old one shows it stopped.
  const ticking = tick.state === 'ok'
  if (ticking) {
    const at = new Date(tick.value.At)
    if (now.getTime() - at.getTime() > TICK_STOPPED_MS) return { state: 'not-checking', since: at }
  }
  if (lastApply.state === 'missing') {
    if (savedAt && sinceSave! < SAVE_GRACE_MS) return { state: 'waiting', savedAt }
    // A watcher that ticks is installed: a Save it has not applied is not applied.
    if (ticking) return savedAt ? { state: 'not-applied', savedAt } : { state: 'ok' }
    return { state: 'not-set-up' }
  }
  // An unreadable file is shown as such; it says nothing of the watcher.
  if (lastApply.state === 'unreadable') return { state: 'ok' }
  const last = lastApply.value
  if (savedAt && new Date(last.StartedAt).getTime() < savedAt.getTime() - SKEW_MS)
    return sinceSave! < SAVE_GRACE_MS ? { state: 'waiting', savedAt } : { state: 'not-applied', savedAt }
  if (ticking) return { state: 'ok' }
  const interval = durationMs(reapplyInterval)
  const finished = new Date(last.FinishedAt)
  if (interval !== null && now.getTime() - finished.getTime() > interval + STOPPED_MARGIN_MS)
    return { state: 'stopped', since: finished }
  return { state: 'ok' }
}

/** A health the admin should act on: the chip warns and opens the setup. */
export const watcherNeedsAttention = (h: WatcherHealth) =>
  h.state === 'not-set-up' || h.state === 'not-applied' || h.state === 'stopped' || h.state === 'not-checking'

/** A health in words: the chip's text and the warning's sentences. Null for ok. */
export function healthWords(
  h: WatcherHealth,
  reapplyInterval: string,
  now = new Date(),
): { chip: string; title: string; detail: string } | null {
  switch (h.state) {
    case 'ok':
      return null
    // Written in simple English (D56): short sentences, one fact each, can or must, no may or might.
    case 'not-set-up':
      return {
        chip: 'Watcher not installed',
        title: 'No watcher has applied this folder.',
        detail:
          'Until a server administrator installs the watcher, a Save changes only the files in this folder. ' +
          'The domain does not change.',
      }
    case 'waiting':
      return {
        chip: `Saved ${whenWords(h.savedAt, now)}, waiting`,
        title: 'Waiting for the watcher.',
        detail:
          `You saved at ${whenWords(h.savedAt, now)}. The watcher checks this folder every ${TICK_MINUTES} ` +
          'minutes. The domain read takes some minutes more. The result will show here.',
      }
    case 'not-applied':
      return {
        chip: `Saved ${whenWords(h.savedAt, now)}, not applied`,
        title: 'The Save is not applied.',
        detail:
          `You saved at ${whenWords(h.savedAt, now)}. No apply started after that time. The watcher usually ` +
          `applies a Save in ${SAVE_GRACE_MS / 60_000} minutes or less. The watcher is possibly stopped, or ` +
          'it is not installed for this folder.',
      }
    case 'stopped':
      return {
        chip: `No apply since ${whenWords(h.since, now)}`,
        title: 'The watcher is possibly stopped.',
        detail:
          `The watcher applies this folder at least one time every ${durationWords(reapplyInterval)}. ` +
          `The last apply finished at ${whenWords(h.since, now)}. The scheduled task is possibly disabled ` +
          'or deleted, or the server is off.',
      }
    case 'not-checking':
      return {
        chip: `No check since ${whenWords(h.since, now)}`,
        title: 'The watcher is possibly stopped.',
        detail:
          `The watcher checks this folder every ${TICK_MINUTES} minutes. Its last check started at ` +
          `${whenWords(h.since, now)}. The scheduled task is possibly disabled or deleted, or the server is off.`,
      }
  }
}

/** The four values GPOHammer's pattern asks to be set. */
export type WatcherValues = {
  /** The domain the folder manages: the folder's gpohammer.yaml domain. */
  domainName: string
  /** The policy folder's full path on the server, `...\policy`. */
  policyFolder: string
  /** The gMSA, with its trailing $. */
  account: string
  /** GPOHammer.ps1 as installed on the server. */
  script: string
}

/** The pattern's line for each value, and the value it ships with. */
const VARIABLES: Record<keyof WatcherValues, string> = {
  domainName: 'domainName',
  policyFolder: 'policyFolder',
  account: 'account',
  script: 'script',
}
const lineOf = (name: string) => new RegExp(`^(\\$${name} = )'((?:[^']|'')*)'`, 'm')

/** The values as GPOHammer's pattern ships them: the examples it gives. */
export function patternDefaults(text = pattern): WatcherValues {
  const out = {} as WatcherValues
  for (const [key, name] of Object.entries(VARIABLES) as [keyof WatcherValues, string][]) {
    const m = lineOf(name).exec(text)
    if (!m) throw new Error(`GPOHammer's watcher pattern has no $${name} line: the Studio's copy needs updating.`)
    out[key] = m[2].replaceAll("''", "'")
  }
  return out
}

/** A value in a PowerShell single-quoted string. */
const quoted = (s: string) => `'${s.replaceAll("'", "''")}'`

/**
 * GPOHammer's pattern with the four values set, to paste into PowerShell 7 run as administrator.
 * It runs in a script block, so its strict mode and error preference stay out of the admin's
 * session; its #Requires lines are comments there, and Register-ScheduledTask refuses a window
 * that is not elevated.
 */
export function watcherCommands(values: WatcherValues, text = pattern): string {
  patternDefaults(text) // throws if a line is gone
  let body = text.replace(/\r\n/g, '\n').trimEnd()
  for (const [key, name] of Object.entries(VARIABLES) as [keyof WatcherValues, string][])
    body = body.replace(lineOf(name), (_, start: string) => `${start}${quoted(values[key])}`)
  return [
    "# GPOHammer's watcher task (docs/patterns/watcher-task.ps1), with four values from GPOHammer Studio.",
    '# Paste into PowerShell 7 run as administrator, on the server that holds the policy folder.',
    '& {',
    body,
    '}',
    '',
  ].join('\n')
}

/** The task's name for a domain, as the pattern's `$taskName` line makes it. */
export const watcherTaskName = (domainName: string) => `GPOHammer watcher ${domainName}`

/** The domain the watcher is set up for: the settings file's, or none when it was not read or is empty. */
export const watcherDomain = (settings: Read<SettingsFile>): string | undefined =>
  settings.state === 'ok' && settings.value.domain.trim() !== '' ? settings.value.domain.trim() : undefined

/** What the setup says in place of the commands when the folder's settings name no domain. */
export const NO_DOMAIN_WORDS =
  'The gpohammer.yaml file in this folder has no domain. The watcher commands need the domain. ' +
  'Run setup on the server, or run Set-SettingsFile -Domain, then open this page again.'

/** Commands to see the task and its last tick, for after the setup. */
export const watcherCheckCommand = (domainName: string) =>
  `Get-ScheduledTask -TaskName ${quoted(watcherTaskName(domainName))} | Get-ScheduledTaskInfo | Select-Object TaskName, LastRunTime, LastTaskResult, NextRunTime`

/** A source that notes when this page writes a file under policy/: the watcher's input. */
export function noteWrites<S extends { write?: (path: string, text: string) => Promise<void> }>(
  source: S,
  onPolicyWrite: () => void,
): S {
  const write = source.write
  if (!write) return source
  return {
    ...source,
    write: async (path: string, text: string) => {
      await write.call(source, path, text)
      if (path.startsWith('policy/')) onPolicyWrite()
    },
  }
}
