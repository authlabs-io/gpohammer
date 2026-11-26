// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The watcher's last apply, kept current while the Studio is open in folder mode (R15, D55).
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { LastApply } from '@/generated/last-apply'
import type { WatcherTick } from '@/generated/watcher-tick'
import type { LastMirror } from '@/generated/last-mirror'
import { readLastMirror } from '@/policy/mirror'
import type { PolicySource } from '@/policy/source'
import { readLastApply, readWatcherTick, type Read } from '@/policy/working-mode'

/** How often the Studio reads last-apply.json again: the watcher checks every five minutes. */
const POLL_MS = 30_000

/** The watcher's last apply, read again every half minute while the folder is in folder mode. */
export function useLastApply(source: PolicySource, key: string, enabled: boolean): Read<LastApply> | undefined {
  const query = useQuery({
    queryKey: ['last-apply', key],
    queryFn: () => readLastApply(source),
    enabled,
    refetchInterval: enabled ? POLL_MS : false,
    refetchOnWindowFocus: enabled,
  })
  return query.data
}

/** The watcher's last tick (R20), read again every half minute while the folder is in folder mode. */
export function useWatcherTick(source: PolicySource, key: string, enabled: boolean): Read<WatcherTick> {
  const query = useQuery({
    queryKey: ['watcher-tick', key],
    queryFn: () => readWatcherTick(source),
    enabled,
    refetchInterval: enabled ? POLL_MS : false,
    refetchOnWindowFocus: enabled,
  })
  return query.data ?? { state: 'missing' }
}

/** The last mirror run, read again every half minute while the folder is a mirror. */
export function useLastMirror(source: PolicySource, key: string, enabled: boolean): Read<LastMirror> {
  const query = useQuery({
    queryKey: ['last-mirror', key],
    queryFn: () => readLastMirror(source),
    enabled,
    refetchInterval: enabled ? POLL_MS : false,
    refetchOnWindowFocus: enabled,
  })
  return query.data ?? { state: 'missing' }
}

/** The time, moved on every half minute while on: the watcher's health turns on time passing (D56). */
export function useNow(on: boolean): Date {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    if (!on) return
    const timer = setInterval(() => setNow(new Date()), POLL_MS)
    return () => clearInterval(timer)
  }, [on])
  return now
}

/** When this page last saved a file under policy/, kept for the tab's life so a reload keeps it. */
export function useSavedAt(sourceName: string): [Date | undefined, () => void] {
  const key = `gpohammer-studio:saved-at:${sourceName}`
  const [savedAt, setSavedAt] = useState<Date | undefined>(() => {
    try {
      const v = sessionStorage.getItem(key)
      return v ? new Date(v) : undefined
    } catch {
      return undefined
    }
  })
  const noteSave = () => {
    const at = new Date()
    setSavedAt(at)
    try {
      sessionStorage.setItem(key, at.toISOString())
    } catch {
      // Storage refused: the time lasts until the page closes.
    }
  }
  return [savedAt, noteSave]
}
