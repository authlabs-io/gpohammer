// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPMC's words for a map's keys, from the catalog's report words (`report.keys`): a security
// option's name for its registry path, and the words for its values. The Settings tab shows a value
// in them (D34); a Security Option's own form offers them (D74, `security-options.ts`).
import type { ReportDefaults } from './report-formats'

export type KeyOption = NonNullable<NonNullable<NonNullable<ReportDefaults['keys']>[string]>['names'][string]>

/** GPMC's words for one key of a map, matched in any case, as Windows reads a registry path. */
export function optionOf(report: ReportDefaults, map: string, key: string): KeyOption | undefined {
  const names = report.keys?.[`${map}.*`]?.names ?? {}
  return names[key] ?? Object.entries(names).find(([k]) => k.toLowerCase() === key.toLowerCase())?.[1]
}
