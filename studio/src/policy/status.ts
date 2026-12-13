// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO's status, in GPOHammer's words (the schema's x-values). The status belongs to the GPO, not
// to its links: it says which halves of the GPO clients process.
import schema from '../../../src/schema/gpohammer.schema.json'
import type { GpoDefinition } from '@/generated/declaration'
import type { Side } from './report'

export type GpoStatus = NonNullable<GpoDefinition['status']>

type XValue = { value: string; label: string; meaning: string }
const VALUES: XValue[] = (schema as { $defs: { gpoDefinition: { properties: { status: { 'x-values': XValue[] } } } } })
  .$defs.gpoDefinition.properties.status['x-values']

/** GPMC's label and GPOHammer's meaning for a status. */
export const describeStatus = (status: GpoStatus): { label: string; meaning: string } =>
  VALUES.find((v) => v.value === status) ?? { label: status, meaning: '' }

/** Whether clients process this half of the GPO. */
export const sideEnabled = (status: GpoStatus, side: Side): boolean =>
  status === 'AllSettingsEnabled' ||
  (side === 'Computer Configuration' ? status === 'UserSettingsDisabled' : status === 'ComputerSettingsDisabled')

/** The status with one half switched on or off, the other half as it was. */
export function withSide(status: GpoStatus, side: Side, enabled: boolean): GpoStatus {
  const computer = side === 'Computer Configuration' ? enabled : sideEnabled(status, 'Computer Configuration')
  const user = side === 'User Configuration' ? enabled : sideEnabled(status, 'User Configuration')
  return computer && user
    ? 'AllSettingsEnabled'
    : computer
      ? 'UserSettingsDisabled'
      : user
        ? 'ComputerSettingsDisabled'
        : 'AllSettingsDisabled'
}

/** Every status in the schema's order, with GPMC's label: the GPO Status menu. */
export const STATUSES = VALUES.map((v) => ({ value: v.value as GpoStatus, label: v.label }))

/** The status a managed GPO declares; a reference GPO has none, so it reads as the schema's default. */
export const statusOf = (gpo: GpoDefinition): GpoStatus => gpo.status ?? 'AllSettingsEnabled'
