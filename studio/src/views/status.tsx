// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO's status in plain words: for each half of the GPO, whether clients apply it. GPMC's label
// and GPOHammer's meaning come after, for the admin who knows the GPMC word.
import { describeStatus, sideEnabled, withSide, type GpoStatus } from '@/policy/status'
import { Toggle } from './toggle'

const HALVES = [
  ['Computer Configuration', 'Computer settings'],
  ['User Configuration', 'User settings'],
] as const

/** A switch for each half, then GPMC's label and its meaning; switched into the draft with `set`. */
export function StatusSummary({ status, set }: { status: GpoStatus; set?: (status: GpoStatus) => void }) {
  const { label, meaning } = describeStatus(status)
  return (
    <div className="space-y-2 py-0.5 font-sans">
      <div className="flex flex-wrap gap-x-8 gap-y-2">
        {HALVES.map(([side, name]) => (
          <Toggle
            key={side}
            label={name}
            checked={sideEnabled(status, side)}
            on="Enabled"
            off="Disabled"
            onChange={set && ((on) => set(withSide(status, side, on)))}
          />
        ))}
      </div>
      <div className="text-muted-foreground text-xs">
        GPMC shows “{label}”. {meaning}
      </div>
    </div>
  )
}

/**
 * The status in words, for a page the Studio never changes (a blueprint, D29): no switches, since
 * a switch that does nothing reads as broken (D48).
 */
export function StatusWords({ status }: { status: GpoStatus }) {
  const { label, meaning } = describeStatus(status)
  return (
    <div className="space-y-1 py-0.5 font-sans">
      <div>
        {HALVES.map(([side, name]) => `${name} ${sideEnabled(status, side) ? 'enabled' : 'disabled'}`).join(', ')}
      </div>
      <div className="text-muted-foreground text-xs">
        GPMC shows “{label}”. {meaning}
      </div>
    </div>
  )
}

/** Beside a GPO's name in a list: which halves are skipped, or nothing when both apply. */
export function StatusFlag({ status }: { status: GpoStatus }) {
  const skipped = HALVES.filter(([side]) => !sideEnabled(status, side)).map(([, name]) => name)
  if (skipped.length === 0) return null
  return (
    <span className="text-warn ml-2 text-xs" title={describeStatus(status).meaning}>
      {skipped.length === 2 ? 'All settings skipped' : `${skipped[0]} skipped`}
    </span>
  )
}
