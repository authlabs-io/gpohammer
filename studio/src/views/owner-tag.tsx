// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import type { Owner } from '@/policy/teams'
import { cn } from '@/lib/utils'

// One colour per team, by its place in teams.yaml (the user's four, then the primaries, then round
// again); written out whole so Tailwind keeps each class.
const colours = [
  'bg-[#F21BF2]',
  'bg-[#1B9FF2]',
  'bg-[#66F21B]',
  'bg-[#9D7946]',
  'bg-[#F21B1B]',
  'bg-[#F2D21B]',
  'bg-[#1B3BF2]',
]

// The AD team's ring: the GPOHammer amber.
const adRing = 'border-[1.5px] border-[#F39A1B]'

const ownedBy = (owner: Owner) =>
  owner.adTeam ? `Owned by the AD team, ${owner.label}` : `Owned by team ${owner.label}`

/** The owner's dot: the team's colour, or a hollow ring for the AD team. */
export function OwnerDot({ owner }: { owner: Owner }) {
  return (
    <span
      aria-hidden
      className={cn(
        'inline-block size-2 shrink-0 rounded-full',
        owner.adTeam ? adRing : colours[(owner.index ?? 0) % colours.length],
      )}
    />
  )
}

/** The owning team beside a scope or a GPO: a coloured dot (with the name when `named`); nothing without a teams file. */
export function OwnerTag({ owner, named = false }: { owner: Owner | undefined; named?: boolean }) {
  if (!owner) return null
  return (
    <span data-owner={owner.label} title={ownedBy(owner)} className="inline-flex items-center gap-1.5 align-middle">
      <OwnerDot owner={owner} />
      {named ? <span>{owner.label}</span> : <span className="sr-only">{ownedBy(owner)}</span>}
    </span>
  )
}

/** The key to the dots, above the tree: each team, then the AD team. */
export function OwnerLegend({ owners }: { owners: Owner[] }) {
  if (owners.length === 0) return null
  return (
    <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1 px-2 pb-2 text-xs">
      <span>Teams:</span>
      {owners.map((o) => (
        <span key={`${o.adTeam}-${o.label}`} title={ownedBy(o)} className="inline-flex items-center gap-1.5">
          <OwnerDot owner={o} />
          {o.adTeam ? 'AD team' : o.label}
        </span>
      ))}
    </div>
  )
}
