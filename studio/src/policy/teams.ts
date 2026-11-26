// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Who owns what, as labels only (GPOHammer decision 512 item 23): the Studio mirrors the engine's
// reading of policy/teams.yaml to name an owner beside a scope or a GPO, and checks no rule.
import type { TeamsFile } from '@/generated/teams'
import { dnParts } from './scopes'

/** A DN as comparable parts, outermost last, as the engine compares them: RDN by RDN, ignoring case. */
const rdns = (dn: string) => dnParts(dn).map((p) => `${p.type}=${p.value}`.toLowerCase())

/** True when `dn` is `ancestor` or lies below it. */
function within(dn: string, ancestor: string): boolean {
  const d = rdns(dn)
  const a = rdns(ancestor)
  if (a.length > d.length) return false
  return a.every((part, i) => part === d[d.length - a.length + i])
}

/** The owner: a team's name (the teams key) and its place in teams.yaml (its colour), or the AD team's `adTeam` value. */
export type Owner = { label: string; adTeam: boolean; index?: number }

const adOwner = (teams: TeamsFile): Owner => ({ label: teams.adTeam, adTeam: true })

/** The team whose prefix the definition name starts with; a `shared` definition is the AD team's. */
export function ownerOfDefinition(teams: TeamsFile | undefined, definition: string): Owner | undefined {
  if (!teams) return undefined
  if (teams.shared?.some((s) => s.toLowerCase() === definition.toLowerCase())) return adOwner(teams)
  const name = definition.toLowerCase()
  for (const [index, [key, team]] of Object.entries(teams.teams ?? {}).entries())
    if (team && name.startsWith(team.prefix.toLowerCase())) return { label: key, adTeam: false, index }
  return adOwner(teams)
}

/** The team with a scope equal to or above `dn` and no exclude equal to or above it, else the AD team. */
export function ownerOfScope(teams: TeamsFile | undefined, dn: string): Owner | undefined {
  if (!teams) return undefined
  for (const [index, [key, team]] of Object.entries(teams.teams ?? {}).entries())
    if (team && team.scopes.some((s) => within(dn, s)) && !(team.exclude ?? []).some((x) => within(dn, x)))
      return { label: key, adTeam: false, index }
  return adOwner(teams)
}

/** Every owner in teams.yaml order, the AD team last: the trees legend. */
export function owners(teams: TeamsFile | undefined): Owner[] {
  if (!teams) return []
  const named = Object.keys(teams.teams ?? {}).map((label, index) => ({ label, adTeam: false, index }))
  return [...named, adOwner(teams)]
}
