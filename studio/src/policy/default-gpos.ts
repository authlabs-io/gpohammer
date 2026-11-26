// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The two Default GPOs GPOHammer never deletes (decision 494), read from the list the CLI uses.
import defaultGpos from '../../../src/data/default-gpos.json'

export const DEFAULT_GPOS: readonly { name: string; id: string }[] = defaultGpos

/** Why Delete is refused for a Default GPO. */
export const DEFAULT_GPO_REFUSAL =
  'GPOHammer never deletes the Default Domain Policy or the Default Domain Controllers Policy'

const normalise = (guid: string): string => guid.replace(/[{}]/g, '').trim().toUpperCase()

/** True when the GUID (any case, with or without braces) is one of the Default GPOs. */
export function isDefaultGpo(guid?: string): boolean {
  return guid !== undefined && DEFAULT_GPOS.some((d) => normalise(d.id) === normalise(guid))
}
