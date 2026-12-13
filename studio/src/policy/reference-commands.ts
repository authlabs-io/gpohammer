// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The two actions on a reference GPO (decision 572 item 10). The Studio cannot read Active Directory
// (a reference's version and WMI filter come from there), so it writes no file for them: it shows the
// command to run, as the Drift view shows plan's.

/** A PowerShell single-quoted string: a quote inside is doubled. */
export const psQuote = (text: string) => `'${text.replace(/'/g, "''")}'`

/** Stop managing: turns a managed or refused GPO into a chosen reference. */
export const stopManagingCommand = (definition: string, note?: string) =>
  `Set-ReferenceDefinition -Path policy -Name ${psQuote(definition)}${note?.trim() ? ` -Note ${psQuote(note.trim())}` : ''}`

/** Manage again: the one-GPO import of the GPO's binding GUID; a chosen reference also needs -Manage. */
export const manageAgainCommand = (guid: string, kind: 'refused' | 'chosen') =>
  `Import-DeclarationSet -Path policy -Gpo ${psQuote(guid)}${kind === 'chosen' ? ' -Manage' : ''}`
