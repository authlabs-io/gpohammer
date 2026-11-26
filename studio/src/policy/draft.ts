// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Checks a definition typed in the Studio as GPOHammer would read the file: YAML, then the schema,
// then that it is a GPO. A failure is a result to show, with its errors (D12).
import type { ErrorObject } from 'ajv'
import { parse } from 'yaml'
import type { GpoDefinition } from '@/generated/declaration'
import { checkDeclaration } from '@/lib/schemas'

export type DraftCheck = { ok: true; gpo: GpoDefinition } | { ok: false; message: string; errors?: ErrorObject[] }

export function checkGpoText(text: string): DraftCheck {
  let data: unknown
  try {
    data = parse(text)
  } catch (e) {
    return { ok: false, message: `This is not valid YAML: ${(e as Error).message}` }
  }
  const checked = checkDeclaration(data)
  if (!checked.ok) return { ok: false, message: "This does not pass GPOHammer's schema.", errors: checked.errors }
  if (checked.value.kind !== 'gpo') return { ok: false, message: `This is a ${checked.value.kind}, not a gpo.` }
  return { ok: true, gpo: checked.value as GpoDefinition }
}
