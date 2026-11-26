// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What a form's editors share without passing it down every level: the accounts an account box
// offers, and a way for a box to say its text cannot be used yet (YAML that does not parse).
import { createContext, useContext } from 'react'
import type { Account } from '@/policy/accounts'
import type { DeclarationRule, ValueAt } from '@/policy/declaration-rules'

export type FormShared = {
  accounts: Account[]
  /** A box's problem by its field, or undefined once it is fixed. */
  problem: (id: string, message?: string) => void
  /** The setting's declaration rules, so a card hides and marks its fields as the form does. */
  rules: DeclarationRule[]
  /** A field's value now; each card answers for its own fields and asks the form for the rest. */
  valueAt: ValueAt
}

export const FormContext = createContext<FormShared>({
  accounts: [],
  problem: () => {},
  rules: [],
  valueAt: () => undefined,
})

export const useForm = () => useContext(FormContext)
