// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Add or change a line of a GPO's Delegation tab (D45), as GPMC's Add Group or User dialog: a group
// or user, from those the repo names or typed with its SID, and one of GPMC's three permission levels.
// The same picker adds a group or user to Security Filtering on the Scope tab (D46).
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Person16Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { Account } from '@/policy/accounts'
import { loadCatalog, planCheckOf } from '@/policy/catalog'
import { addProblem, filterProblem, LEVELS, type DelegationLevel, type Principal } from '@/policy/delegation'
import type { GpoDefinition } from '@/generated/declaration'
import { Note } from './common'
import { FormContext } from './form-context'
import { AccountPicker } from './item-editors'

type Permissions = NonNullable<GpoDefinition['permissions']>

/** The group or user: picked, or fixed when a line is being changed. */
function PrincipalField({
  principal,
  fixed,
  set,
  accounts,
  taken,
  checked,
}: {
  principal?: Principal
  fixed?: boolean
  set: (p?: Principal) => void
  accounts: Account[]
  taken: Principal[]
  /** The catalog entry whose plan check the account is under (GPOHammer decision 339). */
  checked: string
}) {
  const catalog = useQuery({ queryKey: ['catalog'], queryFn: loadCatalog, staleTime: Infinity }).data
  const check = catalog && planCheckOf(catalog, checked)
  return (
    <div className="grid gap-1">
      <span className="text-label text-sm font-semibold">Group or user</span>
      {principal ? (
        <span className="border-input flex h-8 items-center gap-1.5 rounded-md border px-2 text-sm">
          <Person16Regular className="text-muted-foreground shrink-0" />
          <span className="min-w-0 shrink-0 truncate">{principal.name}</span>
          <span className="text-muted-foreground min-w-0 truncate font-mono text-xs" title={principal.sid}>
            {principal.sid}
          </span>
          {!fixed && (
            <button
              type="button"
              className="hover:bg-accent ml-auto shrink-0 rounded px-2 text-xs"
              onClick={() => set(undefined)}
            >
              Change
            </button>
          )}
        </span>
      ) : (
        <FormContext.Provider value={{ accounts, problem: () => {}, rules: [], valueAt: () => undefined }}>
          <AccountPicker
            needSid
            taken={taken}
            pick={(a) => a.sid && set({ sid: a.sid, name: a.name })}
            placeholder="Pick a group or user"
          />
        </FormContext.Provider>
      )}
      <span className="text-muted-foreground text-xs">
        Those the repo’s GPOs name, the domain’s built-in groups and Windows’ own; another is typed in with its SID.
      </span>
      {check && (
        <span className="text-muted-foreground text-xs">
          <span className="text-label font-semibold">Checked at plan: </span>
          {check}
        </span>
      )}
    </div>
  )
}

function Buttons({ ok, label, close }: { ok: boolean; label: string; close: () => void }) {
  return (
    <div className="flex gap-2">
      <Button type="submit" className="font-semibold" disabled={!ok}>
        {label}
      </Button>
      <Button type="button" variant="outline" onClick={close}>
        Cancel
      </Button>
    </div>
  )
}

export function DelegateDialog({
  gpoName,
  permissions,
  accounts,
  editing,
  close,
  done,
}: {
  gpoName: string
  /** The GPO's permissions as its draft has them. */
  permissions: Permissions
  accounts: Account[]
  /** The line to change; none to add one. */
  editing?: { principal: Principal; level: DelegationLevel }
  close: () => void
  done: (principal: Principal, level: DelegationLevel) => void
}) {
  const [principal, setPrincipal] = useState<Principal | undefined>(editing?.principal)
  const [level, setLevel] = useState<DelegationLevel>(editing?.level ?? 'Read')
  const problem = !editing && principal ? addProblem(permissions, principal.sid) : undefined
  const ok = !!principal && !problem && (!editing || level !== editing.level)
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">
            {editing ? `Change ${editing.principal.name}’s permissions` : 'Add a group or user'}
          </DialogTitle>
          <DialogDescription>
            {editing ? 'Changes the permission level' : 'Gives a group or user a permission level'} on {gpoName}, in its
            draft; Save writes it.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ok) done(principal, level)
          }}
        >
          <PrincipalField
            principal={principal}
            fixed={!!editing}
            set={setPrincipal}
            accounts={accounts}
            taken={permissions.delegation.map((d) => d.principal)}
            checked="$.permissions.delegation[*].principal.name"
          />
          {problem && <Note tone="bad">{problem}</Note>}
          <div role="radiogroup" aria-label="Permissions" className="grid gap-2">
            <span className="text-label text-sm font-semibold">Permissions</span>
            {LEVELS.map((l) => (
              <label key={l.value} className="flex items-start gap-2 text-sm">
                <input
                  type="radio"
                  name="level"
                  className="accent-brand mt-1"
                  checked={level === l.value}
                  onChange={() => setLevel(l.value)}
                />
                <span>
                  {l.label}
                  <span className="text-muted-foreground block text-xs">{l.meaning}</span>
                </span>
              </label>
            ))}
          </div>
          <Buttons ok={ok} label={editing ? 'Change' : 'Add'} close={close} />
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Adds a group or user to Security Filtering: the GPO applies to it (Read and Apply). */
export function FilterDialog({
  gpoName,
  permissions,
  accounts,
  close,
  done,
}: {
  gpoName: string
  permissions: Permissions
  accounts: Account[]
  close: () => void
  done: (principal: Principal) => void
}) {
  const [principal, setPrincipal] = useState<Principal>()
  const problem = principal ? filterProblem(permissions, principal.sid) : undefined
  const ok = !!principal && !problem
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Add to Security Filtering</DialogTitle>
          <DialogDescription>
            {gpoName} applies to the computers and users in this group, or to this one, giving it Read and Apply. In the
            draft; Save writes it.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ok) done(principal)
          }}
        >
          <PrincipalField
            principal={principal}
            set={setPrincipal}
            accounts={accounts}
            taken={permissions.securityFiltering}
            checked="$.permissions.securityFiltering[*].name"
          />
          {problem && <Note tone="bad">{problem}</Note>}
          <Buttons ok={ok} label="Add" close={close} />
        </form>
      </DialogContent>
    </Dialog>
  )
}
