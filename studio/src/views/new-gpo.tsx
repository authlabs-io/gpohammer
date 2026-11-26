// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// New GPO (B7, D42) and Duplicate (D43): a name and a definition name, then the definition written
// into policy/gpos; a duplicate is the GPO's saved file under the new name. Rename (D43) changes the
// name in the GPO's draft.
import { useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { checkGpoText } from '@/policy/draft'
import { valueAt } from '@/policy/edit'
import type { LoadedGpo, Policy } from '@/policy/load'
import {
  commentFrom,
  copyName,
  definitionNameFrom,
  domainGroups,
  nameProblems,
  newGpoProblems,
  newGpoText,
  renamedText,
} from '@/policy/new-gpo'
import type { PolicySource } from '@/policy/source'
import { Note } from './common'
import { BOX } from './form-fields'

export function NewGpoDialog({
  policy,
  source,
  from,
  at,
  close,
  created,
}: {
  policy: Policy
  source: PolicySource
  /** The GPO to duplicate: its saved file, settings, filtering and delegation alike. */
  from?: LoadedGpo
  /** The scope to link the new GPO at, by name (D44): the link goes into the scope's draft. */
  at?: string
  close: () => void
  created: (definition: string) => void
}) {
  const [name, setName] = useState(() => (from ? copyName(policy, from.gpo.name) : ''))
  // The definition name follows the name until the admin types one of their own.
  const [own, setOwn] = useState<string>()
  const [comment, setComment] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const definition = own ?? definitionNameFrom(name)
  const groups = useMemo(() => domainGroups(policy), [policy])
  const problems = name === '' && own === undefined ? [] : newGpoProblems(policy, name, definition)
  const path = `policy/gpos/${definition}.yaml`

  async function create() {
    if (!source.write || newGpoProblems(policy, name, definition).length) return
    const text = from ? renamedText(from.text, name) : newGpoText(name, groups, commentFrom(comment))
    const check = checkGpoText(text)
    if (!check.ok) return setError(`${check.message} This is a bug in the Studio.`)
    setBusy(true)
    try {
      // Another GPO's file may have been written since the folder was read.
      if (await source.read(path)) throw new Error(`${path} exists in the folder now. Read the folder again.`)
      await source.write(path, text)
      created(definition)
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="text-lg">
            {from ? `Duplicate ${from.gpo.name}` : at ? `New GPO, linked at ${at}` : 'New GPO'}
          </DialogTitle>
          <DialogDescription>
            {from
              ? 'Writes a copy of the GPO’s saved definition into the folder: its settings, Security Filtering and Delegation, as GPMC’s Copy does. '
              : 'Writes a GPO definition with no settings into the folder. '}
            GPOHammer creates the GPO in the domain when it applies the definition;{' '}
            {at
              ? `the link at ${at} goes into its link order's draft, and Save on ${at}'s page writes it.`
              : 'it is linked nowhere until a link order names it.'}
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void create()
          }}
        >
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">Name</span>
            <input
              autoFocus
              className={BOX}
              value={name}
              onChange={(e) => setName(e.target.value)}
              onFocus={(e) => e.currentTarget.select()}
            />
            <span className="text-muted-foreground text-xs">The name GPMC lists the GPO by.</span>
          </label>
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">Definition name</span>
            <input
              className={`${BOX} font-mono`}
              value={definition}
              onChange={(e) => setOwn(e.target.value)}
              spellCheck={false}
            />
            <span className="text-muted-foreground text-xs">
              The file’s name, <span className="font-mono">{path}</span>: lower-case letters, digits and hyphens.
            </span>
          </label>
          {!from && (
            <label className="grid gap-1">
              <span className="text-label text-sm font-semibold">Comment</span>
              <textarea className={`${BOX} min-h-20`} value={comment} onChange={(e) => setComment(e.target.value)} />
              <span className="text-muted-foreground text-xs">
                Optional: the note GPMC shows on the GPO’s Details tab. It can be changed there later.
              </span>
            </label>
          )}
          {!from && (
            <div className="text-muted-foreground text-xs">
              Permissions as GPMC gives a new GPO: Authenticated Users in Security Filtering; SYSTEM
              {groups.domainAdmins && `, ${groups.domainAdmins.name}`}
              {groups.enterpriseAdmins && `, ${groups.enterpriseAdmins.name}`} edit it; Enterprise Domain Controllers
              read it.
            </div>
          )}
          {!from && (!groups.domainAdmins || !groups.enterpriseAdmins) && (
            <Note tone="warn">
              No GPO here names this domain’s {!groups.domainAdmins && 'Domain Admins'}
              {!groups.domainAdmins && !groups.enterpriseAdmins && ' or '}
              {!groups.enterpriseAdmins && 'Enterprise Admins'}, so the new GPO leaves them out of Delegation. Add them
              in the Definition tab before it is applied.
            </Note>
          )}
          {problems.length > 0 && (
            <Note tone="bad">
              <ul className="list-disc pl-5 text-xs">
                {problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Note>
          )}
          {error && <Note tone="bad">{error}</Note>}
          <div className="flex gap-2">
            <Button
              type="submit"
              className="font-semibold"
              disabled={busy || !name || newGpoProblems(policy, name, definition).length > 0}
            >
              Create
            </Button>
            <Button type="button" variant="outline" onClick={close}>
              Cancel
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Rename: the GPO's name in its draft; the definition name, and so its links, stay as they are. */
export function RenameDialog({
  policy,
  g,
  text,
  close,
  renamed,
}: {
  policy: Policy
  g: LoadedGpo
  /** The GPO's draft, or its file when it has none. */
  text: string
  close: () => void
  renamed: (text: string) => void
}) {
  // The name as the draft has it, which an earlier rename may have changed.
  const was = String(valueAt(text, '$.name') ?? g.gpo.name)
  const [name, setName] = useState(was)
  const problems = nameProblems(policy, name, g.definition)
  const submit = () => {
    if (problems.length === 0 && name !== was) renamed(renamedText(text, name))
  }
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Rename {was}</DialogTitle>
          <DialogDescription>
            Changes the name GPMC lists the GPO by, in its draft; Save writes it. The definition name,{' '}
            <span className="font-mono">{g.definition}</span>, stays, so the GPO&apos;s links are unchanged. GPOHammer
            renames the GPO in place when it applies.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            submit()
          }}
        >
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">Name</span>
            <input
              autoFocus
              className={BOX}
              value={name}
              onChange={(e) => setName(e.target.value)}
              onFocus={(e) => e.currentTarget.select()}
            />
          </label>
          {problems.length > 0 && <Note tone="bad">{problems[0]}</Note>}
          <div className="flex gap-2">
            <Button type="submit" className="font-semibold" disabled={problems.length > 0 || name === was}>
              Rename
            </Button>
            <Button type="button" variant="outline" onClick={close}>
              Cancel
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
