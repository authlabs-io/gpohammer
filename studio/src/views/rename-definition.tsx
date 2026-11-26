// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Rename definition (decision 490): the GPO menu's dialog. It writes the renamed file, the moved
// binding and the changed links at once, removes the old file, and the app reads the folder again.
import { useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { LoadedGpo, Policy } from '@/policy/load'
import { definitionNameFrom } from '@/policy/new-gpo'
import { applyRename, planRename, readBindings } from '@/policy/rename-apply'
import type { PolicySource } from '@/policy/source'
import { Note } from './common'
import { BOX } from './form-fields'

export function RenameDefinitionDialog({
  policy,
  source,
  g,
  draft,
  close,
  renamed,
}: {
  policy: Policy
  source: PolicySource
  g: LoadedGpo
  /** The GPO's draft, when it has one. */
  draft: string | undefined
  close: () => void
  renamed: (definition: string) => void
}) {
  const [to, setTo] = useState(() => {
    const own = definitionNameFrom(g.gpo.name)
    return own === g.definition ? '' : own
  })
  // bindings.yaml as read when the dialog opened: undefined until read.
  const [bindings, setBindings] = useState<string | null>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    readBindings(source).then(setBindings, (e: Error) => setError(e.message))
  }, [source])
  const plan = bindings === undefined ? undefined : planRename(policy, g, to, bindings, draft)

  async function rename() {
    if (!plan?.change || plan.problems.length) return
    setBusy(true)
    try {
      await applyRename(source, plan.change)
      renamed(to)
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Rename definition of {g.gpo.name}</DialogTitle>
          <DialogDescription>
            Renames the definition file, <span className="font-mono">{g.definition}</span>, and what names it: its
            binding and its links. It is the same GPO. The files are written now; Propose sends them.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void rename()
          }}
        >
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">New definition name</span>
            <input
              autoFocus
              className={`${BOX} font-mono`}
              value={to}
              onChange={(e) => setTo(e.target.value)}
              spellCheck={false}
            />
          </label>
          {to !== '' && plan && plan.problems.length > 0 && (
            <Note tone="bad">
              <ul className="list-disc pl-5 text-xs">
                {plan.problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Note>
          )}
          {plan && plan.lines.length > 0 && (
            <ul className="text-muted-foreground list-disc pl-5 text-xs">
              {plan.lines.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          )}
          {error && <Note tone="bad">{error}</Note>}
          <div className="flex gap-2">
            <Button
              type="submit"
              className="font-semibold"
              disabled={busy || !plan?.change || plan.problems.length > 0}
            >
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
