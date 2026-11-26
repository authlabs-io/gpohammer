// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Delete in the GPO menu (decision 491): the confirmation. It removes the definition file and its
// line in each link order at once; the app reads the folder again. Cancel is the default button.
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { LoadedGpo, Policy } from '@/policy/load'
import { applyRetire, planRetire, RETIRE_QUESTION } from '@/policy/retire-apply'
import type { PolicySource } from '@/policy/source'
import { Note } from './common'

export function RetireGpoDialog({
  policy,
  source,
  g,
  draft,
  close,
  retired,
}: {
  policy: Policy
  source: PolicySource
  g: LoadedGpo
  /** The GPO's draft, when it has one. */
  draft: string | undefined
  close: () => void
  retired: (definition: string) => void
}) {
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const plan = planRetire(policy, g, draft)

  async function retire() {
    if (!plan.change || plan.problems.length) return
    setBusy(true)
    try {
      await applyRetire(source, plan.change)
      retired(g.definition)
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Delete {g.gpo.name}</DialogTitle>
          <DialogDescription>{RETIRE_QUESTION}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          {plan.problems.length > 0 && (
            <Note tone="bad">
              <ul className="list-disc pl-5 text-xs">
                {plan.problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Note>
          )}
          {plan.change && (
            <>
              <div className="text-sm">
                {plan.links.length > 0 ? 'It is unlinked from:' : 'It has no links.'}
                {plan.links.length > 0 && (
                  <ul className="text-muted-foreground list-disc pl-5 font-mono text-xs">
                    {plan.links.map((l) => (
                      <li key={l}>{l}</li>
                    ))}
                  </ul>
                )}
              </div>
              <p className="text-muted-foreground text-xs">{plan.note}</p>
            </>
          )}
          {error && <Note tone="bad">{error}</Note>}
          <div className="flex gap-2">
            <Button type="button" autoFocus onClick={close}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy || !plan.change || plan.problems.length > 0}
              onClick={() => void retire()}
            >
              Delete
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}
