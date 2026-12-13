// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Link an Existing GPO (D44), as GPMC's Select GPO dialog: the domain's GPOs by name, those already
// linked here left out; the pick goes to the end of the scope's link order, in its draft.
import { useState } from 'react'
import { Document20Regular, DocumentLock20Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'
import type { Policy } from '@/policy/load'
import { Note } from './common'
import { BOX } from './form-fields'

export function LinkGpoDialog({
  policy,
  at,
  linked,
  close,
  link,
}: {
  policy: Policy
  /** The scope's name. */
  at: string
  /** The definition names linked at the scope already. */
  linked: Set<string>
  close: () => void
  link: (definition: string) => void
}) {
  const [text, setText] = useState('')
  const [pick, setPick] = useState<string>()
  const q = text.trim().toLowerCase()
  const gpos = policy.gpos
    .filter((g) => !linked.has(g.definition))
    .filter((g) => !q || `${g.gpo.name} ${g.definition}`.toLowerCase().includes(q))
    .sort((a, b) => a.gpo.name.localeCompare(b.gpo.name))
  const chosen = pick && gpos.some((g) => g.definition === pick) ? pick : undefined
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-4 p-6 sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Link a GPO at {at}</DialogTitle>
          <DialogDescription>
            Adds the link last in {at}’s link order, enabled, in its draft; Save on {at}’s page writes it.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (chosen) link(chosen)
          }}
        >
          <input
            autoFocus
            aria-label="Find a GPO"
            placeholder="Find a GPO by name"
            className={cn(BOX, 'w-full')}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <ul role="listbox" className="h-72 overflow-y-auto rounded-md border p-1">
            {gpos.length === 0 && (
              <li className="text-muted-foreground px-3 py-2 text-sm">
                {q ? 'No GPO matches.' : `Every GPO is linked at ${at}.`}
              </li>
            )}
            {gpos.map((g) => (
              <li
                key={g.definition}
                role="option"
                aria-selected={g.definition === chosen}
                title={`Definition: ${g.definition}`}
                className={cn(
                  'flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm',
                  g.definition === chosen ? 'bg-brand-tint font-semibold' : 'hover:bg-subtle',
                )}
                onClick={() => setPick(g.definition)}
                onDoubleClick={() => link(g.definition)}
              >
                {g.gpo.reference ? (
                  <DocumentLock20Regular className="text-muted-foreground size-5 shrink-0" />
                ) : (
                  <Document20Regular className="text-muted-foreground size-5 shrink-0" />
                )}
                <span className="truncate">{g.gpo.name}</span>
              </li>
            ))}
          </ul>
          {linked.size > 0 && (
            <Note tone="info">
              {linked.size} GPO{linked.size === 1 ? ' is' : 's are'} linked here already, so not listed.
            </Note>
          )}
          <div className="flex gap-2">
            <Button type="submit" className="font-semibold" disabled={!chosen}>
              Link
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
