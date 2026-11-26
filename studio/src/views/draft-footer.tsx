// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What a page's drafts change, with Save and Discard, held at the foot of the page's white box on
// every tab (D48), so a note that comes and goes never moves the switches and rows above it.
import type { ReactNode } from 'react'
import { checkLinkOrderText, type LinkFile } from '@/policy/link-edit'
import type { PolicySource } from '@/policy/source'
import { Note } from './common'
import { ChangeNotes, SaveCommands } from './definition-tab'
import { useFileSave, type SaveDraft } from './use-save'

type Draft = SaveDraft & {
  check?: { ok: true } | { ok: false; message: string; errors?: unknown }
  result?: { ok: boolean; message: string }
}

/** One draft's bar: its unsaved changes, why it cannot be saved, or how its last save went. */
export function DraftBar({
  source,
  draft,
  notes,
  what,
  fallback,
  after,
}: {
  source: PolicySource
  draft: Draft
  /** What each change did, oldest first. */
  notes: string[]
  /** The GPO or scope, for Discard's question. */
  what: string
  /** Said when no change was recorded (typed in the Definition tab). */
  fallback: string
  /** Said after the changes: where Save writes. */
  after?: string
}) {
  if (draft.changed && draft.check && !draft.check.ok)
    return (
      <Note tone="bad" title={`Not valid: ${what}`}>
        <div className="flex items-start gap-3">
          <span className="flex-1">{draft.check.message}</span>
          <span className="-my-1 flex shrink-0">
            <SaveCommands source={source} draft={draft} notes={notes} what={what} />
          </span>
        </div>
      </Note>
    )
  if (draft.changed && draft.result && !draft.result.ok)
    return (
      <Note tone="bad" title="Not saved">
        <div className="flex items-start gap-3">
          <span className="flex-1">{draft.result.message}</span>
          <span className="-my-1 flex shrink-0">
            <SaveCommands source={source} draft={draft} notes={notes} what={what} />
          </span>
        </div>
      </Note>
    )
  if (draft.changed)
    return (
      <Note tone="draft" title="Unsaved changes">
        <div className="flex items-start gap-3">
          <span className="flex-1">
            <ChangeNotes notes={notes} fallback={fallback} />
            {after && ` ${after}`}
            {!source.write && ` ${source.name} is read only, so this is a draft in this page.`}
          </span>
          <span className="-my-1 flex shrink-0">
            <SaveCommands source={source} draft={draft} notes={notes} what={what} />
          </span>
        </div>
      </Note>
    )
  if (draft.result)
    return (
      <Note tone={draft.result.ok ? 'good' : 'bad'} title={draft.result.ok ? 'Saved' : 'Not saved'}>
        {draft.result.message}
      </Note>
    )
  return null
}

/** A link order file's bar, for a page other than the scope's own (a GPO's Scope tab). */
export function LinkDraftBar({
  file,
  setText,
  source,
  saved,
  notes,
  what,
}: {
  file: LinkFile
  setText: (text: string) => void
  source: PolicySource
  saved: () => Promise<unknown>
  notes: string[]
  what: string
}) {
  const draft = useFileSave(file, file.text, setText, source, saved, checkLinkOrderText)
  return (
    <DraftBar
      source={source}
      draft={draft}
      notes={notes}
      what={what}
      fallback={`The draft changes ${what}.`}
      after={`Save writes ${file.path}.`}
    />
  )
}

/**
 * The foot of the white box, edge to edge: square on top, the box's round corners below. It stays in
 * view as the page scrolls, and takes no room when empty.
 */
export function DraftFooter({ children }: { children: ReactNode }) {
  return (
    <div className="sticky bottom-0 z-10 mt-auto overflow-hidden rounded-b-xl empty:hidden [&>*]:rounded-none [&>*]:border-x-0 [&>*]:border-b-0 [&>*]:px-6 [&>*]:py-2.5">
      {children}
    </div>
  )
}
