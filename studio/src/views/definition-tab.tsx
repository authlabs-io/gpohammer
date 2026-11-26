// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO's definition as its raw YAML, editable as a draft held in the page (D28). Each keystroke is
// checked as GPOHammer would read the file; Save writes it into the opened folder (D32).
import { useState, type KeyboardEvent } from 'react'
import { ArrowUndo20Regular, Copy20Regular, Save20Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { describeErrors, type LoadedGpo } from '@/policy/load'
import type { PolicySource } from '@/policy/source'
import { Box, Command, Note } from './common'
import type { Save, SaveDraft } from './use-save'

/** Tab indents by two spaces, as GPOHammer writes its files, instead of leaving the box. */
function indent(e: KeyboardEvent<HTMLTextAreaElement>, set: (text: string) => void) {
  if (e.key !== 'Tab' || e.shiftKey || e.ctrlKey || e.altKey) return
  e.preventDefault()
  const t = e.currentTarget
  const { selectionStart: a, selectionEnd: b, value } = t
  set(value.slice(0, a) + '  ' + value.slice(b))
  requestAnimationFrame(() => t.setSelectionRange(a + 2, a + 2))
}

const changes = (n: number) => (n === 1 ? '1 more unsaved change' : `${n} more unsaved changes`)

/**
 * What the draft changes: the latest change's note, and how many more there are, which open to the
 * list, oldest first. `fallback` when the draft was changed only by typing in the Definition tab.
 */
export function ChangeNotes({ notes, fallback }: { notes: string[]; fallback: string }) {
  const [open, setOpen] = useState(false)
  if (notes.length === 0) return <>{fallback}</>
  const more = notes.length - 1
  return (
    <>
      {notes.at(-1)}
      {more > 0 && (
        <>
          {' '}
          <button
            type="button"
            className="text-brand-fg font-semibold hover:underline"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            {open ? 'Hide' : `And ${changes(more)}.`}
          </button>
          {open && (
            <ol className="mt-1 list-decimal pl-5">
              {notes.map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ol>
          )}
        </>
      )}
    </>
  )
}

/** Save and Discard, for a draft that differs from the file; Discard asks first, listing what goes. */
export function SaveCommands({
  source,
  draft,
  notes = [],
  what,
}: {
  source: PolicySource
  draft: SaveDraft
  /** What each change in the draft did, oldest first. */
  notes?: string[]
  /** The GPO or scope, for the question. */
  what?: string
}) {
  const [asking, setAsking] = useState(false)
  return (
    <>
      {draft.changed && (
        <Command icon={<ArrowUndo20Regular />} onClick={() => setAsking(true)}>
          Discard
        </Command>
      )}
      {asking && (
        <Dialog open onOpenChange={(o) => !o && setAsking(false)}>
          <DialogContent className="gap-4 p-6 sm:max-w-lg">
            <DialogHeader>
              <DialogTitle className="text-lg">Discard unsaved changes?</DialogTitle>
              <DialogDescription>
                {what ? `${what} goes back to its file as saved.` : 'The draft goes back to the file as saved.'} This
                cannot be undone.
              </DialogDescription>
            </DialogHeader>
            <div className="text-sm">
              {notes.length === 0 ? (
                'The draft differs from the file.'
              ) : notes.length === 1 ? (
                notes[0]
              ) : (
                <>
                  {notes.length} unsaved changes:
                  <ol className="mt-1 list-decimal pl-5">
                    {notes.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ol>
                </>
              )}
            </div>
            <div className="flex gap-2">
              <Button
                className="font-semibold"
                onClick={() => {
                  setAsking(false)
                  draft.discard()
                }}
              >
                Discard
              </Button>
              <Button variant="outline" onClick={() => setAsking(false)} autoFocus>
                Keep
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      )}
      {source.write && (
        <Command icon={<Save20Regular />} onClick={() => void draft.save()} disabled={!draft.canSave}>
          {draft.saving ? 'Saving…' : 'Save'}
        </Command>
      )}
    </>
  )
}

export function DefinitionTab({ g, text, draft }: { g: LoadedGpo; text: string; draft: Save }) {
  const { check, save, edit } = draft

  // Unsaved changes, Save and Discard are at the foot of the page (D48); the schema's errors, which
  // say which line is wrong, stay here.
  return (
    <div className="space-y-3">
      {/* The path, Copy and the errors stay in view while a long file scrolls under them. */}
      <div className="bg-background sticky top-0 z-10 -mx-6 space-y-3 px-6 pt-1 pb-1">
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground text-sm">{g.path}</span>
          <div className="ml-auto flex items-center">
            <Command icon={<Copy20Regular />} onClick={() => void navigator.clipboard?.writeText(text)}>
              Copy
            </Command>
          </div>
        </div>
        {check && !check.ok && check.errors && (
          <Note tone="bad" title="Not valid">
            <ul className="list-disc pl-5 text-xs">
              {describeErrors(check.errors).map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          </Note>
        )}
      </div>
      <Box>
        <textarea
          aria-label={`Definition ${g.definition}`}
          className="block field-sizing-content min-h-64 w-full resize-none bg-transparent px-4 py-3 font-mono text-[13px] leading-relaxed outline-none"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          wrap="off"
          value={text}
          onChange={(e) => edit(e.target.value)}
          onKeyDown={(e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
              e.preventDefault()
              void save()
            } else indent(e, edit)
          }}
        />
      </Box>
    </div>
  )
}
