// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// New, Edit and Copy of a WMI filter (decisions 473, 474, 476): a name, a definition name made from
// it, a description and the queries, in GPMC's order, then the definition written into
// policy/wmi-filters at once, as New GPO writes a GPO (D42). Edit keeps the definition name, which GPO
// definitions name the filter by, and changes the file in place; Copy starts from "Copy of <name>".
import { useState } from 'react'
import { Add20Regular, Delete20Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { LoadedWmiFilter, Policy } from '@/policy/load'
import { decode, type PolicySource } from '@/policy/source'
import { definitionNameFrom } from '@/policy/new-gpo'
import {
  DEFAULT_NAMESPACE,
  copyName,
  editWmiFilterText,
  fieldsOf,
  newWmiFilterProblems,
  newWmiFilterText,
  type WmiFilterFields,
  type WmiQuery,
} from '@/policy/wmi-filter'
import { Note } from './common'
import { BOX } from './form-fields'

/** What the dialog does: a new filter, a change to one, or a new one copied from one. */
export type WmiFilterMode =
  { kind: 'new' } | { kind: 'edit'; filter: LoadedWmiFilter } | { kind: 'copy'; from: LoadedWmiFilter }

const EMPTY: WmiFilterFields = { name: '', description: '', queries: [{ namespace: DEFAULT_NAMESPACE, query: '' }] }

export function WmiFilterDialog({
  policy,
  source,
  mode = { kind: 'new' },
  close,
  saved,
}: {
  policy: Policy
  source: PolicySource
  mode?: WmiFilterMode
  close: () => void
  /** The filter's definition name and name, once its file is written. */
  saved: (definition: string, name: string) => void
}) {
  const editing = mode.kind === 'edit' ? mode.filter : undefined
  const [start] = useState<WmiFilterFields>(() =>
    mode.kind === 'edit'
      ? fieldsOf(mode.filter)
      : mode.kind === 'copy'
        ? { ...fieldsOf(mode.from), name: copyName(policy, mode.from.filter.name) }
        : EMPTY,
  )
  const [name, setName] = useState(start.name)
  // The definition name follows the name until the admin types one of their own; an edit keeps its own.
  const [own, setOwn] = useState<string | undefined>(editing?.definition)
  const [description, setDescription] = useState(start.description)
  const [queries, setQueries] = useState<WmiQuery[]>(start.queries)
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const definition = own ?? definitionNameFrom(name)
  const fields = { name, description, queries }
  const changed = JSON.stringify(fields) !== JSON.stringify(start)
  const touched = mode.kind === 'new' ? changed || own !== undefined : true
  const problems = touched ? newWmiFilterProblems(policy, fields, definition, editing?.definition) : []
  const path = editing?.path ?? `policy/wmi-filters/${definition}.yaml`
  const setQuery = (i: number, q: Partial<WmiQuery>) =>
    setQueries((all) => all.map((x, n) => (n === i ? { ...x, ...q } : x)))

  async function create() {
    if (!source.write || newWmiFilterProblems(policy, fields, definition, editing?.definition).length) return
    setBusy(true)
    try {
      const held = await source.read(path)
      if (editing) {
        // The file may have been changed since the folder was read; the edit is made on what was read.
        if (!held || decode(held) !== editing.text)
          throw new Error(`${path} changed in the folder since it was read. Read the folder again.`)
        await source.write(path, editWmiFilterText(editing.text, fields))
      } else {
        // Another filter's file may have been written since the folder was read.
        if (held) throw new Error(`${path} exists in the folder now. Read the folder again.`)
        await source.write(path, newWmiFilterText(fields))
      }
      saved(definition, name)
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  const title = editing ? `Edit ${editing.filter.name}` : mode.kind === 'copy' ? 'Copy WMI filter' : 'New WMI filter'
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">{title}</DialogTitle>
          <DialogDescription>
            {editing
              ? 'Changes the WMI filter definition in the folder. GPOHammer changes the filter in the domain when it applies it, renaming it in place.'
              : 'Writes a WMI filter definition into the folder. GPOHammer creates the filter in the domain when it applies the definition.'}{' '}
            A computer gets the GPO only when every query finds something on it.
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
            <input autoFocus className={BOX} value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">Definition name</span>
            <input
              className={`${BOX} font-mono`}
              value={definition}
              onChange={(e) => setOwn(e.target.value)}
              readOnly={!!editing}
              spellCheck={false}
            />
            <span className="text-muted-foreground text-xs">
              {editing ? (
                <>
                  The file’s name, <span className="font-mono">{path}</span>, fixed: GPO definitions name the filter by
                  it.
                </>
              ) : (
                <>
                  The file’s name, <span className="font-mono">{path}</span>: lower-case letters, digits and hyphens.
                </>
              )}
            </span>
          </label>
          <label className="grid gap-1">
            <span className="text-label text-sm font-semibold">Description</span>
            <input className={BOX} value={description} onChange={(e) => setDescription(e.target.value)} />
          </label>
          <fieldset className="grid gap-2">
            <legend className="text-label mb-1 text-sm font-semibold">Queries</legend>
            {queries.map((q, i) => (
              <div key={i} className="grid grid-cols-[180px_1fr_auto] items-start gap-2">
                <input
                  aria-label={`Namespace of query ${i + 1}`}
                  className={`${BOX} font-mono text-xs`}
                  value={q.namespace}
                  onChange={(e) => setQuery(i, { namespace: e.target.value })}
                  spellCheck={false}
                />
                <textarea
                  aria-label={`Query ${i + 1}`}
                  className={`${BOX} min-h-9 font-mono text-xs`}
                  value={q.query}
                  placeholder="Select * From Win32_OperatingSystem Where …"
                  onChange={(e) => setQuery(i, { query: e.target.value.replace(/\r?\n/g, ' ') })}
                  spellCheck={false}
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-label={`Remove query ${i + 1}`}
                  disabled={queries.length === 1}
                  onClick={() => setQueries((all) => all.filter((_, n) => n !== i))}
                >
                  <Delete20Regular />
                </Button>
              </div>
            ))}
            <div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setQueries((all) => [...all, { namespace: DEFAULT_NAMESPACE, query: '' }])}
              >
                <Add20Regular /> Add query
              </Button>
            </div>
          </fieldset>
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
              disabled={busy || !source.write || !touched || (editing && !changed) || problems.length > 0}
            >
              {editing ? 'Save' : 'Create'}
            </Button>
            <Button type="button" variant="outline" onClick={close}>
              Cancel
            </Button>
          </div>
          {!source.write && (
            <Note tone="info">
              {source.name} is read only: open a clone’s folder to {editing ? 'change' : 'create'} a filter.
            </Note>
          )}
        </form>
      </DialogContent>
    </Dialog>
  )
}
