// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPMC's Targeting Editor for one preference item (decision 487): a row per condition, its join and
// NOT, collections indented beneath; New Item, Add Collection, Item Options, Up, Down and Delete; the
// selected row's form from its kind's catalog fields. OK hands back the item's preferenceTargets and
// targets (decision 486), refused while a declaration rule under a condition is broken; Cancel
// discards. Names are not shown: the PR diff shows them.
import { useMemo, useRef, useState } from 'react'
import { ArrowDown16Regular, ArrowUp16Regular, Delete16Regular } from '@fluentui/react-icons'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { Account } from '@/policy/accounts'
import type { CatalogSetting } from '@/policy/catalog'
import { itemPrefix } from '@/policy/edit'
import {
  addRow,
  checkRows,
  kindId,
  kindsOf,
  moveRow,
  newRowId,
  printTargeting,
  readTargeting,
  removeRow,
  rowAt,
  rowWords,
  updateRow,
  type Row,
  type Targeting,
  type TargetingWrite,
} from '@/policy/targeting'
import { BOX } from './form-fields'
import { FormContext } from './form-context'
import { Structured } from './item-editors'
import { Muted, Note } from './common'

/** The rows as GPMC lists them, each with its place; collections' rows indented beneath. */
function flatten(rows: Row[], at: number[] = []): { row: Row; path: number[]; first: boolean }[] {
  return rows.flatMap((row, i) => {
    const path = [...at, i]
    return [{ row, path, first: i === 0 }, ...(row.items ? flatten(row.items, path) : [])]
  })
}

const same = (a?: number[], b?: number[]) => !!a && !!b && a.length === b.length && a.every((x, i) => x === b[i])

export function TargetingEditor({
  setting,
  item,
  accounts,
  ok,
  cancel,
}: {
  setting: CatalogSetting
  /** The item's targeting as the form holds it now. */
  item: Targeting
  accounts: Account[]
  ok: (result: TargetingWrite) => void
  cancel: () => void
}) {
  const under = itemPrefix(setting)
  const [start] = useState(() => readTargeting(item))
  const [rows, setRows] = useState<Row[]>(start.ok ? start.rows : [])
  const [selected, setSelected] = useState<number[]>()
  const kinds = useMemo(() => kindsOf(setting.fields, under), [setting, under])
  const [problem, setProblem] = useState<string>()
  // Boxes whose text is not yet a value (YAML that does not parse), by field.
  const unusable = useRef(new Map<string, string>())
  const shared = useMemo(
    () => ({
      accounts,
      problem: (id: string, message?: string) => {
        if (message) unusable.current.set(id, message)
        else unusable.current.delete(id)
      },
      rules: setting.rules,
      valueAt: () => undefined,
    }),
    [accounts, setting],
  )
  const row = selected && rowAt(rows, selected)
  const change = (next: Row[], path?: number[]) => {
    setRows(next)
    setSelected(path)
    setProblem(undefined)
  }
  const add = (r: Row) => {
    const added = addRow(rows, selected, r)
    change(added.rows, added.path)
  }
  const options = (o: 'and' | 'or' | 'not') =>
    selected &&
    change(
      updateRow(rows, selected, (r) => (o === 'not' ? { ...r, not: !r.not } : { ...r, join: o })),
      selected,
    )
  const move = (by: -1 | 1) => {
    if (!selected) return
    const moved = moveRow(rows, selected, by)
    change(moved.rows, moved.path)
  }

  function submit() {
    if (unusable.current.size) return setProblem([...unusable.current.values()].join(' '))
    const checked = checkRows(setting.fields, setting.rules, under, rows)
    if (!checked.ok) return setProblem(checked.message)
    const printed = printTargeting(checked.rows)
    if (!printed.ok) return setProblem(printed.message)
    ok({ preferenceTargets: printed.preferenceTargets, targets: printed.targets })
  }

  const kindEntry = row?.target && setting.fields.find((f) => f.id === kindId(under, row.target!.kind))
  return (
    <Dialog open onOpenChange={(open) => !open && cancel()}>
      <DialogContent className="sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle>Targeting Editor</DialogTitle>
          <DialogDescription>
            The item applies where these conditions are true, read in order. A collection groups conditions as
            parentheses do.
          </DialogDescription>
        </DialogHeader>
        {!start.ok ? (
          <Note tone="bad" title="Cannot be edited here">
            {start.message} Change it in the Definition tab.
          </Note>
        ) : (
          <FormContext.Provider value={shared}>
            <div className="flex flex-wrap items-center gap-1.5" role="toolbar" aria-label="Targeting">
              <select
                className={cn(BOX, 'w-auto')}
                aria-label="New Item"
                value=""
                onChange={(e) => {
                  if (e.target.value)
                    add({ id: newRowId(), join: 'and', not: false, target: { kind: e.target.value, field: undefined } })
                }}
              >
                <option value="">New Item…</option>
                {kinds.map((k) => (
                  <option key={k.id} value={k.id.slice(k.id.lastIndexOf('.') + 1)} title={k.description}>
                    {k.label}
                  </option>
                ))}
              </select>
              <Button
                variant="outline"
                size="sm"
                onClick={() => add({ id: newRowId(), join: 'and', not: false, items: [] })}
              >
                Add Collection
              </Button>
              <span className="text-muted-foreground ml-2 text-xs">Item Options:</span>
              <Button
                variant={row?.join === 'and' ? 'secondary' : 'outline'}
                size="sm"
                disabled={!row}
                onClick={() => options('and')}
              >
                And
              </Button>
              <Button
                variant={row?.join === 'or' ? 'secondary' : 'outline'}
                size="sm"
                disabled={!row}
                onClick={() => options('or')}
              >
                Or
              </Button>
              <Button
                variant={row?.not ? 'secondary' : 'outline'}
                size="sm"
                disabled={!row}
                onClick={() => options('not')}
              >
                Is Not
              </Button>
              <span className="ml-auto flex">
                <Button variant="ghost" size="icon-sm" aria-label="Up" disabled={!row} onClick={() => move(-1)}>
                  <ArrowUp16Regular />
                </Button>
                <Button variant="ghost" size="icon-sm" aria-label="Down" disabled={!row} onClick={() => move(1)}>
                  <ArrowDown16Regular />
                </Button>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label="Delete"
                  disabled={!row}
                  onClick={() => selected && change(removeRow(rows, selected))}
                >
                  <Delete16Regular />
                </Button>
              </span>
            </div>
            {/* As GPMC: the conditions above, the selected one's form below at full width. */}
            <div className="space-y-3">
              <ul className="border-divider max-h-48 overflow-y-auto rounded-md border p-1" aria-label="Conditions">
                {rows.length === 0 && (
                  <li>
                    <Muted className="p-2 text-xs">No conditions: the item applies wherever the GPO does.</Muted>
                  </li>
                )}
                {flatten(rows).map(({ row: r, path, first }) => (
                  <li key={r.id}>
                    <button
                      type="button"
                      className={cn(
                        'hover:bg-accent w-full truncate rounded px-2 py-1 text-left text-sm',
                        same(path, selected) && 'bg-accent font-semibold',
                      )}
                      style={{ paddingLeft: `${0.5 + (path.length - 1) * 1.25}rem` }}
                      onClick={() => setSelected(path)}
                    >
                      {rowWords(setting.fields, under, r, first)}
                    </button>
                  </li>
                ))}
              </ul>
              {/* No scroll box here: it would clip the account picker's list (the user, 2026-11-15). */}
              <div className="space-y-3">
                {row?.target && kindEntry ? (
                  <section className="space-y-2">
                    <h3 className="text-label text-sm font-semibold" title={kindEntry.description}>
                      {kindEntry.label}
                    </h3>
                    <Structured
                      key={row.id}
                      f={kindEntry}
                      fields={setting.fields}
                      value={row.target.field}
                      set={(v) =>
                        selected &&
                        setRows((now) =>
                          updateRow(now, selected, (x) => ({ ...x, target: { ...x.target!, field: v } })),
                        )
                      }
                    />
                  </section>
                ) : (
                  <Muted className="text-xs">
                    {row
                      ? 'A collection: add conditions to it while it is selected.'
                      : 'Select a condition to change it.'}
                  </Muted>
                )}
              </div>
            </div>
          </FormContext.Provider>
        )}
        {problem && (
          <Note tone="bad" title="Not changed">
            {problem}
          </Note>
        )}
        <div className="flex justify-end gap-2">
          <Button className="font-semibold" disabled={!start.ok} onClick={submit}>
            OK
          </Button>
          <Button variant="outline" onClick={cancel}>
            Cancel
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
