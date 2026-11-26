// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// An Administrative Templates policy's form (D40), laid out as GPMC's policy dialog: the state, then
// the options in the dialog's order with its lines of text between them, the help beside them. The
// options come from GPOHammer's ADMX catalog (R13). It writes into the GPO's draft, never to disk.
import { useState } from 'react'
import { Add16Regular, ArrowLeft20Regular, Delete16Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import type { AdmxCatalogElement, AdmxCatalogEntry } from '@/policy/admx-catalog'
import {
  admxApply,
  admxStart,
  type AdmxFormState,
  type ElementRaw,
  type Pairs,
  type PolicyItem,
} from '@/policy/admx-form'
import type { CatalogSetting } from '@/policy/catalog'
import { checkGpoText } from '@/policy/draft'
import { itemAt as policyAt } from '@/policy/edit'
import { describeErrors } from '@/policy/load'
import { Muted, Note } from './common'
import { BOX } from './form-fields'

export function AdmxForm({
  entry,
  setting,
  gpoName,
  text,
  index,
  back,
  done,
}: {
  entry: AdmxCatalogEntry
  /** The side's policies setting, `$.computer.policies`. */
  setting: CatalogSetting
  gpoName: string
  /** The GPO's draft definition. */
  text: string
  /** The policy's place in the side's policies when the GPO sets it already: an edit. */
  index?: number
  back: () => void
  /** The new text, what changed, and the policy's JSON pointer. */
  done: (text: string, what: string, item?: string) => void
}) {
  const editing = index !== undefined
  const [start] = useState(() => {
    const was = editing ? (policyAt(text, setting, index) as PolicyItem | undefined) : undefined
    return admxStart(entry, was)
  })
  const [form, setForm] = useState<AdmxFormState>(start)
  const [problem, setProblem] = useState<{ message: string; errors?: string[] }>()
  const set = (el: string, v: ElementRaw) => setForm((f) => ({ ...f, raw: { ...f.raw, [el]: v } }))
  const off = form.state === 'Disabled'

  function submit() {
    const r = admxApply(entry, setting, text, form, index)
    if (!r.ok) return setProblem({ message: r.message })
    const check = checkGpoText(r.text)
    if (!check.ok) return setProblem({ message: check.message, errors: check.errors && describeErrors(check.errors) })
    done(r.text, `${editing ? 'Changed' : 'Set'} “${entry.label}” to ${form.state} in the draft.`, r.at)
  }

  // The dialog's lines in order, then any option it does not show.
  const shown = new Set(entry.presentation.flatMap((p) => (p.element ? [p.element] : [])))
  const lines = [
    ...entry.presentation,
    ...entry.elements.filter((e) => !shown.has(e.element)).map((e) => ({ element: e.element, text: undefined })),
  ]
  const byId = new Map(entry.elements.map((e) => [e.element, e]))

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <button className="hover:bg-accent -ml-1 rounded-md p-1" onClick={back} aria-label="Back to the settings">
          <ArrowLeft20Regular />
        </button>
        <div className="min-w-0">
          <h3 className="text-base font-semibold">{entry.label}</h3>
          <Muted className="truncate text-xs" title={entry.gpmc}>
            {gpoName} · {entry.gpmc.split(' > ').slice(0, -1).join(' > ')}
          </Muted>
        </div>
      </div>
      <Muted className="text-[13px]">
        {editing ? `${entry.label} as the draft of ${gpoName} declares it.` : `Sets ${entry.label} in ${gpoName}.`} A
        policy left out of the GPO is Not configured. This changes the draft only: review it in the Definition tab, then
        Save.
      </Muted>
      <div role="radiogroup" aria-label="State" className="flex gap-4">
        {(['Enabled', 'Disabled'] as const).map((s) => (
          <label key={s} className="flex items-center gap-1.5 text-sm">
            <input
              type="radio"
              name="state"
              className="accent-brand"
              checked={form.state === s}
              onChange={() => setForm((f) => ({ ...f, state: s }))}
            />
            {s}
          </label>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="border-divider rounded-md border">
          <h4 className="text-label border-divider border-b px-3 py-1.5 text-sm font-semibold">Options</h4>
          <div className={cn('space-y-2 p-3', off && 'pointer-events-none opacity-50')} aria-disabled={off}>
            {lines.length === 0 && <Muted className="text-[13px]">This policy has no options.</Muted>}
            {lines.map((line, i) => {
              if (line.element === undefined)
                return line.text ? (
                  <p key={i} className="text-[13px] whitespace-pre-wrap">
                    {line.text}
                  </p>
                ) : (
                  <div key={i} className="h-2" />
                )
              const el = byId.get(line.element)
              return el ? <Option key={i} el={el} value={form.raw[el.element]} set={(v) => set(el.element, v)} /> : null
            })}
          </div>
        </section>
        <section className="border-divider rounded-md border">
          <h4 className="text-label border-divider border-b px-3 py-1.5 text-sm font-semibold">Help</h4>
          <p className="scroll-quiet max-h-80 overflow-y-auto p-3 text-[13px] leading-relaxed whitespace-pre-wrap">
            {entry.description.replace(/\r\n/g, '\n').trim() || 'No help for this policy.'}
          </p>
        </section>
      </div>
      <p className="text-muted-foreground font-mono text-xs break-all">{entry.policy}</p>
      {problem && (
        <Note tone="bad" title={editing ? 'Not changed' : 'Not set'}>
          {problem.message}
          {problem.errors && (
            <ul className="mt-1 list-disc pl-5 text-xs">
              {problem.errors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          )}
        </Note>
      )}
      <div className="flex gap-2">
        <Button className="font-semibold" onClick={submit}>
          {editing ? 'Apply to draft' : 'Set in the draft'}
        </Button>
        <Button variant="outline" onClick={back}>
          Cancel
        </Button>
      </div>
    </div>
  )
}

/** One option's control, by its catalog type, with its label as the dialog shows it. */
function Option({
  el,
  value,
  set,
}: {
  el: AdmxCatalogElement
  value: ElementRaw | undefined
  set: (v: ElementRaw) => void
}) {
  // An option with no label of its own has the dialog's text lines around it to explain it.
  const label = el.label !== el.element ? el.label : undefined
  const text = typeof value === 'string' ? value : ''
  if (el.type === 'boolean')
    return (
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="accent-brand mt-1"
          checked={value === true}
          onChange={(e) => set(e.target.checked)}
        />
        <span>{label ?? el.element}</span>
      </label>
    )
  // A table of entries is several boxes, which a label must not wrap: a click would go to its first.
  const Outer = el.type === 'map' ? 'div' : 'label'
  return (
    <Outer className="block space-y-1 text-sm">
      {label && <span className="block">{label}</span>}
      {el.type === 'choice' ? (
        <select className={BOX} value={text} onChange={(e) => set(e.target.value)}>
          {!el.values.some((v) => v.value === text) && (
            <option value={text}>{text ? `${text} (not an item)` : 'Pick one'}</option>
          )}
          {el.values.map((v) => (
            <option key={v.value} value={v.value}>
              {v.label}
            </option>
          ))}
        </select>
      ) : el.type === 'integer' ? (
        <input
          className={cn(BOX, 'w-40')}
          type="number"
          min={el.minimum}
          max={el.maximum}
          step={el.step ?? 1}
          value={text}
          onChange={(e) => set(e.target.value)}
        />
      ) : el.type === 'string' ? (
        <>
          <input
            className={BOX}
            value={text}
            maxLength={el.maxLength}
            list={el.values?.length ? `${el.id}-values` : undefined}
            onChange={(e) => set(e.target.value)}
          />
          {el.values?.length ? (
            <datalist id={`${el.id}-values`}>
              {el.values.map((v) => (
                <option key={v.value} value={v.value}>
                  {v.label}
                </option>
              ))}
            </datalist>
          ) : null}
        </>
      ) : el.type === 'list' ? (
        <>
          <textarea
            className={cn(BOX, 'field-sizing-content h-auto min-h-16 py-1.5 font-mono text-[13px]')}
            value={text}
            onChange={(e) => set(e.target.value)}
          />
          <span className="text-muted-foreground block text-xs">
            One per line
            {el.entryName === 'value' ? '; each a different name' : ''}
            {el.maxItems !== undefined ? `; at most ${el.maxItems}` : ''}.
          </span>
        </>
      ) : el.type === 'map' ? (
        <PairsEditor value={Array.isArray(value) ? value : []} set={set} />
      ) : (
        <Muted className="text-[13px]">This kind of option cannot be declared.</Muted>
      )}
    </Outer>
  )
}

/** A list that stores names: a row per entry, its value name and its value, as GPMC's Show Contents. */
function PairsEditor({ value, set }: { value: Pairs; set: (v: Pairs) => void }) {
  const rows: Pairs = value.length ? value : [['', '']]
  const change = (i: number, j: 0 | 1, s: string) =>
    set(rows.map((r, n) => (n === i ? ((j === 0 ? [s, r[1]] : [r[0], s]) as [string, string]) : r)))
  return (
    <span className="block space-y-1">
      <span className="text-muted-foreground grid grid-cols-[1fr_1fr_auto] gap-1 text-xs font-semibold">
        <span>Value name</span>
        <span>Value</span>
        <span className="w-7" />
      </span>
      {rows.map(([k, v], i) => (
        <span key={i} className="grid grid-cols-[1fr_1fr_auto] gap-1">
          <input
            className={cn(BOX, 'font-mono text-[13px]')}
            value={k}
            onChange={(e) => change(i, 0, e.target.value)}
          />
          <input
            className={cn(BOX, 'font-mono text-[13px]')}
            value={v}
            onChange={(e) => change(i, 1, e.target.value)}
          />
          <button
            type="button"
            className="hover:bg-accent text-muted-foreground flex w-7 items-center justify-center rounded-md"
            aria-label="Remove this entry"
            onClick={() => set(rows.filter((_, n) => n !== i))}
          >
            <Delete16Regular />
          </button>
        </span>
      ))}
      <button
        type="button"
        className="hover:bg-accent flex items-center gap-1 rounded-md px-1.5 py-0.5 text-xs"
        onClick={(e) => {
          e.preventDefault()
          set([...rows, ['', '']])
        }}
      >
        <Add16Regular /> Add an entry
      </button>
    </span>
  )
}
