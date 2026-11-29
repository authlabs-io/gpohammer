// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The inputs the Studio's forms are made of (D33): a box for each catalog field, its label and
// description from GPOHammer's catalog, and the conversions between a box's text and the YAML value.
import { useState } from 'react'
import { cn } from '@/lib/utils'
import type { NamePair } from '@/policy/built-in-names'
import type { CatalogEntry } from '@/policy/catalog'
import { isList, isPick, isRequired, LEFT_OUT, leftOutMeans, picks, takesNumber } from './form-values'

export const BOX =
  'border-input bg-background focus:border-brand focus:ring-brand/30 h-8 w-full rounded-md border px-2 text-sm outline-none focus:ring-2'

/**
 * A field's label beside its box, its description below. `block` holds an editor of several boxes
 * (a list of accounts), which a label must not wrap: a click on it would go to its first box.
 */
export function Field({
  f,
  required,
  block,
  checks = f.checkedAtPlan ? [f.checkedAtPlan] : [],
  children,
}: {
  f: CatalogEntry
  required?: boolean
  block?: boolean
  /** What only plan checks (`planChecks`); the field's own by default. */
  checks?: string[]
  children: React.ReactNode
}) {
  const Outer = block ? 'div' : 'label'
  return (
    <Outer className="grid gap-1 sm:grid-cols-[200px_1fr] sm:gap-3">
      <span className="text-label pt-1.5 text-sm font-semibold" title={f.description}>
        {f.label}
        {required && <span className="text-bad"> *</span>}
      </span>
      <span className="min-w-0">
        {children}
        <span className="text-muted-foreground mt-0.5 line-clamp-2 block text-xs" title={f.description}>
          {f.description}
        </span>
        {checks.length > 0 && (
          <span className="text-muted-foreground mt-0.5 block text-xs">
            <span className="text-label font-semibold">Checked at plan: </span>
            {checks.join(' ')}
          </span>
        )}
      </span>
    </Outer>
  )
}

export function Input({ f, value, set }: { f: CatalogEntry; value?: string; set: (v: string) => void }) {
  const means = leftOutMeans(f)
  if (isPick(f))
    return (
      <select className={BOX} value={value ?? LEFT_OUT} onChange={(e) => set(e.target.value)}>
        <option value={LEFT_OUT}>{isRequired(f) ? 'Pick one' : `Left out${means ? `: ${means}` : ''}`}</option>
        {picks(f).map((p, i) => (
          <option key={i} value={String(i)}>
            {p.label}
          </option>
        ))}
      </select>
    )
  if (isList(f)) {
    const lines = (value ?? '').split('\n').filter(Boolean)
    return (
      <>
        <textarea
          className={cn(BOX, 'field-sizing-content h-auto min-h-16 py-1.5 font-mono text-[13px]')}
          value={value ?? ''}
          placeholder={`One per line.${means ? ` Left out: ${means}` : ''}`}
          onChange={(e) => set(e.target.value)}
        />
        {f.values && f.values.length > 0 && (
          <span className="mt-1 flex flex-wrap gap-1">
            {f.values
              .filter((v) => !lines.includes(String(v.value)))
              .map((v) => (
                <button
                  key={String(v.value)}
                  type="button"
                  title={v.meaning}
                  className="border-input hover:bg-accent rounded-full border px-2 text-xs"
                  onClick={() => set([...lines, String(v.value)].join('\n'))}
                >
                  + {v.label}
                </button>
              ))}
          </span>
        )}
      </>
    )
  }
  if (f.values?.length) return <OneOf f={f} value={value} set={set} />
  return (
    <input
      className={BOX}
      value={value ?? ''}
      inputMode={f.type === 'integer' ? 'numeric' : undefined}
      placeholder={means ? `Left out: ${means}` : undefined}
      onChange={(e) => set(e.target.value)}
    />
  )
}

const OTHER = 'other'

/**
 * GPMC's list of built-in names, such as Administrators (built-in), and Something else for a name
 * typed by hand (D57). The form writes the built-in's SID (or RID_ADMIN) beside a picked name, and
 * '' beside a typed one, so the partner field has no box of its own.
 */
export function BuiltInNamePicker({
  f,
  pair,
  partnerLabel,
  value,
  set,
}: {
  f: CatalogEntry
  pair: NamePair
  partnerLabel: string
  value?: string
  set: (v: string) => void
}) {
  const at = pair.choices.findIndex((c) => c.name === value)
  const [typing, setTyping] = useState(!!value && at < 0)
  return (
    <div className="space-y-1.5">
      <select
        className={BOX}
        value={typing ? OTHER : at >= 0 ? String(at) : LEFT_OUT}
        onChange={(e) => {
          const pick = e.target.value
          setTyping(pick === OTHER)
          set(pick === OTHER || pick === LEFT_OUT ? '' : pair.choices[Number(pick)].name)
        }}
      >
        <option value={LEFT_OUT}>Pick one</option>
        {pair.choices.map((c, i) => (
          <option key={c.name} value={String(i)} title={c.meaning}>
            {c.name}
          </option>
        ))}
        <option value={OTHER}>Something else…</option>
      </select>
      {typing && (
        <input
          className={BOX}
          autoFocus
          value={value ?? ''}
          placeholder={`${f.label}, typed`}
          onChange={(e) => set(e.target.value)}
        />
      )}
      {(at >= 0 || (typing && value)) && (
        <span className="text-muted-foreground block text-xs">
          {partnerLabel}: <span className="font-mono">{at >= 0 ? pair.choices[at].partner : "''"}</span>
          {at >= 0 ? ', filled in from the list, as GPMC does.' : ', as GPMC writes for a name typed by hand.'}
        </span>
      )}
    </div>
  )
}

/**
 * A field with named values that is not a fixed choice: a dropdown of GPMC's words for them, and
 * Something else, opening a box for text of its own or a number when the field takes one.
 */
function OneOf({ f, value, set }: { f: CatalogEntry; value?: string; set: (v: string) => void }) {
  const values = f.values!
  const at = values.findIndex((v) => String(v.value) === value)
  const [typing, setTyping] = useState(!!value && at < 0)
  const means = leftOutMeans(f)
  return (
    <div className="space-y-1.5">
      <select
        className={BOX}
        value={typing ? OTHER : at >= 0 ? String(at) : LEFT_OUT}
        onChange={(e) => {
          const pick = e.target.value
          setTyping(pick === OTHER)
          set(pick === OTHER || pick === LEFT_OUT ? '' : String(values[Number(pick)].value))
        }}
      >
        <option value={LEFT_OUT}>{isRequired(f) ? 'Pick one' : `Left out${means ? `: ${means}` : ''}`}</option>
        {values.map((v, i) => (
          <option key={i} value={String(i)}>
            {v.label}
          </option>
        ))}
        {(f.freeText || takesNumber(f)) && (
          <option value={OTHER}>{f.freeText ? 'Something else…' : `A ${f.unit ?? 'number'}…`}</option>
        )}
      </select>
      {typing && (
        <input
          className={BOX}
          autoFocus
          value={value ?? ''}
          inputMode={f.freeText ? undefined : 'numeric'}
          placeholder={f.freeText ? `${f.label}, typed` : `A ${f.unit ?? 'number'}`}
          onChange={(e) => set(e.target.value)}
        />
      )}
    </div>
  )
}

/**
 * A registry item's collection: one of the names its side declares, or None (the key is left out).
 * A name the side does not declare stays pickable but is flagged, as GPOHammer refuses it.
 */
export function CollectionPicker({ names, value, set }: { names: string[]; value?: string; set: (v: string) => void }) {
  const current = (value ?? '').trim()
  const unknown = current !== '' && !names.includes(current)
  return (
    <div className="space-y-1.5">
      <select className={BOX} value={current} onChange={(e) => set(e.target.value)}>
        <option value="">None: the item is not in a collection</option>
        {unknown && <option value={current}>{current} (not declared)</option>}
        {names.map((n) => (
          <option key={n} value={n}>
            {n}
          </option>
        ))}
      </select>
      {unknown && (
        <span className="text-bad block text-xs">
          This side declares no registry collection {current}, and GPOHammer refuses an item that names one. Pick
          another, or add the collection first.
        </span>
      )}
      {names.length === 0 && !unknown && (
        <span className="text-muted-foreground block text-xs">
          This side declares no registry collections yet. Add one under Registry collections.
        </span>
      )}
    </div>
  )
}
