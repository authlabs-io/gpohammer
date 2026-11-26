// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A Security Option's form (D74), as the Group Policy editor's own dialog for it: the option's name and
// its value alone, as one of its words (two as buttons, more as a list), its bits, a number, text or lines. Its registry path and type
// are Windows' and written for the admin. It writes into the GPO's draft, never to disk.
import { useState } from 'react'
import { ArrowLeft20Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import type { CatalogSetting } from '@/policy/catalog'
import { checkGpoText } from '@/policy/draft'
import { describeErrors } from '@/policy/load'
import { declaredOption, optionData, optionRaw, setOption, type SecurityOption } from '@/policy/security-options'
import { Muted, Note } from './common'
import { BOX } from './form-fields'

export function OptionForm({
  option,
  setting,
  gpoName,
  gpmc,
  text,
  back,
  done,
}: {
  option: SecurityOption
  /** The map the options are declared in, `$.computer.securityTemplate.registryValues`. */
  setting: CatalogSetting
  gpoName: string
  /** Where the options sit in GPMC's tree. */
  gpmc?: string
  /** The GPO's draft definition. */
  text: string
  back: () => void
  /** The new text, what changed, and the option's JSON pointer. */
  done: (text: string, what: string, item?: string) => void
}) {
  const [was] = useState(() => declaredOption(text, setting, option))
  const [raw, setRaw] = useState(() => optionRaw(option, was?.data))
  const [problem, setProblem] = useState<{ message: string; errors?: string[] }>()
  const editing = !!was

  function submit() {
    const data = optionData(option, raw)
    if (!data.ok) return setProblem({ message: data.message })
    try {
      const r = setOption(text, setting, option, data.data)
      const check = checkGpoText(r.text)
      if (!check.ok) return setProblem({ message: check.message, errors: check.errors && describeErrors(check.errors) })
      done(r.text, `${editing ? 'Changed' : 'Set'} “${option.name}” in the draft.`, r.at)
    } catch (e) {
      setProblem({ message: (e as Error).message })
    }
  }

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault()
        submit()
      }}
    >
      <div className="flex items-center gap-2">
        <button
          type="button"
          className="hover:bg-accent -ml-1 rounded-md p-1"
          onClick={back}
          aria-label="Back to the settings"
        >
          <ArrowLeft20Regular />
        </button>
        <div className="min-w-0">
          <h3 className="text-base font-semibold">{option.name}</h3>
          <Muted className="truncate text-xs" title={gpmc}>
            {gpoName} · {gpmc}
          </Muted>
        </div>
      </div>
      <Muted className="text-[13px]">
        {editing ? `${option.name} as the draft of ${gpoName} declares it.` : `Sets ${option.name} in ${gpoName}.`} An
        option left out of the GPO is Not Defined. This changes the draft only: review it in the Definition tab, then
        Save.
      </Muted>
      <Value option={option} raw={raw} set={setRaw} />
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
        <Button type="submit" className="font-semibold">
          {editing ? 'Apply to draft' : 'Set in the draft'}
        </Button>
        <Button type="button" variant="outline" onClick={back}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

/** The option's one value, in the control its words and type ask for. */
function Value({ option, raw, set }: { option: SecurityOption; raw: string; set: (raw: string) => void }) {
  const input = option.input
  // As GPMC's own dialog: two buttons for Enabled and Disabled, a list for more values.
  if (input.kind === 'choice' && input.values.length > 2)
    return (
      <select className={cn(BOX, 'w-auto max-w-full')} value={raw} onChange={(e) => set(e.target.value)} autoFocus>
        {!input.values.some((v) => v.value === raw) && (
          <option value={raw}>{raw ? `${raw} (Windows has no words for it)` : 'Pick one'}</option>
        )}
        {input.values.map((v) => (
          <option key={v.value} value={v.value}>
            {v.label}
          </option>
        ))}
      </select>
    )
  if (input.kind === 'choice')
    return (
      <div role="radiogroup" aria-label={option.name} className="grid gap-2">
        {input.values.map((v) => (
          <label key={v.value} className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="value"
              className="accent-brand mt-1"
              checked={raw === v.value}
              onChange={() => set(v.value)}
            />
            {v.label}
          </label>
        ))}
        {raw !== '' && !input.values.some((v) => v.value === raw) && (
          <Muted className="text-xs">The draft holds {raw}, which Windows has no words for.</Muted>
        )}
      </div>
    )
  if (input.kind === 'bits') {
    const now = /^\d+$/.test(raw) ? BigInt(raw) : 0n
    const toggle = (bit: number, on: boolean) => set(String(on ? now | BigInt(bit) : now & ~BigInt(bit)))
    return (
      <div className="grid gap-2">
        {input.bits.map((b) => (
          <label key={b.value} className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="accent-brand mt-1"
              checked={(now & BigInt(b.value)) !== 0n}
              onChange={(e) => toggle(b.value, e.target.checked)}
            />
            {b.label}
          </label>
        ))}
        <Muted className="text-xs">None ticked sets the option with no requirement.</Muted>
      </div>
    )
  }
  if (input.kind === 'number')
    return (
      <label className="flex items-center gap-2 text-sm">
        <input
          className={cn(BOX, 'w-40')}
          inputMode="numeric"
          value={raw}
          onChange={(e) => set(e.target.value)}
          autoFocus
        />
        {input.unit && <span>{input.unit}</span>}
      </label>
    )
  if (input.kind === 'lines')
    return (
      <label className="block space-y-1 text-sm">
        <textarea
          className={cn(BOX, 'field-sizing-content h-auto min-h-24 py-1.5 text-[13px]')}
          value={raw}
          onChange={(e) => set(e.target.value)}
          autoFocus
        />
        <span className="text-muted-foreground block text-xs">One per line.</span>
      </label>
    )
  return <input className={BOX} value={raw} onChange={(e) => set(e.target.value)} autoFocus />
}
