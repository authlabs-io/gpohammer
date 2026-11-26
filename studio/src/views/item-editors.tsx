// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Editors for the fields a plain box cannot hold (D37): a list of accounts, one account, a list of
// objects as a card per item, an object's own fields, and YAML for what the catalog does not spell
// out. Each is made from GPOHammer's catalog entries below the field, so a task's triggers, an
// AppLocker rule or a local group's members get the same labels and words as the rest of the form.
import { useId, useState } from 'react'
import {
  Add16Regular,
  ArrowDown16Regular,
  ArrowUp16Regular,
  Delete16Regular,
  Dismiss16Regular,
  Person16Regular,
} from '@fluentui/react-icons'
import { parse, stringify } from 'yaml'
import { cn } from '@/lib/utils'
import { findAccounts, type Account } from '@/policy/accounts'
import type { CatalogEntry } from '@/policy/catalog'
import { childrenOf, emptied, kindOf, planChecks } from '@/policy/edit'
import { BOX, Field, Input } from './form-fields'
import { isRuledRequired, ruledOut, valuesIn } from '@/policy/declaration-rules'
import { FormContext, useForm } from './form-context'
import { isRequired, rawOf, valueOf } from './form-values'

type Props = { f: CatalogEntry; fields: CatalogEntry[]; value: unknown; set: (v: unknown) => void }

const isPlain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const lastKey = (id: string) => id.slice(id.lastIndexOf('.') + 1)

/** The editor a field needs, by what the catalog says is below it. */
export function Structured(p: Props) {
  switch (kindOf(p.fields, p.f)) {
    case 'accounts':
      return <AccountList {...p} />
    case 'account':
      return <AccountBox {...p} />
    case 'words':
      return <WordList {...p} />
    case 'objects':
      return <ObjectList {...p} />
    case 'object':
      return <ObjectFields prefix={p.f.id} fields={p.fields} value={p.value} set={p.set} />
    case 'yaml':
      return <YamlBox {...p} />
    default:
      return <PlainBox {...p} />
  }
}

/** A plain value, or a list of them one per line; it keeps what is typed until it makes a value. */
function PlainBox({ f, value, set }: Props) {
  const [raw, setRaw] = useState(() => rawOf(f, value) ?? '')
  return (
    <Input
      f={f}
      value={raw}
      set={(r) => {
        setRaw(r)
        set(valueOf(f, r))
      }}
    />
  )
}

/** An object's fields, each with its label, one under the other. */
function ObjectFields({
  prefix,
  fields,
  value,
  set,
}: {
  prefix: string
  fields: CatalogEntry[]
  value: unknown
  set: (v: unknown) => void
}) {
  const obj = isPlain(value) ? value : {}
  const form = useForm()
  // The card answers for its own fields, so a trigger's type hides the fields another type has.
  const here = valuesIn(prefix, obj, form.valueAt)
  const shown = childrenOf(fields, prefix).filter((k) => !ruledOut(form.rules, k.id, here))
  return (
    <FormContext.Provider value={{ ...form, valueAt: here }}>
      <div className="border-divider space-y-2.5 border-l-2 pl-3">
        {shown.map((k) => {
          const key = lastKey(k.id)
          const block = kindOf(fields, k) !== 'plain'
          const required = isRequired(k) || isRuledRequired(form.rules, k.id, here)
          return (
            <Field key={k.id} f={k} required={required} block={block} checks={planChecks(fields, k)}>
              <Structured
                f={k}
                fields={fields}
                value={obj[key]}
                set={(v) => {
                  const next = { ...obj }
                  const kept = emptied(v)
                  if (kept === undefined) delete next[key]
                  else next[key] = kept
                  set(emptied(next))
                }}
              />
            </Field>
          )
        })}
      </div>
    </FormContext.Provider>
  )
}

let made = 0
const newKey = () => ++made

const CUSTOM = 'custom'

/**
 * A list whose items are named words or, for what has no name, a row of a few fields: a rule's
 * ICMP types, Echo Request by name or a custom type and code. One line per item.
 */
function WordList({ f, fields, value, set }: Props) {
  const items = Array.isArray(value) ? value : []
  const named = f.values ?? []
  const kids = childrenOf(fields, `${f.id}[*]`)
  const [keys, setKeys] = useState<number[]>(() => items.map(newKey))
  const change = (next: unknown[], nextKeys: number[]) => {
    setKeys(nextKeys)
    set(next.length ? next : undefined)
  }
  const put = (i: number, v: unknown) => {
    const next = [...items]
    next[i] = v
    change(next, keys)
  }
  const move = (i: number, by: number) => {
    const next = [...items]
    const k = [...keys]
    ;[next[i], next[i + by]] = [next[i + by], next[i]]
    ;[k[i], k[i + by]] = [k[i + by], k[i]]
    change(next, k)
  }
  // Each word may be listed once, so a word another line has is not offered again.
  const taken = (i: number) => new Set(items.filter((x, j) => j !== i && !isPlain(x)))
  const unused = named.find((v) => !items.includes(v.value))
  return (
    <div className="space-y-1.5">
      {items.map((item, i) => (
        <div key={keys[i]} className="space-y-1.5">
          <div className="flex items-center gap-2">
            <select
              className={cn(BOX, 'min-w-0 flex-1')}
              aria-label={`${f.label}, item ${i + 1}`}
              value={isPlain(item) ? CUSTOM : String(item)}
              onChange={(e) => put(i, e.target.value === CUSTOM ? {} : e.target.value)}
            >
              {named
                .filter((v) => !taken(i).has(v.value))
                .map((v) => (
                  <option key={String(v.value)} value={String(v.value)} title={v.meaning}>
                    {v.label}
                  </option>
                ))}
              {!isPlain(item) && !named.some((v) => v.value === item) && (
                <option value={String(item)}>{String(item)}</option>
              )}
              <option value={CUSTOM}>Custom: {kids.map((k) => k.label.toLowerCase()).join(' and ')}</option>
            </select>
            <span className="flex shrink-0">
              <IconButton label="Move up" disabled={i === 0} onClick={() => move(i, -1)}>
                <ArrowUp16Regular />
              </IconButton>
              <IconButton label="Move down" disabled={i === items.length - 1} onClick={() => move(i, 1)}>
                <ArrowDown16Regular />
              </IconButton>
              <IconButton
                label="Remove"
                onClick={() =>
                  change(
                    items.filter((_, j) => j !== i),
                    keys.filter((_, j) => j !== i),
                  )
                }
              >
                <Delete16Regular />
              </IconButton>
            </span>
          </div>
          {isPlain(item) && (
            <div className="border-divider ml-1 flex flex-wrap gap-x-4 gap-y-1.5 border-l-2 pl-3">
              {kids.map((k) => {
                const key = lastKey(k.id)
                return (
                  <div key={k.id} className="flex items-start gap-2" title={k.description}>
                    <span className="text-label pt-1.5 text-xs font-semibold">
                      {k.label}
                      {isRequired(k) && <span className="text-bad"> *</span>}
                    </span>
                    <div className="w-44">
                      <PlainBox
                        f={k}
                        fields={fields}
                        value={item[key]}
                        set={(v) => {
                          const next = { ...item }
                          if (v === undefined) delete next[key]
                          else next[key] = v
                          put(i, next)
                        }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      ))}
      <AddButton onClick={() => change([...items, unused ? unused.value : {}], [...keys, newKey()])}>
        Add {items.length ? 'another' : 'one'}
      </AddButton>
    </div>
  )
}

/** A short line naming an item in its card's heading: its name, or its first few values. */
function summary(item: unknown): string {
  if (!isPlain(item)) return ''
  for (const k of ['name', 'ssid', 'execute', 'file', 'type'])
    if (typeof item[k] === 'string' || typeof item[k] === 'number') return String(item[k])
  return Object.values(item)
    .filter((v) => typeof v !== 'object')
    .slice(0, 3)
    .join(', ')
}

/** A list of objects: a card per item, with its fields, to add, remove and move up or down. */
function ObjectList({ f, fields, value, set }: Props) {
  const items = Array.isArray(value) ? value : []
  // A key per item that moves with it, so each card keeps its own boxes' text when items move.
  const [keys, setKeys] = useState<number[]>(() => items.map(newKey))
  const change = (next: unknown[], nextKeys: number[]) => {
    setKeys(nextKeys)
    set(next.length ? next : undefined)
  }
  const move = (i: number, by: number) => {
    const next = [...items]
    const k = [...keys]
    ;[next[i], next[i + by]] = [next[i + by], next[i]]
    ;[k[i], k[i + by]] = [k[i + by], k[i]]
    change(next, k)
  }
  return (
    <div className="space-y-2">
      {items.map((item, i) => (
        <div key={keys[i]} className="border-divider rounded-lg border">
          <div className="bg-muted flex items-center gap-2 rounded-t-lg py-1 pr-1 pl-3 text-[13px]">
            <span className="font-semibold">{i + 1}.</span>
            <span className="text-muted-foreground truncate">{summary(item)}</span>
            <span className="ml-auto flex shrink-0">
              <IconButton label="Move up" disabled={i === 0} onClick={() => move(i, -1)}>
                <ArrowUp16Regular />
              </IconButton>
              <IconButton label="Move down" disabled={i === items.length - 1} onClick={() => move(i, 1)}>
                <ArrowDown16Regular />
              </IconButton>
              <IconButton
                label="Remove"
                onClick={() =>
                  change(
                    items.filter((_, j) => j !== i),
                    keys.filter((_, j) => j !== i),
                  )
                }
              >
                <Delete16Regular />
              </IconButton>
            </span>
          </div>
          <div className="p-3">
            <ObjectFields
              prefix={`${f.id}[*]`}
              fields={fields}
              value={item}
              set={(v) => {
                const next = [...items]
                next[i] = v ?? {}
                change(next, keys)
              }}
            />
          </div>
        </div>
      ))}
      <AddButton onClick={() => change([...items, {}], [...keys, newKey()])}>
        Add {items.length ? 'another' : 'one'}
      </AddButton>
    </div>
  )
}

type Principal = { sid?: string; name: string }

const asPrincipal = (v: unknown): Principal | undefined =>
  isPlain(v) && typeof v.name === 'string'
    ? { name: v.name, ...(typeof v.sid === 'string' ? { sid: v.sid } : {}) }
    : undefined

/** Whether the accounts here must carry a SID (a firewall rule's) or may be a bare name (a user right's). */
const sidRequired = (fields: CatalogEntry[], prefix: string) => {
  const sid = fields.find((e) => e.id === `${prefix}.sid`)
  return !sid || isRequired(sid)
}

/** A list of accounts as a table of names and SIDs, added from those the repo knows. */
function AccountList({ f, fields, value, set }: Props) {
  const list = (Array.isArray(value) ? value : []).map(asPrincipal).filter((p): p is Principal => !!p)
  const needSid = sidRequired(fields, `${f.id}[*]`)
  return (
    <div className="space-y-1.5">
      {list.length > 0 && (
        <table className="border-divider w-full overflow-hidden rounded-md border text-[13px]">
          <tbody className="divide-divider divide-y">
            {list.map((a, i) => (
              <tr key={`${a.sid ?? a.name}-${i}`}>
                <td className="px-2 py-1">
                  <span className="flex items-center gap-1.5">
                    <Person16Regular className="text-muted-foreground shrink-0" />
                    {a.name}
                  </span>
                </td>
                <td className="text-muted-foreground px-2 py-1 font-mono text-xs">{a.sid ?? 'by name'}</td>
                <td className="w-0 pr-1">
                  <IconButton label={`Remove ${a.name}`} onClick={() => set(emptied(list.filter((_, j) => j !== i)))}>
                    <Dismiss16Regular />
                  </IconButton>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <AccountPicker
        needSid={needSid}
        taken={list}
        pick={(a) => set([...list, a])}
        placeholder={list.length ? 'Add another account' : 'Add an account'}
      />
    </div>
  )
}

/** One account: shown with its SID, changed or cleared. */
function AccountBox({ f, fields, value, set }: Props) {
  const a = asPrincipal(value)
  const needSid = sidRequired(fields, f.id)
  if (!a) return <AccountPicker needSid={needSid} taken={[]} pick={set} placeholder="Pick an account" />
  return (
    <span className="border-input flex h-8 items-center gap-1.5 rounded-md border px-2 text-sm">
      <Person16Regular className="text-muted-foreground shrink-0" />
      <span className="truncate">{a.name}</span>
      <span className="text-muted-foreground truncate font-mono text-xs">{a.sid ?? 'by name'}</span>
      <span className="ml-auto">
        <IconButton label="Clear" onClick={() => set(undefined)}>
          <Dismiss16Regular />
        </IconButton>
      </span>
    </span>
  )
}

const SID = /^S-1-\d+(-\d+)+$/i

/**
 * A box that finds accounts the repo already names (and Windows' own) by name or SID. One it does not
 * know is typed in as a name and SID; plan checks they match (ADR-0009).
 */
export function AccountPicker({
  needSid,
  taken,
  pick,
  placeholder,
}: {
  needSid: boolean
  taken: Principal[]
  pick: (a: Principal) => void
  placeholder: string
}) {
  const { accounts } = useForm()
  const [text, setText] = useState('')
  const [open, setOpen] = useState(false)
  const [at, setAt] = useState(0)
  const [typing, setTyping] = useState(false)
  const [name, setName] = useState('')
  const [sid, setSid] = useState('')
  const list = useId()
  const free = accounts.filter((a) => !taken.some((t) => (t.sid ?? '').toUpperCase() === a.sid.toUpperCase()))
  const hits = findAccounts(free, text)
  const choose = (a: Account) => {
    pick({ sid: a.sid, name: a.name })
    setText('')
    setAt(0)
    setOpen(false)
  }
  if (typing) {
    const sidOk = sid.trim() ? SID.test(sid.trim()) : !needSid
    const ok = name.trim() !== '' && sidOk
    return (
      <span className="flex flex-wrap items-center gap-1.5">
        <input
          className={cn(BOX, 'w-56 flex-1')}
          autoFocus
          placeholder="DOMAIN\name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <input
          className={cn(BOX, 'w-56 flex-1 font-mono text-xs', sid.trim() && !sidOk && 'border-bad')}
          placeholder={needSid ? 'S-1-5-21-…' : 'S-1-5-21-… (or none: resolved by name)'}
          value={sid}
          onChange={(e) => setSid(e.target.value)}
        />
        <button
          type="button"
          disabled={!ok}
          className="border-input hover:bg-accent h-8 rounded-md border px-3 text-sm font-semibold disabled:opacity-50"
          onClick={() => {
            pick({ name: name.trim(), ...(sid.trim() ? { sid: sid.trim() } : {}) })
            setName('')
            setSid('')
            setTyping(false)
          }}
        >
          Add
        </button>
        <button type="button" className="hover:bg-accent h-8 rounded-md px-2 text-sm" onClick={() => setTyping(false)}>
          Cancel
        </button>
      </span>
    )
  }
  return (
    <span className="relative block">
      <input
        className={BOX}
        role="combobox"
        aria-expanded={open}
        aria-controls={list}
        placeholder={`${placeholder}: type a name or SID`}
        value={text}
        onChange={(e) => {
          setText(e.target.value)
          setAt(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') setAt((a) => Math.min(a + 1, hits.length))
          else if (e.key === 'ArrowUp') setAt((a) => Math.max(a - 1, 0))
          else if (e.key === 'Enter') {
            if (hits[at]) choose(hits[at])
            else startTyping()
          } else if (e.key === 'Escape') setOpen(false)
          else return
          e.preventDefault()
        }}
      />
      {open && (
        <ul
          id={list}
          role="listbox"
          className="bg-popover text-popover-foreground absolute top-full right-0 left-0 z-50 mt-1 max-h-64 overflow-y-auto rounded-lg border p-1 shadow-lg"
        >
          {hits.map((a, i) => (
            <li
              key={a.sid}
              role="option"
              aria-selected={i === at}
              className={cn(
                'flex cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-[13px]',
                i === at && 'bg-brand-tint',
              )}
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setAt(i)}
              onClick={() => choose(a)}
            >
              <Person16Regular className="text-muted-foreground shrink-0" />
              <span className="truncate font-semibold">{a.name}</span>
              <span className="text-muted-foreground ml-auto truncate pl-2 text-xs">
                {a.from === 'Windows' ? 'Windows built-in' : a.from === 'Domain' ? 'Domain built-in' : `in ${a.from}`}
              </span>
            </li>
          ))}
          <li
            role="option"
            aria-selected={at === hits.length}
            className={cn(
              'text-brand-fg flex cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-[13px]',
              at === hits.length && 'bg-brand-tint',
            )}
            onMouseDown={(e) => e.preventDefault()}
            onMouseEnter={() => setAt(hits.length)}
            onClick={startTyping}
          >
            <Add16Regular className="shrink-0" />
            An account not listed: type its name and SID
          </li>
        </ul>
      )}
    </span>
  )

  function startTyping() {
    const t = text.trim()
    if (SID.test(t)) setSid(t)
    else setName(t)
    setText('')
    setOpen(false)
    setTyping(true)
  }
}

/**
 * YAML for a value the catalog does not spell out field by field (a map of free keys, an
 * Administrative Templates policy's options). Text that does not parse is held, and the form will
 * not apply until it does.
 */
function YamlBox({ f, value, set }: Props) {
  const { problem } = useForm()
  const [text, setText] = useState(() => (value === undefined ? '' : stringify(value, { lineWidth: 0 }).trimEnd()))
  const [error, setError] = useState<string>()
  return (
    <span className="block space-y-1">
      <textarea
        className={cn(
          BOX,
          'field-sizing-content h-auto min-h-16 py-1.5 font-mono text-[13px]',
          error && 'border-bad focus:border-bad',
        )}
        spellCheck={false}
        value={text}
        placeholder="YAML, as the definition would hold it. Left empty: left out."
        onChange={(e) => {
          setText(e.target.value)
          try {
            const v = e.target.value.trim() ? (parse(e.target.value) as unknown) : undefined
            setError(undefined)
            problem(f.id)
            set(emptied(v))
          } catch (err) {
            const message = (err as Error).message.split('\n')[0]
            setError(message)
            problem(f.id, `${f.label}: ${message}`)
          }
        }}
      />
      {error && <span className="text-bad block text-xs">Not YAML yet: {error}</span>}
    </span>
  )
}

function IconButton({
  label,
  disabled,
  onClick,
  children,
}: {
  label: string
  disabled?: boolean
  onClick: () => void
  children: React.ReactNode
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={onClick}
      className="text-muted-foreground hover:text-foreground hover:bg-accent flex size-7 items-center justify-center rounded-md disabled:pointer-events-none disabled:opacity-30"
    >
      {children}
    </button>
  )
}

function AddButton({ onClick, children }: { onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="text-brand-fg hover:bg-accent flex h-7 items-center gap-1 rounded-md px-2 text-[13px] font-semibold"
    >
      <Add16Regular />
      {children}
    </button>
  )
}
