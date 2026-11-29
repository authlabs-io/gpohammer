// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A form for one setting, made from GPOHammer's catalog (D33): a new item for a list or map setting
// (a new inbound rule, a service by name), or the values of a setting set in place. Fields a box
// cannot hold (accounts, lists of objects) get their own editors (D37). It writes into the GPO's
// draft, never to disk; the Definition tab is where the admin reviews and saves.
import { useMemo, useRef, useState } from 'react'
import { ArrowLeft20Regular } from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import type { Account } from '@/policy/accounts'
import { up, type Catalog, type CatalogEntry, type CatalogSetting } from '@/policy/catalog'
import { planChecks } from '@/policy/edit'
import { checkGpoText } from '@/policy/draft'
import type { TargetingWrite } from '@/policy/targeting'
import { describeErrors } from '@/policy/load'
import {
  collectionFieldSide,
  collectionNameSide,
  collectionsUnder,
  declaredCollections,
  isParentField,
  isUnder,
  itemsIn,
  ownPath,
  pathOf,
  same,
} from '@/policy/registry-collections'
import { Muted, Note } from './common'
import { BOX, BuiltInNamePicker, CollectionPicker, Field, Input } from './form-fields'
import { FormContext } from './form-context'
import {
  formApply,
  formPair,
  formParts,
  formStart,
  formTabs,
  hasTargets,
  isHidden,
  isPreferenceSetting,
  valueNow,
  type From,
} from './form-model'
import { isRequired, valueOf, type Raw } from './form-values'
import { Structured } from './item-editors'
import { FluentTabs } from './tabs'
import { TargetingEditor } from './targeting-editor'

export function SettingForm({
  catalog,
  setting,
  gpoName,
  text,
  back,
  done,
  from,
  accounts,
}: {
  catalog: Catalog
  setting: CatalogSetting
  gpoName: string
  /** The GPO's draft definition. */
  text: string
  back: () => void
  /** The new text, what changed, and where the new or changed item sits, as a JSON pointer. */
  done: (text: string, what: string, item?: string) => void
  /**
   * An item already in the setting, by its index or name: a copy starts as it and is added after it;
   * an edit changes it where it stands.
   */
  from?: From
  /** Accounts an account box offers: those the repo names, and Windows' own. */
  accounts: Account[]
}) {
  const { left, shown, under, nameEntry } = useMemo(() => formParts(setting), [setting])
  const isLeft = (f: CatalogEntry) => left.includes(f)
  const adding = setting.shape !== 'value'
  const editing = from?.as === 'edit'
  // The item in words: a service's name, a rule's or policy's name, or its place in the list.
  const named = ((x) => x?.name ?? x?.display)(from?.item as { name?: unknown; display?: unknown } | undefined)
  const itemName =
    from &&
    (typeof from.key === 'string' ? from.key : typeof named === 'string' ? `“${named}”` : `item ${from.key + 1}`)
  const [start] = useState(() => formStart(setting, text, from))
  const [raw, setRaw] = useState<Raw>(start.raw)
  // The values of the fields with editors of their own, as the YAML will hold them.
  const [held, setHeld] = useState<Record<string, unknown>>(start.held)
  const [name, setName] = useState(start.name)
  // Boxes whose text is not yet a value (YAML that does not parse), by field.
  const unusable = useRef(new Map<string, string>())
  const shared = useMemo(
    () => ({
      accounts,
      problem: (id: string, message?: string) => {
        if (message) unusable.current.set(id, message)
        else unusable.current.delete(id)
      },
    }),
    [accounts],
  )
  // GPMC's Item-level targeting box: ticked when the item names targets, and clearing it removes them.
  const targeted = hasTargets(from?.item)
  const [ticked, setTicked] = useState(targeted)
  // The Targeting Editor's OK, kept until the form's own (D487); Cancel on the form drops it.
  const [targeting, setTargeting] = useState<TargetingWrite>()
  const [targetingOpen, setTargetingOpen] = useState(false)
  // A renamed registry collection takes the items that name it along, unless unticked.
  const [renameItems, setRenameItems] = useState(true)
  const state = {
    raw,
    held,
    name,
    untarget: (targeted || !!targeting) && !ticked,
    targeting: ticked ? targeting : undefined,
    renameItems,
  }
  // A field declared only with a sibling's value is hidden while the sibling holds another, and
  // left out; what it held comes back with the value.
  // A local group's SID or a local user's built-in account comes from the name's picker (D57).
  const pair = useMemo(() => formPair(setting), [setting])
  const visible = shown.filter((f) => !isHidden(setting, state, f) && f.id !== pair?.partnerId)
  const [problem, setProblem] = useState<{ message: string; errors?: string[] }>()
  const label = setting.entry.label

  function submit() {
    if (unusable.current.size) return setProblem({ message: [...unusable.current.values()].join(' ') })
    const result = formApply(setting, text, state, from)
    if (!result.ok) return setProblem({ message: result.message })
    const check = checkGpoText(result.text)
    if (!check.ok) return setProblem({ message: check.message, errors: check.errors && describeErrors(check.errors) })
    const item = name.trim() || (raw[`${under}.name`] ?? '').trim()
    const what = item ? `“${item}”` : editing ? itemName : 'an item'
    done(
      result.text,
      editing
        ? `Changed ${what} in ${label} in the draft.`
        : adding
          ? `${from ? 'Duplicated' : 'Added'} ${what} ${from ? 'in' : 'to'} ${label} in the draft.`
          : `Set ${label} in the draft.`,
      result.at,
    )
  }

  // A collection's name or parent box holds another place than it had, and what sits in it names the old one.
  const renamed = (f: CatalogEntry) => {
    const was = ownPath(from?.item)
    const side = collectionNameSide(f.id)
    const name = (raw[f.id] ?? '').trim()
    const parentId = f.id.replace(/name$/, 'collection')
    const parent = pathOf({ collection: valueOf(setting.fields.find((e) => e.id === parentId) ?? f, raw[parentId]) })
    return (
      editing &&
      !!side &&
      !!was &&
      name !== '' &&
      !same([...parent, name], was) &&
      itemsIn(text, side, was) + collectionsUnder(text, side, was) > 0
    )
  }
  const tabs = formTabs(setting, visible)
  const preference = isPreferenceSetting(setting)
  // A heading wherever the fields move into a nested object, as the secure settings of a rule.
  const fieldsOf = (list: CatalogEntry[]) =>
    list.map((f, i) => {
      const parent = up(f.id)
      const head =
        parent !== under && parent !== up(list[i - 1]?.id ?? '')
          ? catalog.entries.find((e) => e.id === parent)
          : undefined
      return (
        <div key={f.id} className="space-y-3">
          {head && <h4 className="text-label border-divider border-t pt-3 text-sm font-semibold">{head.label}</h4>}
          {pair && f.id === pair.nameId ? (
            <Field f={f} required={isRequired(f)} block>
              <BuiltInNamePicker
                f={f}
                pair={pair}
                partnerLabel={setting.fields.find((e) => e.id === pair.partnerId)?.label ?? pair.partner}
                value={raw[f.id]}
                set={(v) => setRaw((r) => ({ ...r, [f.id]: v }))}
              />
            </Field>
          ) : collectionFieldSide(f.id) ? (
            <Field f={f} block>
              <CollectionPicker
                none={
                  isParentField(f.id) ? 'None: the collection sits at the top' : 'None: the item is not in a collection'
                }
                what={isParentField(f.id) ? 'a collection' : 'an item'}
                paths={declaredCollections(text, collectionFieldSide(f.id)!).filter(
                  (p) => !(isParentField(f.id) && editing && ownPath(from?.item) && isUnder(p, ownPath(from?.item)!)),
                )}
                value={raw[f.id]}
                set={(v) => setRaw((r) => ({ ...r, [f.id]: v }))}
              />
            </Field>
          ) : collectionNameSide(f.id) ? (
            <Field f={f} required={isRequired(f) && parent === under}>
              <Input f={f} value={raw[f.id]} set={(v) => setRaw((r) => ({ ...r, [f.id]: v }))} />
              {renamed(f) && (
                <label className="mt-1 flex items-center gap-2 text-xs">
                  <input type="checkbox" checked={renameItems} onChange={(e) => setRenameItems(e.target.checked)} />
                  Also change its place in the sub-collections and registry items under it
                </label>
              )}
            </Field>
          ) : isLeft(f) ? (
            <Field f={f} required={isRequired(f) && parent === under} block checks={planChecks(setting.fields, f)}>
              <Structured
                f={f}
                fields={setting.fields}
                value={held[f.id]}
                set={(v) => setHeld((h) => ({ ...h, [f.id]: v }))}
              />
            </Field>
          ) : (
            <Field f={f} required={isRequired(f) && parent === under}>
              <Input f={f} value={raw[f.id]} set={(v) => setRaw((r) => ({ ...r, [f.id]: v }))} />
            </Field>
          )}
        </div>
      )
    })
  const item = from?.item as { preferenceTargets?: unknown; targets?: unknown } | undefined
  const common = (
    <>
      {fieldsOf(tabs.common)}
      <div className="border-divider flex items-center gap-3 border-t pt-3">
        <label className="flex items-center gap-2 text-sm font-semibold">
          <input type="checkbox" checked={ticked} onChange={(e) => setTicked(e.target.checked)} />
          Item-level targeting
        </label>
        <Button variant="outline" disabled={!ticked} onClick={() => setTargetingOpen(true)}>
          Targeting…
        </Button>
      </div>
      {targetingOpen && (
        <TargetingEditor
          setting={setting}
          item={targeting ?? { preferenceTargets: item?.preferenceTargets, targets: item?.targets }}
          accounts={accounts}
          ok={(t) => {
            setTargeting(t)
            setTargetingOpen(false)
          }}
          cancel={() => setTargetingOpen(false)}
        />
      )}
    </>
  )
  const node = catalog.nodes.get(setting.entry.node)
  return (
    <FormContext.Provider value={{ ...shared, rules: setting.rules, valueAt: (id) => valueNow(setting, state, id) }}>
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <button className="hover:bg-accent -ml-1 rounded-md p-1" onClick={back} aria-label="Back to the settings">
            <ArrowLeft20Regular />
          </button>
          <div>
            <h3 className="text-base font-semibold">
              {editing
                ? `Edit ${itemName} in ${label}`
                : from
                  ? `Duplicate in ${label}`
                  : adding
                    ? `Add to ${label}`
                    : label}
            </h3>
            <Muted className="text-xs">
              {gpoName} · {node?.gpmc}
            </Muted>
          </div>
        </div>
        <Muted className="text-[13px]">
          {editing
            ? `${itemName} in ${label}, as the draft declares it. An empty field is left out.`
            : adding
              ? from
                ? `A copy of ${itemName} in ${label}${typeof from.key === 'number' ? ', added after it' : ''}. Change what differs; everything else is copied as it is.`
                : `A new item for ${label}. Fields left empty are left out of the definition.`
              : `${label} as the draft of ${gpoName} declares it. An empty field is left out.`}{' '}
          This changes the draft only: review it in the Definition tab, then Save.
        </Muted>
        <div className="space-y-3">
          {nameEntry && (
            <Field f={nameEntry} required>
              <input className={BOX} value={name} onChange={(e) => setName(e.target.value)} autoFocus />
            </Field>
          )}
          {preference ? (
            <FluentTabs
              initial="general"
              tabs={[
                { value: 'general', label: 'General', body: <div className="space-y-3">{fieldsOf(tabs.general)}</div> },
                { value: 'common', label: 'Common', body: <div className="space-y-3">{common}</div> },
              ]}
            />
          ) : (
            fieldsOf(visible)
          )}
        </div>
        {problem && (
          <Note tone="bad" title={editing ? 'Not changed' : adding ? 'Not added' : 'Not set'}>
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
            {editing ? 'Apply to draft' : from ? 'Add the copy' : adding ? `Add to ${label}` : 'Set in the draft'}
          </Button>
          <Button variant="outline" onClick={back}>
            Cancel
          </Button>
        </div>
      </div>
    </FormContext.Provider>
  )
}
