// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Add GPO setting (D31, D33): a search box over GPOHammer's settings catalog, GPMC's tree on the left
// narrowing to an area, and the matching settings on the right, as an admin knows them (D33): Inbound
// Rules is one setting, its rules' fields inside it. A setting opens to a form that adds an item to,
// or sets, the open GPO's draft.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { isMap, isSeq, parseDocument } from 'yaml'
import { ChevronRight16Regular, Folder20Regular, Search20Regular } from '@fluentui/react-icons'
import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'
import {
  countByNode,
  isFieldOf,
  isUnder,
  loadCatalog,
  searchCatalog,
  type Catalog,
  type CatalogSetting,
  type Found,
} from '@/policy/catalog'
import { itemAt, itemOf, keysOf, mapKeys, valueSettingOf } from '@/policy/edit'
import {
  OPTIONS,
  findOption,
  optionWords,
  searchOptions,
  securityOptions,
  type SecurityOption,
} from '@/policy/security-options'
import type { LoadedGpo } from '@/policy/load'
import type { ReportRow } from '@/policy/report'
import type { Account } from '@/policy/accounts'
import {
  ADMX_CATALOG,
  findAdmxPolicy,
  isOffered,
  loadAdmxCatalog,
  type AdmxCatalog,
  type AdmxCatalogEntry,
} from '@/policy/admx-catalog'
import { isPolicySetting, policiesIn, policySetting, type PolicyItem } from '@/policy/admx-form'
import { admxTree, countPolicies, inFolder, searchAdmx, type AdmxPolicy } from '@/policy/admx-search'
import type { PolicySource } from '@/policy/source'
import { AdmxForm } from './admx-form'
import { Muted, Note } from './common'
import { OptionForm } from './option-form'
import { SettingForm } from './setting-form'

/** The open GPO: its report's rows when it has one to trust, and its draft definition. */
export type OpenGpo = { g: LoadedGpo; rows?: ReportRow[]; text: string }

/** A report row of an item to copy or edit, by its catalog entry and JSON pointer. */
export type ItemPick = { entry: string; pointer: string; as: 'copy' | 'edit' }

/** The most settings drawn at once; more is a long scroll nobody reads. */
const SHOWN = 200

export function SettingsSearch({
  close,
  gpo,
  go,
  edit,
  start,
  accounts,
  source,
}: {
  close: () => void
  gpo?: OpenGpo
  /** The opened folder and its key, to read GPOHammer's ADMX catalog from (D40). */
  source: { source: PolicySource; key: string }
  /** Accounts an account box offers: those the repo names, and Windows' own. */
  accounts: Account[]
  /** Opens straight on the form for a copy of this item, or for editing it. */
  start?: ItemPick
  /** Shows the setting in the GPO's Settings tab. */
  go: (setting: CatalogSetting) => void
  /** Keeps a new draft for the open GPO, `what` saying what changed. */
  edit: (setting: CatalogSetting, text: string, what: string, item?: string) => void
}) {
  const catalog = useQuery({ queryKey: ['catalog'], queryFn: loadCatalog, staleTime: Infinity })
  // Read again when the folder is, so a catalog built since shows up on Read the folder again.
  const admx = useQuery({
    queryKey: ['admx-catalog', source.key],
    queryFn: () => loadAdmxCatalog(source.source),
    staleTime: Infinity,
  })
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="flex h-[min(760px,calc(100dvh-2rem))] flex-col gap-0 overflow-hidden p-0 sm:max-w-6xl">
        {catalog.data ? (
          <Search
            catalog={catalog.data}
            admx={admx.isPending ? 'loading' : (admx.data ?? null)}
            gpo={gpo}
            go={go}
            edit={edit}
            start={start}
            accounts={accounts}
          />
        ) : (
          <div className="p-6">
            <DialogTitle className="text-lg">Add a setting</DialogTitle>
            <DialogDescription className="sr-only">Search GPOHammer’s settings catalog.</DialogDescription>
            {catalog.isError ? (
              <Note tone="bad">Could not load the settings catalog: {String(catalog.error)}</Note>
            ) : (
              <Muted className="mt-3 text-sm">Loading the settings catalog…</Muted>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

function Search({
  catalog: settingsCatalog,
  admx,
  gpo,
  go,
  edit,
  start,
  accounts,
}: {
  catalog: Catalog
  /** The folder's ADMX catalog; null when it has none. */
  admx: AdmxCatalog | null | 'loading'
  gpo?: OpenGpo
  start?: ItemPick
  accounts: Account[]
  go: (setting: CatalogSetting) => void
  edit: (setting: CatalogSetting, text: string, what: string, item?: string) => void
}) {
  // The settings catalog's tree, with a folder for each ADMX category when the folder has a catalog.
  const tree = useMemo(
    () => (admx && admx !== 'loading' ? admxTree(settingsCatalog, admx) : undefined),
    [settingsCatalog, admx],
  )
  const catalog = tree?.catalog ?? settingsCatalog
  const [query, setQuery] = useState('')
  const [under, setUnder] = useState<string>()
  const [active, setActive] = useState<string>()
  type Forming =
    | { setting: CatalogSetting; from?: { item: unknown; key: number | string; as: 'copy' | 'edit' } }
    | { admx: AdmxCatalogEntry; index?: number }
    | { option: SecurityOption }
  // Each Security Option Windows names is a setting of its own (D74), in place of the map's one row.
  const options = useMemo(() => securityOptions(settingsCatalog), [settingsCatalog])
  const optionsSetting = options.length ? settingsCatalog.settings.find((s) => s.entry.id === OPTIONS) : undefined
  const [forming, setForming] = useState<Forming | undefined>(() => {
    if (!start || !gpo) return undefined
    const ref = itemOf(catalog.settings, start.entry, start.pointer)
    // A Security Option Windows names is edited (or copied, which is the same) by its own form.
    const option = ref?.setting.entry.id === OPTIONS ? findOption(settingsCatalog, String(ref.key)) : undefined
    if (option) return { option }
    const item = ref && itemAt(gpo.text, ref.setting, ref.key)
    if (ref && item !== undefined) return { setting: ref.setting, from: { item, key: ref.key, as: start.as } }
    // A setting set in place is edited by its own form.
    const value = start.as === 'edit' ? valueSettingOf(catalog.settings, start.entry) : undefined
    return value && { setting: value }
  })
  // The map's own row gives way to a row per option; a value Windows does not name is edited from the Settings tab.
  const found = useMemo(
    () => searchCatalog(catalog, query).filter((f) => !optionsSetting || f.setting !== optionsSetting),
    [catalog, query, optionsSetting],
  )
  const foundPolicies = useMemo(() => (tree ? searchAdmx(tree.policies, query) : []), [tree, query])
  const foundOptions = useMemo(
    () =>
      optionsSetting ? searchOptions(options, query).map((o) => ({ option: o, node: optionsSetting.entry.node })) : [],
    [options, optionsSetting, query],
  )
  const counts = useMemo(
    () => countPolicies(catalog, [...foundPolicies, ...foundOptions], countByNode(catalog, found)),
    [catalog, found, foundPolicies, foundOptions],
  )
  const shown = useMemo(
    () =>
      under
        ? found.filter((f) => f.setting.entry.node === under || f.setting.entry.node.startsWith(`${under}.`))
        : found,
    [found, under],
  )
  const shownPolicies = useMemo(
    () => (under ? foundPolicies.filter((p) => inFolder(catalog, p.node, under)) : foundPolicies),
    [catalog, foundPolicies, under],
  )
  const shownOptions = useMemo(
    () => (under ? foundOptions.filter((o) => isUnder(o.node, under)) : foundOptions),
    [foundOptions, under],
  )
  // Settings first, then security options, then policies; with a query, those whose label holds it first in each.
  const rows: Row[] = useMemo(
    () => [
      ...shown.map((f): Row => ({ id: f.setting.entry.id, found: f })),
      ...shownOptions.map((o): Row => ({ id: `option:${o.option.key}`, option: o })),
      ...shownPolicies.map((p): Row => ({ id: p.entry.id, policy: p })),
    ],
    [shown, shownOptions, shownPolicies],
  )
  // The options the draft declares, by path in any case, with their data, for an option's Set badge.
  const declaredOptions = useMemo(() => {
    const m = new Map<string, unknown>()
    if (gpo && optionsSetting)
      for (const k of mapKeys(gpo.text, optionsSetting))
        m.set(k.toLowerCase(), (itemAt(gpo.text, optionsSetting, k) as { data?: unknown } | undefined)?.data)
    return m
  }, [gpo, optionsSetting])
  const list = useRef<HTMLDivElement>(null)
  // The side's declared policies, by name, for a policy's Set badge.
  const declared = useMemo(() => {
    const m = new Map<string, { item: PolicyItem; index: number }>()
    if (!gpo) return m
    for (const side of ['computer', 'user'] as const) {
      const s = policySetting(settingsCatalog, side)
      if (s)
        policiesIn(gpo.text, s).forEach((item, index) =>
          m.set(`${side}:${String(item?.policy).toLowerCase()}`, { item, index }),
        )
    }
    return m
  }, [gpo, settingsCatalog])
  const declaredAs = useCallback(
    (e: AdmxCatalogEntry) => declared.get(`${e.side}:${e.policy.toLowerCase()}`),
    [declared],
  )
  // The settings the open GPO sets, each with its item count (0 for a setting set in place), read once.
  const setIn = useMemo(() => setSettings(catalog, gpo), [catalog, gpo])

  // What the list shows. A search is one list, best matches first, each row saying where it sits.
  // Before a search: what the GPO already sets, then every setting under its area's heading, in GPMC's order.
  const sections = useMemo((): Section[] => {
    if (query.trim()) return [{ rows, crumbs: true }]
    const isSet = (r: Row) =>
      r.found
        ? setIn.has(r.id)
        : r.option
          ? declaredOptions.has(r.option.option.key.toLowerCase())
          : !!declaredAs(r.policy!.entry)
    const mine = gpo ? rows.filter(isSet) : []
    const taken = new Set(mine)
    const groups = new Map<string, Row[]>()
    for (const r of rows) {
      if (taken.has(r)) continue
      const n = nodeOf(r)
      const g = groups.get(n)
      if (g) g.push(r)
      else groups.set(n, [r])
    }
    // A heading over a single setting is noise: fold it into its parent's group, deepest first,
    // but not above the area picked in the tree, nor into Computer or User Configuration itself.
    const depth = (n: string) => catalog.nodes.get(n)!.gpmc.split(' > ').length
    for (const n of [...groups.keys()].sort((a, b) => depth(b) - depth(a))) {
      const g = groups.get(n)!
      const parent = catalog.nodes.get(n)!.parent
      if (g.length > 1 || !parent || n === under || depth(parent) < 2) continue
      groups.delete(n)
      groups.set(parent, [...(groups.get(parent) ?? []), ...g])
    }
    const order = treeOrder(catalog)
    const rank = (r: Row) => order.get(nodeOf(r)) ?? 0
    return [
      ...(mine.length ? [{ title: `Set in ${gpo!.g.gpo.name}`, rows: mine, crumbs: true }] : []),
      ...[...groups.keys()]
        .sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0))
        .map((n) => {
          const node = catalog.nodes.get(n)!
          return {
            title: node.label,
            path: node.parent && n !== under ? pathBelow(catalog, node.parent, under) : '',
            base: n,
            rows: groups.get(n)!.sort((a, b) => rank(a) - rank(b)),
          }
        }),
    ]
  }, [catalog, rows, query, gpo, setIn, declaredAs, declaredOptions, under])
  // The rows in the order drawn, at most SHOWN, for the arrow keys and the cut-off.
  const drawn = useMemo(() => {
    let left = SHOWN
    return sections
      .map((s) => {
        const r = s.rows.slice(0, Math.max(left, 0))
        left -= r.length
        return { ...s, rows: r }
      })
      .filter((s) => s.rows.length > 0)
  }, [sections])

  useEffect(() => {
    list.current?.querySelector('[data-active="true"]')?.scrollIntoView({ block: 'nearest' })
  }, [active])

  // A form opens at its top, not where the list was scrolled to.
  useEffect(() => {
    if (forming) list.current?.scrollTo({ top: 0 })
  }, [forming])

  /** Whether the open GPO's report shows the setting, so the Settings tab can highlight it. */
  const inReport = (s: CatalogSetting) => !!gpo?.rows?.some((r) => isFieldOf(r.EntryId, s.entry.id))
  const node = under ? catalog.nodes.get(under) : undefined

  function onKey(ev: React.KeyboardEvent) {
    const items = drawn.flatMap((s) => s.rows)
    const at = items.findIndex((r) => r.id === active)
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault()
      const next = ev.key === 'ArrowDown' ? Math.min(at + 1, items.length - 1) : Math.max(at - 1, 0)
      setActive(items[next]?.id)
    } else if (ev.key === 'Enter' && at >= 0) {
      const f = items[at].found
      if (f && inReport(f.setting)) go(f.setting)
    }
  }

  // An edit of a policy the ADMX catalog describes opens its own form; otherwise the options as YAML.
  const policyForm = (() => {
    if (!forming || !gpo) return undefined
    if ('admx' in forming) return { entry: forming.admx, index: forming.index }
    if ('option' in forming) return undefined
    if (!isPolicySetting(forming.setting) || !forming.from || !admx || admx === 'loading') return undefined
    const side = forming.setting.entry.id.split('.')[1] as AdmxCatalogEntry['side']
    const entry = findAdmxPolicy(admx, String((forming.from.item as PolicyItem)?.policy), side)
    return entry && isOffered(entry) ? { entry, index: forming.from.key as number } : undefined
  })()
  const waiting = forming && 'setting' in forming && isPolicySetting(forming.setting) && admx === 'loading'

  return (
    <>
      <div className="border-divider space-y-3 border-b px-5 pt-5 pb-4">
        <div className="pr-8">
          <DialogTitle className="text-lg">
            {gpo
              ? `${start?.as === 'edit' ? 'Edit a setting in' : 'Add a setting to'} ${gpo.g.gpo.name}`
              : 'Add a setting'}
          </DialogTitle>
          <DialogDescription className="mt-1">
            Pick from {catalog.settings.length.toLocaleString()} settings in GPOHammer’s catalog {catalog.version}
            {tree && <> and {tree.policies.length.toLocaleString()} Administrative Templates policies</>}, in GPMC’s
            words.
          </DialogDescription>
          <AdmxStatus admx={admx} />
        </div>
        <label className="border-input focus-within:border-brand focus-within:ring-brand/30 bg-background flex h-10 items-center gap-2 rounded-md border px-3 focus-within:ring-2">
          <Search20Regular className="text-muted-foreground shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActive(undefined)
              setForming(undefined)
            }}
            onKeyDown={onKey}
            placeholder="Search by name, path, description or value"
            className="placeholder:text-muted-foreground min-w-0 flex-1 bg-transparent text-sm outline-none"
          />
          {query && (
            <span className="text-muted-foreground text-xs">
              {(found.length + foundOptions.length + foundPolicies.length).toLocaleString()} found
            </span>
          )}
        </label>
      </div>
      <div className="grid min-h-0 flex-1 sm:grid-cols-[320px_1fr]">
        <div className="scroll-quiet border-divider hidden min-h-0 overflow-y-auto border-r py-2 pl-2 sm:block">
          <TreeRow
            label="All settings"
            depth={0}
            count={found.length + foundOptions.length + foundPolicies.length}
            active={!under}
            onPick={() => {
              setUnder(undefined)
              setForming(undefined)
            }}
          />
          {catalog.children.get('')!.map((n) => (
            <Branch
              key={n.id}
              catalog={catalog}
              id={n.id}
              depth={0}
              counts={counts}
              searching={query.trim() !== ''}
              under={under}
              setUnder={(id) => {
                setUnder(id)
                setActive(undefined)
                setForming(undefined)
              }}
            />
          ))}
        </div>
        <div ref={list} className="scroll-quiet min-h-0 overflow-y-auto px-5 py-3">
          {policyForm && gpo ? (
            <AdmxForm
              key={policyForm.entry.id}
              entry={policyForm.entry}
              setting={policySetting(settingsCatalog, policyForm.entry.side)!}
              index={policyForm.index}
              gpoName={gpo.g.gpo.name}
              text={gpo.text}
              back={() => setForming(undefined)}
              done={(text, what, item) =>
                edit(policySetting(settingsCatalog, policyForm.entry.side)!, text, what, item)
              }
            />
          ) : waiting ? (
            <Muted className="py-6 text-sm">Loading the ADMX catalog…</Muted>
          ) : forming && 'option' in forming && gpo && optionsSetting ? (
            <OptionForm
              key={forming.option.key}
              option={forming.option}
              setting={optionsSetting}
              gpoName={gpo.g.gpo.name}
              gpmc={catalog.nodes.get(optionsSetting.entry.node)?.gpmc}
              text={gpo.text}
              back={() => setForming(undefined)}
              done={(text, what, item) => edit(optionsSetting, text, what, item)}
            />
          ) : forming && 'setting' in forming && gpo ? (
            <SettingForm
              key={forming.setting.entry.id}
              catalog={catalog}
              setting={forming.setting}
              from={forming.from}
              accounts={accounts}
              gpoName={gpo.g.gpo.name}
              text={gpo.text}
              back={() => setForming(undefined)}
              done={(text, what, item) => edit(forming.setting, text, what, item)}
            />
          ) : (
            <>
              <div className="text-muted-foreground mb-2 text-xs">
                {(shown.length + shownOptions.length).toLocaleString()}{' '}
                {shown.length + shownOptions.length === 1 ? 'setting' : 'settings'}
                {tree && (
                  <>
                    {' '}
                    and {shownPolicies.length.toLocaleString()} {shownPolicies.length === 1 ? 'policy' : 'policies'}
                  </>
                )}
                {node && <> in {node.gpmc}</>}
                {rows.length > SHOWN && <>; the first {SHOWN} shown, type more to narrow</>}
              </div>
              {node?.note && !query && (
                <p className="bg-muted mb-3 rounded-md px-3 py-2 text-sm leading-relaxed">{node.note}</p>
              )}
              {rows.length === 0 && <Muted className="py-6 text-center text-sm">No setting matches.</Muted>}
              <div className="space-y-4">
                {drawn.map((s) => (
                  <section
                    key={s.base ?? (s.title ? 'set' : 'found')}
                    className="border-divider bg-card rounded-md border"
                  >
                    {s.title && (
                      <h3 className="bg-subtle border-divider sticky -top-3 z-10 flex items-baseline gap-2 rounded-t-md border-b px-3 py-1.5 text-xs">
                        <span className="shrink-0 font-semibold">{s.title}</span>
                        {s.path && (
                          <span className="text-muted-foreground min-w-0 truncate" title={s.path}>
                            {s.path}
                          </span>
                        )}
                        <span className="text-muted-foreground ml-auto shrink-0">{s.rows.length}</span>
                      </h3>
                    )}
                    <ul className="divide-border divide-y">
                      {s.rows.map((r) => {
                        const node = nodeOf(r)
                        const crumb = s.crumbs
                          ? pathBelow(catalog, node, under)
                          : s.base && node !== s.base
                            ? pathBelow(catalog, node, s.base)
                            : undefined
                        return r.found ? (
                          <Item
                            key={r.id}
                            catalog={catalog}
                            found={r.found}
                            crumb={crumb}
                            open={r.id === active}
                            toggle={() => setActive(r.id === active ? undefined : r.id)}
                            gpo={gpo}
                            count={setIn.get(r.id)}
                            inReport={inReport(r.found.setting)}
                            go={() => go(r.found!.setting)}
                            form={() => setForming({ setting: r.found!.setting })}
                          />
                        ) : r.option ? (
                          <OptionRow
                            key={r.id}
                            option={r.option.option}
                            crumb={crumb}
                            open={r.id === active}
                            toggle={() => setActive(r.id === active ? undefined : r.id)}
                            gpo={gpo}
                            declared={declaredOptions.get(r.option.option.key.toLowerCase())}
                            isDeclared={declaredOptions.has(r.option.option.key.toLowerCase())}
                            form={() => setForming({ option: r.option!.option })}
                          />
                        ) : (
                          <PolicyRow
                            key={r.id}
                            policy={r.policy!}
                            crumb={crumb}
                            open={r.id === active}
                            toggle={() => setActive(r.id === active ? undefined : r.id)}
                            gpo={gpo}
                            declared={declaredAs(r.policy!.entry)}
                            form={(index) => setForming({ admx: r.policy!.entry, index })}
                          />
                        )
                      })}
                    </ul>
                  </section>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </>
  )
}

/** One row of the list: a setting from the settings catalog, a Security Option, or a policy from the ADMX catalog. */
type Row = { id: string; found?: Found; option?: { option: SecurityOption; node: string }; policy?: AdmxPolicy }

/** The GPMC node a row sits in. */
const nodeOf = (r: Row) => (r.found ? r.found.setting.entry.node : r.option ? r.option.node : r.policy!.node)

/**
 * A part of the list: a heading (an area, or what the GPO sets) and its rows. `path` is where the
 * area sits; `base` is its node, so a row from a node below says which; `crumbs` when every row
 * says its whole path.
 */
type Section = { title?: string; path?: string; base?: string; rows: Row[]; crumbs?: boolean }

/** Each node's place in GPMC's tree, depth first, to order the areas as GPMC does. */
function treeOrder(catalog: Catalog): Map<string, number> {
  const order = new Map<string, number>()
  const walk = (id: string) => {
    for (const k of catalog.children.get(id) ?? []) {
      order.set(k.id, order.size)
      walk(k.id)
    }
  }
  walk('')
  return order
}

/** A node's GPMC path below the area picked in the tree (the rest is in the list's heading). */
function pathBelow(catalog: Catalog, node: string, under?: string): string {
  const path = catalog.nodes.get(node)!.gpmc
  const base = under ? catalog.nodes.get(under)!.gpmc : ''
  return base && path.startsWith(base) ? path.slice(base.length).replace(/^ > /, '') : path
}

/** The settings the open GPO's draft declares, with how many items each holds (0 for one set in place). */
function setSettings(catalog: Catalog, gpo?: OpenGpo): Map<string, number> {
  const set = new Map<string, number>()
  if (!gpo) return set
  const doc = parseDocument(gpo.text)
  if (doc.errors.length) return set
  for (const s of catalog.settings) {
    const keys = keysOf(s.entry.id)
    const node = keys ? doc.getIn(keys, true) : undefined
    const reported = !!gpo.rows?.some((r) => isFieldOf(r.EntryId, s.entry.id))
    if (node === undefined && !reported) continue
    set.set(s.entry.id, s.shape !== 'value' && (isSeq(node) || isMap(node)) ? node.items.length : 0)
  }
  return set
}

/** A small word beside a row's name: what kind of setting it is. */
const Kind = ({ children }: { children: string }) => (
  <span className="border-border text-muted-foreground shrink-0 rounded border px-1.5 text-[11px] leading-4">
    {children}
  </span>
)

/** The badge on a row the open GPO already sets. */
const SetBadge = ({ children }: { children: string }) => (
  <span className="bg-brand-tint text-brand-fg shrink-0 rounded-full px-2 text-[11px] leading-4 font-semibold">
    {children}
  </span>
)

/** A row's heading, the same for a setting and a policy: where it sits (in a search), its name and badges, a line of description. */
function RowHead({
  crumb,
  label,
  badges,
  description,
  open,
  children,
}: {
  crumb?: string
  label: string
  badges: React.ReactNode
  description: string
  open: boolean
  children?: React.ReactNode
}) {
  return (
    <>
      <ChevronRight16Regular
        className={cn('text-muted-foreground mt-0.5 shrink-0 transition-transform', open && 'rotate-90')}
      />
      <span className="min-w-0 flex-1">
        {crumb && (
          <span className="text-muted-foreground block truncate text-[11px]" title={crumb}>
            {crumb}
          </span>
        )}
        <span className="flex min-w-0 items-center gap-2">
          <span className="truncate text-sm font-semibold" title={label}>
            {label}
          </span>
          {badges}
        </span>
        <span
          className={cn(
            'text-muted-foreground mt-0.5 block text-[13px] leading-snug whitespace-pre-line',
            !open && 'line-clamp-1',
          )}
        >
          {description}
        </span>
        {children}
      </span>
    </>
  )
}

/** A row's look: a tint and a bar on the left while open, as the tree marks its pick. */
const rowClass = (open: boolean) => cn('relative transition-colors', open ? 'bg-brand-tint/50' : 'hover:bg-subtle')
const OpenBar = ({ open }: { open: boolean }) =>
  open ? <span className="bg-brand absolute top-2 bottom-2 left-0 w-[3px] rounded-full" /> : null

/** Where the policies come from, or how to get them listed. */
function AdmxStatus({ admx }: { admx: AdmxCatalog | null | 'loading' }) {
  if (admx === 'loading') return null
  if (!admx)
    return (
      <div className="mt-2">
        <Note tone="warn">
          No ADMX catalog in this folder, so Administrative Templates policies are not listed one by one. Build it on a
          PC that reads the domain, in the clone’s root:{' '}
          <code className="font-mono text-xs">Export-AdmxCatalog -Path .\policy</code>. It writes {ADMX_CATALOG}, kept
          out of git; then Read the folder again.
        </Note>
      </div>
    )
  const h = admx.header
  return (
    <Muted className="mt-1 text-xs" title={h?.store}>
      Policies from the ADMX catalog built {h ? new Date(h.built).toLocaleString() : 'at an unknown time'} from{' '}
      {h?.store ?? 'an unknown store'} ({h?.language}).
      {admx.problems.length > 0 && ` ${admx.problems.length} lines could not be read.`} Build it again when the central
      store changes.
    </Muted>
  )
}

/** One Security Option (D74): its name, opening to what it can be set to and what the open GPO can do with it. */
function OptionRow({
  option: o,
  crumb,
  open,
  toggle,
  gpo,
  declared,
  isDeclared,
  form,
}: {
  option: SecurityOption
  crumb?: string
  open: boolean
  toggle: () => void
  gpo?: OpenGpo
  /** The data the draft declares for it. */
  declared?: unknown
  isDeclared: boolean
  form: () => void
}) {
  const gpoName = gpo?.g.gpo.name
  const input = o.input
  const can =
    input.kind === 'choice'
      ? input.values.map((v) => v.label).join(', ')
      : input.kind === 'bits'
        ? `any of ${input.bits.map((b) => b.label).join(', ')}`
        : input.kind === 'number'
          ? `a number${input.unit ? ` of ${input.unit}` : ''}`
          : input.kind === 'lines'
            ? 'lines of text'
            : 'text'
  const now = isDeclared ? optionWords(o, declared) : undefined
  return (
    <li data-active={open} className={rowClass(open)}>
      <OpenBar open={open} />
      <button className="flex w-full items-start gap-2 px-3 py-2 text-left" onClick={toggle}>
        <RowHead
          crumb={crumb}
          label={o.name}
          open={open}
          description={now === undefined ? `Set to ${can}.` : `Set to ${now} in ${gpoName}.`}
          badges={
            <>
              <Kind>Security option</Kind>
              {isDeclared && <SetBadge>Set</SetBadge>}
            </>
          }
        />
      </button>
      {open && (
        <div className="space-y-3 pr-3 pb-3 pl-9 text-[13px]">
          <p>
            <span className="text-label font-semibold">Can be: </span>
            {can}
          </p>
          {gpo ? (
            <Button className="font-semibold" onClick={form}>
              {isDeclared ? `Change in ${gpoName}` : `Set in ${gpoName}`}
            </Button>
          ) : (
            <Muted className="text-[13px]">Open a GPO to set this option in it.</Muted>
          )}
        </div>
      )}
    </li>
  )
}

/** One ADMX policy: its label and folder, opening to its help, options and what the GPO can do with it. */
function PolicyRow({
  policy: { entry: e },
  crumb,
  open,
  toggle,
  gpo,
  declared,
  form,
}: {
  policy: AdmxPolicy
  crumb?: string
  open: boolean
  toggle: () => void
  gpo?: OpenGpo
  declared?: { item: PolicyItem; index: number }
  /** Opens the form: to set the policy, or to edit it where the GPO sets it. */
  form: (index?: number) => void
}) {
  const offered = isOffered(e)
  const gpoName = gpo?.g.gpo.name
  return (
    <li data-active={open} className={rowClass(open)}>
      <OpenBar open={open} />
      <button className="flex w-full items-start gap-2 px-3 py-2 text-left" onClick={toggle}>
        <RowHead
          crumb={crumb}
          label={e.label}
          open={open}
          description={e.description.replace(/\r\n/g, '\n').trim()}
          badges={
            <>
              <Kind>Policy</Kind>
              {declared && <SetBadge>{String(declared.item.state)}</SetBadge>}
              {!offered && <Kind>Not supported</Kind>}
            </>
          }
        />
      </button>
      {open && (
        <div className="space-y-3 pr-3 pb-3 pl-9 text-[13px]">
          {e.elements.length > 0 && (
            <p>
              <span className="text-label font-semibold">Options: </span>
              {e.elements.map((el) => (el.label !== el.element ? el.label : el.element)).join(', ')}
            </p>
          )}
          {!offered && (
            <Note tone="warn" title="GPOHammer cannot declare this policy">
              <ul className="list-disc pl-5">
                {e.unsupported.map((u, i) => (
                  <li key={i}>{u}</li>
                ))}
              </ul>
            </Note>
          )}
          <p className="text-muted-foreground font-mono text-xs break-all">{e.policy}</p>
          {gpo ? (
            offered && (
              <Button className="font-semibold" onClick={() => form(declared?.index)}>
                {declared ? `Change in ${gpoName}` : `Set in ${gpoName}`}
              </Button>
            )
          ) : (
            <Muted className="text-[13px]">Open a GPO to set this policy in it.</Muted>
          )}
        </div>
      )}
    </li>
  )
}

function TreeRow({
  label,
  depth,
  count,
  active,
  open,
  onToggle,
  onPick,
}: {
  label: string
  depth: number
  count: number
  active: boolean
  open?: boolean
  onToggle?: () => void
  onPick: () => void
}) {
  return (
    <div
      className={cn(
        'relative flex h-8 cursor-pointer items-center gap-1.5 rounded-md pr-2 text-sm transition-colors',
        active ? 'bg-brand-tint hover:bg-brand-tint-hover font-semibold' : 'hover:bg-subtle',
        count === 0 && 'text-muted-foreground',
      )}
      style={{ paddingLeft: 4 + depth * 16 }}
      onClick={onPick}
    >
      {active && <span className="bg-brand absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-full" />}
      {onToggle ? (
        <span
          className="hover:bg-accent flex size-5 shrink-0 items-center justify-center rounded"
          onClick={(ev) => {
            ev.stopPropagation()
            onToggle()
          }}
        >
          <ChevronRight16Regular className={cn('transition-transform', open && 'rotate-90')} />
        </span>
      ) : (
        <span className="w-5 shrink-0" />
      )}
      <Folder20Regular className={cn('size-5 shrink-0', active ? 'text-brand-fg' : 'text-muted-foreground')} />
      <span className="truncate" title={label}>
        {label}
      </span>
      <span className="text-muted-foreground ml-auto pl-1 text-xs font-semibold">{count}</span>
    </div>
  )
}

/** A node and, while open, its children. A search opens every branch that holds a match and hides the rest. */
function Branch({
  catalog,
  id,
  depth,
  counts,
  searching,
  under,
  setUnder,
}: {
  catalog: Catalog
  id: string
  depth: number
  counts: Map<string, number>
  searching: boolean
  under?: string
  setUnder: (id: string) => void
}) {
  const [opened, setOpened] = useState(depth === 0)
  const count = counts.get(id) ?? 0
  if (searching && count === 0) return null
  const kids = catalog.children.get(id) ?? []
  const open = searching || opened
  return (
    <>
      <TreeRow
        label={catalog.nodes.get(id)!.label}
        depth={depth}
        count={count}
        active={under === id}
        open={open}
        onToggle={kids.length ? () => setOpened(!open) : undefined}
        onPick={() => {
          setUnder(id)
          if (kids.length && !open) setOpened(true)
        }}
      />
      {open &&
        kids.map((k) => (
          <Branch
            key={k.id}
            catalog={catalog}
            id={k.id}
            depth={depth + 1}
            counts={counts}
            searching={searching}
            under={under}
            setUnder={setUnder}
          />
        ))}
    </>
  )
}

/** One setting: its label and where it sits, opening to its fields and what the open GPO can do with it. */
function Item({
  found: { setting, matched },
  crumb,
  open,
  toggle,
  gpo,
  count,
  inReport,
  go,
  form,
}: {
  catalog: Catalog
  found: Found
  crumb?: string
  open: boolean
  toggle: () => void
  gpo?: OpenGpo
  /** How many items the GPO sets (0 for a setting set in place); undefined when it does not set it. */
  count?: number
  inReport: boolean
  go: () => void
  form: () => void
}) {
  const e = setting.entry
  const editable = !!keysOf(e.id)
  const declared = count !== undefined
  const gpoName = gpo?.g.gpo.name
  // What only plan checks, against Active Directory (the catalog's checkedAtPlan), with the fields it is about.
  const byCheck = new Map<string, Set<string>>()
  for (const f of [e, ...setting.fields])
    if (f.checkedAtPlan) byCheck.set(f.checkedAtPlan, (byCheck.get(f.checkedAtPlan) ?? new Set()).add(f.label))
  const checks = [...byCheck].map(([text, labels]) => [text, [...labels]] as const)
  // The fields one level in: a rule's name, action and ports, not the accounts inside its principals.
  const top = setting.fields.filter(
    (f) =>
      f.id
        .slice(e.id.length)
        .replace(/^(\[\*\]|\.\*)/, '')
        .split(/[.[]/)
        .filter(Boolean).length === 1,
  )
  return (
    <li data-active={open} className={rowClass(open)}>
      <OpenBar open={open} />
      <button
        className="flex w-full items-start gap-2 px-3 py-2 text-left"
        onClick={toggle}
        onDoubleClick={() => inReport && go()}
      >
        <RowHead
          crumb={crumb}
          label={e.label}
          open={open}
          description={e.description}
          badges={
            <>
              {setting.shape !== 'value' && <Kind>{setting.shape === 'list' ? 'List' : 'By name'}</Kind>}
              {declared && <SetBadge>{count ? `${count} set` : 'Set'}</SetBadge>}
            </>
          }
        >
          {matched.length > 0 && (
            <span className="text-muted-foreground mt-0.5 block text-xs">
              Matches{' '}
              {matched
                .slice(0, 4)
                .map((m) => m.label)
                .join(', ')}
              {matched.length > 4 && ` and ${matched.length - 4} more`}
            </span>
          )}
        </RowHead>
      </button>
      {open && (
        <div className="space-y-3 pr-3 pb-3 pl-9 text-[13px]">
          {top.length > 0 && (
            <p>
              <span className="text-label font-semibold">
                {setting.shape === 'value' ? 'Holds: ' : 'Each item has: '}
              </span>
              {top.map((f, i) => (
                <span key={f.id}>
                  {i > 0 && ', '}
                  {f.label}
                  {f.whenLeftOut && 'required' in f.whenLeftOut && <span className="text-bad">*</span>}
                </span>
              ))}
            </p>
          )}
          {e.values && e.values.length > 0 && (
            <table className="w-full">
              <tbody className="divide-divider divide-y">
                {e.values.map((v) => (
                  <tr key={String(v.value)}>
                    <td className="text-label w-1/3 py-1 pr-3 align-top font-semibold">{v.label}</td>
                    <td className="py-1 align-top">
                      {v.meaning}
                      {String(v.value) !== v.label && (
                        <span className="text-muted-foreground ml-1 font-mono text-xs">({String(v.value)})</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {e.whenLeftOut && (
            <p>
              <span className="text-label font-semibold">When left out: </span>
              {'means' in e.whenLeftOut ? e.whenLeftOut.means : 'it cannot be; the setting is required where it sits.'}
            </p>
          )}
          {checks.length > 0 && (
            <div>
              <span className="text-label font-semibold">Checked at plan, against Active Directory: </span>
              <ul className="mt-0.5 list-disc pl-5">
                {checks.map(([text, labels]) => (
                  <li key={text}>
                    {labels.join(', ')}: {text}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <p className="text-muted-foreground font-mono text-xs break-all">{e.id}</p>
          {gpo ? (
            <div className="flex flex-wrap items-center gap-2">
              {editable && (
                <Button className="font-semibold" onClick={form}>
                  {setting.shape === 'value'
                    ? declared
                      ? `Change in ${gpoName}`
                      : `Set in ${gpoName}`
                    : `Add to ${e.label}`}
                </Button>
              )}
              {inReport && (
                <Button variant="outline" onClick={go}>
                  Show in {gpoName}
                </Button>
              )}
              {!editable && <Muted className="text-[13px]">Change this in the Definition tab.</Muted>}
            </div>
          ) : (
            <Muted className="text-[13px]">Open a GPO to add this setting to it.</Muted>
          )}
        </div>
      )}
    </li>
  )
}
