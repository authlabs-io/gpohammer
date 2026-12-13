// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO and GPMC's tabs for it (D23), laid out as an Azure portal blade. The Settings tab lays out
// GPOHammer's saved report rows (D21); a draft's new or changed rows are laid out by the Studio from
// GPOHammer's catalog and marked Draft (D34).
import { useEffect, useState, type ReactNode } from 'react'
import {
  Add20Regular,
  Dismiss20Regular,
  ArrowCollapseAll20Regular,
  ArrowExpandAll20Regular,
  ChevronRight16Regular,
  Copy20Regular,
  CopyAdd20Regular,
  Delete20Regular,
  Document20Regular,
  Edit20Regular,
  PersonAdd20Regular,
} from '@fluentui/react-icons'
import { useQuery } from '@tanstack/react-query'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'
import type { GpoDefinition } from '@/generated/declaration'
import type { Account } from '@/policy/accounts'
import {
  addDelegate,
  addFilter,
  controlWarning,
  levelLabel,
  permissionsOf,
  readWarning,
  removeDelegate,
  removeFilter,
  setDelegateLevel,
  type DelegationLevel,
  type Principal,
} from '@/policy/delegation'
import { loadCatalog, type Catalog } from '@/policy/catalog'
import { collectionTree } from '@/policy/registry-collections'
import { itemAt, itemOf, removeItem, setGpoField, setValues, valueSettingOf } from '@/policy/edit'
import { commentFrom } from '@/policy/new-gpo'
import { filterChoices } from '@/policy/wmi-filter'
import { BOX } from './form-fields'
import type { LinkFlag } from '@/policy/link-edit'
import { linksOf, type LoadedGpo, type Policy } from '@/policy/load'
import { settingsSides, type ReportRow, type RowGroup } from '@/policy/report'
import { scopeName } from '@/policy/scopes'
import { ownerOfDefinition, ownerOfScope } from '@/policy/teams'
import { OwnerTag } from './owner-tag'
import type { PolicySource } from '@/policy/source'
import { describeStatus, statusOf, sideEnabled, withSide, type GpoStatus } from '@/policy/status'
import { StopManagingPanel } from './reference-view'
import { Blade, Command, Fields, FreshnessNote, Muted, Note, Section, Box, Tip } from './common'
import { ConvertCommand, ConvertDialog } from './blueprint-view'
import { DefinitionTab } from './definition-tab'
import { WmiFilterDialog } from './new-wmi-filter'
import { DelegateDialog, FilterDialog } from './delegate-dialog'
import { DraftBar, DraftFooter } from './draft-footer'
import { useSave, type Save } from './use-save'
import { StatusSummary } from './status'
import { FluentTabs } from './tabs'
import type { Focus, Selection } from './selection'
import { Toggle } from './toggle'
import type { ItemPick } from './settings-search'

const copy = (text: string) => void navigator.clipboard?.writeText(text)

type Link = ReturnType<typeof linksOf>[number]

/** The tab a catalog node is shown on: GPMC's Details, Scope and Delegation, or Settings. */
const tabFor = (node: string) =>
  node === 'gpo.details'
    ? 'details'
    : node === 'gpo.scope'
      ? 'scope'
      : node === 'gpo.delegation'
        ? 'delegation'
        : 'settings'

export function GpoView({
  policy,
  g,
  go,
  focus,
  add,
  change,
  source,
  saved,
  text,
  setText,
  rows,
  accounts,
  notes,
  savedLinks,
  setLinkFlag,
  linkBars,
}: {
  policy: Policy
  g: LoadedGpo
  go: (s: Selection) => void
  /** A setting picked in Add GPO setting, to open and highlight. */
  focus?: Focus
  /** Opens Add a setting, on an item's form when duplicating or editing one. */
  add: (start?: ItemPick) => void
  /** Keeps a new draft made in the Settings tab (a removal), `note` saying what changed. */
  change: (text: string, note: string, entry: string, node: string) => void
  source: PolicySource
  /** Reads the folder again after a save. */
  saved: () => Promise<unknown>
  /** The Definition tab's draft, held by the Studio so Add a setting can add to it. */
  text: string
  setText: (t: string) => void
  /** The Settings tab's rows for the draft: GPOHammer's report, or the draft laid out (D34). */
  rows?: ReportRow[]
  /** The accounts an account box offers: every one the repo's GPOs name, and Windows' own. */
  accounts: Account[]
  /** What each change to the draft did, oldest first: the Unsaved changes note shows the latest. */
  notes: string[]
  /** The GPO's links as saved, to tint the ones a link order draft changes. */
  savedLinks: Link[]
  /** Enforced or Link Enabled switched on the Scope tab, into the scope's link order draft. */
  setLinkFlag: (scope: string, flag: LinkFlag, value: boolean) => void
  /** A bar for each link order this GPO is linked from, shown while its draft differs. */
  linkBars: ReactNode
}) {
  const draft = useSave(g, text, setText, source, saved)
  // The GPO as its draft has it, for the title and Details: a rename or a status set from the tree.
  const now = draft.check?.ok ? draft.check.gpo : g.gpo
  const [tab, setTab] = useState(focus ? tabFor(focus.node) : 'settings')
  // Each new pick moves to its tab; the admin can still change tabs after.
  const [shown, setShown] = useState(focus?.n)
  if (focus && focus.n !== shown) {
    setShown(focus.n)
    setTab(tabFor(focus.node))
  }
  const [converting, setConverting] = useState(false)
  const [stopping, setStopping] = useState(false)
  /** A half of the GPO switched on or off, into the draft; `node` keeps the tab it was switched on. */
  const setStatus = (status: GpoStatus, node: string) =>
    change(
      setValues(text, [['$.status', status]]),
      `Set GPO Status to “${describeStatus(status).label}” in the draft.`,
      '$.status',
      node,
    )
  return (
    <Blade
      crumbs={[{ label: policy.source }, { label: 'Group Policy Objects', go: () => go({ kind: 'gpos' }) }]}
      icon={<Document20Regular />}
      title={now.name}
      kind="Group Policy Object"
      commands={
        <>
          <button
            onClick={() => add()}
            className="bg-brand mr-1 flex h-8 items-center gap-1.5 rounded-md px-3 text-sm font-semibold text-black transition-colors hover:brightness-95 active:brightness-90 [&_svg]:size-5"
          >
            <Add20Regular />
            Add GPO setting
          </button>
          {g.guid && (
            <Command icon={<Copy20Regular />} onClick={() => copy(g.guid!)}>
              Copy unique ID
            </Command>
          )}
          <Command icon={<Copy20Regular />} onClick={() => copy(g.definition)}>
            Copy definition name
          </Command>
          <ConvertCommand onClick={() => setConverting(true)} />
          <Command icon={<Dismiss20Regular />} onClick={() => setStopping(!stopping)}>
            Stop managing
          </Command>
        </>
      }
    >
      {stopping && (
        <div className="px-6 pt-4">
          <StopManagingPanel definition={g.definition} />
        </div>
      )}
      <FluentTabs
        initial="settings"
        value={tab}
        onValueChange={setTab}
        tabs={[
          {
            value: 'scope',
            label: 'Scope',
            body: (
              <ScopeTab
                policy={policy}
                g={g}
                gpo={now}
                text={text}
                accounts={accounts}
                change={(t, note) => change(t, note, '$.permissions.securityFiltering', 'gpo.scope')}
                setWmiFilter={(w, name) =>
                  change(
                    setGpoField(text, 'wmiFilter', w),
                    w === undefined
                      ? 'Removed the WMI filter in the draft.'
                      : `Set the WMI filter to ${name ?? policy.wmiFilters.find((f) => f.definition === w)?.filter.name ?? w} in the draft.`,
                    '$.wmiFilter',
                    'gpo.scope',
                  )
                }
                source={source}
                saved={saved}
                savedLinks={savedLinks}
                setLinkFlag={setLinkFlag}
              />
            ),
          },
          {
            value: 'details',
            label: 'Details',
            body: (
              <div className="space-y-4">
                <Box>
                  <Fields
                    items={[
                      ['Display name', now.name],
                      ['Definition name', g.definition],
                      ...(policy.teams
                        ? [
                            [
                              'Owning team',
                              <OwnerTag key="o" named owner={ownerOfDefinition(policy.teams, g.definition)} />,
                            ] as [string, ReactNode],
                          ]
                        : []),
                      ['Unique ID', g.guid ?? 'Not yet created'],
                      [
                        'GPO Status',
                        <StatusSummary key="s" status={statusOf(now)} set={(s) => setStatus(s, 'gpo.details')} />,
                      ],
                      [
                        'Comment',
                        <CommentBox
                          key={now.comment ?? ''}
                          comment={now.comment}
                          set={(c) =>
                            change(
                              setGpoField(text, 'comment', c),
                              c === undefined
                                ? 'Removed the comment in the draft.'
                                : 'Changed the comment in the draft.',
                              '$.comment',
                              'gpo.details',
                            )
                          }
                        />,
                      ],
                      ['File', g.path],
                    ]}
                  />
                </Box>
              </div>
            ),
          },
          {
            value: 'settings',
            label: 'Settings',
            body: (
              <SettingsTab
                g={g}
                rows={rows}
                focus={focus}
                add={add}
                change={change}
                text={text}
                draft={draft}
                status={statusOf(now)}
                setStatus={(s) => setStatus(s, 'gpo.settings')}
              />
            ),
          },
          {
            value: 'delegation',
            label: 'Delegation',
            body: (
              <DelegationTab
                gpo={now}
                text={text}
                accounts={accounts}
                toScope={() => setTab('scope')}
                saved={permissionsOf(g.gpo)}
                change={(t, note) => change(t, note, '$.permissions.delegation', 'gpo.delegation')}
              />
            ),
          },
          {
            value: 'definition',
            label: text === g.text ? 'Definition' : 'Definition •',
            body: <DefinitionTab g={g} text={text} draft={draft} />,
          },
        ]}
      />
      <DraftFooter>
        <DraftBar
          source={source}
          draft={draft}
          notes={notes}
          what={now.name}
          fallback="The draft changes this GPO."
          after={source.write ? `Save (Ctrl+S) writes ${g.path}.` : undefined}
        />
        {linkBars}
      </DraftFooter>
      {converting && <ConvertDialog g={g} policy={policy} source={source} close={() => setConverting(false)} />}
    </Blade>
  )
}

/**
 * GPMC's Scope tab: the GPO's links, its Security Filtering (added to and removed from in the draft,
 * D46, with GPMC's warning when no computer could read the GPO) and its WMI filter.
 */
const NO_FILTER = ''
// No definition name holds a colon, so neither value can be a filter's.
const NEW_FILTER = ':new'

/** The GPO's comment (decision 473): kept in the draft when the box loses focus, left out when empty. */
function CommentBox({ comment, set }: { comment?: string; set: (comment: string | undefined) => void }) {
  const [value, setValue] = useState(comment ?? '')
  return (
    <textarea
      aria-label="Comment"
      className={`${BOX} min-h-16 w-full font-sans`}
      value={value}
      placeholder="No comment"
      onChange={(e) => setValue(e.target.value)}
      onBlur={() => {
        const next = commentFrom(value)
        if (next !== comment) set(next)
      }}
    />
  )
}

function ScopeTab({
  policy,
  g,
  gpo,
  text,
  accounts,
  change,
  setWmiFilter,
  source,
  saved,
  savedLinks,
  setLinkFlag,
}: {
  policy: Policy
  g: LoadedGpo
  /** The GPO as its draft has it. */
  gpo: GpoDefinition
  text: string
  accounts: Account[]
  change: (text: string, note: string) => void
  /** The GPO's WMI filter, by definition name and name, into the draft; undefined for none. */
  setWmiFilter: (definition: string | undefined, name?: string) => void
  /** Where New WMI filter writes its file, and the folder read again after (decision 473). */
  source: PolicySource
  saved: () => Promise<unknown>
  savedLinks: Link[]
  setLinkFlag: (scope: string, flag: LinkFlag, value: boolean) => void
}) {
  const links = linksOf(policy, g.definition)
  // A link whose switches the scope's draft changed, tinted as unsaved settings are.
  const changedLink = (l: Link) => {
    const was = savedLinks.find((s) => s.scope.toLowerCase() === l.scope.toLowerCase())
    return !was || !!was.link.enabled !== !!l.link.enabled || !!was.link.noOverride !== !!l.link.noOverride
  }
  const filtering = permissionsOf(gpo).securityFiltering
  const warning = readWarning(permissionsOf(gpo))
  const unsaved = unsavedLine(permissionsOf(g.gpo), permissionsOf(gpo))
  const [adding, setAdding] = useState(false)
  const [newFilter, setNewFilter] = useState(false)
  return (
    <div className="space-y-5">
      <Section title="Links" count={links.length}>
        {links.length === 0 ? (
          <Muted className="text-sm">This GPO is not linked anywhere.</Muted>
        ) : (
          <Box>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Location</TableHead>
                  <TableHead>Link Order</TableHead>
                  <TableHead>Enforced</TableHead>
                  <TableHead>Link Enabled</TableHead>
                  <TableHead>Path</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {links.map((l) => (
                  <TableRow
                    key={`${l.scope}-${l.order}`}
                    className={cn(changedLink(l) && 'bg-brand-tint hover:bg-brand-tint-hover')}
                  >
                    <TableCell>
                      {scopeName(l.scope)} <OwnerTag owner={ownerOfScope(policy.teams, l.scope)} />
                    </TableCell>
                    <TableCell>{l.order}</TableCell>
                    <TableCell>
                      <Toggle
                        checked={!!l.link.noOverride}
                        on="Yes"
                        off="No"
                        onChange={(v) => setLinkFlag(l.scope, 'noOverride', v)}
                      />
                    </TableCell>
                    <TableCell>
                      <Toggle
                        checked={!!l.link.enabled}
                        on="Yes"
                        off="No"
                        onChange={(v) => setLinkFlag(l.scope, 'enabled', v)}
                      />
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">{l.scope}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
      </Section>
      <Section
        title="Security Filtering"
        count={filtering.length}
        flag={
          <span className="ml-auto">
            <Command icon={<PersonAdd20Regular />} onClick={() => setAdding(true)}>
              Add…
            </Command>
          </span>
        }
      >
        <div className="space-y-2">
          <Muted className="text-sm">The settings in this GPO apply only to these groups, users and computers.</Muted>
          {filtering.length === 0 ? (
            <Muted className="text-sm">No one: the GPO applies to no computer or user.</Muted>
          ) : (
            <Box className="divide-divider divide-y text-sm">
              {filtering.map((p) => (
                <div
                  key={p.sid}
                  className={cn('flex items-center gap-3 py-1 pr-1 pl-4', unsaved(p.sid) && 'bg-brand-tint')}
                >
                  <span>{p.name}</span>
                  <span className="text-muted-foreground text-xs">{p.sid}</span>
                  <span className="ml-auto">
                    <ItemCommands
                      compact
                      actions={{
                        at: p.sid,
                        remove: () =>
                          change(removeFilter(text, p.sid), `Removed ${p.name} from Security Filtering in the draft.`),
                      }}
                    />
                  </span>
                </div>
              ))}
            </Box>
          )}
          {warning && <Note tone="warn">{warning}</Note>}
        </div>
      </Section>
      {adding && (
        <FilterDialog
          gpoName={gpo.name}
          permissions={permissionsOf(gpo)}
          accounts={accounts}
          close={() => setAdding(false)}
          done={(principal) => {
            setAdding(false)
            change(addFilter(text, principal), `Added ${principal.name} to Security Filtering in the draft.`)
          }}
        />
      )}
      <Section title="WMI Filtering">
        <Box className="space-y-1.5 px-4 py-2.5 text-sm">
          <label className="grid gap-1.5">
            <span>This GPO is linked to the following WMI filter:</span>
            <select
              className={`${BOX} max-w-md`}
              value={gpo.wmiFilter ?? NO_FILTER}
              onChange={(e) => {
                const v = e.target.value
                if (v === NEW_FILTER) setNewFilter(true)
                else setWmiFilter(v === NO_FILTER ? undefined : v)
              }}
            >
              <option value={NO_FILTER}>&lt;none&gt;</option>
              {filterChoices(policy, gpo.wmiFilter).map((c) => (
                <option key={c.definition} value={c.definition}>
                  {c.label}
                </option>
              ))}
              {source.write && <option value={NEW_FILTER}>New WMI filter…</option>}
            </select>
          </label>
          {gpo.wmiFilter !== g.gpo.wmiFilter && (
            <Muted className="text-xs">Changed in the draft; Save writes it.</Muted>
          )}
        </Box>
      </Section>
      {newFilter && (
        <WmiFilterDialog
          policy={policy}
          source={source}
          close={() => setNewFilter(false)}
          saved={(definition, name) =>
            void saved().then(() => {
              setNewFilter(false)
              setWmiFilter(definition, name)
            })
          }
        />
      )}
    </div>
  )
}

function SettingsTab({
  g,
  rows,
  focus,
  add,
  change,
  text,
  draft,
  status,
  setStatus,
}: {
  g: LoadedGpo
  rows?: ReportRow[]
  focus?: Focus
  add: (start?: ItemPick) => void
  change: (text: string, note: string, entry: string, node: string) => void
  /** The draft definition the rows show. */
  text: string
  draft: Save
  /** The GPO's status as the draft has it, and a change to it. */
  status: GpoStatus
  setStatus: (status: GpoStatus) => void
}) {
  // Unsaved changes and Save are at the foot of the page (D48); this says only what the rows are.
  const notices = rows?.some((r) => r.Draft) && (
    <Note tone="info" title={draft.changed ? 'Draft settings' : 'Not yet reported'}>
      Settings marked Draft are laid out by the Studio from GPOHammer&apos;s catalog; GPOHammer&apos;s report replaces
      them once {draft.changed ? 'the file is saved and reported' : 'it reports the saved file'}.
    </Note>
  )
  if (!rows)
    return (
      <div className="space-y-4">
        {notices}
        {g.report ? (
          <FreshnessNote freshness={g.report.freshness} />
        ) : (
          <Note tone="warn" title="No report">
            {g.reportProblem ??
              `There is no saved report for this GPO (reports/gpos/${g.definition}.json). The definition is shown as written.`}
          </Note>
        )}
        <Section title={<span className="text-sm font-normal">{g.path}</span>}>
          <Box>
            <pre className="overflow-x-auto px-4 py-3 font-mono text-[13px] leading-relaxed">{g.text}</pre>
          </Box>
        </Section>
      </div>
    )
  return (
    <div className="space-y-4">
      {notices}
      <SettingsReport
        g={g}
        rows={rows}
        focus={focus}
        add={add}
        change={change}
        text={text}
        status={status}
        setStatus={setStatus}
      />
    </div>
  )
}

/**
 * The report, every area and setting closed until opened. Expand all and Collapse all set them all
 * at once: each press remounts them with the new default, and they can still be toggled one by one.
 */
function SettingsReport({
  g,
  rows,
  focus,
  add,
  change,
  text,
  status,
  setStatus,
}: {
  g: LoadedGpo
  rows: ReportRow[]
  focus?: Focus
  add: (start?: ItemPick) => void
  change: (text: string, note: string, entry: string, node: string) => void
  text: string
  status: GpoStatus
  setStatus: (status: GpoStatus) => void
}) {
  const catalog = useQuery({ queryKey: ['catalog'], queryFn: loadCatalog, staleTime: Infinity }).data
  const actions = (r?: ReportRow) => (r && catalog ? itemActions(catalog, r, text, add, change) : undefined)
  // Every area and setting opens at first; Collapse all closes them.
  const [all, setAll] = useState({ open: true, n: 0 })
  // A pick from Add GPO setting opens its area and setting (by remounting them) and scrolls to it.
  const key = `${all.n}-${focus?.n ?? 0}`
  useEffect(() => {
    if (focus) document.querySelector('[data-focus="true"]')?.scrollIntoView({ block: 'center', behavior: 'smooth' })
  }, [focus])
  return (
    <div className="space-y-5">
      {g.report && <FreshnessNote freshness={g.report.freshness} />}
      <div className="-ml-2 flex items-center">
        <Command
          icon={all.open ? <ArrowCollapseAll20Regular /> : <ArrowExpandAll20Regular />}
          onClick={() => setAll({ open: !all.open, n: all.n + 1 })}
        >
          {all.open ? 'Collapse all' : 'Expand all'}
        </Command>
      </div>
      {settingsSides(rows).map(({ side, sections }) => (
        <Section key={side} title={side} count={sections.reduce((t, x) => t + x.groups.length, 0)}>
          <SideToggle
            enabled={sideEnabled(status, side)}
            side={side}
            empty={sections.length === 0}
            set={(on) => setStatus(withSide(status, side, on))}
          />
          {sections.length === 0 ? (
            <Muted className="text-sm">No settings defined.</Muted>
          ) : (
            <div className="space-y-3">
              {sections.map((sec) => (
                <Collapsible
                  key={`${sec.node}-${key}`}
                  defaultOpen={
                    all.open ||
                    sec.groups.some((x) => x.rows.some((r) => r.Unsaved)) ||
                    (focus?.item
                      ? sec.groups.some((x) => x.rows.some((r) => within(r, focus.item)))
                      : sec.node === focus?.node)
                  }
                >
                  <CollapsibleTrigger className="group hover:bg-accent -ml-1 flex items-center gap-1 rounded-md px-1 py-1 text-left text-sm font-semibold">
                    <ChevronRight16Regular className="text-muted-foreground transition-transform group-data-[state=open]:rotate-90" />
                    {sec.path.join(' > ')}
                  </CollapsibleTrigger>
                  <CollapsibleContent className="border-divider bg-card divide-divider mt-2 divide-y overflow-hidden rounded-xl border">
                    {inTree(catalog, text, sec.groups).map(({ group, depth }, i, laid) => (
                      <SettingGroup
                        key={`${i}-${key}`}
                        group={group}
                        depth={depth}
                        actions={first(actions(group.rows[0]), actions(laid[i - 1]?.group.rows[0]))}
                        rowActions={group.heading.length === 0 ? actions : undefined}
                        open={
                          all.open ||
                          group.rows.some((r) => r.Unsaved) ||
                          (!!focus &&
                            group.rows.some((r) => (focus.item ? within(r, focus.item) : r.EntryId === focus.entry)))
                        }
                        focus={focus}
                      />
                    ))}
                  </CollapsibleContent>
                </Collapsible>
              ))}
            </div>
          )}
        </Section>
      ))}
    </div>
  )
}

/**
 * A side's GPO status, under its heading. A side with nothing set but still enabled is worth
 * turning off: clients then skip it, which speeds up Group Policy processing.
 */
function SideToggle({
  enabled,
  side,
  empty,
  set,
}: {
  enabled: boolean
  side: string
  empty: boolean
  set: (enabled: boolean) => void
}) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
      <Toggle checked={enabled} on="Enabled" off="Disabled: clients skip these settings" onChange={set} />
      {enabled && empty && (
        <Tip>
          Nothing is set here. Turning {side} off is a good idea: clients skip it, which speeds up policy processing.
        </Tip>
      )}
    </div>
  )
}

/**
 * A section's groups with the registry collections laid out as a tree (decision 531): a run of
 * collection groups is put in tree order, each with how deep it sits, so a collection comes before the
 * ones inside it and they are indented. Any other group keeps its place and depth 0.
 */
function inTree(catalog: Catalog | undefined, text: string, groups: RowGroup[]): { group: RowGroup; depth: number }[] {
  const place = (g: RowGroup) => {
    const r = g.rows[0]
    const ref = r && catalog && itemOf(catalog.settings, r.EntryId, r.Pointer)
    const side = ref && /^$.(computer|user).preferences.registryCollections$/.exec(ref.setting.entry.id)?.[1]
    if (!ref || !side || typeof ref.key !== 'number') return undefined
    const at = collectionTree(text, side as 'computer' | 'user').findIndex((c) => c.index === ref.key)
    return at < 0 ? undefined : { at, depth: collectionTree(text, side as 'computer' | 'user')[at].depth }
  }
  const out: { group: RowGroup; depth: number }[] = []
  let run: { group: RowGroup; at: number; depth: number }[] = []
  const flush = () => {
    out.push(...run.sort((a, b) => a.at - b.at))
    run = []
  }
  for (const group of groups) {
    const p = place(group)
    if (p) run.push({ group, ...p })
    else {
      flush()
      out.push({ group, depth: 0 })
    }
  }
  flush()
  return out
}

/** A row inside the item at `pointer`. */
const within = (r: ReportRow, pointer?: string) =>
  !!pointer && (r.Pointer === pointer || r.Pointer.startsWith(`${pointer}/`))

/** A row the last pick or change points at. */
const focused = (r: ReportRow, focus?: Focus) =>
  !!focus && (focus.item ? within(r, focus.item) : r.EntryId === focus.entry)

/** What the Settings tab can do with the item or setting a row shows; `at` names it, to offer it once. */
type Actions = { at: string; edit?: () => void; copy?: () => void; remove: () => void }

/** The actions for an item only where it starts: not again on its next group of rows. */
const first = (a?: Actions, before?: Actions) => (a && a.at !== before?.at ? a : undefined)

/**
 * Edit, Duplicate and Remove for the list or map item a row sits in, or Edit and Remove for a setting
 * set in place. An Administrative Templates policy is edited through its form from the ADMX catalog
 * (D40), as YAML when the folder has none; a GPO sets each policy once, so it is never duplicated.
 */
function itemActions(
  catalog: Catalog,
  r: ReportRow,
  text: string,
  add: (start: ItemPick) => void,
  change: (text: string, note: string, entry: string, node: string) => void,
): Actions | undefined {
  const pick = (as: ItemPick['as']) => () => add({ entry: r.EntryId, pointer: r.Pointer, as })
  const ref = itemOf(catalog.settings, r.EntryId, r.Pointer)
  if (ref) {
    const { setting, key } = ref
    // An Administrative Templates policy can be listed once, so it is edited, never duplicated.
    const policy = /^\/(computer|user)\/policies\//.test(ref.pointer)
    const item = itemAt(text, setting, key) as Record<string, unknown> | undefined
    const name =
      typeof key === 'string'
        ? key
        : typeof item?.name === 'string'
          ? `“${item.name}”`
          : typeof item?.display === 'string'
            ? `“${item.display}”`
            : `item ${key + 1}`
    return {
      at: ref.pointer,
      edit: pick('edit'),
      copy: policy ? undefined : pick('copy'),
      remove: () =>
        change(
          removeItem(text, setting, key),
          `Removed ${name} from ${setting.entry.label} in the draft.`,
          setting.entry.id,
          setting.entry.node,
        ),
    }
  }
  const value = valueSettingOf(catalog.settings, r.EntryId)
  if (!value) return undefined
  return {
    at: value.entry.id,
    edit: pick('edit'),
    remove: () =>
      change(
        setValues(text, [[value.entry.id, undefined]]),
        `Left ${value.entry.label} out of the draft.`,
        value.entry.id,
        value.entry.node,
      ),
  }
}

/** Edit, Duplicate and Remove, in that order. */
function ItemCommands({ actions, compact }: { actions: Actions; compact?: boolean }) {
  const label = (s: string) => (compact ? <span className="sr-only">{s}</span> : s)
  return (
    <span className="flex shrink-0 items-center">
      {actions.edit && (
        <Command icon={<Edit20Regular />} onClick={actions.edit}>
          {label('Edit')}
        </Command>
      )}
      {actions.copy && (
        <Command icon={<CopyAdd20Regular />} onClick={actions.copy}>
          {label('Duplicate')}
        </Command>
      )}
      <Command icon={<Delete20Regular />} onClick={actions.remove}>
        {label('Remove')}
      </Command>
    </span>
  )
}

/** One setting: a row in its area's box, collapsed to its heading until opened. */
function SettingGroup({
  group,
  open,
  focus,
  actions,
  rowActions,
  depth = 0,
}: {
  group: RowGroup
  /** How many collections the item sits inside, indented that far. */
  depth?: number
  open: boolean
  focus?: Focus
  /** On the first group of each item: edit, copy or remove it. */
  actions?: Actions
  /** For rows with no heading, each a setting set in place: the actions for a row's setting. */
  rowActions?: (r: ReportRow) => Actions | undefined
}) {
  if (group.heading.length === 0)
    return (
      <div className="px-4 py-1.5">
        <SettingRows group={group} focus={focus} actions={rowActions} />
      </div>
    )
  return (
    <Collapsible defaultOpen={open}>
      <div className="has-[[data-state=open]]:bg-muted flex items-center pr-2">
        <CollapsibleTrigger
          className="group hover:bg-accent flex min-w-0 flex-1 items-center gap-2 px-3 py-2.5 text-left text-sm font-semibold transition-colors"
          style={depth ? { paddingLeft: `${0.75 + depth * 1.25}rem` } : undefined}
        >
          <ChevronRight16Regular className="text-muted-foreground shrink-0 transition-transform group-data-[state=open]:rotate-90" />
          {group.heading.join(' / ')}
          {group.rows.some((r) => r.Draft) && <DraftBadge />}
        </CollapsibleTrigger>
        {actions && <ItemCommands actions={actions} />}
      </div>
      <CollapsibleContent className="px-4 pt-1 pb-2 pl-9">
        <SettingRows group={group} focus={focus} />
      </CollapsibleContent>
    </Collapsible>
  )
}

type Permissions = NonNullable<GpoDefinition['permissions']>

/** Each principal's line, as where it is and its level, keyed by SID. */
const linesOf = (p: Permissions) =>
  new Map([
    ...p.securityFiltering.map((x) => [x.sid.toUpperCase(), 'filtering'] as const),
    ...p.delegation.map((d) => [d.principal.sid.toUpperCase(), `delegation:${d.level}`] as const),
    ...(p.custom ?? []).map((c) => [c.principal.sid.toUpperCase(), 'custom'] as const),
  ])

/** Whether a principal's line is new or changed in the draft, so tinted as unsaved settings are. */
function unsavedLine(saved: Permissions, now: Permissions) {
  const before = linesOf(saved)
  const after = linesOf(now)
  return (sid: string) => after.get(sid.toUpperCase()) !== before.get(sid.toUpperCase())
}

/** Laid out by the Studio from the draft, not yet by GPOHammer (D34). */
function DraftBadge() {
  return <span className="bg-brand-tint text-brand-fg ml-1 rounded-full px-2 text-[11px] font-semibold">Draft</span>
}

function SettingRows({
  group,
  focus,
  actions,
}: {
  group: RowGroup
  focus?: Focus
  actions?: (r: ReportRow) => Actions | undefined
}) {
  return (
    <Table>
      <TableBody>
        {group.rows.map((r, i) => (
          <TableRow
            // A permission table's and a certificate's rows share their value's pointer.
            key={`${r.Pointer} ${r.Label} ${i}`}
            data-focus={focused(r, focus) || undefined}
            // A pick from Add GPO setting tints its rows; a change tints only its unsaved rows.
            className={cn(
              'last:border-0 hover:bg-transparent',
              !focus?.note && 'data-[focus=true]:bg-brand-tint',
              r.Unsaved && 'bg-brand-tint',
            )}
          >
            <TableCell className="text-label w-2/5 py-1.5 pl-0 align-top font-semibold whitespace-normal">
              {r.Label}
              {r.Draft && group.heading.length === 0 && <DraftBadge />}
            </TableCell>
            <TableCell
              className={cn(
                'py-1.5 font-mono text-[13px] whitespace-pre-wrap',
                r.IsDefault && 'text-muted-foreground italic',
              )}
            >
              {r.Display}
            </TableCell>
            {actions && (
              <TableCell className="w-0 py-0 pr-0 align-top">
                {(() => {
                  const a = first(actions(r), i > 0 ? actions(group.rows[i - 1]) : undefined)
                  return a && <ItemCommands actions={a} compact />
                })()}
              </TableCell>
            )}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/**
 * GPMC's Delegation tab (D45): every group or user with a permission on the GPO. Those in Delegation
 * can be changed or removed, and one added; those in Security Filtering show the Read it gives them
 * (changed on the Scope tab), and Custom ones are shown as they are.
 */
function DelegationTab({
  gpo,
  text,
  accounts,
  toScope,
  change,
  saved,
}: {
  /** The GPO as its draft has it. */
  gpo: GpoDefinition
  /** Its permissions as saved, to tint the lines the draft adds or changes. */
  saved: Permissions
  text: string
  accounts: Account[]
  /** Opens the Scope tab, where Security Filtering is changed. */
  toScope: () => void
  change: (text: string, note: string) => void
}) {
  const p = permissionsOf(gpo)
  const unsaved = unsavedLine(saved, p)
  const [dialog, setDialog] = useState<false | { editing?: { principal: Principal; level: DelegationLevel } }>(false)
  const rows = [
    ...p.securityFiltering.map((x) => ({
      principal: x,
      allowed: 'Read (from Security Filtering)',
      level: undefined,
      filtering: true,
    })),
    ...p.delegation.map((d) => ({ principal: d.principal, allowed: levelLabel(d.level), level: d.level })),
    ...(p.custom ?? []).map((c) => ({ principal: c.principal, allowed: 'Custom', level: undefined })),
  ].sort((a, b) => a.principal.name.localeCompare(b.principal.name))
  return (
    <div className="space-y-5">
      <Section
        title="Groups and users"
        count={rows.length}
        flag={
          <span className="ml-auto">
            <Command icon={<PersonAdd20Regular />} onClick={() => setDialog({})}>
              Add…
            </Command>
          </span>
        }
      >
        <Box>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>SID</TableHead>
                <TableHead>Allowed Permissions</TableHead>
                <TableHead className="w-0" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ principal, allowed, level, ...r }) => (
                <TableRow
                  key={principal.sid}
                  className={cn(unsaved(principal.sid) && 'bg-brand-tint hover:bg-brand-tint-hover')}
                >
                  <TableCell>{principal.name}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{principal.sid}</TableCell>
                  <TableCell className={cn(!level && 'text-muted-foreground')}>{allowed}</TableCell>
                  <TableCell className="w-0 py-0 pr-1">
                    {'filtering' in r && (
                      <button
                        type="button"
                        className="text-brand-fg rounded px-2 py-1 text-xs whitespace-nowrap hover:underline"
                        onClick={toScope}
                        title="Security Filtering is changed on the Scope tab"
                      >
                        Change on the Scope tab
                      </button>
                    )}
                    {level && (
                      <ItemCommands
                        compact
                        actions={{
                          at: principal.sid,
                          edit: () => setDialog({ editing: { principal, level } }),
                          remove: () =>
                            change(
                              removeDelegate(text, principal.sid),
                              `Removed ${principal.name} from Delegation in the draft.`,
                            ),
                        }}
                      />
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      </Section>
      {readWarning(p) && <Note tone="warn">{readWarning(p)}</Note>}
      {controlWarning(p) && <Note tone="warn">{controlWarning(p)}</Note>}
      {p.denyApply.length > 0 && (
        <Box>
          <Fields items={[['Deny Apply group policy', p.denyApply.map((x) => x.name).join(', ')]]} />
        </Box>
      )}
      {dialog && (
        <DelegateDialog
          gpoName={gpo.name}
          permissions={p}
          accounts={accounts}
          editing={dialog.editing}
          close={() => setDialog(false)}
          done={(principal, level) => {
            setDialog(false)
            change(
              dialog.editing ? setDelegateLevel(text, principal.sid, level) : addDelegate(text, principal, level),
              dialog.editing
                ? `Gave ${principal.name} ${levelLabel(level)} in the draft.`
                : `Added ${principal.name} with ${levelLabel(level)} in the draft.`,
            )
          }}
        />
      )}
    </div>
  )
}
