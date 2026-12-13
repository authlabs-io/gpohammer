// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import { useEffect, useRef, type ReactNode } from 'react'
import {
  Add20Regular,
  CopyAdd20Regular,
  Edit20Regular,
  ErrorCircle20Regular,
  Filter20Regular,
  Folder20Regular,
} from '@fluentui/react-icons'
import { ScopeIcon } from './icons'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  checkLinkOrderText,
  foreignLinkLabel,
  isSiteDn,
  linkKey,
  newLinkOrderText,
  reorderLinks,
  setBlockInheritance,
  setLinkFlag,
  type LinkFile,
} from '@/policy/link-edit'
import { describeErrors, type LoadedLinkOrder, type Policy } from '@/policy/load'
import type { PolicySource } from '@/policy/source'
import { DraftBar, DraftFooter } from './draft-footer'
import { useFileSave } from './use-save'
import { domainName, type ScopeNode } from '@/policy/scopes'
import { Blade, Box, Command, Fields, Note } from './common'
import type { WmiFilterMode } from './new-wmi-filter'
import { StatusFlag } from './status'
import { LinkOrderTable } from './link-order'
import { FluentTabs } from './tabs'
import type { ScopeFocus, Selection } from './selection'
import { Toggle } from './toggle'
import { WorkingModeSection, type Watching } from './apply-status'

type Go = (s: Selection) => void

const Link = ({ onClick, children }: { onClick: () => void; children: ReactNode }) => (
  <button className="text-brand-fg text-left hover:underline" onClick={onClick}>
    {children}
  </button>
)

const Body = ({ children }: { children: ReactNode }) => <div className="enter px-6 py-4">{children}</div>

export function ScopeView({
  policy,
  node,
  go,
  file,
  setText,
  source,
  saved,
  focus,
  notes,
  record,
  watching,
}: {
  /** The policy as the link order drafts have it. */
  policy: Policy
  node: ScopeNode<LoadedLinkOrder>
  go: Go
  /** The scope's link order file to edit; undefined when GPOHammer could not name one. */
  file?: LinkFile
  setText: (text: string) => void
  source: PolicySource
  saved: () => Promise<unknown>
  focus?: ScopeFocus
  /** What each change to the draft did, oldest first. */
  notes: string[]
  /** Records what a change made on this page did, before it is made. */
  record: (note: string) => void
  /** The watcher's last apply as last read and how it looks, for the domain's Details tab (D55, D56). */
  watching: Watching
}) {
  const order = node.item?.order
  const names = new Map(policy.gpos.map((g) => [g.definition, g]))
  const draft = useFileSave(
    file ?? { path: '', read: '' },
    file?.text ?? '',
    setText,
    source,
    saved,
    checkLinkOrderText,
  )
  // The order as the file has it, for each link's place before the draft moved it.
  const checked = file?.read ? checkLinkOrderText(file.read) : undefined
  const read = checked?.ok ? checked.order : undefined
  const was = new Map(read?.links.map((link, i) => [linkKey(link), { at: i + 1, link }]))
  const removed = (read?.links ?? []).filter((l) => !order?.links.some((x) => linkKey(x) === linkKey(l)))
  const edit = (change: (text: string) => string, note: string) => {
    if (!file) return
    record(note)
    draft.edit(change(file.text))
  }
  const gpoName = (gpo: string) => names.get(gpo)?.gpo.name ?? gpo
  // A scope with no file is offered a new one; untouched, it is not a change to save.
  const untouched = file?.read === null && file.text === newLinkOrderText(node.dn)
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<ScopeIcon node={node} />}
      title={node.name}
      kind={node.isDomain ? 'Domain' : node.isSite ? 'Site' : 'Organizational unit'}
    >
      <FluentTabs
        key={focus?.n}
        initial={focus?.tab ?? 'linked'}
        tabs={[
          {
            value: 'linked',
            label: 'Linked Group Policy Objects',
            body: (
              <div className="space-y-3">
                {!order ? (
                  <Note tone="info">
                    This scope has no link order file, so nothing is declared here and GPOHammer does not manage its
                    links. Right-click it in the tree to link a GPO here, which makes its file.
                  </Note>
                ) : (
                  <LinkOrderTable
                    order={order}
                    was={was}
                    gpos={names}
                    open={(definition) => go({ kind: 'gpo', definition })}
                    reorder={(gpos) => edit((t) => reorderLinks(t, gpos), 'Changed the link order in the draft.')}
                    setFlag={(gpo, flag, v) =>
                      edit(
                        (t) => setLinkFlag(t, gpo, flag, v),
                        flag === 'enabled'
                          ? `${v ? 'Enabled' : 'Disabled'} the link to ${gpoName(gpo)} in the draft.`
                          : `${v ? 'Enforced' : 'Stopped enforcing'} the link to ${gpoName(gpo)} in the draft.`,
                      )
                    }
                  />
                )}
              </div>
            ),
          },
          {
            value: 'details',
            label: 'Details',
            body: (
              <div className="space-y-3">
                <Box>
                  <Fields
                    items={[
                      ['Distinguished name', node.dn],
                      ['GUID', node.guid ?? 'Not recorded in policy/scopes.yaml'],
                      ['Domain', domainName(node.dn)],
                      [
                        'Block Inheritance',
                        isSiteDn(node.dn) ? (
                          'Not offered on a site'
                        ) : order ? (
                          <Toggle
                            key="b"
                            checked={!!order.blockInheritance}
                            on="Yes"
                            off="No"
                            onChange={(v) =>
                              edit(
                                (t) => setBlockInheritance(t, v),
                                `${v ? 'Blocked' : 'Stopped blocking'} inheritance in the draft.`,
                              )
                            }
                          />
                        ) : (
                          'Not declared'
                        ),
                      ],
                      ['File', node.item?.path ?? 'None'],
                    ]}
                  />
                </Box>
                {node.isDomain && <WorkingModeSection settings={policy.settings} watching={watching} />}
              </div>
            ),
          },
        ]}
      />
      <DraftFooter>
        {file && !untouched && (
          <DraftBar
            source={source}
            draft={draft}
            notes={notes}
            what={`${node.name}'s link order`}
            fallback={`The draft changes ${node.name}'s link order.`}
            after={[
              removed.length > 0 &&
                `Removed: ${removed.map((l) => (l.gpo === undefined ? foreignLinkLabel(l) : (names.get(l.gpo)?.gpo.name ?? l.gpo))).join(', ')}.`,
              file.read === null && `Save writes ${file.path}.`,
            ]
              .filter(Boolean)
              .join(' ')}
          />
        )}
      </DraftFooter>
    </Blade>
  )
}

const REPORT: Record<string, string> = {
  current: 'text-ok',
  unverified: 'text-warn',
  stale: 'text-bad',
  unreadable: 'text-bad',
  none: 'text-muted-foreground',
}

export function GposView({ policy, go }: { policy: Policy; go: Go }) {
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<Folder20Regular />}
      title="Group Policy Objects"
      kind={`${policy.gpos.length} declared in policy/gpos`}
    >
      <Body>
        <Box>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Definition</TableHead>
                <TableHead>Unique ID</TableHead>
                <TableHead>Report</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {policy.gpos.map((g) => {
                const state = g.report?.freshness.state ?? (g.reportProblem ? 'unreadable' : 'none')
                return (
                  <TableRow key={g.definition}>
                    <TableCell>
                      <Link onClick={() => go({ kind: 'gpo', definition: g.definition })}>{g.gpo.name}</Link>
                      {g.gpo.status && <StatusFlag status={g.gpo.status} />}
                    </TableCell>
                    <TableCell>{g.definition}</TableCell>
                    <TableCell className="text-muted-foreground text-xs">{g.guid ?? 'Not yet created'}</TableCell>
                    <TableCell className={`capitalize ${REPORT[state]}`}>{state}</TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </Box>
      </Body>
    </Blade>
  )
}

/** The WMI filters, each with Edit and Copy as a GPP setting's item has (decision 476). */
export function WmiView({
  policy,
  picked,
  canWrite,
  open,
}: {
  policy: Policy
  /** The filter picked in the tree, shown picked here. */
  picked?: string
  /** Whether the folder can be written: the dialogs write the file at once. */
  canWrite: boolean
  open: (mode: WmiFilterMode) => void
}) {
  const row = useRef<HTMLTableRowElement>(null)
  useEffect(() => row.current?.scrollIntoView({ block: 'nearest' }), [picked])
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<Filter20Regular />}
      title="WMI Filters"
      kind={`${policy.wmiFilters.length} declared in policy/wmi-filters`}
      commands={
        <Command icon={<Add20Regular />} onClick={() => open({ kind: 'new' })} disabled={!canWrite}>
          New
        </Command>
      }
    >
      <Body>
        {policy.wmiFilters.length === 0 ? (
          <Note tone="info">No WMI filters are declared.</Note>
        ) : (
          <Box>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Query</TableHead>
                  <TableHead>
                    <span className="sr-only">Commands</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {policy.wmiFilters.map((w) => (
                  <TableRow
                    key={w.definition}
                    ref={w.definition === picked ? row : undefined}
                    className={w.definition === picked ? 'bg-brand-tint hover:bg-brand-tint-hover' : undefined}
                  >
                    <TableCell title={w.definition}>{w.filter.name}</TableCell>
                    <TableCell className="whitespace-normal">{w.filter.description}</TableCell>
                    <TableCell className="text-xs whitespace-normal">
                      {w.filter.queries.map((q, i) => (
                        <div key={i}>
                          {q.namespace}: {q.query}
                        </div>
                      ))}
                    </TableCell>
                    <TableCell className="w-0">
                      <span className="flex items-center justify-end">
                        <Command
                          icon={<Edit20Regular />}
                          onClick={() => open({ kind: 'edit', filter: w })}
                          disabled={!canWrite}
                        >
                          Edit
                        </Command>
                        <Command
                          icon={<CopyAdd20Regular />}
                          onClick={() => open({ kind: 'copy', from: w })}
                          disabled={!canWrite}
                        >
                          Copy
                        </Command>
                      </span>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
      </Body>
    </Blade>
  )
}

export function ProblemsView({ policy }: { policy: Policy }) {
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<ErrorCircle20Regular />}
      title="Problems"
      kind="Files the Studio could not read. They are left out of the tree until they are fixed."
    >
      <Body>
        <div className="space-y-3">
          {policy.problems.map((p, i) => (
            <Note key={i} tone="bad" title={p.path}>
              {p.message}
              {p.errors && (
                <ul className="mt-1 list-disc pl-5 text-xs">
                  {describeErrors(p.errors).map((e, j) => (
                    <li key={j}>{e}</li>
                  ))}
                </ul>
              )}
            </Note>
          ))}
        </div>
      </Body>
    </Blade>
  )
}
