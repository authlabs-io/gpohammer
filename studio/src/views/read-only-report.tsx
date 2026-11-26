// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A settings report to read, not edit: a blueprint's (R11). The GPO's Settings tab lays out the same
// rows with its edit commands (gpo-view.tsx); this keeps to GPMC's sections, settings and rows.
import { useState } from 'react'
import { ArrowCollapseAll20Regular, ArrowExpandAll20Regular, ChevronRight16Regular } from '@fluentui/react-icons'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Table, TableBody, TableCell, TableRow } from '@/components/ui/table'
import { cn } from '@/lib/utils'
import { groupRows, settingsSides, type ReportRow, type RowGroup } from '@/policy/report'
import { sideEnabled, type GpoStatus } from '@/policy/status'
import { Command, Muted, Section } from './common'

/** The rows GPMC shows on a GPO's Scope and Delegation tabs: who the GPO applies to, who edits it. */
const PERMISSIONS = /^Group Policy Objects > (Scope|Delegation)$/

export function ReadOnlyReport({ rows, status }: { rows: ReportRow[]; status: GpoStatus }) {
  // Every area and setting opens at first; Collapse all closes them (by remounting them).
  const [all, setAll] = useState({ open: true, n: 0 })
  const permissions = rows.filter((r) => PERMISSIONS.test(r.Gpmc))
  return (
    <div className="space-y-5">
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
          {!sideEnabled(status, side) && (
            <Muted className="mb-3 block text-sm">Disabled: clients skip these settings.</Muted>
          )}
          {sections.length === 0 ? (
            <Muted className="text-sm">No settings defined.</Muted>
          ) : (
            <div className="space-y-3">
              {sections.map((sec) => (
                <Area key={`${sec.node}-${all.n}`} title={sec.path.join(' > ')} groups={sec.groups} open={all.open} />
              ))}
            </div>
          )}
        </Section>
      ))}
      {permissions.length > 0 && (
        <Section title="Security Filtering and Delegation">
          <Area
            key={`permissions-${all.n}`}
            title="Group Policy Objects > Scope and Delegation"
            groups={groupRows(permissions)}
            open={all.open}
          />
        </Section>
      )}
    </div>
  )
}

function Area({ title, groups, open }: { title: string; groups: RowGroup[]; open: boolean }) {
  return (
    <Collapsible defaultOpen={open}>
      <CollapsibleTrigger className="group hover:bg-accent -ml-1 flex items-center gap-1 rounded-md px-1 py-1 text-left text-sm font-semibold">
        <ChevronRight16Regular className="text-muted-foreground transition-transform group-data-[state=open]:rotate-90" />
        {title}
      </CollapsibleTrigger>
      <CollapsibleContent className="border-divider bg-card divide-divider mt-2 divide-y overflow-hidden rounded-xl border">
        {groups.map((group, i) =>
          group.heading.length === 0 ? (
            <div key={i} className="px-4 py-1.5">
              <Rows rows={group.rows} />
            </div>
          ) : (
            <Collapsible key={i} defaultOpen={open}>
              <CollapsibleTrigger className="group hover:bg-accent data-[state=open]:bg-muted flex w-full min-w-0 items-center gap-2 px-3 py-2.5 text-left text-sm font-semibold transition-colors">
                <ChevronRight16Regular className="text-muted-foreground shrink-0 transition-transform group-data-[state=open]:rotate-90" />
                {group.heading.join(' / ')}
              </CollapsibleTrigger>
              <CollapsibleContent className="px-4 pt-1 pb-2 pl-9">
                <Rows rows={group.rows} />
              </CollapsibleContent>
            </Collapsible>
          ),
        )}
      </CollapsibleContent>
    </Collapsible>
  )
}

function Rows({ rows }: { rows: ReportRow[] }) {
  return (
    <Table>
      <TableBody>
        {rows.map((r) => (
          <TableRow key={r.Pointer + r.Label} className="last:border-0 hover:bg-transparent">
            <TableCell className="text-label w-2/5 py-1.5 pl-0 align-top font-semibold whitespace-normal">
              {r.Label}
            </TableCell>
            <TableCell
              className={cn(
                'py-1.5 font-mono text-[13px] whitespace-pre-wrap',
                r.IsDefault && 'text-muted-foreground italic',
              )}
            >
              {r.Display}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
