// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A reference GPO's page (decision 572 item 10): what GPOHammer tracks of it, not settings. GPOHammer
// manages only its identity and links; the kind, note, refused parts, versions and WMI filter are shown,
// with the open plan's notes. Its two actions write no file: they show the command to copy.
import { useState } from 'react'
import { ArrowUndo20Regular, Copy20Regular, DocumentLock20Regular, Dismiss20Regular } from '@fluentui/react-icons'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { ReferenceGpo } from '@/generated/result'
import { linksOf, type LoadedGpo, type Policy } from '@/policy/load'
import { manageAgainCommand, stopManagingCommand } from '@/policy/reference-commands'
import { scopeName } from '@/policy/scopes'
import { Blade, Box, Command, Fields, Muted, Note, Script, Section } from './common'
import type { OpenPlan } from './drift-view'
import type { Selection } from './selection'

const copy = (text: string) => void navigator.clipboard?.writeText(text)

/** Stop managing: the command to copy, with an optional note. The Studio writes no file for it. */
export function StopManagingPanel({ definition, initialNote }: { definition: string; initialNote?: string }) {
  const [note, setNote] = useState(initialNote ?? '')
  return (
    <Section title="Stop managing">
      <div className="space-y-2">
        <Muted className="text-sm">
          Run this command; it records the GPO as left alone on purpose, and GPOHammer stops managing its settings. The
          Studio writes no file for it.
        </Muted>
        <input
          aria-label="Note"
          className="border-divider w-full rounded-md border px-2 py-1 text-sm"
          placeholder="Why it is left alone (optional)"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
        <Script text={stopManagingCommand(definition, note)} />
      </div>
    </Section>
  )
}

export function ReferenceView({
  policy,
  g,
  go,
  plan,
}: {
  policy: Policy
  g: LoadedGpo
  go: (s: Selection) => void
  /** The plan the Drift view has open, for this reference's notes. */
  plan?: OpenPlan
}) {
  const ref = g.gpo.reference!
  const links = linksOf(policy, g.definition)
  const filter = ref.wmiFilter ? policy.wmiFilters.find((f) => f.definition === ref.wmiFilter) : undefined
  const row: ReferenceGpo | undefined = plan?.run.Reference?.find((r) => r.Definition === g.definition)
  const [action, setAction] = useState<'stop' | 'manage'>()
  const manageText = g.guid
    ? manageAgainCommand(g.guid, ref.kind)
    : '# This GPO has no binding yet; run apply first, then import it by its GUID.'
  return (
    <Blade
      crumbs={[{ label: policy.source }, { label: 'Group Policy Objects', go: () => go({ kind: 'gpos' }) }]}
      icon={<DocumentLock20Regular />}
      title={g.gpo.name}
      kind={`Reference GPO (${ref.kind})`}
      commands={
        <>
          <Command icon={<ArrowUndo20Regular />} onClick={() => setAction(action === 'manage' ? undefined : 'manage')}>
            Manage again
          </Command>
          {ref.kind === 'refused' && (
            <Command icon={<Dismiss20Regular />} onClick={() => setAction(action === 'stop' ? undefined : 'stop')}>
              Stop managing
            </Command>
          )}
          {g.guid && (
            <Command icon={<Copy20Regular />} onClick={() => copy(g.guid!)}>
              Copy unique ID
            </Command>
          )}
          <Command icon={<Copy20Regular />} onClick={() => copy(g.definition)}>
            Copy definition name
          </Command>
        </>
      }
    >
      <div className="enter space-y-5 px-6 py-4">
        <Note tone="info" title="GPOHammer does not manage this GPO's settings.">
          {ref.kind === 'refused'
            ? 'Import could not read all of it, so it is left as it is in the domain. Apply never writes it; plan only reports notes.'
            : 'It was left alone on purpose. Apply never writes it; plan only reports notes.'}
        </Note>
        {action === 'stop' && <StopManagingPanel definition={g.definition} initialNote={ref.note} />}
        {action === 'manage' && (
          <Section title="Manage again">
            <div className="space-y-2">
              <Muted className="text-sm">
                Run this command; it reads the GPO from the domain and writes it as a managed definition. The Studio
                writes no file for it.
              </Muted>
              <Script text={manageText} />
            </div>
          </Section>
        )}
        <Section title="Details">
          <Box>
            <Fields
              items={[
                ['Display name', g.gpo.name],
                ['Definition name', g.definition],
                ['Unique ID', g.guid ?? 'Not yet created'],
                [
                  'Kind',
                  ref.kind === 'refused' ? 'Refused: import could not read it' : 'Chosen: left alone on purpose',
                ],
                ['Note', ref.note ?? '—'],
                ['Version (computer, user)', `${ref.version.computer}, ${ref.version.user}`],
                [
                  'WMI filter',
                  ref.wmiFilter ? (
                    filter ? (
                      <button
                        key="w"
                        className="text-brand-fg hover:underline"
                        onClick={() => go({ kind: 'wmi', definition: filter.definition })}
                      >
                        {filter.filter.name}
                      </button>
                    ) : (
                      ref.wmiFilter
                    )
                  ) : (
                    '—'
                  ),
                ],
                ...(ref.refused
                  ? ([['Refused by', `${ref.refused.by}, on ${ref.refused.on}`]] as [string, string][])
                  : []),
              ]}
            />
          </Box>
        </Section>
        {ref.refused && (
          <Section title="Refused parts" count={ref.refused.parts.length}>
            <Box>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Part</TableHead>
                    <TableHead>At</TableHead>
                    <TableHead>Reason</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {ref.refused.parts.map((p, i) => (
                    <TableRow key={i}>
                      <TableCell className="align-top font-mono text-[13px] whitespace-normal">{p.part}</TableCell>
                      <TableCell className="align-top whitespace-normal">{p.at}</TableCell>
                      <TableCell className="align-top whitespace-normal">{p.reason}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          </Section>
        )}
        <Section title="Plan notes" count={row?.Notice.length ?? 0}>
          {!plan ? (
            <Muted className="text-sm">Open a plan in Drift to see its notes for this GPO.</Muted>
          ) : !row || row.Notice.length === 0 ? (
            <Muted className="text-sm">The open plan has no notes for this GPO.</Muted>
          ) : (
            <div className="space-y-2">
              {row.Notice.map((n) => (
                <Note key={n.Code} tone="warn" title={n.Code}>
                  {n.Text}
                </Note>
              ))}
            </div>
          )}
        </Section>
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
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {links.map((l) => (
                    <TableRow key={`${l.scope}-${l.order}`}>
                      <TableCell title={l.scope}>{scopeName(l.scope)}</TableCell>
                      <TableCell>{l.order}</TableCell>
                      <TableCell>{l.link.noOverride ? 'Yes' : 'No'}</TableCell>
                      <TableCell>{l.link.enabled ? 'Yes' : 'No'}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          )}
        </Section>
      </div>
    </Blade>
  )
}
