// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The modeling view (decision 472): a modeling report, read from a file: for a computer and a user,
// the GPOs that apply in precedence, the dropped ones and why, and the settings that win, by GPMC
// path, each GPO and setting linking to its definition. The Studio never runs a modeling report.
import { useRef, useState } from 'react'
import { Dismiss20Regular, DocumentArrowUp20Regular, DataTrending20Regular } from '@fluentui/react-icons'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  gpoName,
  modelingSides,
  readModeling,
  reasonText,
  scopeName,
  type ModelingRow,
  type ModelingSide,
} from '@/policy/modeling'
import type { Policy } from '@/policy/load'
import type { Modeling, ModelingGpo } from '@/generated/result'
import { Blade, Box, Command, Muted, Note, Script, Section } from './common'
import type { ExamplePlan } from './drift-view'
import { gpoTarget, rowRuns, rowTarget } from './modeling-links'
import type { Selection } from './selection'

/** A modeling report the Studio has open, and the file it came from. */
export type OpenModeling = { report: Modeling; file: string }

const COMMAND =
  'Get-ModelingReport -Path policy -Computer <name> -User <name> -Site <site> | ConvertTo-ResultJson | Set-Content modeling.json'

const wmi = (condition: string | null) => (condition ? `if WMI filter "${condition}" is true` : '')

export function ModelingView({
  policy,
  modeling,
  setModeling,
  go,
  examples,
}: {
  policy: Policy
  modeling: OpenModeling | undefined
  setModeling: (m: OpenModeling | undefined) => void
  go: (s: Selection) => void
  examples?: ExamplePlan[]
}) {
  const input = useRef<HTMLInputElement>(null)
  const [problem, setProblem] = useState<{ file: string; message: string; errors?: string[] }>()

  function open(text: string, file: string) {
    const read = readModeling(text)
    if (read.ok) {
      setProblem(undefined)
      setModeling({ report: read.report, file })
    } else setProblem({ file, message: read.message, errors: read.errors })
  }

  const commands = (
    <>
      <Command icon={<DocumentArrowUp20Regular />} onClick={() => input.current?.click()}>
        Open a modeling report…
      </Command>
      {modeling && (
        <Command icon={<Dismiss20Regular />} onClick={() => setModeling(undefined)}>
          Close report
        </Command>
      )}
      <input
        ref={input}
        type="file"
        accept=".json,application/json"
        className="hidden"
        onChange={async (e) => {
          const f = e.target.files?.[0]
          e.target.value = ''
          if (f) open(await f.text(), f.name)
        }}
      />
    </>
  )

  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<DataTrending20Regular />}
      title="Modeling"
      kind={modeling ? modeling.file : 'What applies to a computer and a user, and from which GPO'}
      commands={commands}
    >
      <div
        className="enter space-y-5 px-6 py-4"
        onDragOver={(e) => e.preventDefault()}
        onDrop={async (e) => {
          e.preventDefault()
          const f = e.dataTransfer.files[0]
          if (f) open(await f.text(), f.name)
        }}
      >
        {problem && (
          <Note tone="bad" title={problem.file}>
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
        {modeling ? (
          <ModelingBody report={modeling.report} policy={policy} go={go} />
        ) : (
          <NoModeling examples={examples} open={open} pick={() => input.current?.click()} />
        )}
      </div>
    </Blade>
  )
}

function NoModeling({
  examples,
  open,
  pick,
}: {
  examples?: ExamplePlan[]
  open: (text: string, file: string) => void
  pick: () => void
}) {
  return (
    <div className="space-y-3">
      <Note tone="info" title="No modeling report open.">
        The Studio shows a modeling report; it never runs one itself. Make one, then open it or drop it here:
      </Note>
      <Script text={COMMAND} />
      <div className="flex flex-wrap gap-2">
        <button className="bg-brand rounded-md px-3 py-1.5 text-sm font-semibold text-white" onClick={pick}>
          Open a modeling report…
        </button>
        {examples?.map((x) => (
          <button
            key={x.name}
            className="border-divider hover:bg-subtle rounded-md border px-3 py-1.5 text-sm"
            onClick={async () => open(await x.load(), x.name)}
          >
            Example: {x.name}
          </button>
        ))}
      </div>
    </div>
  )
}

function ModelingBody({ report, policy, go }: { report: Modeling; policy: Policy; go: (s: Selection) => void }) {
  const known = new Set(policy.gpos.map((g) => g.definition))
  const sides = modelingSides(report)
  const subjects = [report.Computer, report.User].filter((s) => s !== null)
  return (
    <>
      {report.Refusal && (
        <Note tone="bad" title={`Refused: ${report.Refusal.Category}`}>
          <span className="whitespace-pre-wrap">{report.Refusal.Message}</span>
        </Note>
      )}
      {report.Note.map((n, i) => (
        <Note key={i} tone="info" title="GPOHammer notes">
          {n}
        </Note>
      ))}
      <Box>
        <dl className="divide-divider divide-y text-sm">
          {subjects.map((s) => (
            <Line key={s.Kind} label={s.Kind} value={`${s.Name} (${scopeName(s.DistinguishedName)}, ${s.Domain})`} />
          ))}
          <Line label="Site" value={report.Site ?? '—'} />
          {report.Loopback && (
            <Line
              label="Loopback"
              value={[`${report.Loopback.Mode} from ${report.Loopback.Gpo}`, wmi(report.Loopback.Condition)]
                .filter(Boolean)
                .join(' ')}
            />
          )}
        </dl>
      </Box>
      {sides.map((s) => (
        <SideSection key={s.side} side={s} known={known} go={go} />
      ))}
      {report.Difference.length > 0 && (
        <Section title="Differs from the domain now" count={report.Difference.length}>
          <Box>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Linked at</TableHead>
                  <TableHead>GPO</TableHead>
                  <TableHead>Difference</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {report.Difference.map((d, i) => (
                  <TableRow key={i}>
                    <TableCell className="align-top whitespace-normal">{scopeName(d.Scope)}</TableCell>
                    <TableCell className="align-top whitespace-normal">{d.Gpo ?? '—'}</TableCell>
                    <TableCell className="align-top whitespace-normal">{d.Text}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        </Section>
      )}
    </>
  )
}

const Line = ({ label, value }: { label: string; value: string }) => (
  <div className="grid grid-cols-[220px_1fr] items-baseline gap-2 px-4 py-2.5">
    <dt className="text-label font-semibold">{label}</dt>
    <dd className="font-mono text-[13px] break-all">{value}</dd>
  </div>
)

function GpoLink({ gpo, known, go }: { gpo: ModelingGpo; known: ReadonlySet<string>; go: (s: Selection) => void }) {
  const target = gpoTarget(gpo, known)
  return target ? (
    <button className="text-brand-fg text-left hover:underline" onClick={() => go(target)}>
      {gpoName(gpo)}
    </button>
  ) : (
    <span>{gpoName(gpo)}</span>
  )
}

function SideSection({
  side,
  known,
  go,
}: {
  side: ModelingSide
  known: ReadonlySet<string>
  go: (s: Selection) => void
}) {
  return (
    <Section title={`${side.side} Configuration`}>
      <div className="space-y-4">
        <Box>
          <div className="border-divider bg-subtle border-b px-4 py-2 text-sm font-semibold">
            GPOs in precedence
            <span className="text-muted-foreground ml-2 text-xs font-normal">{side.applied.length}</span>
          </div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-24">Precedence</TableHead>
                <TableHead>GPO</TableHead>
                <TableHead>Linked at</TableHead>
                <TableHead>Enforced</TableHead>
                <TableHead>Foreign</TableHead>
                <TableHead>WMI filter</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {side.applied.map((g, i) => (
                <TableRow key={i}>
                  <TableCell className="align-top">{g.Precedence}</TableCell>
                  <TableCell className="align-top whitespace-normal">
                    <GpoLink gpo={g} known={known} go={go} />
                  </TableCell>
                  <TableCell className="align-top whitespace-normal">{scopeName(g.Scope)}</TableCell>
                  <TableCell className="align-top">{g.Enforced ? 'Yes' : ''}</TableCell>
                  <TableCell className="align-top">{g.Foreign ? 'Yes' : ''}</TableCell>
                  <TableCell className="align-top whitespace-normal">{g.Condition ?? ''}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
        {side.dropped.length > 0 && (
          <Box>
            <div className="border-divider bg-subtle border-b px-4 py-2 text-sm font-semibold">
              Dropped
              <span className="text-muted-foreground ml-2 text-xs font-normal">{side.dropped.length}</span>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>GPO</TableHead>
                  <TableHead>Linked at</TableHead>
                  <TableHead>Reason</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {side.dropped.map((g, i) => (
                  <TableRow key={i}>
                    <TableCell className="align-top whitespace-normal">
                      <GpoLink gpo={g} known={known} go={go} />
                    </TableCell>
                    <TableCell className="align-top whitespace-normal">{scopeName(g.Scope)}</TableCell>
                    <TableCell className="align-top whitespace-normal">{reasonText(g)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
        <h3 className="text-label text-sm font-semibold">Settings that apply</h3>
        {side.paths.length === 0 ? (
          <Muted className="text-sm">No settings apply.</Muted>
        ) : (
          side.paths.map((p) => (
            <Box key={p.path}>
              <div className="border-divider bg-subtle border-b px-4 py-2 text-sm font-semibold">{p.path}</div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-2/5">Setting</TableHead>
                    <TableHead>Value</TableHead>
                    <TableHead>GPO</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rowRuns(p.rows).flatMap((run, i) => [
                    run.heading && (
                      <TableRow key={`h${i}`} className="hover:bg-transparent">
                        <TableCell colSpan={3} className="text-label pt-3 text-xs font-semibold">
                          {run.heading}
                        </TableCell>
                      </TableRow>
                    ),
                    ...run.rows.map((r, j) => <SettingRow key={`${i}:${j}`} row={r} known={known} go={go} />),
                  ])}
                </TableBody>
              </Table>
            </Box>
          ))
        )}
      </div>
    </Section>
  )
}

function SettingRow({ row, known, go }: { row: ModelingRow; known: ReadonlySet<string>; go: (s: Selection) => void }) {
  const open = () => {
    const target = rowTarget(row, known, Date.now())
    if (target) go(target)
  }
  const condition = wmi(row.Condition)
  return (
    <TableRow>
      <TableCell className="text-label align-top font-semibold whitespace-normal">
        {rowTarget(row, known, 0) ? (
          <button className="text-brand-fg text-left font-semibold hover:underline" onClick={open}>
            {row.Label}
          </button>
        ) : (
          row.Label
        )}
      </TableCell>
      <TableCell className="align-top font-mono text-[13px] wrap-anywhere whitespace-pre-wrap">
        {row.Display}
        {condition && <Muted className="mt-0.5 font-sans">{condition}</Muted>}
      </TableCell>
      <TableCell className="align-top whitespace-normal">{row.Gpo ?? '—'}</TableCell>
    </TableRow>
  )
}
