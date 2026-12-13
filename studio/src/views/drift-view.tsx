// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The drift view (B3, DESIGN.md § 9): a plan's run result, grouped by definition, side and part,
// each drift item with its action and current → desired; unbound GPOs on one line; a refusal shown
// with its category and message (D12). The plan comes from a file: a PR's plan artifact, or a plan run
// with `-Output Json` (B4). The Studio never runs a plan.
import { useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Dismiss20Regular, DocumentArrowUp20Regular, Pulse20Regular } from '@fluentui/react-icons'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { loadCatalog } from '@/policy/catalog'
import {
  groupDrift,
  partLabel,
  readPlan,
  summarize,
  unboundGpos,
  valueText,
  type DefinitionGroup,
} from '@/policy/drift'
import type { Policy } from '@/policy/load'
import type { DriftItem, ReferenceGpo, Run } from '@/generated/result'
import { cn } from '@/lib/utils'
import { Blade, Box, Command, Fields, Muted, Note, Section } from './common'
import type { Selection } from './selection'

/** A plan the Studio has open: the run, and the file it came from. */
export type OpenPlan = { run: Run; file: string }

/** An example plan the dev server offers (never in a production build). */
export type ExamplePlan = { name: string; load: () => Promise<string> }

const ACTION_TONE: Record<DriftItem['Action'], string> = {
  Add: 'bg-ok-tint text-ok',
  Change: 'bg-warn-tint text-warn',
  Remove: 'bg-bad-tint text-bad',
  Import: 'bg-muted text-muted-foreground',
  Unbind: 'bg-brand-tint text-brand-fg',
}

const ActionBadge = ({ action }: { action: DriftItem['Action'] }) => (
  <span className={cn('rounded-full px-2 py-0.5 text-[11px] font-semibold', ACTION_TONE[action])}>{action}</span>
)

export function DriftView({
  policy,
  plan,
  setPlan,
  go,
  examples,
}: {
  policy: Policy
  plan: OpenPlan | undefined
  setPlan: (p: OpenPlan | undefined) => void
  go: (s: Selection) => void
  examples?: ExamplePlan[]
}) {
  const input = useRef<HTMLInputElement>(null)
  const [problem, setProblem] = useState<{ file: string; message: string; errors?: string[] }>()

  function open(text: string, file: string) {
    const read = readPlan(text)
    if (read.ok) {
      setProblem(undefined)
      setPlan({ run: read.run, file })
    } else setProblem({ file, message: read.message, errors: read.errors })
  }

  const commands = (
    <>
      <Command icon={<DocumentArrowUp20Regular />} onClick={() => input.current?.click()}>
        Open a plan…
      </Command>
      {plan && (
        <Command icon={<Dismiss20Regular />} onClick={() => setPlan(undefined)}>
          Close plan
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
      icon={<Pulse20Regular />}
      title="Drift"
      kind={plan ? `${plan.run.Mode} · ${plan.file}` : 'What a plan found between the declarations and the domain'}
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
        {plan ? (
          <PlanBody run={plan.run} policy={policy} go={go} />
        ) : (
          <NoPlan examples={examples} open={open} pick={() => input.current?.click()} />
        )}
      </div>
    </Blade>
  )
}

function NoPlan({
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
      <Note tone="info" title="No plan open.">
        The Studio shows drift from a plan's run result; it never runs a plan itself. Open one, or drop it here:
      </Note>
      <ul className="text-muted-foreground list-disc space-y-1 pl-6 text-sm">
        <li>
          a pull request's plan artifact: <code className="text-foreground">gh run download &lt;run&gt;</code>
        </li>
        <li>
          a plan you run:{' '}
          <code className="text-foreground">
            Invoke-GpoHammer -Mode Plan -Path policy | ConvertTo-ResultJson &gt; plan.json
          </code>
        </li>
      </ul>
      <div className="flex flex-wrap gap-2">
        <button className="bg-brand rounded-md px-3 py-1.5 text-sm font-semibold text-white" onClick={pick}>
          Open a plan…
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

function PlanBody({ run, policy, go }: { run: Run; policy: Policy; go: (s: Selection) => void }) {
  const catalog = useQuery({ queryKey: ['catalog'], queryFn: loadCatalog, staleTime: Infinity }).data
  const summary = summarize(run)
  const drift = groupDrift(run.Drift)
  const remaining = run.Mode === 'Apply' ? groupDrift(run.Remaining) : []
  const unbound = unboundGpos(run.Drift)
  const label = (part: string) => partLabel(part, catalog)
  const known = new Set(policy.gpos.map((g) => g.definition))

  return (
    <>
      <Note tone={summary.tone} title={summary.headline}>
        {summary.detail}
      </Note>
      {run.Refusal && (
        <Note tone="bad" title={`Refused: ${run.Refusal.Category}`}>
          <span className="whitespace-pre-wrap">{run.Refusal.Message}</span>
        </Note>
      )}
      {(run.Note ?? []).map((n, i) => (
        <Note key={i} tone="info" title="GPOHammer notes">
          {n}
        </Note>
      ))}

      {drift.map((d) => (
        <DefinitionSection key={`${d.kind}:${d.definition}`} group={d} label={label} known={known} go={go} />
      ))}

      {remaining.length > 0 && (
        <Section title="Remaining after apply" count={remaining.reduce((n, d) => n + d.count, 0)}>
          <div className="space-y-4">
            {remaining.map((d) => (
              <DefinitionSection key={`r:${d.kind}:${d.definition}`} group={d} label={label} known={known} go={go} />
            ))}
          </div>
        </Section>
      )}

      {unbound.length > 0 && (
        <details className="border-divider rounded-xl border px-4 py-2.5 text-sm">
          <summary className="cursor-pointer">
            <span className="font-semibold">
              {unbound.length} unbound GPO{unbound.length === 1 ? '' : 's'}
            </span>{' '}
            <span className="text-muted-foreground">
              in the domain, bound by no definition. Plan counts them as drift; apply refuses while one exists unless
              -AllowUnboundGpo is passed.
            </span>
          </summary>
          <ul className="mt-2 columns-1 gap-6 sm:columns-2 lg:columns-3">
            {unbound.map((u) => (
              <li key={u.id} className="truncate py-0.5" title={u.id}>
                {u.name}
              </li>
            ))}
          </ul>
        </details>
      )}

      {(run.Reference?.length ?? 0) > 0 && <ReferenceSection rows={run.Reference!} known={known} go={go} />}

      <Section title="Run">
        <Box>
          <Fields
            items={[
              ['Mode', run.Mode],
              ['Outcome', `${run.Outcome} (exit ${run.ExitCode})`],
              ['Domain controller', run.Server ?? '—'],
              ['Policy folder', run.Path],
              ['Working mode', run.WorkingMode ?? '—'],
              ['Bindings', `${run.Binding.length}`],
              ...(run.Mode === 'Apply' ? ([['Writes', `${run.Write.length}`]] as [string, ReactNode][]) : []),
            ]}
          />
        </Box>
      </Section>
    </>
  )
}

/** Plan's references section: GPOs GPOHammer tracks but does not manage; never drift (decision 572). */
function ReferenceSection({
  rows,
  known,
  go,
}: {
  rows: ReferenceGpo[]
  known: Set<string>
  go: (s: Selection) => void
}) {
  const refused = rows.filter((r) => r.Kind === 'refused').length
  return (
    <Section title="Reference GPOs" count={rows.length}>
      <div className="space-y-3">
        <Muted className="text-sm">
          {refused} refused, {rows.length - refused} chosen. Plan compares none of their settings and counts none as
          drift.
        </Muted>
        <Box>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-24">Kind</TableHead>
                <TableHead>GPO</TableHead>
                <TableHead>Version (computer, user)</TableHead>
                <TableHead>Notes</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.Definition}>
                  <TableCell className="align-top">{r.Kind}</TableCell>
                  <TableCell className="align-top whitespace-normal">
                    {known.has(r.Definition) ? (
                      <button
                        className="text-brand-fg hover:underline"
                        onClick={() => go({ kind: 'gpo', definition: r.Definition })}
                      >
                        {r.Name}
                      </button>
                    ) : (
                      r.Name
                    )}
                    <Muted className="mt-0.5">{r.Definition}</Muted>
                    {r.Kind === 'refused'
                      ? r.Part.map((p, i) => (
                          <Muted key={i} className="mt-0.5">
                            {p.Part}: {p.Reason}
                          </Muted>
                        ))
                      : r.Note && <Muted className="mt-0.5">{r.Note}</Muted>}
                  </TableCell>
                  <TableCell className="align-top">
                    {r.Computer}, {r.User}
                  </TableCell>
                  <TableCell className="align-top whitespace-normal">
                    {r.Notice.length === 0 ? (
                      <Muted>—</Muted>
                    ) : (
                      <ul className="space-y-1">
                        {r.Notice.map((n) => (
                          <li key={n.Code} title={n.Code}>
                            {n.Text}
                          </li>
                        ))}
                      </ul>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      </div>
    </Section>
  )
}

function DefinitionSection({
  group,
  label,
  known,
  go,
}: {
  group: DefinitionGroup
  label: (part: string) => string
  known: Set<string>
  go: (s: Selection) => void
}) {
  const isGpo = group.kind === 'gpo'
  const here = isGpo && known.has(group.definition)
  const title = here ? (
    <button className="text-brand-fg hover:underline" onClick={() => go({ kind: 'gpo', definition: group.definition })}>
      {group.definition}
    </button>
  ) : (
    group.definition
  )
  return (
    <Section
      title={
        <>
          {title}
          <span className="text-muted-foreground text-sm font-normal">({group.kind})</span>
        </>
      }
      count={group.count}
      flag={isGpo && !here ? <Muted>not in this folder</Muted> : undefined}
    >
      <div className="space-y-3">
        {group.sides.map((s) => (
          <Box key={s.side}>
            <div className="border-divider bg-subtle border-b px-4 py-2 text-sm font-semibold">{s.side}</div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-24">Action</TableHead>
                  <TableHead>Setting</TableHead>
                  <TableHead>Current</TableHead>
                  <TableHead>Desired</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {s.parts.flatMap((p) => [
                  <TableRow key={`h:${p.part}`} className="hover:bg-transparent">
                    <TableCell colSpan={4} className="text-label pt-3 text-xs font-semibold" title={p.part}>
                      {label(p.part)}
                    </TableCell>
                  </TableRow>,
                  ...p.items.map((d, i) => <ItemRow key={`${p.part}:${i}`} item={d} />),
                ])}
              </TableBody>
            </Table>
          </Box>
        ))}
      </div>
    </Section>
  )
}

function ItemRow({ item }: { item: DriftItem }) {
  const current = valueText(item.CurrentText, item.Current)
  const desired = valueText(item.DesiredText, item.Desired)
  const note = [item.Cleanup, item.Note].filter(Boolean).join(' ')
  return (
    <TableRow>
      <TableCell className="align-top">
        <ActionBadge action={item.Action} />
      </TableCell>
      <TableCell className="align-top whitespace-normal">
        {valueText(null, item.Subject)}
        {note && <Muted className="mt-0.5">{note}</Muted>}
      </TableCell>
      <TableCell
        className={cn(
          'align-top font-mono text-[13px] wrap-anywhere whitespace-normal',
          !current && 'text-muted-foreground',
        )}
      >
        {current || '—'}
      </TableCell>
      <TableCell
        className={cn(
          'align-top font-mono text-[13px] wrap-anywhere whitespace-normal',
          !desired && 'text-muted-foreground',
        )}
      >
        {desired || '—'}
      </TableCell>
    </TableRow>
  )
}
