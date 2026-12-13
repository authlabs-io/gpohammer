// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPO blueprints (D29): the list in blueprints/, one blueprint's placeholders and file, and the two
// ways across: Import (a blueprint into a GPO definition) and Convert to blueprint (a GPO definition
// into a blueprint). Both are GPOHammer's commands, which look accounts up in the domain; the Studio
// fills them in for the admin to run from the root of the clone.
import { useMemo, useState, type ReactNode } from 'react'
import { ArrowExport20Regular, ArrowImport20Regular, BookTemplate20Regular } from '@fluentui/react-icons'
import { parse } from 'yaml'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { ErrorObject } from 'ajv'
import { Button } from '@/components/ui/button'
import { checkBlueprint, checkExportRequest, checkImportRequest } from '@/lib/schemas'
import { saveFile } from '@/policy/save'
import {
  BLUEPRINTS,
  exportCommand,
  exportRequest,
  exportRequestPath,
  fillBlueprint,
  importCommand,
  importRequest,
  importRequestPath,
  isHint,
  KIND_LABEL,
  noRequestWords,
  placeholdersOf,
  type LoadedBlueprint,
} from '@/policy/blueprints'
import { describeErrors, type LoadedGpo, type Policy } from '@/policy/load'
import type { PolicySource } from '@/policy/source'
import { Blade, Box, Command, Fields, FreshnessNote, Note, Script, Section } from './common'
import { ReadOnlyReport } from './read-only-report'
import { useAdmxWords } from './settings-rows'
import { StatusWords } from './status'
import { FluentTabs } from './tabs'
import type { Selection } from './selection'
import { Toggle } from './toggle'
import { useWorkingMode } from './working-mode-context'

type Go = (s: Selection) => void

/**
 * Saves a request into requests/ (made when missing, decision 576; R8, D70), checked against GPOHammer's request schema
 * first. Committed on a branch and proposed, the blueprint-requests workflow carries it out in the
 * domain and commits what it writes to the PR. Never over a request already there.
 */
function SaveRequest({
  source,
  path,
  text,
  check,
}: {
  source?: PolicySource
  path: string
  text: string
  check: (data: unknown) => { ok: true } | { ok: false; errors: ErrorObject[] }
}) {
  const [result, setResult] = useState<{ path: string; ok: boolean; message?: string }>()
  const [saving, setSaving] = useState(false)
  const noRequest = noRequestWords(useWorkingMode())
  const saved = result?.ok && result.path === path
  // Nothing reads requests/ in folder or mirror mode: the command below is the way (decision 576).
  if (noRequest) return null
  return (
    <div className="space-y-2">
      <div className="text-label text-sm font-semibold">Propose it</div>
      <p className="text-muted-foreground text-xs">
        Saves {path} in your clone. Commit it on a branch and open a pull request: the blueprint-requests workflow runs
        GPOHammer in the domain, commits what it writes to the pull request and removes the request, and plan then shows
        what it would do.
      </p>
      {source?.write ? (
        <Button
          disabled={saving || saved}
          onClick={async () => {
            setSaving(true)
            const r = await saveFile(source, path, null, text, (t) => {
              const checked = check(parse(t))
              return checked.ok ? { ok: true } : { ok: false, message: describeErrors(checked.errors).join(' ') }
            })
            setSaving(false)
            setResult({ path, ...r })
          }}
        >
          {saving ? 'Saving…' : saved ? 'Saved' : 'Save request'}
        </Button>
      ) : (
        <Note tone="info">This folder is read only: open a clone’s folder to save a request.</Note>
      )}
      {result && result.path === path && !result.ok && (
        <Note tone="bad" title="Not saved">
          {result.message}
        </Note>
      )}
      {saved && (
        <Note tone="good" title="Saved">
          {path} is in your clone. Commit it on a branch and open a pull request.
        </Note>
      )}
      <pre className="border-divider bg-muted/40 overflow-x-auto rounded-lg border px-3 py-2 font-mono text-[12.5px]">
        {text}
      </pre>
    </div>
  )
}

/**
 * The heading over the command: the other way after Save request in a git mode; in folder and mirror mode
 * the only way, with what the command writes and why there is no request (decision 576).
 */
function RunHeading({ writes }: { writes: string }) {
  const noRequest = noRequestWords(useWorkingMode())
  if (!noRequest) return <div className="text-label text-sm font-semibold">Or run it yourself</div>
  return (
    <div className="space-y-1">
      <div className="text-label text-sm font-semibold">Run it</div>
      <p className="text-muted-foreground text-xs">
        {writes} {noRequest}
      </p>
    </div>
  )
}

/** A labelled control in a dialog. */
const Field = ({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) => (
  <label className="block space-y-1">
    <span className="text-label text-sm font-semibold">{label}</span>
    {children}
    {hint && <span className="text-muted-foreground block text-xs">{hint}</span>}
  </label>
)

export function BlueprintsView({ policy, go, source }: { policy: Policy; go: Go; source?: PolicySource }) {
  const [importing, setImporting] = useState<LoadedBlueprint>()
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<BookTemplate20Regular />}
      title="GPO Blueprints"
      kind={`${policy.blueprints.length} in ${BLUEPRINTS}/`}
    >
      <div className="enter space-y-3 px-6 py-4">
        <p className="text-muted-foreground text-sm">
          A GPO blueprint is a GPO definition made to name no domain: each group, user, computer and domain-specific
          text is a placeholder. Import one to make a GPO definition here; make one from a GPO with Convert to blueprint
          on its page.
        </p>
        {policy.blueprints.length === 0 ? (
          <Note tone="info">
            There are no blueprints in {BLUEPRINTS}/ yet. Open a GPO and choose Convert to blueprint to make one.
          </Note>
        ) : (
          <Box>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Blueprint</TableHead>
                  <TableHead>GPO name</TableHead>
                  <TableHead>Placeholders</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {policy.blueprints.map((b) => {
                  const names = placeholdersOf(b.text).map((p) => p.name)
                  return (
                    <TableRow key={b.name}>
                      <TableCell>
                        <button
                          className="text-brand-fg text-left hover:underline"
                          onClick={() => go({ kind: 'blueprint', name: b.name })}
                        >
                          {b.name}
                        </button>
                      </TableCell>
                      <TableCell>{b.blueprint.name}</TableCell>
                      <TableCell className={names.length ? '' : 'text-muted-foreground'}>
                        {names.length ? names.join(', ') : 'None'}
                      </TableCell>
                      <TableCell className="w-0 py-0">
                        <Command icon={<ArrowImport20Regular />} onClick={() => setImporting(b)}>
                          Import
                        </Command>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </Box>
        )}
      </div>
      {importing && (
        <ImportDialog
          key={importing.name}
          b={importing}
          policy={policy}
          source={source}
          close={() => setImporting(undefined)}
        />
      )}
    </Blade>
  )
}

export function BlueprintView({
  policy,
  b,
  go,
  repo,
}: {
  policy: Policy
  b: LoadedBlueprint
  go: Go
  /** The clone, for its ADMX catalog's option labels (D65). */
  repo: { source: PolicySource; key: string }
}) {
  const [importing, setImporting] = useState(false)
  const header = placeholdersOf(b.text)
  // A stale report is still shown, under its note: a blueprint has no draft to lay out instead.
  const rows = useAdmxWords(b.report?.rows, repo)
  return (
    <Blade
      crumbs={[{ label: policy.source }, { label: 'GPO Blueprints', go: () => go({ kind: 'blueprints' }) }]}
      icon={<BookTemplate20Regular />}
      title={b.name}
      kind="GPO blueprint"
      commands={
        <Command icon={<ArrowImport20Regular />} onClick={() => setImporting(true)}>
          Import
        </Command>
      }
    >
      {!!b.refused?.length && (
        <Note tone="bad" title="GPOHammer refuses this blueprint">
          Validate and Import-GpoBlueprint stop on {b.refused.length === 1 ? 'this' : 'these'} until the file is fixed:
          <ul className="mt-1 list-disc pl-5 font-mono text-[12.5px]">
            {b.refused.map((e, i) => (
              <li key={i}>
                {e.file ? `${e.file}: ` : ''}
                {e.line === null ? '' : `line ${e.line}, column ${e.column}: `}
                {e.message}
              </li>
            ))}
          </ul>
        </Note>
      )}
      <FluentTabs
        initial="placeholders"
        tabs={[
          {
            value: 'placeholders',
            label: 'Placeholders',
            body:
              header.length === 0 ? (
                <Note tone="info">This blueprint has no placeholders: it imports as it is.</Note>
              ) : (
                <Section title="Placeholders" count={header.length}>
                  <Box>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Placeholder</TableHead>
                          <TableHead>Stands for</TableHead>
                          <TableHead>Value in the file</TableHead>
                          <TableHead>What it is for</TableHead>
                          <TableHead>Used at</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {header.map((p) => (
                          <TableRow key={p.name}>
                            <TableCell className="font-semibold">{p.name}</TableCell>
                            <TableCell>{KIND_LABEL[p.kind]}</TableCell>
                            <TableCell className="font-mono text-[13px]">{p.value}</TableCell>
                            <TableCell className={p.description ? '' : 'text-muted-foreground'}>
                              {p.description ?? 'Not described'}
                            </TableCell>
                            <TableCell className="text-muted-foreground font-mono text-xs">
                              {p.usedAt.map((u) => (
                                <div key={u}>{u}</div>
                              ))}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </Box>
                </Section>
              ),
          },
          {
            value: 'settings',
            label: 'Settings',
            body: (
              <div className="space-y-4">
                {b.report ? (
                  <FreshnessNote freshness={b.report.freshness} what="blueprint" />
                ) : (
                  <Note tone="warn" title="No report">
                    {b.reportProblem ??
                      `There is no saved report for this blueprint (reports/blueprints/${b.name}.json). Its file is on the Blueprint file tab.`}
                  </Note>
                )}
                {rows && <ReadOnlyReport rows={rows} status={b.blueprint.status} />}
              </div>
            ),
          },
          {
            value: 'details',
            label: 'Details',
            body: (
              <Box>
                <Fields
                  items={[
                    ['GPO name', b.blueprint.name],
                    ['GPO Status', <StatusWords key="s" status={b.blueprint.status} />],
                    ...(b.blueprint.comment ? [['Comment', b.blueprint.comment] as [string, string]] : []),
                    ['Permissions', b.blueprint.permissions ? 'Carried' : 'Left out: import gives New-GPO’s'],
                    ['WMI filter', b.blueprint.wmiFilter ? 'Carried' : 'None'],
                    ['File', b.path],
                  ]}
                />
              </Box>
            ),
          },
          {
            value: 'file',
            label: 'Blueprint file',
            body: (
              <Box>
                <pre className="overflow-x-auto px-4 py-3 font-mono text-[13px] leading-relaxed">{b.text}</pre>
              </Box>
            ),
          },
        ]}
      />
      {importing && <ImportDialog b={b} policy={policy} source={repo.source} close={() => setImporting(false)} />}
    </Blade>
  )
}

/** Where a placeholder is used, as a hint: the first place, and how many more. */
const usedHint = (usedAt: string[]) =>
  usedAt.length === 0 ? undefined : `Used at ${usedAt[0]}${usedAt.length > 1 ? ` and ${usedAt.length - 1} more` : ''}`

/**
 * Import: the GPO's name and each placeholder's value, then the one command that imports it with
 * them (R7, D59). The blueprint file is never changed: the next admin imports it with their values.
 */
export function ImportDialog({
  b,
  policy,
  source,
  close,
}: {
  b: LoadedBlueprint
  policy: Policy
  source?: PolicySource
  close: () => void
}) {
  const header = useMemo(() => placeholdersOf(b.text), [b.text])
  const [name, setName] = useState(b.blueprint.name)
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(header.map((p) => [p.name, p.value])),
  )
  const [noPermission, setNoPermission] = useState(false)
  const [noWmiFilter, setNoWmiFilter] = useState(false)
  const fields = header.filter((p) => p.kind !== 'cert')
  const check = useMemo(() => checkBlueprint(parse(fillBlueprint(b.text, values))), [b.text, values])
  // Export's hints left as they are: import refuses them (Import-GpoBlueprint's help).
  const hints = fields.filter((p) => isHint(values[p.name] ?? ''))
  const taken = policy.gpos.find((g) => g.gpo.name.toLowerCase() === name.trim().toLowerCase())
  const ready = check.ok && hints.length === 0 && !taken && name.trim() !== ''
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Import {b.name}</DialogTitle>
          <DialogDescription>
            Writes a GPO definition into policy/gpos in your clone with the values below; the blueprint file is not
            changed. GPOHammer looks each group, user and computer up in this domain: propose a request, which the pull
            request’s workflow carries out, or run the command yourself on a machine that can reach the domain.
          </DialogDescription>
        </DialogHeader>
        <div className="max-h-[60vh] space-y-4 overflow-y-auto pr-1">
          <Field
            label="GPO name"
            hint="A new GPO with this name; its definition is named from it. GPOHammer refuses a name a GPO in the repo or the domain already has."
          >
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          {fields.map((p) => (
            <Field
              key={p.name}
              label={`${p.name} · ${KIND_LABEL[p.kind]}${p.description ? `: ${p.description}` : ''}`}
              hint={usedHint(p.usedAt)}
            >
              <Input
                className="font-mono"
                value={values[p.name] ?? ''}
                placeholder={p.kind === 'value' ? 'The text' : 'An account name in this domain'}
                onChange={(e) => setValues({ ...values, [p.name]: e.target.value })}
              />
            </Field>
          ))}
          {header.some((p) => p.kind === 'cert') && (
            <Note tone="info">
              This blueprint names certificate files; they are read from beside it in {BLUEPRINTS}/.
            </Note>
          )}
          {b.blueprint.permissions && (
            <Toggle
              checked={noPermission}
              onChange={setNoPermission}
              label="Leave out permissions"
              on="the GPO gets those New-GPO gives"
              off="the blueprint’s security filtering and delegation"
            />
          )}
          {b.blueprint.wmiFilter && (
            <Toggle
              checked={noWmiFilter}
              onChange={setNoWmiFilter}
              label="Leave out the WMI filter"
              on="the GPO has none"
              off="the blueprint’s"
            />
          )}
          {(!check.ok || hints.length > 0 || taken) && (
            <Note tone="bad" title="Not ready">
              <ul className="list-disc pl-5 text-xs">
                {taken && (
                  <li>
                    {taken.definition} is already named {taken.gpo.name}, so GPOHammer refuses the import: give another
                    name.
                  </li>
                )}
                {hints.map((p) => (
                  <li key={p.name}>
                    {p.name} is still the hint {values[p.name]}: give this domain’s {KIND_LABEL[p.kind].toLowerCase()}.
                  </li>
                ))}
                {!check.ok && describeErrors(check.errors).map((e, i) => <li key={i}>{e}</li>)}
              </ul>
            </Note>
          )}
          {ready && (
            <>
              <SaveRequest
                source={source}
                path={importRequestPath(name.trim())}
                text={importRequest(b, { name: name.trim(), values, noPermission, noWmiFilter })}
                check={checkImportRequest}
              />
              <RunHeading writes={`It reads ${b.path} and writes the GPO definition for ${name.trim()} into policy.`} />
              <Script text={importCommand(b, { name: name.trim(), values, noPermission, noWmiFilter })} />
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

/**
 * Convert to blueprint, from a GPO's page: the Export-GpoBlueprint command for it. A blueprint an
 * earlier export wrote is refreshed with -Update, which keeps its placeholders' descriptions (R12).
 */
export function ConvertDialog({
  g,
  policy,
  source,
  close,
}: {
  g: LoadedGpo
  policy: Policy
  source?: PolicySource
  close: () => void
}) {
  const exists = policy.blueprints.some((b) => b.name === g.definition)
  const [update, setUpdate] = useState(exists)
  const [redact, setRedact] = useState(false)
  const [noPermission, setNoPermission] = useState(false)
  const [noWmiFilter, setNoWmiFilter] = useState(false)
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Convert {g.gpo.name} to a blueprint</DialogTitle>
          <DialogDescription>
            Writes {BLUEPRINTS}/{g.definition}.yaml from this GPO definition, each domain group, user, computer and name
            made a placeholder. GPOHammer looks each one up in the domain: propose a request, which the pull request’s
            workflow carries out, or run the command yourself on a machine that can reach the domain.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          {exists && (
            <Toggle
              checked={update}
              onChange={(v) => {
                setUpdate(v)
                if (v) setRedact(false)
              }}
              label="Update the blueprint"
              on="rewrites it, keeping each placeholder’s name and description"
              off="a new export, which never writes over a file"
            />
          )}
          <Toggle
            checked={redact}
            onChange={update ? undefined : setRedact}
            label="Redact"
            on="placeholders get hints, not this domain’s values"
            off={update ? 'not with Update' : 'placeholders keep this domain’s values'}
          />
          <Toggle
            checked={noPermission}
            onChange={setNoPermission}
            label="Leave out permissions"
            on="import gives New-GPO’s"
            off="security filtering and delegation carried"
          />
          {g.gpo.wmiFilter && (
            <Toggle
              checked={noWmiFilter}
              onChange={setNoWmiFilter}
              label="Leave out the WMI filter"
              on="import gives none"
              off={`${g.gpo.wmiFilter} carried`}
            />
          )}
        </div>
        {exists && !update && (
          <Note tone="warn" title="Already a blueprint">
            {BLUEPRINTS}/{g.definition}.yaml exists, and a new export never writes over a file: turn on Update, or move
            the file first.
          </Note>
        )}
        {!(exists && !update) && (
          <div className="max-h-[50vh] space-y-3 overflow-y-auto pr-1">
            <SaveRequest
              source={source}
              path={exportRequestPath(g.definition)}
              text={exportRequest(g.definition, { update, redact, noPermission, noWmiFilter })}
              check={checkExportRequest}
            />
            <RunHeading writes={`It writes ${BLUEPRINTS}/${g.definition}.yaml, beside policy.`} />
            <Script text={exportCommand(g.definition, { update, redact, noPermission, noWmiFilter })} />
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

export const ConvertCommand = ({ onClick }: { onClick: () => void }) => (
  <Command icon={<ArrowExport20Regular />} onClick={onClick}>
    Convert to blueprint
  </Command>
)
