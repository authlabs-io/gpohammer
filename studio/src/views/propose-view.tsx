// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Propose (B9, D72): what changed in the clone since its last commit, file by file with its diff,
// and the git commands that put it on a branch and open the pull request. The Studio never runs
// git: the admin runs these, and the PR's plan check runs GPOHammer (D15).
import { useEffect, useState } from 'react'
import {
  ArrowClockwise20Regular,
  ArrowLeft20Regular,
  BranchRequest20Regular,
  Copy20Regular,
  Delete20Regular,
  Dismiss20Regular,
  Save20Regular,
} from '@fluentui/react-icons'
import { structuredPatch } from 'diff'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { branchName, commitMessage, proposeCommands, type Change, type Changes } from '@/policy/changes'
import { branchChanged } from '@/policy/git-head'
import type { Policy } from '@/policy/load'
import { readPendingProposals, type PendingProposal } from '@/policy/pending-proposals'
import { buildProposal, invokeLine, newProposalId, proposalPath, saveProposal } from '@/policy/proposal'
import { discardChange, groupChanges, targetChoice } from '@/policy/propose-helpers'
import type { PolicySource } from '@/policy/source'
import { cn } from '@/lib/utils'
import { Blade, Command, Fields, Muted, Note, Script, Section } from './common'
import type { Selection } from './selection'
import { useWorkingMode } from './working-mode-context'

const STATUS: Record<Change['status'], { word: string; tone: string }> = {
  added: { word: 'Add', tone: 'bg-ok-tint text-ok' },
  modified: { word: 'Change', tone: 'bg-warn-tint text-warn' },
  deleted: { word: 'Remove', tone: 'bg-bad-tint text-bad' },
}

/** A draft not yet saved, by name, and the page that shows it. */
export type UnsavedDraft = { label: string; sel: Selection }

export function ProposeView({
  policy,
  source,
  changes,
  reading,
  reread,
  discarded,
  unsaved,
  saveAll,
  go,
}: {
  policy: Policy
  /** The guarded source: a discard through it is refused when the file changed outside the Studio. */
  source: PolicySource
  changes: Changes | undefined
  reading: boolean
  reread: () => void
  /** Called after a file is discarded, to read the folder's policy again. */
  discarded: (path: string) => void
  unsaved: UnsavedDraft[]
  /** Saves every draft; the message of the failure, else null. */
  saveAll: () => Promise<string | null>
  go: (s: Selection) => void
}) {
  return (
    <Blade
      crumbs={[{ label: policy.source }]}
      icon={<BranchRequest20Regular />}
      title="Propose"
      kind="What changed in the clone since its last commit"
      commands={
        <Command icon={<ArrowClockwise20Regular />} onClick={reread} disabled={reading}>
          Read again
        </Command>
      }
    >
      <div className="enter space-y-5 px-6 py-4">
        {unsaved.length > 0 ? (
          <Unsaved unsaved={unsaved} saveAll={saveAll} go={go} />
        ) : !changes ? (
          <Muted>Reading the clone's git data…</Muted>
        ) : !changes.ok ? (
          <Note tone="info" title="Nothing to propose from here.">
            {changes.message}
          </Note>
        ) : (
          <Proposal changes={changes} policy={policy} source={source} go={go} reread={reread} discarded={discarded} />
        )}
      </div>
    </Blade>
  )
}

// Nothing is proposed while a draft is unsaved (decision 500 item 4).
function Unsaved({
  unsaved,
  saveAll,
  go,
}: {
  unsaved: UnsavedDraft[]
  saveAll: () => Promise<string | null>
  go: (s: Selection) => void
}) {
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function run() {
    setSaving(true)
    setError(await saveAll())
    setSaving(false)
  }
  return (
    <div className="space-y-3">
      <Note tone="warn" title="Some changes are not saved.">
        A proposal holds what is saved in the clone. Save these drafts to continue, or go back to them.
      </Note>
      <ul className="list-disc space-y-0.5 pl-6 text-sm">
        {unsaved.map((u) => (
          <li key={u.label}>{u.label}</li>
        ))}
      </ul>
      {error && (
        <Note tone="bad" title="Not saved.">
          {error}
        </Note>
      )}
      <div className="flex gap-2">
        <Command icon={<Save20Regular />} onClick={() => void run()} disabled={saving}>
          Save all and continue
        </Command>
        <Command icon={<ArrowLeft20Regular />} onClick={() => go(unsaved[0].sel)} disabled={saving}>
          Go back
        </Command>
      </div>
    </div>
  )
}

function Proposal({
  changes: { head, changes },
  policy,
  source,
  go,
  reread,
  discarded,
}: {
  changes: Extract<Changes, { ok: true }>
  policy: Policy
  source: PolicySource
  go: (s: Selection) => void
  reread: () => void
  discarded: (path: string) => void
}) {
  const mode = useWorkingMode() === 'git-push' ? 'git-push' : 'git-pr'
  const [branch, setBranch] = useState<string>()
  const [message, setMessage] = useState<string>()
  const [title, setTitle] = useState<string>()
  const [notes, setNotes] = useState('')
  const [written, setWritten] = useState<{ id: string } | { error: string }>()
  const [copied, setCopied] = useState<'yes' | 'no'>()
  // One id for the branch's name and the proposal, so the name the person sees is the one proposed.
  const [id] = useState(newProposalId)
  const onDefault = !head.branch || head.branch === head.defaultBranch
  const choice = targetChoice(changes, branchChanged(head))
  const [picked, setPicked] = useState<'new' | 'branch'>()
  // On the default branch there is no choice: always a new pull request.
  const wanted = picked ?? (choice.newAllowed ? 'new' : 'branch')
  const target: 'new' | 'branch' = onDefault ? 'new' : wanted === 'new' && !choice.newAllowed ? 'branch' : wanted
  const branchText = branch ?? branchName(changes, id)
  const messageText = message ?? commitMessage(changes)
  const titleText = title ?? messageText.split('\n')[0]

  async function propose() {
    setCopied(undefined)
    try {
      const proposal = buildProposal({
        mode,
        head,
        changes,
        branch: branchText,
        message: messageText,
        title: titleText,
        notes,
        id,
        target,
      })
      const saved = await saveProposal(source, proposal)
      setWritten(saved.ok ? { id: proposal.Id } : { error: saved.message })
    } catch (e) {
      setWritten({ error: e instanceof Error ? e.message : String(e) })
    }
  }
  const commit = head.commit ? head.commit.slice(0, 7) : 'none yet'
  const where = head.branch ?? `detached at ${commit}`

  return (
    <>
      <Fields
        items={[
          ['Branch', where],
          ['Last commit', commit],
          ['Changed files', String(changes.length)],
        ]}
      />
      <PendingProposals source={source} refreshKey={written && 'id' in written ? written.id : ''} />
      {changes.length === 0 ? (
        <div className="space-y-3">
          <Note tone="good" title="Nothing to propose.">
            The clone's policy/ and requests/ match its last commit on {where}. Save a change in the Studio and it shows
            here.
          </Note>
          {!onDefault && (
            <div className="space-y-1.5">
              <Muted>
                You are on {where}, not {head.defaultBranch}. To bring the clone up to date with {head.defaultBranch}:
              </Muted>
              <Script label="PowerShell" text="Invoke-Proposal -Sync" />
            </div>
          )}
        </div>
      ) : (
        <>
          {onDefault && mode === 'git-pr' && (
            <Note tone="warn" title={head.branch ? `You are on ${head.branch}.` : 'HEAD is detached.'}>
              A change is proposed from a branch of its own; Invoke-Proposal makes one first. Merging the pull request
              is what changes the domain.
            </Note>
          )}
          <Section title="Propose it">
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                {mode === 'git-pr' && !onDefault && (
                  <div className="space-y-1 sm:col-span-2">
                    <span className="text-label text-sm font-semibold">Where it goes</span>
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="radio"
                        name="target"
                        checked={target === 'branch'}
                        onChange={() => setPicked('branch')}
                      />
                      {head.pushed
                        ? `Add to this branch's pull request (${head.branch})`
                        : `Propose from this branch (not pushed yet: opens a pull request) (${head.branch})`}
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="radio"
                        name="target"
                        checked={target === 'new'}
                        disabled={!choice.newAllowed}
                        onChange={() => setPicked('new')}
                      />
                      New pull request from {head.defaultBranch}
                    </label>
                    {!choice.newAllowed && <Muted>{choice.reason}</Muted>}
                  </div>
                )}
                {mode === 'git-push' ? (
                  <div className="space-y-1">
                    <span className="text-label text-sm font-semibold">Commits to</span>
                    <div className="font-mono text-sm">{head.defaultBranch}</div>
                  </div>
                ) : (
                  target === 'new' && (
                    <label className="space-y-1">
                      <span className="text-label text-sm font-semibold">Branch</span>
                      <Input value={branchText} onChange={(e) => setBranch(e.target.value)} />
                    </label>
                  )
                )}
                <label className="space-y-1">
                  <span className="text-label text-sm font-semibold">Commit message</span>
                  <Input value={messageText} onChange={(e) => setMessage(e.target.value)} />
                </label>
                {mode === 'git-pr' && (
                  <>
                    <label className="space-y-1">
                      <span className="text-label text-sm font-semibold">Pull request title</span>
                      <Input value={titleText} onChange={(e) => setTitle(e.target.value)} />
                    </label>
                    <label className="space-y-1 sm:col-span-2">
                      <span className="text-label text-sm font-semibold">Pull request notes</span>
                      <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
                    </label>
                  </>
                )}
              </div>
              <div>
                <Command icon={<BranchRequest20Regular />} onClick={() => void propose()}>
                  Propose
                </Command>
              </div>
              {written && 'error' in written && (
                <Note tone="bad" title="Not written.">
                  {written.error}
                </Note>
              )}
              {written && 'id' in written && (
                <div className="space-y-2">
                  <div className="border-divider overflow-hidden rounded-lg border">
                    <div className="border-divider bg-muted/40 flex items-center border-b py-0.5 pr-1 pl-3">
                      <span className="text-label text-xs font-semibold">Run in PowerShell:</span>
                      <span className="ml-auto flex items-center gap-2">
                        {copied === 'no' && <span className="text-xs">Copy refused: select the text</span>}
                        {copied === 'yes' && <span className="text-xs">Copied</span>}
                        <Command
                          icon={<Copy20Regular />}
                          onClick={() =>
                            void navigator.clipboard
                              ?.writeText(invokeLine(written.id))
                              .then(() => setCopied('yes'))
                              .catch(() => setCopied('no'))
                          }
                        >
                          Copy
                        </Command>
                      </span>
                    </div>
                    <pre className="px-3 py-2.5 font-mono text-[12.5px] select-all">{invokeLine(written.id)}</pre>
                  </div>
                  <Muted>
                    It finds this folder by itself when setup recorded it; otherwise run it inside the folder.
                  </Muted>
                </div>
              )}
              <details>
                <summary className="text-label cursor-pointer text-sm font-semibold">Run it by hand</summary>
                <div className="mt-2 space-y-2">
                  <Script
                    label="git and gh, from the root of your clone"
                    text={proposeCommands(mode, head, changes, branchText, messageText, titleText, notes, target)}
                  />
                  <Muted>
                    Pulls {head.defaultBranch} first, so the plan sees today's {head.defaultBranch}; if git reports a
                    conflict, resolve it and run git rebase --continue.
                    {mode === 'git-pr' &&
                      " The pull request's plan check runs GPOHammer and posts the plan as a comment; read it before approving. Merging applies it to the domain."}
                  </Muted>
                </div>
              </details>
            </div>
          </Section>
          <Section title="Changes" count={changes.length}>
            <div className="space-y-4">
              {groupChanges(changes).map((g) => {
                const gpo = g.definition && policy.gpos.find((x) => x.definition === g.definition)
                return (
                  <div key={g.definition ?? 'other'} className="space-y-2">
                    <div className="text-label text-sm font-semibold">
                      {g.definition === null ? 'Other files' : gpo ? gpo.gpo.name : g.definition}
                    </div>
                    {g.changes.map((c) => (
                      <FileDiff
                        key={c.path}
                        change={c}
                        policy={policy}
                        go={go}
                        source={source}
                        onDiscarded={() => {
                          reread()
                          discarded(c.path)
                        }}
                      />
                    ))}
                  </div>
                )
              })}
            </div>
          </Section>
        </>
      )}
    </>
  )
}

/** How long ago, in the largest whole unit. */
function age(created: string, now = Date.now()): string {
  const s = Math.max(0, (now - Date.parse(created)) / 1000)
  if (Number.isNaN(s)) return 'unknown age'
  if (s < 3600) return `${Math.max(1, Math.floor(s / 60))} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} d ago`
}

// Proposals written but not run yet (decision 500, the trial's finding 6).
function PendingProposals({ source, refreshKey }: { source: PolicySource; refreshKey: string }) {
  const [pending, setPending] = useState<PendingProposal[]>([])
  const [asking, setAsking] = useState<string>()
  const [failed, setFailed] = useState<string>()
  const [tick, setTick] = useState(0)
  useEffect(() => {
    let live = true
    void readPendingProposals(source).then(
      (p) => live && setPending(p),
      () => live && setPending([]),
    )
    return () => {
      live = false
    }
  }, [source, refreshKey, tick])
  async function remove(id: string) {
    try {
      await source.remove?.(proposalPath(id))
      setAsking(undefined)
      setFailed(undefined)
      setTick((t) => t + 1)
    } catch (e) {
      setFailed(e instanceof Error ? e.message : String(e))
    }
  }
  if (pending.length === 0) return null
  return (
    <Section title="Not run yet" count={pending.length}>
      <div className="space-y-3">
        {failed && (
          <Note tone="bad" title="Not deleted.">
            {failed}
          </Note>
        )}
        {pending.map((p) => (
          <div key={p.id} className="border-divider bg-card space-y-2 rounded-xl border px-4 py-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold">{p.id}</span>
              <span>{p.ok ? `${age(p.created)}, branch ${p.branch}` : `${p.file} cannot be read: ${p.why}`}</span>
              {!asking && (
                <span className="ml-auto">
                  <Command icon={<Delete20Regular />} onClick={() => setAsking(p.id)} disabled={!source.remove}>
                    Delete
                  </Command>
                </span>
              )}
            </div>
            {p.ok && (
              <ul className="list-disc pl-6 font-mono text-xs">
                {p.paths.map((path) => (
                  <li key={path}>{path}</li>
                ))}
              </ul>
            )}
            {p.ok && <Script label="PowerShell" text={invokeLine(p.id)} />}
            {asking === p.id && (
              <div className="bg-warn-tint text-warn flex flex-wrap items-center gap-2 rounded-md px-3 py-2">
                <span>Delete proposal {p.id}? The files it names stay changed in the clone.</span>
                <span className="ml-auto flex gap-2">
                  <Command icon={<Delete20Regular />} onClick={() => void remove(p.id)}>
                    Delete
                  </Command>
                  <Command icon={<Dismiss20Regular />} onClick={() => setAsking(undefined)}>
                    Keep
                  </Command>
                </span>
              </div>
            )}
          </div>
        ))}
      </div>
    </Section>
  )
}

function FileDiff({
  change,
  policy,
  go,
  source,
  onDiscarded,
}: {
  change: Change
  policy: Policy
  go: (s: Selection) => void
  source: PolicySource
  onDiscarded: () => void
}) {
  const [asking, setAsking] = useState(false)
  const [failed, setFailed] = useState<string>()
  async function discard() {
    try {
      await discardChange(source, change)
      setAsking(false)
      onDiscarded()
    } catch (e) {
      setFailed(e instanceof Error ? e.message : String(e))
    }
  }
  const patch = structuredPatch(change.path, change.path, change.before ?? '', change.after ?? '', '', '', {
    context: 3,
  })
  const added = patch.hunks.reduce((n, h) => n + h.lines.filter((l) => l.startsWith('+')).length, 0)
  const removed = patch.hunks.reduce((n, h) => n + h.lines.filter((l) => l.startsWith('-')).length, 0)
  const definition = /^policy\/gpos\/(.+)\.ya?ml$/.exec(change.path)?.[1]
  const gpo = definition && policy.gpos.find((g) => g.definition === definition)
  const { word, tone } = STATUS[change.status]

  return (
    <div className="border-divider bg-card overflow-hidden rounded-xl border">
      <div className="border-divider bg-muted/40 flex items-center gap-2 border-b px-4 py-2 text-sm">
        <span className={cn('rounded-full px-2 py-0.5 text-[11px] font-semibold', tone)}>{word}</span>
        {gpo ? (
          <button
            className="text-brand-fg font-mono hover:underline"
            onClick={() => go({ kind: 'gpo', definition: gpo.definition })}
            title={`Open ${gpo.gpo.name}`}
          >
            {change.path}
          </button>
        ) : (
          <span className="font-mono">{change.path}</span>
        )}
        <span className="ml-auto font-mono text-xs">
          <span className="text-ok">+{added}</span> <span className="text-bad">−{removed}</span>
        </span>
        {!asking && (
          <Command icon={<Delete20Regular />} onClick={() => setAsking(true)} disabled={!source.write}>
            Discard
          </Command>
        )}
      </div>
      {asking && (
        <div className="border-divider bg-warn-tint text-warn flex flex-wrap items-center gap-2 border-b px-4 py-2 text-sm">
          <span>
            {change.status === 'added'
              ? `Remove ${change.path}? It is new since the last commit.`
              : `Put ${change.path} back to its last commit? The change is lost.`}
          </span>
          <span className="ml-auto flex gap-2">
            <Command icon={<Delete20Regular />} onClick={() => void discard()}>
              Discard
            </Command>
            <Command
              icon={<Dismiss20Regular />}
              onClick={() => {
                setAsking(false)
                setFailed(undefined)
              }}
            >
              Keep
            </Command>
          </span>
        </div>
      )}
      {failed && (
        <div className="border-divider border-b px-4 py-2">
          <Note tone="bad" title="Not discarded.">
            {failed}
          </Note>
        </div>
      )}
      <div className="max-h-[480px] overflow-auto font-mono text-[12.5px] leading-5">
        {patch.hunks.map((h, i) => (
          <div key={i}>
            <div className="bg-muted text-muted-foreground px-4 py-0.5">
              @@ −{h.oldStart},{h.oldLines} +{h.newStart},{h.newLines} @@
            </div>
            {h.lines
              .filter((l) => !l.startsWith('\\'))
              .map((l, j) => (
                <div
                  key={j}
                  className={cn(
                    'px-4 whitespace-pre-wrap',
                    l[0] === '+' && 'bg-ok-tint',
                    l[0] === '-' && 'bg-bad-tint',
                  )}
                >
                  <span className="text-muted-foreground mr-3 inline-block w-3 select-none">{l[0]}</span>
                  {l.slice(1)}
                </div>
              ))}
          </div>
        ))}
      </div>
    </div>
  )
}
