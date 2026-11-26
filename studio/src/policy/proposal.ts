// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What Propose writes (decision 496): <repo>/.gpohammer/proposals/<id>.json, which Invoke-Proposal
// reads. Data only; the Studio still never runs git or gh (D72).
import type { Proposal } from '@/generated/proposal'
import { checkProposal } from '@/lib/schemas'
import type { Change } from './changes'
import type { GitHead } from './git-head'
import type { PolicySource } from './source'
import type { WorkingMode } from './working-mode'

/** Keeps `.gpohammer/` (the proposals and the other local files) out of every commit. */
export const PROPOSALS_GITIGNORE = '*\n'
const GITIGNORE = '.gpohammer/.gitignore'

export const proposalPath = (id: string) => `.gpohammer/proposals/${id}.json`

/** Six random hex digits. */
export function newProposalId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(3))
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

const STATUS = { added: 'A', modified: 'M', deleted: 'D' } as const

export type ProposalInput = {
  mode: Extract<WorkingMode, 'git-push' | 'git-pr'>
  head: GitHead
  changes: Change[]
  /** The new branch's name, used by git-pr when HEAD is on the default branch or detached. */
  branch: string
  message: string
  title: string
  notes: string
  /** On a non-default branch: 'new' leaves it for a new branch from the default branch; 'branch' (the default) stays. */
  target?: 'new' | 'branch'
  id?: string
  now?: Date
}

/** The proposal for what the Studio sees: git-push commits on the default branch, git-pr on `branch` or HEAD's own. */
export function buildProposal(i: ProposalInput): Proposal {
  if (!i.head.commit) throw new Error('The clone has no commit yet, so there is nothing to propose against.')
  const push = i.mode === 'git-push'
  const onDefault = !i.head.branch || i.head.branch === i.head.defaultBranch
  return {
    FormatVersion: 1,
    Id: i.id ?? newProposalId(),
    Created: (i.now ?? new Date()).toISOString(),
    WorkingMode: i.mode,
    DefaultBranch: i.head.defaultBranch,
    Head: i.head.commit,
    HeadBranch: i.head.branch ?? '',
    Branch: push ? i.head.defaultBranch : onDefault || i.target === 'new' ? i.branch : i.head.branch!,
    CommitMessage: i.message,
    PullRequestTitle: push ? '' : i.title,
    PullRequestNotes: push ? '' : i.notes,
    Changes: i.changes.map((c) => ({ Status: STATUS[c.status], Path: c.path })) as Proposal['Changes'],
  }
}

/**
 * Checks the proposal against its schema, then writes it, with `.gpohammer/.gitignore` first when
 * that is missing. Returns the error to show instead of writing an invalid proposal.
 */
export async function saveProposal(
  source: PolicySource,
  proposal: Proposal,
): Promise<{ ok: true } | { ok: false; message: string }> {
  if (!source.write) return { ok: false, message: 'This folder cannot be written.' }
  const checked = checkProposal(proposal)
  if (!checked.ok)
    return {
      ok: false,
      message: checked.errors.map((e) => `${e.instancePath || 'proposal'} ${e.message ?? 'is invalid'}`).join('; '),
    }
  try {
    if (!(await source.read(GITIGNORE))) await source.write(GITIGNORE, PROPOSALS_GITIGNORE)
    await source.write(proposalPath(proposal.Id), JSON.stringify(proposal, null, 2) + '\n')
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : String(e) }
  }
  return { ok: true }
}

/** The one line the admin runs to carry the proposal out. */
export const invokeLine = (id: string) => `Invoke-Proposal -Id ${id}`
