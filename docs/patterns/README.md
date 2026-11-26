# Patterns

Canonical snippets. **Copy these. Do not invent an alternative.** A pattern earns its place here
when reviewers name it and say "do it like the codec".

This directory holds ten patterns:

- the `Registry.pol` codec (PRD-0001)
- the description of a settings area for the catalog (ADR-0021)
- the scopes sync, plan and apply workflows that a policy repo copies (PRD-0033, decision 411)
- the watcher's scheduled task (decision 411)
- a policy repo's `CODEOWNERS` and branch protection (decision 482)
- a sample teams file with the `CODEOWNERS` it generates (decision 512)

[`../pull-request-flow.md`](../pull-request-flow.md) shows how they fit together for an admin.

| Pattern | Implements | Source |
|---|---|---|
| [`registry-pol-codec.md`](registry-pol-codec.md) | ADR-0005 rules 1–4, ADR-0006, PRD-0001 | `src/codecs/RegistryPol.ps1`, `src/types/GpoHammerException.ps1` |
| [`catalog-description.md`](catalog-description.md) | ADR-0021 rules 1, 5, 9, and decision 331 | `src/schema/gpohammer.schema.json` (`advancedAuditPolicy`), `src/data/advanced-audit-policy.json` |
| [`sync-scopes.yml`](sync-scopes.yml) | PRD-0033 item 14, and decisions 405, 406 | the workflow a policy repo copies to run `Import-ScopesFile` weekly |
| [`plan.yml`](plan.yml) | decision 345 item 2, and PRD-0036 | the `git-pr` mode's plan workflow: plans a pull request and comments the drift |
| [`apply.yml`](apply.yml) | decisions 345, 410, 482, 483, and 411 item 16 | the git modes' apply workflow. It runs on a merge, and hourly after `reapplyInterval` passes, and reports what it undid in one issue. In `git-pr` mode its bindings use a PR |
| [`watcher-task.ps1`](watcher-task.ps1) | decisions 409, and 411 items 1, 13 | the `folder` mode's scheduled task: `GPOHammer.ps1 -Mode Watch` every five minutes, as a gMSA |
| [`CODEOWNERS`](CODEOWNERS) | decisions 479, 482 | who approves a `git-pr` change. Setup copies it to `.github/CODEOWNERS` |
| [`teams.yaml`](teams.yaml) | decision 512, and PRD-0039 | a sample `policy/teams.yaml`: an AD team, two teams, a carve-out, a pin, a shared GPO |
| [`CODEOWNERS.teams`](CODEOWNERS.teams) | decision 512 | the `CODEOWNERS` that `Export-CodeOwnersFile` generates from the sample `teams.yaml` |
| [`branch-protection.md`](branch-protection.md) | decisions 479, 482 | the `main` ruleset for each git mode, as steps. Untested |
| [`cleanup-items.md`](cleanup-items.md) | decision 513 | for admins: each kind of plan cleanup, what apply does, and whether a client sees it. The last lines of setup refer to it |

The security template codec (PRD-0002, `src/codecs/SecurityTemplate.ps1`) follows the same
pattern, with one difference worth copying for any text format. Each line keeps its exact text
(`Raw`), and the single validator derives `Key` and `Value` from it. The codec never carries them
alongside it, the same way `Registry.pol` derives `Size` from `Data`.

**Round-trip specs compare bytes positionally** with
`[System.Linq.Enumerable]::SequenceEqual([byte[]]$a, [byte[]]$b)`. Never use `Compare-Object` for
this. It matches items within a sync window. It reports no difference for the same bytes in
another order, so it cannot see reordered records or sections.

We expect the next entries to be the `gpt.ini` writer and the extension-name derivation
(ADR-0005 rules 2–3). When they land, write the pattern file with the real snippet from the real
source, not an idealised version.

A pattern file states:

- the snippet, copied verbatim from shipped source
- the ADR it implements
- the one or two variants that the pattern allows
- the thing people get wrong when they write it from memory
