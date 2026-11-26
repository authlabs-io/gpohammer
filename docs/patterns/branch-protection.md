# Branch protection for a policy repo

Implements decisions 479 and 482. **Untested:** GitHub enforces rulesets on a private repo only
on a paid plan (Team, Enterprise or Pro), and we built GPOHammer without one. We wrote every step
below from GitHub's documented settings, not from a run. If GitHub shows something different,
trust GitHub and tell us.

A policy repo holds your domain's real names, so keep it **private**. On GitHub Free, a private repo
saves these settings but does not enforce them: the flow still works, but nothing stops a push
straight to `main`.

## workingMode git-pr

What it makes true: **nothing reaches `main` except an approved pull request whose plan passed.**
That covers people, the scopes sync, and apply's bindings PR. No one is on the bypass list, so no
one can skip it, admins included, unless an admin changes the ruleset.

Before you start:

1. Edit `.github/CODEOWNERS` (setup copied it from this folder's [`CODEOWNERS`](CODEOWNERS)) and
   name your approvers' team. Push it.
2. Open one pull request and let `plan` run on it once. GitHub offers a check in step 6 below only
   after `plan` ran.

Then in the repo, **Settings, Rules, Rulesets, New ruleset, New branch ruleset**:

1. **Ruleset name:** `main`.
2. **Enforcement status:** Active.
3. **Bypass list:** leave it empty.
4. **Target branches:** Add target, Include default branch.
5. **Require a pull request before merging:** on, with
   - Required approvals: 1
   - Dismiss stale pull request approvals when new commits are pushed: on
   - Require review from Code Owners: on
6. **Require status checks to pass:** on. Add checks, `plan`.
7. **Restrict deletions** and **Block force pushes:** on (GitHub turns both on by default).
8. Leave every other rule off. Save.

To check it, try `git push origin main` with a commit on it. GitHub should refuse it and name the
ruleset.

## workingMode git-push

In this mode you make a change with a push to `main`, so `main` cannot require a pull request. Protect it
from rewrite or removal only: use the same ruleset with steps 1 to 4 and 7, and nothing else.
apply pushes `policy/bindings.yaml` to `main` in this mode, which this allows.

## What people get wrong

- **A bypass entry "just for the bot".** apply never needs one. In git-pr its bindings use
  their own pull request (decision 482). Any bypass entry lets that identity skip review.
- **One approver.** The scopes sync and apply open their PRs as `SYNC_TOKEN`'s owner, who cannot
  approve their own PR. With a team of one, those PRs can never merge.
- **Requiring `apply` as a check.** apply runs after the merge, on `main`. A pull request never
  has it, so the PR would wait forever. Only `plan` runs on a pull request.
