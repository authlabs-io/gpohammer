# Changing GPOs through pull requests

How GPOHammer works when your policy repo is on GitHub in `workingMode: git-pr`. You change a file,
someone else approves it, and automation makes the domain match. Nobody edits GPOs in the GPMC, and
nobody pushes to `main`.

## The four steps

```text
 you                          GitHub                                  your domain
 ───                          ──────                                  ───────────
 1. change a file in policy/
 2. push it to a branch  ──►  3. open a pull request
                                 plan runs, comments what will change
                                 an approver reads it and approves
                              4. merge  ──►  apply runs on your server ──►  GPOs, links, filters
                                             and plans again: no drift      now match main
```

1. **Change a file.** Edit a GPO definition, a link order or a WMI filter in `policy/`, in the
   Studio or any editor. See the [guide](guide.md#the-policy-folder) for the files.
2. **Push it to a branch,** never to `main`.
3. **Open a pull request into `main`.** The `plan` workflow runs on your server and reads the
   domain. It comments on the pull request with every change the merge would make. It writes
   nothing. If GPOHammer refuses a plan (exit 4, for example a definition that does not validate),
   the check fails. The pull request cannot merge until you fix the problem.
4. **An approver merges it.** The `apply` workflow runs, makes the domain match `main`, then plans
   again and fails if anything still differs.

That is the whole loop. Everything below is detail.

## What runs on its own

Four workflows run on a self-hosted runner on your server, as the gMSA setup made. The three that
read the domain run one at a time: a run waits for the one before it, and GitHub cancels none.

| Workflow | When | What it does | Writes to the domain |
|---|---|---|---|
| `plan` | every pull request into `main` | comments the drift the merge would apply | no |
| `apply` | each merge to `main`, and hourly | applies `main`. The hourly run applies only when the last apply is older than `reapplyInterval` | **yes**, the only one |
| `sync-scopes` | Mondays, and "Run now" | reads your OUs and sites, and opens a pull request when they changed | no |
| `report` | each pull request that changes a GPO's definition, and "Run workflow" | writes the settings reports the Studio shows, and commits them to the pull request | no, and it reads none |

**The reports travel with the change.** When `report` commits to your pull request, `plan` runs
again on the new commit. A report that is current is not written again. After you upgrade
GPOHammer, start `report` with "Run workflow": it opens one pull request with each report that the
new version changed.

**The hourly apply undoes changes made outside GPOHammer.** If someone edits a managed GPO in the
GPMC, the next apply after `reapplyInterval` (set in `policy/gpohammer.yaml`, such as `PT24H`) puts
it back as `main` declares it.

**It tells you what it put back.** If an hourly run or "Run now" changes anything, it opens an
issue titled "Changes made outside GPOHammer were undone". If that issue is open, it adds a comment
to it. Each report lists what changed (the GPO's definition, the setting, before and after) and
links the run. Everyone watching the repo gets GitHub's usual email. Close the issue after you find
who made the change. The next report opens a new one. A merge's own apply reports nothing: its pull
request already showed the change. The repo must have issues enabled (they are by default).

## When main moves on

The plan comment is the domain as it would be after merging into `main` **as `main` was when
the plan ran**. When another pull request merges first, every open pull request gets two things.
One is a red **plan is current** check ("main moved to … after this plan; press Update branch").
The other is a **Stale** note on its plan comment.

Press **Update branch** on the pull request:
the plan runs again against today's `main`, and the check turns green. Two changes that each plan
cleanly can still break together. For example, one renames a GPO's file and the other links the old
name. Merge only on a current plan. The Studio's Propose commands pull `main` before they push, so a new pull request
starts current.

## Renaming and deleting a GPO

- **Rename definition** (the Studio's GPO menu) renames the GPO's file, its entry in
  `policy/bindings.yaml` and its links, in one pull request. The GPO and its ID stay the same, and
  the plan shows no change. **Rename** changes only the name GPMC shows.
- **Delete** removes the GPO's file and its links. The plan comment shows the GPO under
  **Remove**. After the merge, apply deletes it without a GPMC backup (decision 494). The PR's
  history keeps the definition.

## Two pull requests you did not write

Automation opens both, as the owner of the `SYNC_TOKEN` secret, and you review them like any
other. Neither changes a GPO by itself.

- **"Sync the scopes file with the domain"** (weekly). An OU or site was added, renamed or
  removed in AD. Merging it keeps `policy/scopes.yaml` and the link order files in step with the
  domain. One pull request, updated in place while it is open.
- **"Bind the GPOs apply created"** (after an apply that made new GPOs). A new GPO gets its ID from
  the domain only when the domain creates it. So apply records which GPO each definition is in
  `policy/bindings.yaml`, and asks you to merge that. Until you merge it, nothing breaks: each run
  finds the GPO by its name. Merge it before you **rename** one of those GPOs. Otherwise the plan
  treats the rename as a new GPO, and the plan comment shows it.

## Setting it up, once

`setup.ps1 -WorkingMode git-pr` imports your domain into a local git repo and prints these steps:

1. Make a **private** repository on GitHub and push the folder to it.
2. Install a self-hosted runner on the server, labelled `gpohammer`, as a service running as the
   gMSA.
3. Add the repository secret `SYNC_TOKEN`: a fine-grained token for this repo alone, with read and
   write on Contents and Pull requests (or a GitHub App's). The sync and apply open their pull
   requests with it, and `report` pushes the reports with it.
4. Name your approvers in `.github/CODEOWNERS`, then protect `main` with the steps in
   [`patterns/branch-protection.md`](patterns/branch-protection.md).

## Who can change what

With step 4 done, `main` takes only a pull request that a code owner approved and whose `plan`
passed. There is no bypass, for people or for automation.

- **Two approvers at least.** GitHub does not let anyone approve their own pull request, and
  automation opens the sync's and apply's pull requests as `SYNC_TOKEN`'s owner.
- **The runner's account is the only one that writes to the domain.** Approvers need no rights in
  AD. They need only review rights on the repo.

## Urgent changes

An urgent change is a pull request like any other (decision 518). Name an approver who is on call,
so a pull request never waits for an approval.

- **Do not edit a managed GPO in the GPMC,** not even in an emergency. The next apply after
  `reapplyInterval` puts the GPO back as `main` declares it, and opens an issue about it.
- **Do not disable `apply` to make a change.** While it is disabled, nothing keeps the domain as `main`
  declares it.

## Not tested yet

We wrote branch protection and `CODEOWNERS` from GitHub's documented settings, and we did not
run them. GitHub enforces them on a private repo only on a paid plan, and we built GPOHammer
without one (decision 479). On GitHub Free the loop above works, but nothing stops a push straight to `main`,
which apply would then apply. If you try them, tell us what GitHub showed.
