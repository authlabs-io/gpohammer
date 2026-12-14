# Roles and working modes

Every policy folder answers two questions in its settings file, `policy/gpohammer.yaml`:

- **its role:** does GPOHammer change the domain (`manage`), or only keep a copy of it
  (`mirror`)?
- **its working mode:** how does a change reach the domain: when you save a file (`folder`), when
  you push a commit (`git-push`), or when someone merges a pull request (`git-pr`)?

Setup asks both (see [Set up](install.md#set-up)). This page explains what each one means, so you
can choose, and how to move from one to another later.

- [Roles](#roles)
- [Working modes](#working-modes)
- [Undoing changes made behind your back](#undoing-changes-made-behind-your-back)
- [Changing mode](#changing-mode)
- [The mirror](#the-mirror)
- [Run modes of the script](#run-modes-of-the-script)

## Roles

| | Manage | Mirror |
|---|---|---|
| What it is for | Your files are the truth. GPOHammer makes the domain match them | The GPMC stays the way you edit. GPOHammer keeps a readable, dated copy |
| Writes to the domain | Yes: `apply`, from the watcher, a workflow or by hand | Never |
| Working modes | `folder`, `git-push`, `git-pr` | `folder`, `git-push` |
| Needs a gMSA and rights | Yes ([the gMSA's rights](install.md#the-gmsas-rights)) | No: it reads as the computer's own account |
| What runs on a schedule | The watcher (`folder`) or the apply workflow (git modes) | The mirror task, hourly or daily |

**Start with a mirror** if you want history, search and the Studio's view of your GPOs without
changing how anyone works. **Manage** when you want the files, and the review around them, to be
the only way a GPO changes. A mirror can keep running beside a manage folder, and then records what
each apply changed.

## Working modes

| Mode | The folder is | A change goes live when | Review | History and rollback |
|---|---|---|---|---|
| `folder` | a plain folder, on a share or a local disk | you save it, then you or the watcher apply it | none: saving is the approval | a retired copy of each deleted GPO. Nothing else |
| `git-push` | a git repository | you push a commit to `main` | none | git history. `git revert` undoes a change |
| `git-pr` | a git repository on GitHub | someone reviews and merges a pull request | a reviewer approves each change | git history. Reverting the PR undoes a change |

`import` picks the default for a new folder: `folder` for a plain folder, `git-pr` when the folder
sits in a git repository.

### folder

For a team that wants a better GPMC and nothing else to run: no git, no GitHub, no runner. You edit
a file (by hand or in the [Studio](studio.md)) and apply it, or let the **watcher** apply it for
you.

The watcher is a scheduled task setup registers on the server that holds the folder, running every
five minutes as the gMSA. Each tick applies the folder when any of these is true:

- its content changed since the last successful apply.
- the last apply of this content did not succeed.
- the last success is older than the settings file's `reapplyInterval`.

Otherwise the tick is quiet and writes nothing. Each apply writes its result to
`policy/last-apply.json`, which the Studio shows as a chip in its top bar: when it ran, whether it
worked, and, if GPOHammer refused it, why. Two applies never overlap: a tick that finds another
apply running skips its run.

### git-push

The folder is a git repository. `apply` refuses to run while `policy/` holds uncommitted
changes, so everything that reaches the domain is a commit with an author and a message. The apply
workflow applies a commit pushed to `main`, on the [runner](install.md#the-runner). This
suits one admin, or a small team, who want history without the ceremony of reviews.

### git-pr

GitOps for Group Policy. A workflow plans every pull request and posts the result as a comment, so
the reviewer sees exactly which settings, links and permissions will change. Merging applies the
change from the self-hosted runner, one change at a time. Nobody needs rights to edit GPOs on their
own account: only the gMSA has them.

[Changing GPOs through pull requests](pull-request-flow.md) walks through the loop, the workflows
that run on their own, and how to set the repository up.

## Undoing changes made behind your back

In every manage mode, a GPO is what its definition says. A setting someone adds or changes in the
GPMC on a managed GPO is **drift**: `plan` lists it, setting by setting, and exits 2, and the next
`apply` puts the GPO back.

The settings file's `reapplyInterval` (24 hours by default) re-applies the folder even when nothing
in it changed, so drift does not wait for the next edit. To see drift without fixing it, run `plan`.

GPOHammer lists GPOs that no definition describes, such as one made in the GPMC after the import,
and never touches them.

## Changing mode

**Moving between working modes needs no conversion.** The files are the same in all three. A team
can start in `folder` mode and, when it wants review, put the same folder into a GitHub repository,
add the workflows from `docs/patterns/` and switch:

```powershell
Set-SettingsFile -Path 'C:\GPOHammer\contoso\policy' -WorkingMode git-pr
```

Then disable the watcher's task, and install the runner. Running setup again with `-Path` and a
new `-WorkingMode` does the same steps for you. With no `-WorkingMode` it keeps the mode the folder
declares.

**A folder keeps its role.** Setup refuses to turn a mirror's folder into a manage folder, or a
manage folder into a mirror. To start managing a domain that you mirrored, run setup again with a
new `-Path` (and, in `git-push`, a new repository). Setup imports the domain itself, so it needs
nothing from the mirror. Do not edit `role:` in a mirror's settings file by hand. Nothing stops it,
but the folder then has a mirror's task and history and no gMSA, apply group or rights.

## The mirror

A mirror reads the domain on a schedule and writes what it finds into the policy folder. This gives
you a readable, searchable, dated record of every GPO. It needs no gMSA, no apply group and no
rights granted in the domain.

### Set one up

Run `setup.ps1` in an elevated PowerShell and answer **Mirror** to the Role question (or pass
`-Role Mirror`). Then:

- the working mode is **folder** (dated copies on this computer) or **git-push** (each change
  committed and pushed to a repository). Setup does not offer pull requests, because the mirror
  proposes nothing.
- the interval is **Hourly** (the default) or **Daily** (`-MirrorInterval`).
- setup imports the domain once, as you. The first copy then holds every GPO you can read.
- setup registers the scheduled task *GPOHammer mirror \<domain\>*, which runs as SYSTEM on the
  interval. SYSTEM reads the domain as this computer's account. Authenticated Users' Read already
  covers that account for most GPOs.
- in git-push mode, setup makes a deploy key in `C:\ProgramData\GPOHammer\mirror-key\<domain>\` and prints
  its public half. Add it to the repository as a deploy key **with write access**, and add the
  repository as `origin`. The next run pushes.

One PC keeps one mirror of a domain, because the task's name holds the domain. If a task already
serves another folder, setup refuses (exit 4) or asks. To move the task to this folder, run setup
again with `-ReplaceMirrorTask`. The mirror in the old folder then stops.

The settings file says `role: mirror` and `mirrorInterval: PT1H` (or `PT24H`).

### What a run does

Each run reads the whole domain and makes every file in the policy folder match it, except
`gpohammer.yaml`. It adds new GPOs, rewrites changed ones and removes deleted ones. A run that finds
nothing changed writes nothing. You can run one by hand at any time:

```powershell
Start-ScheduledTask -TaskName 'GPOHammer mirror <domain>'
# or, as yourself:
pwsh -File GPOHammer.ps1 -Mode Mirror -Path C:\GPOHammer\<domain>\policy -Domain <domain>
```

`-Mode Mirror` prints the files written and removed (`-Output Json` for the result as JSON) and
exits 0 when it mirrored, 4 when GPOHammer refused it. Two runs never overlap.

Then, by working mode:

- **folder:** a run that changed something keeps a copy of the policy folder in
  `.gpohammer\mirror\<yyyyMMdd-HHmmss>\`. Today keeps every copy. Each earlier day keeps only its
  last, renamed `<yyyyMMdd>\`. GPOHammer deletes days older than the newest 30.
- **git-push:** a run that changed something commits the policy folder as *Mirror \<domain\>
  \<date time\>* and pushes it. A push that fails (no network, the key not yet added) is only a
  note. The run still succeeds, and the next run pushes what is waiting. Git's history is the
  record, so the run keeps no dated copies. The repository can hold commits that the mirror does
  not have, for example because someone made it with a README or rebuilt the mirror's PC. Then the
  run merges those commits first. It keeps its own copy of the policy folder and the repository's
  other files, and then pushes. It never force-pushes.

Every run also brings the settings reports in `reports\` beside the policy folder up to date. It
deletes the report of a removed GPO. A git-push run commits the reports with the policy folder.

Every run writes `.gpohammer\last-mirror.json`: its time, outcome, counts and the GPOs it could not
read. The [Studio](studio.md#the-studio-on-a-mirror) shows it.

**A GPO the run cannot read** is one whose Delegation tab gives this computer no Read, as when
someone removed Authenticated Users. The run skips it, and this is not a failure. The run keeps its
definition from an earlier copy, links to it keep their place, and the run lists it. To have it
mirrored, grant *Domain Computers* (or this computer) **Read** on the GPO's Delegation tab in the
GPMC. The run only lists a GPO that the mirror has never read.

### What a mirror refuses

Plan and apply refuse a mirror (exit 4) before reading the domain, and so does the watcher:
nothing ever changes the domain from it. Validate still runs.

In git-push mode, the mirror owns the policy folder in its repository. If someone pushes a change
there by hand, the mirror merges it in. The domain's copy replaces that change the next time a run
has something to push, and the change stays in the history. Give each mirror its own repository,
because two mirrors that push to one repository fill its history with merges. A protected branch
that refuses direct pushes makes every push fail.

### Retiring a mirror

Unregister its task, and keep or delete its folder:

```powershell
Unregister-ScheduledTask -TaskName 'GPOHammer mirror <domain>' -Confirm:$false
```

## Run modes of the script

The entry script, `GPOHammer.ps1`, does one thing per run, named by `-Mode`. The roles and working
modes above decide which of these run on their own. You can run any of them by hand.

| `-Mode` | What it does | Writes to the domain | Exit codes |
|---|---|---|---|
| `Import` | Reads the domain into a new policy folder, or one GPO into an existing one | No | 0, 4 |
| `Plan` | Compares the policy folder with the domain and lists every difference | No | 0 no drift, 2 drift, 4 |
| `Apply` | Makes the domain match the committed policy folder, then plans again to prove it | Yes | 0, 4, 5 partly applied |
| `Validate` | Checks the policy folder, one definition or a blueprint against the schema, with no domain | No | 0, 4 every error listed |
| `Watch` | One tick of the watcher, for a `folder`-mode folder | When it applies | 0, 4, 5 |
| `Mirror` | One run of a mirror | No | 0, 4 |
| `Requirements` | Lists the OUs and accounts that the policy folder (and a seed file) need, and says which the domain lacks. A missing parent OU is in the list too, before its children | No | 0 nothing missing, 2 only creatable items missing, 4 |
| `Seed` | Writes the first policy of a new domain into an empty policy folder from a seed file, once | No (the folder only) | 0 seeded or already seeded, 4 |

Every mode can also exit 1, which is a bug in GPOHammer. The [guide](guide.md#run) has every
parameter. `Requirements` and `Seed` belong to a pipeline that builds a domain. See
[Seed a new domain](using-gpohammer-with-ansible.md#seed-a-new-domain).
