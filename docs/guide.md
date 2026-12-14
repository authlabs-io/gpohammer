# GPOHammer guide

How to run GPOHammer by hand, the workflow from import to apply, and the format of every file in
the policy folder. To install it and prepare a folder, see [Install and set up](install.md). To
choose how changes reach the domain, see [Roles and working modes](modes.md). For a policy repo on
GitHub, where changes pass through pull requests, see [Changing GPOs through pull
requests](pull-request-flow.md).

- [Run](#run)
- [Use](#use)
- [The policy folder](#the-policy-folder)

## Run

There are two ways to run GPOHammer. Both do the same thing.

### From a command line or a pipeline: the script

The install puts a script, `GPOHammer.ps1`, in `C:\Program Files\GPOHammer\` (the module ships a
copy in its own folder too). It prints a readable table and exits with a meaningful exit code. Run
it with `pwsh -File` and its **full path**:

```powershell
$script = 'C:\Program Files\GPOHammer\GPOHammer.ps1'

pwsh -NoProfile -File $script -Mode Import -Path 'C:\repos\gpo\policy'
pwsh -NoProfile -File $script -Mode Plan   -Path 'C:\repos\gpo\policy'
pwsh -NoProfile -File $script -Mode Apply  -Path 'C:\repos\gpo\policy'
```

| Parameter | Meaning |
|---|---|
| `-Mode` | `Import` (read the domain into a new folder), `Plan` (compare a folder with the domain), `Apply` (make the domain match the folder), `Validate` (check the files with no domain), `Watch` (one watcher tick), `Mirror` (one mirror run), `Requirements` (list what the domain must hold) or `Seed` (write a new domain's first policy from a seed file). See [Run modes](modes.md#run-modes-of-the-script) |
| `-Path` | The policy folder. GPOHammer reads a relative path from the current location. With `Validate`, a `.yaml` file instead: a blueprint, or one definition in its policy folder |
| `-Output` | `Table` (the default), `Json` (the full result as JSON) or, with `Plan` and `Apply`, `Markdown` (a summary for a pull request comment) |
| `-Domain` | The domain's DNS name. If you omit it, GPOHammer uses the signed-in user's domain |
| `-OverridePdcEmulator` | Read and write through this domain controller instead of the PDC emulator |
| `-SeedFile` | `Requirements` and `Seed`: the seed file. `Seed` requires it. With `Requirements` it adds the file's link order scopes and placeholder accounts to the list |
| `-Gpo`, `-Name` | `Import` only: import one GPO, by GUID or display name, into an existing folder |
| `-Expanded` | `Import` only: write each preference item in full, its fields at their defaults included |
| `-AllowUnboundGpo` | `Apply` only: continue although the domain holds GPOs no definition describes (apply never touches them) |
| `-AllowDelete` | `Apply` only: delete the GPOs and WMI filters whose definition files you deleted ([5. Delete a GPO](#5-delete-a-gpo)) |
| `-BackupPath` | `Apply` only, for a hand-run apply: save each GPO into this existing folder with `Backup-GPO` before deleting it. Unattended runs (the watcher, the apply workflow) pass none |

You can copy the script anywhere, for example into a CI repository. It loads the module by name,
not from its own folder.

Use `pwsh -File`, not `pwsh -Command`. `-Command` reduces every exit code to 0 or 1, so drift
would look like a failure and a refusal would look like success.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | `import` wrote the folder, `plan` found no drift, or `apply` made the domain match |
| 2 | `plan` found drift, or `Requirements` found that only items you can create are missing |
| 4 | Refused: a declaration file is wrong, a requirement is missing, or the domain is in a state GPOHammer will not guess about. Nothing was written. The message says which and why |
| 5 | `apply` wrote some changes but the domain does not match yet. The result lists what apply wrote and what remains |
| 1 | A bug in GPOHammer. Please report it with the error |

### From a PowerShell prompt: the commands

The module exports three commands. `Import-DeclarationSet` and `Invoke-GpoHammer` return objects
instead of printing, and never exit, so they are what you use at a prompt or from your own
scripts. `ConvertTo-ResultTable` turns a result into the table the script prints.

```powershell
Import-Module -Name GPOHammer

$import = Import-DeclarationSet -Path 'C:\repos\gpo\policy'
$import.Cleanup                      # what the first apply will change

$plan = Invoke-GpoHammer -Mode Plan -Path 'C:\repos\gpo\policy'
$plan.Outcome                        # NoDrift, Drift or Refused
$plan.Drift | Format-Table           # one row per difference
$plan.Refusal.Message                # why, when Outcome is Refused

$apply = Invoke-GpoHammer -Mode Apply -Path 'C:\repos\gpo\policy'
$apply.Write | Format-Table          # each write, in order
$apply.Remaining                     # what still differs after it; empty when Applied

$plan | ConvertTo-ResultTable        # the table the script prints
```

Both take `-Domain`. A refusal appears on the result (`Outcome` is `Refused`). The commands do
not throw it, so a script that runs with `$ErrorActionPreference = 'Stop'` still gets the result.

Start each run in a fresh `pwsh` session where you have not yet run a `GroupPolicy` command.
GPOHammer loads that module in a way that keeps its data intact. If something else loaded it the
ordinary way first, GPOHammer refuses and asks for a new session.

## Use

### 1. Import your domain

Create a git repository for your policy. Then import into a folder that does not exist yet (or is
empty). Import only reads. It changes nothing in the domain.

```powershell
pwsh -NoProfile -File $script -Mode Import -Path 'C:\repos\gpo\policy'
```

```text
Import of C:\repos\gpo\policy from dc01.contoso.com: Imported, exit 0
  93 files written: 80 gpo, 1 wmi-filter, 11 link-order, bindings.yaml; 14 cleanups in 13 definitions

gpo workstation-baseline
    file  Machine\Registry.pol
        cleanup: The file holds no settings; apply deletes it
    permissions.securityFiltering  CONTOSO\Helpdesk
        cleanup: its allow-apply entry has no CI, a form GPMC does not write
```

You get one file per GPO, per WMI filter and per OU whose links you manage, plus
`bindings.yaml`. **Cleanups** are things in the domain that GPOHammer will tidy on the first
`apply`. They are empty settings files, entries for deleted accounts, and permission entries that
GPMC would not write. Read the list. Each line says why.

Commit the folder. That commit is your domain as it is today.

### 2. Plan

```powershell
pwsh -NoProfile -File $script -Mode Plan -Path 'C:\repos\gpo\policy'
```

Straight after an import, plan shows exactly the cleanups import listed, and nothing else.

```text
Plan of C:\repos\gpo\policy on dc01.contoso.com: Drift, exit 2
  14 drift items in 13 definitions; 0 GPOs not in policy/; 0 bindings matched by name

gpo workstation-baseline
    Remove  file  Machine\Registry.pol
        cleanup: The file holds no settings; apply deletes it
    Change  permissions.securityFiltering  CONTOSO\Helpdesk
        Apply  ->  Apply
        cleanup: its allow-apply entry has no CI, a form GPMC does not write
```

Each drift item has these parts, in order:
- The action apply would take (`Add`, `Change`, `Remove`).
- The part of the definition (its YAML path, or `file`).
- What it is about.
- The value in the domain `->` the value in your files.

The table can end with two more sections:
- **Not in policy/** lists GPOs that no definition describes, such as one made in the GPMC after
  you imported. GPOHammer never touches them.
- **Bound by name** lists definitions matched to an existing GPO by its display name. Apply will
  record them in `bindings.yaml`. They are not drift.

### 3. Change something

Edit a definition, commit the change on a branch, and run plan. It shows the difference you made,
which is what `apply` will write. Review it like any other code change.

A definition is **total**: it states everything the GPO holds. A setting in the GPO that your
file omits is drift, and `apply` will remove it. To keep a setting, keep it in the file.

### 4. Apply

Commit your change, then apply it, as a Domain Admin:

```powershell
pwsh -NoProfile -File $script -Mode Apply -Path 'C:\repos\gpo\policy'
```

```text
Apply of C:\repos\gpo\policy on dc01.contoso.com: Applied, exit 0
  3 drift items in 1 definition; 0 GPOs not in policy/; 0 bindings matched by name
  3 writes; 0 drift items left after

[GPO] workstation-baseline
    [CHANGE] name
            Workstation Baseline  ->  Workstation Baseline 2026
...
Written, in order
    [GPO] workstation-baseline
        [SET] displayName
            Workstation Baseline  ->  Workstation Baseline 2026
```

Apply first plans. Then it refuses, before it writes anything, if one of these is true:
- Anything in the policy folder except `bindings.yaml` is uncommitted, git-ignored files included.
  Apply always applies a commit that you can name.
- The domain holds a GPO that no definition describes, unless you pass `-AllowUnboundGpo`.
- The drift needs something that apply cannot write yet (custom permission entries).
- A rename or a new GPO would give a GPO a name that makes another GPO's definition name. Renames
  that form a cycle also cause a refusal (rename one to a free name first).
- It would delete a GPO or WMI filter and you did not pass `-AllowDelete`, or the delete is not
  safe (see [5. Delete a GPO](#5-delete-a-gpo)).

It then makes these writes, in order, on the PDC emulator:
1. The WMI filters (so a GPO can refer to a filter made in the same run).
2. Each new GPO, made with `New-GPO` as the GPMC makes it.
3. `bindings.yaml`.
4. Each GPO's settings files, with the version bumped last.
5. The empty settings files that apply deletes.
6. The permissions.
7. Each GPO's name, status and WMI filter.
8. Each OU's links. A new link (to a new GPO too) reaches clients only once its GPO is as declared.
9. The GPOs and WMI filters whose definitions you deleted.

Then it plans again, and the result shows what remains: nothing, when the run is `Applied`.

If apply recorded or dropped a binding (a GPO or WMI filter it created or deleted, or one matched
by name), `bindings.yaml` changed. Commit it.

### 5. Delete a GPO

To delete a GPO:
1. Delete the GPO's definition file.
2. Remove the GPO from every link order.
3. Commit.
4. Apply with `-AllowDelete`.

Plan shows the delete first:

```text
[GPO] old-printers
    [REMOVE] (gpo)
        deleteme Old printers
            note: its definition was deleted; apply -AllowDelete deletes this GPO with Remove-GPO
```

Apply removes the GPO's links in your link orders, then deletes the GPO with `Remove-GPO`, then
drops its line from `bindings.yaml`. A WMI filter goes the same way: delete its definition file.
Without `-AllowDelete`, apply lists what it would delete and writes nothing, so a definition
renamed without its `bindings.yaml` key can never delete a GPO by mistake.

Apply refuses the delete, before it writes anything, in these cases:
- The GPO is still linked somewhere you do not manage (an OU or a site with no link order file).
- A GPO that no definition describes still uses the WMI filter.

The GPMC would delete either one without asking. A filter deleted in the GPMC leaves its GPOs with
a reference to nothing.

Plan and apply refuse, with or without `-AllowDelete`, when the definition of the Default Domain
Policy or the Default Domain Controllers Policy is gone. GPOHammer never deletes either. Put the
definition back. The Studio disables *Delete…* for both.

What a delete keeps:
- The GPO's directory object goes to the AD recycle bin, but its SYSVOL folder is gone for good.
- Your git history keeps the definition, so restoring the file and its links makes the GPO again,
  with a new GUID. Settings that GPOHammer does not manage yet (preferences, scripts) and the GPMC
  comment are not in the definition, so they would not return.
- `-BackupPath <folder>` on a hand-run apply saves each GPO first with `Backup-GPO`, so the GPMC's
  *Manage Backups* can restore it whole, GUID included. Unattended runs (the watcher, the apply
  workflow) delete without a GPMC backup. Git history keeps the definition.
- In folder mode, which has no history, apply first writes the GPO as it is to a *retired copy* in
  `.gpohammer\retired\<yyyyMMdd-HHmmss>-<definition>\`. The copy holds its definition and the files
  it names, arranged as in the policy folder, with no bindings or link orders. To restore the GPO,
  copy the files back into the policy folder and put the GPO back in its link orders. Apply then
  makes it again with a new GUID. If apply cannot write the copy, it refuses that delete.

If you delete a GPO in the GPMC instead, plan shows its binding as a cleanup, and apply drops it.

## The policy folder

```text
policy/
├── gpos/              one GPO definition per GPO
├── wmi-filters/       one WMI filter definition per filter
├── links/             one link order per OU (or domain) whose links you manage
├── certificates/      one .cer file per certificate a GPO definition names
├── bindings.yaml      which GPO each definition is: written by GPOHammer
└── teams.yaml         optional: which team owns which part (see Teams below)
```

GPOHammer reads only `.yaml` files directly inside those three folders, plus `bindings.yaml` and
the `.cer` files in `certificates/`. It ignores any other file, so a `README.md` is fine.
GPOHammer reports a mistake in any file at its `file:line:column`, all of them at once, and
refuses the run until you fix them. Two GPO definitions whose names would make the same definition
name (`Foo Bar` and `foo_bar`) are a mistake too. Two such GPOs in the domain are also a mistake.
The JSON schema in [`src/schema/gpohammer.schema.json`](../src/schema/gpohammer.schema.json)
specifies the full format. The sections below describe it.

### A GPO definition

`policy/gpos/<definition name>.yaml`. The file name is the definition name, which link orders use
to refer to the GPO. `name` is the GPO's display name in the GPMC.

```yaml
kind: gpo
name: Workstation Baseline
status: UserSettingsDisabled      # AllSettingsEnabled, UserSettingsDisabled,
                                  # ComputerSettingsDisabled or AllSettingsDisabled
wmiFilter: workstations-only      # optional: a WMI filter definition name

permissions:
  securityFiltering:              # the GPMC's Security Filtering list
    - { sid: S-1-5-11, name: NT AUTHORITY\Authenticated Users }
  denyApply: []
  delegation:                     # the GPMC's Delegation tab
    - principal: { sid: S-1-5-21-...-512, name: CONTOSO\Domain Admins }
      level: EditDeleteModifySecurity     # Read, Edit or EditDeleteModifySecurity

computer:
  policies:                       # Administrative Templates
    - policy: W32Time:W32TIME_POLICY_CONFIGURE_NTPCLIENT
      display: System > Windows Time Service > Time Providers > Configure Windows NTP Client
      state: Enabled
      elements:
        W32TIME_NtpServer: time.windows.com,0x9
        W32TIME_Type: NT5DS
  registry: []                    # registry values no Administrative Template covers
  certificates:                   # Public Key Policies
    - store: Root                 # Trusted Root Certification Authorities
      file: contoso-root-ca.cer   # in policy/certificates/
      thumbprint: 5B809983A77C3B209EA62E5374E14933EEEFD547
  securityTemplate:               # Security Settings, named as GptTmpl.inf names them
    privilegeRights:
      SeBackupPrivilege:
        - { sid: S-1-5-21-...-512, name: CONTOSO\Domain Admins }
    securityLog:                  # Event Log, one map per log
      MaximumLogSize: 32768
      AuditLogRetentionPeriod: 0  # 0 as needed, 1 by days, 2 do not overwrite
    fileSecurity:                 # File System; registryKeys is the same shape
      '%SystemRoot%\Temp':
        propagation: Propagate    # Propagate, Replace or DoNotReplace
        sddl: D:PAR(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)

user:
  policies: []
  registry: []
```

You write principals as `{ sid, name }`. Plan checks the name against the SID every run, so plan
shows a renamed account.

A certificate names its store by the registry's name for it:

| `store:` | The GPMC folder under Public Key Policies |
|---|---|
| `Root` | Trusted Root Certification Authorities |
| `CA` | Intermediate Certification Authorities |
| `TrustedPublisher` | Trusted Publishers |
| `Disallowed` | Untrusted Certificates |
| `TrustedPeople` | Trusted People (the only one on the `user:` side) |
| `FVE` | BitLocker Drive Encryption |
| `FVE_NKP` | BitLocker Drive Encryption Network Unlock Certificate |
| `DPNGRA` | Data Recovery Agent for Windows Information Protection (one at most) |
| `EFS` | Encrypting File System |

The `.cer` file can be PEM or DER. Import writes PEM, named after the certificate's common name.
The thumbprint must be the file's, so GPOHammer refuses a replaced file. GPOHammer writes EFS
recovery agents in the order listed. One that Windows made itself when the domain was created also
carries `owner:` and `keyProvider:`, which import supplies. GPOHammer writes the certificate as the GPMC imports
it, and a certificate the GPMC holds in another of its own forms is not drift.

### A WMI filter definition

`policy/wmi-filters/<definition name>.yaml`:

```yaml
kind: wmi-filter
name: Workstations only
description: Client operating systems
queries:
  - namespace: root\CIMv2
    query: Select * From Win32_OperatingSystem where ProductType = 1
```

A filter holds one or more queries, in the order the GPMC lists them. Each query carries its own
namespace. GPOHammer checks each namespace and query against WQL's grammar on every run, as the
GPMC checks them on Save. So GPOHammer refuses a typo such as `Form` for `From`, at its line. Like
the GPMC, the check cannot tell whether a class or property exists. When apply creates or edits a
filter, it sets the author to `GPOHammer`.

### A link order

`policy/links/<file name>.yaml`. It is the scope's complete list of links, top to bottom = link
order 1, 2, 3. A link missing from the list is drift, and `apply` will remove it. Apply leaves an
OU with no link order file alone.

`apply` writes an OU's whole link list in one write. A link that stays keeps the text AD holds.
Apply writes a new or changed link as the GPMC writes it. If an OU ends with no links, or does not
block inheritance, apply clears the attribute, as a new OU has it. The GPMC instead leaves a single
space and a 0. `plan` shows those as cleanups and `apply` clears them.

```yaml
kind: link-order
scope: OU=Workstations,DC=contoso,DC=com
blockInheritance: false
links:
  - { gpo: workstation-baseline, enabled: true,  noOverride: false }
  - { gpo: legacy-printers,      enabled: false, noOverride: false }
```

A site's link order names the site's distinguished name as its scope and has no
`blockInheritance:`, since the GPMC offers no Block Inheritance on a site. Import names its file
`site.<site name>.yaml`. Apply writes it on the PDC emulator like any other. Changing a site's
links needs rights in the forest's configuration partition. An account that can link GPOs to an
OU may still lack those rights.

```yaml
kind: link-order
scope: CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=contoso,DC=com
links:
  - { gpo: branch-baseline, enabled: true, noOverride: true }
```

### bindings.yaml

This file ties each definition name to the GUID of its GPO or WMI filter. GPOHammer writes it. You
edit it in one case: to rename a definition, rename its file **and** its key here in the same
commit. The GPO keeps its identity. Only the name in your repository changes. A key that remains
reads as a deleted definition. Plan shows a delete, and GPOHammer refuses a definition that
matches that GPO by name, with a reminder to rename the key.

## Teams

When one domain is split between teams (a server team on `OU=Servers`, an endpoint team on
`OU=Workstations`), `policy/teams.yaml` says who owns what. A sample is in
[`patterns/teams.yaml`](patterns/teams.yaml). Without the file nothing changes: no rule runs.

**What a team owns.** GPOHammer derives ownership from `teams.yaml` alone. No definition declares
its owner.

- A GPO or WMI filter definition belongs to the team whose `prefix` its name starts with
  (`srv-patching` is the `srv-` team's).
- A link order belongs to the team whose `scopes` hold its scope, subtrees included, unless the scope
  appears under that team's `exclude` (a carve-out).
- Everything else is the AD team's (`adTeam`): the domain root, sites, certificates, `shared` GPOs,
  `bindings.yaml`, `scopes.yaml`, `teams.yaml` and `.github/`.

**What validate refuses**, at the line, naming the rule and the owning team (plan and apply both):

- A link order file whose name is not the one import derives from its scope.
- A link order in a team's subtree that links a GPO that is neither that team's nor `shared`.
- A team's GPO linked outside that team's subtrees, by any link order, the AD team's too.
- A team's GPO that uses a WMI filter that is neither the team's nor the AD team's.
- A `blockInheritance` setting in a team's subtree, unless the scope has a pin.
- A `teams.yaml` that contradicts itself, in any of these ways:
  - One prefix starts another.
  - Subtrees overlap.
  - A scope or carve-out is missing from `scopes.yaml`.
  - A carve-out lies outside its team's subtrees.
  - A `shared` name is not a definition, or carries a team's prefix.

**Pins.** Under `blockInheritance`, a scope is pinned to `true` or `false`. Only the AD team changes
the pin, and the scope's link order file must hold the pinned value. A pinned scope needs a link
order file.

**Shared GPOs.** Only the AD team changes a GPO named under `shared`, but any team may link it
inside its own subtrees.

**Onboarding existing GPOs.** Rename each definition into its team's prefix, in one PR: the file
name, and the key in `bindings.yaml` (see that section). The GPO keeps its GUID, links and display name.

**CODEOWNERS.** GPOHammer generates it from `teams.yaml`. Each team's lines also name the AD team,
so either approves. After editing `teams.yaml`, run `Export-CodeOwnersFile -Path <repo root>` and
commit both files in the same PR. Validate refuses a `.github/CODEOWNERS` that differs from the
generated one. [`patterns/CODEOWNERS.teams`](patterns/CODEOWNERS.teams) is what the sample yields.

**Bindings still need the AD team.** A team's new GPO merges on its own team's approval, but apply's
bindings PR waits for one AD team approval.
