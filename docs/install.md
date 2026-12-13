# Install and set up GPOHammer

This page takes you from a release zip to a working policy folder. It covers what you need, the
install, the setup that imports your domain, and the rights the apply account gets. It also covers
the runner that a git mode uses. [Roles and working modes](modes.md) explains how to choose a role and working mode.
Return here to run setup.

- [Before you test it](#before-you-test-it)
- [What you need](#what-you-need)
- [Install](#install)
- [Set up](#set-up)
- [The gMSA's rights](#the-gmsas-rights)
- [The runner](#the-runner)
- [Several domains from one server](#several-domains-from-one-server)
- [Run it](#run-it)
- [Remove it](#remove-it)

## Before you test it

This is a release for testing in a lab or a non-production domain. Read this section first.

**It writes to your domain.** `apply` creates, changes and (with `-AllowDelete`) deletes GPOs,
their links, WMI filters and permissions. It also writes their files to SYSVOL on the PDC emulator.
`import`, `plan`, `validate`, a mirror and the settings and modeling reports only read. Run
`apply` against a domain you can rebuild. Run `Backup-GPO` first (`-BackupPath` does it for you).

**What it refuses, for good.** GPOHammer never manages these. It refuses by name a GPO that holds
one, and does not write that GPO partly:

- the Windows XP preference kinds (the XP power options and the others)
- Internet Settings, Start Menu and Applications preferences
- Shell Object shortcuts, certificate trust lists and Software Installation
- the PCMCIA target

GPOHammer refuses by name fifteen rarer item-level target kinds until a GPO needs one. It never
manages AD delegation on the domain and OUs.

**What is untested.** The code for these exists, but nobody has run it against a real setup:

- a link to a GPO across an external trust (the tests covered a forest trust and a child domain)
- branch protection and `CODEOWNERS` on the policy repository: the files and steps are in
  `docs/patterns/`, but a private repository on a free GitHub plan cannot enforce them

**Two things the settings report does on purpose:**

- It names a principal from your repository, never from AD. A SID that a definition gives without
  a name, and that is not a built-in account, shows as the SID. `import` writes every name, so
  this only affects definitions you write by hand.
- A certificate's expiry date is in UTC, where the GPMC shows local time, so two reports compare
  the same wherever they were run.

## What you need

- Windows 10 or Server 2019 or later, with **PowerShell 7.4 or later** (Windows PowerShell 5.1
  isn't supported). If you start `install.ps1` from Windows PowerShell, it runs itself in
  PowerShell 7 when PowerShell 7 is installed. Otherwise it offers to download PowerShell 7 from
  GitHub, check its SHA-256 and install it for every user.
- RSAT's `ActiveDirectory` and `GroupPolicy` modules, and Active Directory Web Services (TCP 9389)
  reachable on the PDC emulator. `install.ps1` offers to add the modules.
- Microsoft Edge, for the Studio.
- For setup: a computer joined to the domain. To manage, you also need an account in Domain
  Admins. To only read (`import`, `plan`, a mirror's setup and runs), Read on every GPO, WMI filter
  and OU's links is enough. A mirror's setup also needs an elevated PowerShell for its scheduled
  task.
- For the git modes: `git` on `PATH`, and GitHub's `gh` signed in if setup is to create the
  repository and register the runner for you.

`powershell-yaml` 0.4.12, the one third-party module GPOHammer needs, comes in the zip.

## Install

GPOHammer comes as a release zip on this repository's Releases page. It isn't on the PowerShell
Gallery yet. Extract the zip, then from that folder, in an elevated `pwsh`:

```powershell
pwsh -NoProfile -File .\install.ps1
```

It checks Windows, PowerShell, elevation, Edge, the RSAT modules and the zip's contents before it
changes anything, offering to add a missing RSAT module. Then it installs, for every account on
the machine:

- the module, in `C:\Program Files\PowerShell\Modules\GPOHammer\<version>`, beside any older
  version (it offers to remove other copies it finds)
- `powershell-yaml` 0.4.12, when that version is missing
- `C:\Program Files\GPOHammer\`: the entry script `GPOHammer.ps1`, the Studio, the workflow
  patterns, `setup.ps1`, `runner.ps1` and a copy of `install.ps1`
- a Start menu shortcut, *GPOHammer Studio*

In a console big enough to draw one, it shows an install wizard instead of the text steps. The
last page of the wizard can start setup immediately.

| Parameter | Meaning |
|---|---|
| `-Check` | Change nothing: run every check and print what an install would find, as JSON |
| `-AddRsat` | Add a missing RSAT module without asking |
| `-Force` | Replace this version when it is already installed |
| `-RemoveOldVersions` | Remove every other GPOHammer copy after the install, without asking |
| `-NonInteractive` | Never ask. It refuses a question that needs an answer |
| `-StudioOnly` | Install only the Studio, as below |

Exit codes: 0 done, 4 a check refused (one line per reason), 1 an unexpected error.

### Only the Studio

On a machine where someone only edits policy, such as a reviewer's or a helpdesk lead's, you can
install the Studio alone:

```powershell
pwsh -NoProfile -File .\install.ps1 -StudioOnly
```

It still needs PowerShell 7.4 to run, elevation and Edge, but nothing else: no RSAT, no module, no
`powershell-yaml`. It puts the Studio, its icon, a copy of `install.ps1` and the licence in
`C:\Program Files\GPOHammer\`, and adds the *GPOHammer Studio* shortcut. Skip setup on that
machine.

The Studio there does everything in folder mode, on a policy folder it can reach. In the git
modes it can edit a clone. **Propose** needs the full install, because it passes the work to the
module. Blueprint import and export also need the full install. To add the rest, run `install.ps1`
again without `-StudioOnly`. The new run replaces the shortcut and Studio, and loses nothing.
`-Uninstall` removes a Studio-only install too.

## Set up

Setup turns an installed GPOHammer into a working folder for one domain. Run it once per domain,
from an elevated `pwsh`:

```powershell
pwsh -NoProfile -File 'C:\Program Files\GPOHammer\setup.ps1'
```

It checks these items first, before any change:

- the modules load
- the computer is in a domain
- Active Directory Web Services answers
- setup finds the PDC emulator
- for a manage, you are a Domain Admin (a mirror only reads the domain)

Then it asks four things, unless you pass them:

1. **The domain:** this computer's domain unless you choose another domain of its forest. Setup
   asks only when the forest has more than one domain. See
   [Several domains from one server](#several-domains-from-one-server).
2. **The role:** *Manage* (GPOHammer changes the domain) or *Mirror* (it only keeps a copy). See
   [Roles](modes.md#roles).
3. **The working mode:** `folder`, `git-push` or `git-pr`. See
   [Working modes](modes.md#working-modes).
4. **The folder:** `C:\GPOHammer\<domain>` unless you name another. Setup refuses a folder under
   AppData, Program Files or Windows, because the Studio's folder picker will not open one.

Then, in `<folder>\policy`, it:

1. imports the whole domain, one YAML file per GPO, WMI filter and OU's links.
2. writes the settings file, `gpohammer.yaml`, with the domain and the working mode.
3. reads the domain's OUs and sites into the scopes file the Studio uses.
4. builds the ADMX catalog from SYSVOL's central store. If the domain has none, it asks for a
   folder of ADMX files and builds the catalog from that folder.
5. writes the settings reports the Studio shows.

For a **Manage** folder it continues with these steps:

6. make the gMSA the apply runs as, and give it [its rights](#the-gmsas-rights).
7. configure the working mode, as the next list shows.
8. run a first plan and show it.

For step 7:

- In `folder` mode, it registers the watcher's scheduled task.
- In a git mode, it makes the git repository, copies in the workflows and commits.
- In a git mode with `-Repository`, it also creates the GitHub repository, pushes and installs
  [the runner](#the-runner).

For a **Mirror** it registers the mirror's scheduled task instead, and in `git-push` mode makes
the deploy key it pushes with. See [Keep a mirror](modes.md#the-mirror).

Setup skips every step that is already done, and prints a line that says so. An interrupted setup
therefore resumes where it stopped. Like install, setup shows a wizard in a console big enough to
draw one.

| Parameter | Meaning |
|---|---|
| `-Domain` | The DNS name of a domain of this computer's forest. If you omit it, this computer's domain |
| `-Role` | `Manage` or `Mirror` |
| `-WorkingMode` | `folder`, `git-push` or `git-pr` (a mirror: `folder` or `git-push`) |
| `-Path` | The working folder. The policy folder is its `policy` subfolder |
| `-Server` | The domain controller to read. If you omit it, the PDC emulator |
| `-GmsaName` | The gMSA the apply runs as |
| `-GmsaRights` | `Delegated` (the default answer) or `DomainAdmins` |
| `-GmsaGroup` | The group the gMSA joins: the apply group, `GPOHammer-Apply` unless named |
| `-KdsRootKey` | `Backdate` or `Wait`, when the forest has no KDS root key yet (a gMSA needs one) |
| `-CentralStore` | A folder of ADMX files, for a domain with no central store in SYSVOL |
| `-Repository` | A git mode's GitHub repository, `owner/name`: created, pushed, and given a runner |
| `-MirrorInterval` | A mirror's `Hourly` (the default) or `Daily` |
| `-ReplaceMirrorTask` | Move this domain's mirror task from the folder it serves to this one |
| `-DoNotManageUnlinked` | Not recommended. Keep each GPO that no OU, site or domain links as a chosen reference GPO, not managed. It does nothing when the domain is already imported |
| `-Check` | Change nothing: print what a setup would find and do, as JSON |
| `-NonInteractive` | Never ask. A missing answer is refused, or takes its default |

Exit codes: 0 done, 2 the first plan found drift, 4 a check refused, 1 an unexpected error.

**GPOs that setup cannot read.** A GPO that the import cannot read in full does not stop setup.
Setup keeps it as a *reference GPO*: its identity and links are managed, its settings are not.
Setup writes one row for each refused part to a CSV file, and prints where the file is. In the
wizard, a last page, "Leave alone on purpose", follows the import. It lists every imported GPO
that is not already a chosen reference GPO. The refused GPOs are first. A box above the list
filters the rows by name. Tick the GPOs that you want to leave alone on purpose, and give one
note. Setup then makes each ticked GPO a *chosen* reference GPO, in one step. The unticked GPOs
stay as they are. A ticked GPO that setup could read loses its settings from the definition.
Apply then never writes that GPO. Without the wizard, run
`Set-ReferenceDefinition -Path <policy> -Name <definition>,<definition> -Note <text>` later. In
a git mode, setup has already committed when the wizard makes this change: commit the changed
definitions.

**The KDS root key.** A gMSA needs one in the forest, and a new key is usable by every domain
controller only after 10 hours. `Backdate` makes it usable now, which is fine in a lab or a
single-DC domain. `Wait` makes it and stops, so you run setup again later. The key is
forest-wide and you cannot undo it.

## The gMSA's rights

The apply run's account needs rights in the domain. There are two ways to give them:

- **domain-admins** puts the gMSA in Domain Admins.
- **delegated** (the default answer) gives a group only the rights below, and puts the gMSA in
  that group. The group is `GPOHammer-Apply` unless you name another with `-GmsaGroup`.

`setup.ps1` prints the list for the domain that it configures. Before it grants any right, it asks "Grant
these rights?" If you answer "no", it stops (exit 4) with nothing granted. It never falls back to
Domain Admins on its own. Setup skips a right that is already in place.

The settings file names the group as `applyGroup`. Plan expects the group on every managed GPO with
Edit settings, delete, modify security, and apply writes it, as for CREATOR OWNER. Declare neither
in a definition.

| Right | Granted on | What apply does with it |
|---|---|---|
| Member of Group Policy Creator Owners (`creator-owners`) | Group Policy Creator Owners, its member list | Creates each new GPO with New-GPO, then writes the apply group's entry on it before removing the gMSA's own creator entry. |
| Full control of WMI filters (`wmi-filters`) | CN=SOM,CN=WMIPolicy,CN=System,{domainDn}: create and delete msWMI-Som, full control inherited by each msWMI-Som | Creates, changes and deletes WMI filters. |
| Write links (`links`) | {domainDn} and every OU below it: gPLink and gPOptions | Writes each link, its enforced and disabled state, and whether an OU blocks inheritance. |
| Edit GPOs (`gpo-edit`) | Every existing GPO, AD object and SYSVOL folder | Writes each GPO's settings, name, status, permissions and WMI filter, and deletes it when its definition is gone. |
| Write site links (`site-links`) | CN=Sites,{configDn}: gPLink and gPOptions | Writes each site's links. |
| Write the working folder (`working-folder`) | The working folder, in folder mode: Modify, inherited by its files and folders | Takes the apply lock and writes what a run keeps there: bindings.yaml after a create, and the files under .gpohammer. |
| Leave Domain Admins (`leave-domain-admins`) | Domain Admins, its member list | Nothing; setup removes the membership an earlier setup gave. |

`{domainDn}` is your domain's distinguished name. `{configDn}` is the distinguished name of the
forest's configuration container. The table lists these rights only under these conditions:

- Site links: when the import found site link orders.
- The working folder: in folder mode only. In a git mode the runner gets its own folder with a
  checkout.
- The last right: when the gMSA is already in Domain Admins.

The working folder's right is Modify, not ownership. Setup wrote the folder's files as you, and
Windows Server's default list lets other accounts add files there but not change yours. An owner
could also rewrite the folder's access list, which apply never needs.

A right on `CN=Policies` is not enough for `gpo-edit`. A GPO's AD object and SYSVOL folder block
inherited entries, so setup grants the right on each GPO. The creator owns a GPO that apply creates
later, and apply gives the group its entry on that GPO.

### Granting and removing them by hand

Run these as a Domain Admin, in a PowerShell with the `ActiveDirectory` and `GroupPolicy` modules.
`$group` is the apply group and `$gmsa` the gMSA, both as accounts in the domain.

```powershell
Import-Module -Name ActiveDirectory, GroupPolicy
$domain = Get-ADDomain
$domainDn = $domain.DistinguishedName
$configDn = (Get-ADRootDSE).configurationNamingContext
$groupName = 'GPOHammer-Apply'
$account = '{0}\{1}' -f $domain.NetBIOSName, $groupName
```

**creator-owners.** Group Policy Creator Owners is RID 520, so find it by SID:

```powershell
$creatorOwners = Get-ADGroup -Identity ('{0}-520' -f $domain.DomainSID.Value)
Add-ADGroupMember -Identity $creatorOwners -Members $groupName      # grant
Remove-ADGroupMember -Identity $creatorOwners -Members $groupName   # remove
```

**wmi-filters.** Create and delete WMI filters in the container, and full control of each filter,
not of the container itself:

```powershell
$som = 'CN=SOM,CN=WMIPolicy,CN=System,{0}' -f $domainDn
dsacls $som /G ('{0}:CCDC;msWMI-Som' -f $account)        # grant: create and delete filters
dsacls $som /I:S /G ('{0}:GA;;msWMI-Som' -f $account)    # grant: full control of each filter
dsacls $som /R $account                                  # remove
```

**links.** Write the two properties on the domain head and everything below it:

```powershell
dsacls $domainDn /I:T /G ('{0}:WP;gPLink' -f $account) ('{0}:WP;gPOptions' -f $account)   # grant
dsacls $domainDn /R $account                                                              # remove
```

`/R` removes every entry the group holds on that object, so use it only on a group made for this.
An OU that blocks inherited permissions needs the same `dsacls` run on it.

**gpo-edit.** On every GPO, GPMC's entry for Edit settings, delete, modify security, on its AD
object and on its folder in SYSVOL on the PDC emulator. Not `Set-GPPermission`: it rebuilds the whole
folder list from the AD object, and drops any entry there that AD does not hold.

```powershell
$pdc = $domain.PDCEmulator
foreach ($gpo in Get-ADObject -SearchBase ('CN=Policies,CN=System,{0}' -f $domainDn) -SearchScope OneLevel -Filter *) {
    $folder = '\\{0}\SYSVOL\{1}\Policies\{2}' -f $pdc, $domain.DNSRoot, $gpo.Name
    dsacls $gpo.DistinguishedName /I:T /G ('{0}:CCDCLCRPWPSDRCWDWO' -f $account)   # grant
    icacls $folder /grant ('{0}:(OI)(CI)F' -f $account)                           # grant
    # dsacls $gpo.DistinguishedName /R $account; icacls $folder /remove:g $account   # remove
}
```

**site-links.** The same two properties on the Sites container. This takes Enterprise Admins:

```powershell
$sites = 'CN=Sites,{0}' -f $configDn
dsacls $sites /I:T /G ('{0}:WP;gPLink' -f $account) ('{0}:WP;gPOptions' -f $account)   # grant
dsacls $sites /R $account                                                              # remove
```

**leave-domain-admins.** Domain Admins is RID 512. After the rights above are in place:

```powershell
$domainAdmins = Get-ADGroup -Identity ('{0}-512' -f $domain.DomainSID.Value)
Remove-ADGroupMember -Identity $domainAdmins -Members $gmsa     # the gMSA, e.g. 'gpohammer$'
Add-ADGroupMember -Identity $domainAdmins -Members $gmsa        # to put it back
```

To put the gMSA in the apply group: `Add-ADGroupMember -Identity $groupName -Members $gmsa`.

### What the list does not cover

- **Site links needing Enterprise Admins.** A right on the forest's configuration controls writes
  to a site's links. Setup grants `site-links` only when the account that runs setup can. If that
  account cannot, setup grants the rest and prints the command above as a Next step.
- **Links to GPOs of other domains.** The rights above belong to this domain. GPOHammer writes a
  link to another domain's GPO on this domain's OU, but reading that GPO needs a right in its own
  domain.

## The runner

In the git modes, `apply` and `plan` run through a GitHub Actions self-hosted runner on a server,
as the gMSA. `runner.ps1`, beside `setup.ps1` in the install folder, installs it. It downloads the
latest runner release. It refuses the download unless its SHA-256 matches the digest that GitHub
publishes for it. Then it registers the runner to the repository with the label `gpohammer`, runs
the runner's service as the gMSA, and validates the result.

### Running it

Setup's git modes with `-Repository` (or the Setup view's GitHub page) create the private
repository, push, and run `runner.ps1` themselves. Otherwise run the command setup prints, in an
elevated `pwsh`:

```powershell
pwsh -NoProfile -File .\runner.ps1 -Repository contoso/gpo-policy
```

The registration token comes from `gh` when you signed in to `gh` with admin rights on the
repository. Otherwise `runner.ps1` asks for a token. Get one in Settings, Actions, Runners, New
self-hosted runner. It is valid for one hour. With `-NonInteractive`, `runner.ps1` takes `-Token`.

| Parameter         | Meaning                                | Default                              |
|-------------------|----------------------------------------|--------------------------------------|
| `-Repository`     | The repository, `owner/name`           | none                                 |
| `-GmsaName`       | The gMSA, without the trailing `$`     | `gmsa-gpohammer`                     |
| `-Domain`         | The domain the runner applies to       | this computer's domain               |
| `-Path`           | The runner's folder                    | `%ProgramData%\GPOHammer\runner\<domain>` |
| `-RunnerName`     | The name GitHub shows                  | `gpohammer-<computer name>-<domain, dots as hyphens>` |
| `-Token`          | A registration token                   | from `gh`, else a prompt             |
| `-NonInteractive` | Never prompt. Use `gh`, then `-Token`  | off                                  |

### What it checks first

Exit codes: 0 ready, 4 refused (one error line per reason), 1 an unexpected error. Run it with
`pwsh -File` so the exit code survives. It refuses, before any change, when:

- **The session is not elevated.** Start PowerShell as Administrator.
- **GPOHammer or powershell-yaml 0.4.12 is not installed for every user.** Run `install.ps1`.
- **The gMSA cannot be used on this server yet.** It prints the `Set-ADServiceAccount` command a
  Domain Admin runs to add this computer to the account's allowed list. Then restart the server or
  run `klist -li 0x3e7 purge`, and run `runner.ps1` again.
- **The folder holds a runner registered to another repository.** Run `config.cmd remove` in that
  folder first. `runner.ps1` never removes a runner itself.

### Log on as a service

`runner.ps1` grants the gMSA "Log on as a service" on this server when it is missing. A GPO that
defines "Log on as a service" for the runner servers replaces the local list at the next policy
refresh: such a GPO must list the gMSA, or the runner stops after that refresh.

### Validation

Validation passes when all of these are true:

- The service runs as the gMSA.
- GitHub shows the runner online with the label.
- A `plan` run that `runner.ps1` starts passes (drift is a pass, not a fault).

Without `gh` signed in, only the local check runs. The next step is to run the `plan` workflow by
hand. `runner.ps1` never enables `apply`. It says whether the workflow is disabled and prints the
`gh workflow enable` command.

### A second server

Install GPOHammer there, then run `runner.ps1` with the same `-Repository`. Never run setup's
import again: setup refuses a repository that already holds commits. Jobs go to whichever runner
is free, and the workflows' shared concurrency group keeps one domain run at a time.

Upgrade GPOHammer on every runner server together: each run's summary names the GPOHammer version
and the server that ran it.

Running `runner.ps1` again on a registered server only validates it.

## Several domains from one server

One server can manage each domain of its forest, for example `child.root.corp` from a server in
`root.corp`. Run setup once for each domain:

```powershell
pwsh -NoProfile -File 'C:\Program Files\GPOHammer\setup.ps1' -Domain child.root.corp
```

- **The gMSA is made in that domain,** and this server is allowed to retrieve its password. Setup
  then waits until this server can resolve the gMSA's name, which can take a few minutes.
- **You must be a Domain Admin of that domain, or an Enterprise Admin.**
- **Each domain has its own names on the server:** the folder `C:\GPOHammer\<domain>`, the watcher
  task `GPOHammer watcher <domain>`, the deploy key folder, and the runner
  (`runner.ps1 -Domain <domain>`).
- **Put each domain in its own GitHub repository.** A policy folder is for one domain, and each
  domain's runner registers with that domain's repository.
- **Setup refuses a domain of a different forest.**

## Run it

After setup of a folder, the [guide](guide.md) covers how to run GPOHammer by hand: the entry
script, its exit codes, the import → plan → apply workflow and the format of every file. The
installed entry script is `C:\Program Files\GPOHammer\GPOHammer.ps1`. Run it with `pwsh -File`,
never `pwsh -Command`, so its exit codes survive.

GPOHammer checks every requirement at the start of each run and says exactly what is missing.

## Remove it

From the installed copy, in an elevated `pwsh`:

```powershell
pwsh -NoProfile -File 'C:\Program Files\GPOHammer\install.ps1' -Uninstall
```

It removes every module version, `C:\Program Files\GPOHammer` and the shortcut. It leaves
`powershell-yaml`, your policy folders, repositories and gMSAs, and lists (never removes) the
scheduled tasks that run GPOHammer. `-RemoveVersion` removes one older module version instead.
