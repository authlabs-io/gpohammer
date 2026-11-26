# Settings

GPOHammer reads its settings from two places:

- **The settings file,** `policy/gpohammer.yaml`. Each policy folder has one. It applies to every
  run on that folder.
- **Run parameters,** for example `-Domain`. They apply to one run only.

- [The settings file](#the-settings-file)
- [Which domain controller GPOHammer uses](#which-domain-controller-gpohammer-uses)
- [Which domain GPOHammer uses](#which-domain-gpohammer-uses)
- [Other run parameters](#other-run-parameters)

## The settings file

Plan, apply and validate refuse a policy folder that has no settings file. Setup and import write
one for you. To change it, edit the file or use `Set-SettingsFile`.

```yaml
kind: settings
domain: contoso.com
workingMode: git-pr
reapplyInterval: PT24H
```

| Setting | Required | Default | What it does |
|---|---|---|---|
| `kind` | Yes | None | Always `settings` |
| `domain` | Yes | None. Setup and import write it | The DNS name of the domain that the policy folder is for. See [Which domain GPOHammer uses](#which-domain-gpohammer-uses) |
| `workingMode` | Yes | None. Setup asks you | How a change gets to the domain: `folder`, `git-push` or `git-pr`. See [Working modes](modes.md#working-modes) |
| `reapplyInterval` | Yes | `PT24H`, written by import and `Set-SettingsFile` | How often GPOHammer applies again, to undo changes that someone made outside GPOHammer |
| `role` | No | `manage` | `manage` (plan and apply) or `mirror` (keep a copy of the domain, never apply). A mirror cannot use `git-pr`. See [Roles](modes.md#roles) |
| `mirrorInterval` | No | `PT1H` | How often a mirror takes a copy of the domain |
| `centralStore` | No | See below | A folder that holds ADMX files and their en-US language files |
| `applyGroup` | No | None. Setup writes it | The group of the gMSA that applies changes, by `sid` and `name` |
| `overridePdcEmulator` | No | None: the PDC emulator | The domain controller that GPOHammer reads and writes through. See [Which domain controller GPOHammer uses](#which-domain-controller-gpohammer-uses) |

**Intervals** are ISO 8601 durations in whole days and hours, one hour at the minimum. For
example: `PT1H` (one hour), `PT24H` (one day), `P7D` (seven days).

**`centralStore`** is for a lab that has no central store in SYSVOL. A relative path starts from
the folder that holds `policy/`. If you omit it, validate uses `PolicyDefinitions/` beside
`policy/` when that folder exists. `Export-AdmxCatalog` reads the central store of the domain in
SYSVOL. The run parameter `-CentralStore` replaces this setting for one run.

**`applyGroup`:** plan expects this group on each managed GPO, with the permission *Edit settings,
delete, modify security*. Apply writes the permission. No GPO definition declares it. No run
parameter replaces it.

## Which domain controller GPOHammer uses

By default, GPOHammer reads and writes through the PDC emulator of the domain. The GPMC also uses
the PDC emulator by default.

You can use a different domain controller. It works like *Change Domain Controller* in the GPMC.
GPOHammer then does not contact the PDC emulator. There are two ways to name the domain
controller:

- **For every run on a policy folder,** add `overridePdcEmulator` to `gpohammer.yaml`:

  ```yaml
  overridePdcEmulator: dc02.contoso.com
  ```

- **For one run,** add the run parameter `-OverridePdcEmulator`:

  ```powershell
  pwsh -NoProfile -File 'C:\Program Files\GPOHammer\GPOHammer.ps1' -Mode Plan -Path 'C:\GPOHammer\contoso\policy' -OverridePdcEmulator 'dc02.contoso.com'
  ```

If you use both, the run parameter wins for that run.

The value is the name of one domain controller: its full DNS name (`dc02.contoso.com`) or its
short name (`dc02`). There is no option to let Windows find a domain controller. Each run must
read and write through the same domain controller, so that plan and apply see the same data.

- The domain controller must be in the same domain. GPOHammer refuses a domain controller of a
  different domain.
- Each command takes `-OverridePdcEmulator`, also the watcher and the mirror. The watcher, the
  mirror and the workflows also read the setting, because they run on the policy folder.
- A command that does not use a policy folder does not read the setting, for example a blueprint
  export with `-DirectDomainRead`.
- Setup takes `-Server` for the same purpose. Setup does not write `overridePdcEmulator`.

## Which domain GPOHammer uses

Each policy folder is for one domain. The `domain` setting in `gpohammer.yaml` names that domain.
Every command on the folder uses it, also the watcher, the mirror and the workflows. You do not
have to add `-Domain` to a run.

- **Setup and import write the setting.** Import writes the domain that it imported.
- **A run with a different `-Domain` is refused.** A folder is for one domain, so a different
  domain is always a mistake. GPOHammer writes nothing.
- **A settings file without `domain` is refused.** A folder that you made with an earlier version
  does not have it. To add it:

  ```powershell
  Set-SettingsFile -Path 'C:\GPOHammer\contoso\policy' -Domain contoso.com
  ```

A command without a policy folder, for example import into a new folder, uses `-Domain`. If you
do not add `-Domain`, it uses the domain of the signed-in user.

### Manage a different domain of the forest

One server can manage each domain of its forest. For example, a server in `root.corp` can manage
`child.root.corp`. Run setup on that server with `-Domain`, or choose the domain on the first page
of setup:

```powershell
pwsh -File .\setup.ps1 -Domain child.root.corp
```

Setup makes the gMSA in that domain and lets this server use it. It makes one folder for each
domain (`C:\GPOHammer\<domain>` by default). The scheduled tasks and the Actions runner have the
domain in their names, so the setups of different domains do not conflict. Put each domain in a
different git repository.

Setup refuses a domain of a different forest.

## Other run parameters

For the full list of run parameters and exit codes, read
[From a command line or a pipeline](guide.md#from-a-command-line-or-a-pipeline-the-script).
