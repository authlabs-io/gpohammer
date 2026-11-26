# What you can do with GPOHammer

Everyday Group Policy jobs and how each one goes with GPOHammer, then the ways other tools can
drive it. Every job starts from a policy folder that you made once with setup (see
[Install and set up](install.md)). `$script` is the entry script,
`C:\Program Files\GPOHammer\GPOHammer.ps1`.

You never have to build a GPO in the GPMC first: **`apply` creates a GPO from its definition.**
The GPMC stays useful for reading, and for anything GPOHammer does not manage yet.

- [Everyday jobs](#everyday-jobs)
- [Drive it from other tools](#drive-it-from-other-tools)
- [What is planned](#what-is-planned)

## Everyday jobs

### Create a new GPO

In the [Studio](studio.md), create or duplicate a GPO, pick its settings by the names the GPMC
uses, link it, and save. By hand:

1. Copy a definition close to what you want: `policy/gpos/workstation-baseline.yaml` to
   `policy/gpos/kiosk-baseline.yaml`. The file name is the definition name.
2. Change its `name` (the GPO's display name in the GPMC) and its settings. To find a setting by
   the name the GPMC shows, search the [settings catalog](catalog/):

   ```powershell
   Get-SettingsCatalogEntry -Search 'minimum password length'
   ```

3. Link it. Add it to the link order of its OU, in `policy/links/`, at the place you want.
4. Commit, then `plan`. It shows the new GPO, its settings and its link, and nothing else.
5. `apply`. It creates the GPO with `New-GPO`, as the GPMC does. It writes the settings, then links
   the GPO, so clients see the link only when the GPO is complete. It records the new GPO's GUID in
   `bindings.yaml`. Commit that.

To stamp out GPOs that start alike, export a good one as a [blueprint](blueprints.md) once and
import it under a new name each time.

**When the GPMC is easier.** Some settings are quicker to click than to type. Build that GPO in the
GPMC, then import it into the folder (`-Mode Import -Gpo <guid>`). From then on GPOHammer manages
it in its file like any other.

### Change GPOs

- **One setting:** edit it, commit, plan, apply. Plan shows the old value `->` the new.
- **Many GPOs at once:** a search and replace across `policy/gpos/` changes a setting in every GPO
  that holds it. Plan lists every GPO and value it touches before anything is written.
- **Rename a GPO:** change its `name:` field. The binding keeps it the same GPO, so its links,
  permissions and GUID stay.

### Manage links

Each OU whose links you manage has one small file. The domain and each site have one too. The file
lists the GPOs in link order. It gives `enabled` and `noOverride` (the GPMC's *Enforced*) for each
GPO, and the OU's Block Inheritance. To link, unlink, reorder or enforce, you edit that file and
review the change as a diff. You do not click through one OU after another.

### See what changed behind your back

Run `plan` on a schedule, or in CI on every push. It exits **2** when the domain differs from your
files, and lists every difference setting by setting: a value someone changed in the GPMC, a link
added, a permission granted, a GPO created outside your files ("Not in policy/"). The GPMC cannot
tell you any of this. `apply` makes the domain match your files again. In every manage mode it does
this on its own at least once a day ([Undoing changes](modes.md#undoing-changes-made-behind-your-back)).

If you are not ready for GPOHammer to change anything, a [mirror](modes.md#the-mirror) keeps a
dated record of every GPO instead. You can then see what changed and when.

### Review before it reaches clients

In `git-pr` mode, each change is a pull request. A workflow posts the plan as a comment, so the
reviewer reads the exact difference that the domain will get. Merging applies it. GPOHammer reports
a mistake in a file at its `file:line:column` before it writes anything.
[Changing GPOs through pull requests](pull-request-flow.md) walks through it.

### Know who changed what, and undo it

In a git mode every change is a commit: `git log` says who changed a GPO and why, `git blame` which
change set a line. To undo a change, revert it (GitHub's **Revert** button on the pull request, or
`git revert`) and let it apply.

### Rebuild a GPO

If someone wrecks a GPO or edits its settings away, `apply` writes it again exactly as its file
declares. If someone deleted it, plan shows its binding as a cleanup. Restoring it makes a new GPO
from the file, with a new GUID.

### Retire a GPO

Delete its definition, take it out of every link order, commit, and apply with `-AllowDelete` (the
Studio's *Delete…* does the first two). See [5. Delete a GPO](guide.md#5-delete-a-gpo) for what a
delete keeps.

### Copy GPOs between domains

Export blueprints in one domain and import them into the other's policy folder. You supply the
second domain's groups for the placeholders. Import checks that each one exists there, so a lab
group name never reaches production by accident. See
[Copy a whole policy set to another domain](blueprints.md#copy-a-whole-policy-set-to-another-domain).

## Drive it from other tools

Other tools can call GPOHammer by design.

### Exit codes

`0` no drift or applied, `2` drift, `4` refused with nothing written, `5` partly applied, `1` a
bug. Any scheduler, pipeline or monitoring agent can branch on them. Call the script with
`pwsh -File`, never `pwsh -Command`: `-Command` turns every exit code into 0 or 1, so drift looks
like a failure and a refusal like success.

### Objects, not text

At a prompt or in your own scripts, `Invoke-GpoHammer` returns a typed run result: `Outcome`,
`ExitCode`, every drift item, every write, and the refusal with its reason. A drift alarm:

```powershell
$result = Invoke-GpoHammer -Mode Plan -Path 'C:\GPOHammer\contoso\policy'
if ($result.Outcome -eq 'Drift') {
    # Send $result.Drift to your ticketing system, Teams channel or SIEM.
}
```

### JSON and Markdown

`-Output Json` prints the whole result for another program to read. `-Output Markdown` prints a
summary ready for a pull request comment, a ticket or a wiki page.

### Offline checks

`-Mode Validate` checks a policy folder, a definition or a blueprint against the schema with no
domain at all, every error at its `file:line:column`. Put it in any CI job.

### Reports

- `Get-ModelingReport` answers "what policy will this computer and this user get?" from your files
  and the live OUs, and `ConvertTo-ModelingReportMarkdown` renders the answer.
- `Export-SettingsReport` writes every GPO's settings in the GPMC's own words, for auditors who never
  want to read YAML.
- `Get-SettingsCatalogEntry -Search 'minimum password length'` finds any setting by the name the
  GPMC shows.

### Generate definitions from another system

`ConvertFrom-DeclarationText` and `ConvertTo-DeclarationText` read and write definitions as
objects. A script that takes data from a CMDB, an HR system or a spreadsheet can build GPO
definitions. It can write them in GPOHammer's own canonical form and give them to `plan`. Another
tool can also put a request in `requests/` to import or export a blueprint ([Requests](blueprints.md#requests-blueprints-through-a-pull-request)).

### Ansible

There is no GPOHammer Ansible collection yet, but a playbook can drive the script today. The
playbook does these steps:

1. Build a domain, its OUs and the groups that your blueprints name, with the `microsoft.ad`
   collection.
2. Copy GPOHammer and a policy folder onto a domain controller.
3. Run `plan`.
4. Run `apply` only when plan found drift.

The same playbook rebuilds a lab from nothing, so a lab you break is a re-run, not a weekend. [Using GPOHammer with Ansible](using-gpohammer-with-ansible.md) has the full playbook and
what catches people out.

## What is planned

- **An Ansible collection,** so a playbook calls GPOHammer as modules instead of the script.
- **An MCP server,** so an AI agent can search the settings catalog, check a draft and propose a
  pull request. That pull request then receives the same review as any other change.
