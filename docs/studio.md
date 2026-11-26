# The Studio

The Studio is GPOHammer's editor: a window shaped like the Group Policy Management Console, over
your policy folder. It is for the people who change Group Policy but shouldn't have to learn YAML,
git or PowerShell to do it: junior admins, the service desk, a desktop team that owns its own
baseline.

Everything the Studio does, it does by writing the same files and running the same commands you
can use yourself. It reads and writes no domain: it edits the policy folder, and GPOHammer's
`plan` and `apply` (run by the watcher, a workflow or you) take the change from there.

- [Open it](#open-it)
- [Find your way around](#find-your-way-around)
- [Make a change](#make-a-change)
- [What happens when you save](#what-happens-when-you-save)
- [Roll a change back](#roll-a-change-back)
- [See drift and model a result](#see-drift-and-model-a-result)
- [Blueprints in the Studio](#blueprints-in-the-studio)
- [The Studio on a mirror](#the-studio-on-a-mirror)
- [What the Studio won't let anyone do](#what-the-studio-wont-let-anyone-do)

## Open it

Use the Start menu shortcut *GPOHammer Studio*, or from PowerShell:

```powershell
Invoke-Studio
```

It opens in its own Edge window. It is a single file installed with GPOHammer, with no server and
no sign-in. The first time, point it at a policy folder (or a clone of the policy repository) in
Edge's folder picker. Edge will not open a folder under AppData, Program Files or Windows, which is
why setup refuses those.

`Invoke-Studio` needs the full install. A machine that only edits policy can have the Studio
alone: see [Only the Studio](install.md#only-the-studio).

## Find your way around

- **The tree:** the domain, its OUs and their links in order, Group Policy Objects, WMI filters,
  sites and GPO blueprints. It has right-click menus where the GPMC has them.
- **Search:** the search box in the top bar finds a domain, OU or GPO by name. Each result shows
  where it is, or where a GPO has links. The GPMC has no search like this.

  <img src="images/contoso-search.png" alt="The Studio's top bar search: typing cont lists the contoso.com domain, its OUs and the Contoso Domain Baseline GPO, each with its location" width="660">
- **A GPO's tabs:** Details, Scope (links, security filtering, WMI filter), Delegation and Settings,
  the settings laid out as the GPMC's report lays them out.
- **An OU:** its links in precedence order, with Enforced and Link Enabled, and Block Inheritance.
- **Problems:** everything wrong in the folder's files, each at its file and line.

The top bar says which [working mode](modes.md#working-modes) is in force, so everyone knows what
Save will do.

## Make a change

- **Settings by name, not by path.** Pick a setting from the settings catalog under the name the
  GPMC uses, and complete a form for its type. Nobody types a registry path. Search the catalog by
  name, path, description or value. It holds the settings GPOHammer manages and every
  Administrative Templates policy in your ADMX files.

  <img src="images/contoso-policysearch.png" alt="Add a setting to Contoso Domain Baseline: a search for kerberos finds 43 settings and policies, shown in a tree beside the results" width="900">

- **Edit a setting where you see it.** In a GPO's Settings tab, each setting has **Edit**,
  **Duplicate** and **Remove**. Edit opens the setting's form with its current values. In the
  GPMC, you must open the GPO in the editor and find the setting again.

  <img src="images/contoso-drivemaps.png" alt="Edit a setting in Drive Maps - All Staff: the form for a drive map item, with drive letter H, action Replace and its location" width="900">
- **New GPOs:** create one, or duplicate an existing one, and link it where it belongs.
- **Links:** link a GPO to an OU, reorder, enable, disable and enforce, and set Block Inheritance.
- **Delegation and security filtering,** with an account picker.
- **The GPMC's harder corners:** a Targeting Editor for preference item-level targeting, and a WMI
  filter editor with New, Edit and Copy.
- **Rename and delete.** Renaming a GPO keeps its identity, its links and its GUID. Deleting one
  takes it out of every link order too. The Default Domain Policy and the Default Domain
  Controllers Policy cannot be deleted.

The Studio checks a draft as you go, and it never writes a file that fails the schema.

## What happens when you save

That depends on the working mode.

- **`folder`:** Save is the whole job. The watcher applies the change within five minutes, and the
  chip in the top bar shows the last apply: when it ran, whether it worked, and why it refused if
  it did.
- **`git-push` and `git-pr`:** Save writes the files into your clone, and **Propose** sends them on.
  Propose gathers everything saved, and asks for a commit message (and in `git-pr`, the pull
  request's title and notes). It then passes control to `Invoke-Proposal` in a PowerShell window.
  That command checks the clone, shows you the commands and runs them:

  ```powershell
  Invoke-Proposal
  ```

  In `git-push` it commits and pushes to `main`, and the apply workflow applies it. In `git-pr` it
  makes a branch, pushes it and opens a pull request. The workflow posts the plan, a reviewer
  approves, and merging applies it. The person who makes the change never needs rights to edit GPOs.

  `Invoke-Proposal -Sync` brings your clone up to date with `main` before you start the next
  change. It refuses while anything is saved and not yet proposed, so you lose nothing.

The Studio refuses to save over a file that changed on disk since it read it, and reloads when the
clone changes underneath it.

## Roll a change back

In `git-pr` mode, every change that reached the domain is a merged pull request. To undo one, use
GitHub's **Revert** button on that pull request. It opens a new pull request that puts the files
back. The workflow plans it, so you can see exactly what it will restore. Merging applies the
old settings. The history keeps both the change and its reversal, with who did each and why.

The same works for a deleted GPO: reverting the pull request that deleted its definition brings the
definition back, and apply re-creates the GPO from it, with a new GUID.

In `git-push` mode, `git revert` the commit and push. In `folder` mode there is no history to
return to, beyond the retired copy kept of each deleted GPO. If your team needs rollback, an audit
trail or a second pair of eyes, that is the reason to move up to `git-pr`: the folder moves over as
it is ([Changing mode](modes.md#changing-mode)).

## See drift and model a result

The Studio never runs a plan or touches the domain itself. It opens the results that GPOHammer
writes.

- **Drift:** *Open a plan…* reads a plan saved as JSON and shows each difference between the domain
  and your files, each one linked to its definition:

  ```powershell
  pwsh -NoProfile -File 'C:\Program Files\GPOHammer\GPOHammer.ps1' -Mode Plan -Path .\policy -Output Json > plan.json
  ```

- **Modeling:** answers "what will this computer and this user get?", which GPOs win and which
  settings they set, each linked to its definition:

  ```powershell
  Get-ModelingReport -Path .\policy -Computer <name> -User <name> -Site <site> |
      ConvertTo-ResultJson | Set-Content -Path modeling.json
  ```

## Blueprints in the Studio

A [blueprint](blueprints.md) is a GPO with everything domain-specific taken out, ready to reuse.
In the tree, *GPO Blueprints* lists the blueprints in `blueprints/`, beside the policy folder, each
with its placeholders and its settings.

- **Convert to blueprint…** on a GPO's menu turns it into a blueprint.
- **Import…** on a blueprint's menu makes a new GPO definition from it, with the placeholders filled
  in for this domain.

Both look accounts up in the domain, which the Studio cannot do. So the Studio supplies the command
for you to run from the root of your clone. In a git mode it can instead save the request into
`requests/`: propose it, and the blueprint-requests workflow runs it in the domain and commits what
it writes to the pull request.

## The Studio on a mirror

Open a [mirror's](modes.md#the-mirror) folder (or a clone of its repository) as usual. A banner
across the top reads: *Mirror: GPMC changes the domain. Edits here are saved to disk but never
reach the domain, and the next mirror run replaces them.* Under it, the last run: its time, outcome
and counts, and each GPO it could not read, with the fix. Before the first run it says *No mirror
run yet*.

Everything for looking things up works as on any policy folder: the tree and search, each GPO's
tabs, each OU's links, the Problems page, modeling, and *Convert to blueprint* to reuse a mirrored
GPO elsewhere. Blueprints live in `blueprints\`, beside the policy folder, so a mirror run leaves
them alone.

You can still edit, and Save writes the files and says *It stays on disk: the next mirror run
replaces it*. Use it to try a change out and see its settings laid out before you make it in the
GPMC.

What is not there:

- *Propose*, because you cannot propose anything from a mirror.
- The watcher's chip and the apply status, because a mirror has no watcher and no apply.
- Drift, because plan refuses a mirror.

## What the Studio won't let anyone do

- **Bypass a refusal.** If GPOHammer refuses a change, the Studio shows the reason. There is no
  override button.
- **Write a file GPOHammer would refuse.** A draft that fails the schema is never saved.
- **Edit around the process.** A change made in the GPMC to a managed GPO is drift, and the next
  apply puts it back. In a team using the Studio, the Studio (and the review behind it) is the only
  way in.
