# GPO blueprints

A **GPO blueprint** is a GPO definition with everything domain-specific taken out, so you can
use it again: in another domain, or as a template for new GPOs in the same one.

The groups, users, computers and certificates a GPO names become **placeholders** (`group01`,
`user01`, `cert01`, `value01`), and the blueprint's header maps each placeholder to a value.
Well-known groups such as Domain Admins travel by their RID, so they land as the target domain's
own Domain Admins without you doing anything. Settings, the WMI filter, permissions, scripts and
certificate files all travel.

- [What you can do with one](#what-you-can-do-with-one)
- [Export a blueprint](#export-a-blueprint)
- [Import a blueprint](#import-a-blueprint)
- [Copy a whole policy set to another domain](#copy-a-whole-policy-set-to-another-domain)
- [One GPO, with no policy folder](#one-gpo-with-no-policy-folder)
- [Share one outside your organisation](#share-one-outside-your-organisation)
- [Requests: blueprints through a pull request](#requests-blueprints-through-a-pull-request)
- [Check one offline](#check-one-offline)

## What you can do with one

- **Stamp out GPOs that start alike.** Export a good GPO once, and import it under a new name each
  time you need another.
- **Copy production's policy into a test, staging or lab domain,** and keep the copy up to date.
- **Share a baseline** with another team or organisation, with the real names blanked.
- **Copy one GPO straight between domains,** with no policy folder on either side.

## Export a blueprint

Export from a policy folder, by the GPO's definition name. Export only reads the domain, to find
each account the GPO names:

```powershell
Import-Module -Name GPOHammer
Export-GpoBlueprint -Path 'C:\GPOHammer\contoso\policy' -Definition 'workstation-baseline'
```

The blueprint lands in `blueprints/`, beside `policy/`, with any certificate and script files it
names. Export never writes over an existing file.

| Parameter | Meaning |
|---|---|
| `-Destination` | Another folder to write into |
| `-FileName` | The blueprint's file name, without `.yaml`. If you omit it, the definition name |
| `-NoWmiFilter` | Omit the WMI filter |
| `-NoPermission` | Omit the permissions. An import then gives a new GPO the permissions `New-GPO` gives |
| `-Update` | Rewrite a blueprint an earlier export wrote (see below) |
| `-Redact` | Write hints instead of real values ([Share one](#share-one-outside-your-organisation)) |

**To refresh a blueprint later,** export again with `-Update`. It keeps the placeholder names the
earlier blueprint used, so values that you supplied elsewhere still fit. The result lists any
placeholders that it added or removed.

## Import a blueprint

Import makes a new GPO definition in a policy folder from a blueprint, with the placeholders filled
in for that domain. Fill them in the blueprint's header, or for one run with `-Placeholder`:

```powershell
Import-GpoBlueprint -Path 'C:\GPOHammer\lab\policy' `
    -GpoBlueprint 'C:\GPOHammer\lab\blueprints\workstation-baseline.yaml' `
    -Placeholder @{ group01 = 'LAB\Workstation-Admins' }
```

Import checks every placeholder against the target domain: each account must exist there and be
the kind its placeholder says (a group for `group01`), and each certificate file must match its
thumbprint. It also checks the GPO's name against every definition and every GPO in the domain. If
anything fails, import lists every failure, refuses and writes nothing. A production
group name never leaks into a lab, and a lab group never reaches production.

Import reuses a WMI filter that the folder already holds with the same queries. It also reuses
certificate and script files that are already there.

| Parameter | Meaning |
|---|---|
| `-Name` | The new GPO's display name, in place of the blueprint's |
| `-Placeholder` | Values for this run, by placeholder name. The blueprint file does not change |
| `-NoWmiFilter` | Skip the blueprint's WMI filter |
| `-NoPermission` | Skip the blueprint's permissions: the GPO gets those `New-GPO` gives |

Then commit, plan and apply as for any new definition: apply creates the GPO. Blueprints carry GPOs,
not links: add the new GPO to the link order of the OU it belongs on.

To seed a new domain from many blueprints, see
[Seed a new domain](using-gpohammer-with-ansible.md#seed-a-new-domain).
`New-SeedFile` writes the starter seed file. See
[Write the seed file](using-gpohammer-with-ansible.md#write-the-seed-file).

## Copy a whole policy set to another domain

1. **Export every GPO from production.** This writes nothing to the domain:

   ```powershell
   Get-ChildItem -Path 'C:\GPOHammer\contoso\policy\gpos' -Filter '*.yaml' | ForEach-Object -Process {
       Export-GpoBlueprint -Path 'C:\GPOHammer\contoso\policy' -Definition $_.BaseName
   }
   ```

2. **Prepare the target domain** with its own policy folder (see [Set up](install.md#set-up)).
   Or import it on a machine in that domain:

   ```powershell
   pwsh -NoProfile -File 'C:\Program Files\GPOHammer\GPOHammer.ps1' -Mode Import -Path 'C:\GPOHammer\lab\policy'
   ```

3. **Create the groups the placeholders name** in the target domain, if they are not there yet.
4. **Import each blueprint,** filling its placeholders with the target domain's names.
5. **Write the target's link orders** in `policy/links/`, or copy production's and change the OU
   names.
6. **Plan, then apply.** Apply creates each GPO with its settings, then links it.

We did this for real, copying ten GPOs from a production domain into a lab forest. Nine imported
straight away. The tenth named two groups that the lab did not have, so import refused it until we
created them. This is the correct behaviour.

To build the lab itself from a playbook, see [Using GPOHammer with Ansible](using-gpohammer-with-ansible.md).

## One GPO, with no policy folder

To copy a single GPO between domains without a policy folder on either side:

```powershell
Export-GpoBlueprint -DirectDomainRead -Name 'Shutdown at 1AM' -Destination '.\share'
Import-GpoBlueprint -DirectDomainWrite -GpoBlueprint '.\share\shutdown-at-1am.yaml' -Name 'Shutdown at 1AM' -PlanOnly
```

`-DirectDomainRead` reads the GPO straight from the domain (by `-Name` or `-Gpo`, its GUID).
`-DirectDomainWrite` writes it straight into the other domain. It creates the GPO, or overwrites one
that nothing links. It refuses a GPO that has a link anywhere, a disabled link included.
`-PlanOnly` shows what it would change and writes nothing. Omit it to write.

## Share one outside your organisation

`-Redact` writes hints in place of real values: `<group>`, `<user>`, `<computer>`, `<value>`, the
GPO's name as `<name>` and the WMI filter's as `<wmi filter>`. Export omits certificate files. The
real values go to the information stream, so you can keep them for yourself. Whoever imports the
blueprint must supply a value for every hint: import refuses a hint that nobody edited.

```powershell
Export-GpoBlueprint -Path '.\policy' -Definition 'tier0-restricted' -Destination '.\share' -Redact
```

## Requests: blueprints through a pull request

In `git-pr` mode, an export or an import can receive review like any other change. A **request**
file in `requests/` describes the export or import to run. The Studio writes one for you (see
[Blueprints in the Studio](studio.md#blueprints-in-the-studio)), and any other tool can too.
When you propose the request in a pull request, the blueprint-requests workflow does three things:

- It runs the request in the domain.
- It commits what it writes to the pull request.
- It removes the request.

Plan then shows what it would do.

By hand, `-Request` runs one:

```powershell
Import-GpoBlueprint -Path '.\policy' -Request '.\requests\import-drivemap.yaml'
Export-GpoBlueprint -Path '.\policy' -Request '.\requests\export-pdc.yaml'
```

GPOHammer checks a request against its schema before it reads the domain.

## Check one offline

`-Mode Validate` checks a blueprint against the schema with no domain at all, every error at its
`file:line:column`. Put it in any CI job:

```powershell
pwsh -NoProfile -File 'C:\Program Files\GPOHammer\GPOHammer.ps1' -Mode Validate -Path '.\blueprints\workstation-baseline.yaml'
```
