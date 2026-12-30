<div align="center">

# GPOHammer

**Group Policy as code.**

Your GPOs as files you can read, diff and review,
and a domain that matches them.

![PowerShell 7.4+](https://img.shields.io/badge/PowerShell-7.4%2B-5391FE?logo=powershell&logoColor=white)
![Windows](https://img.shields.io/badge/platform-Windows-0078D4)
![Status: in testing](https://img.shields.io/badge/status-in%20testing-orange)

[Why](#why-should-i-use-gpohammer) · [What you can do](#what-you-can-do-with-it) ·
[How it works](#how-it-works) · [Get started](#get-started) · [Documentation](#documentation)

<img src="docs/images/contoso-default.png" alt="The GPOHammer Studio showing the Contoso Domain Baseline GPO's settings" width="900">

</div>

---

Group Policy has been around since Windows 2000, and most admins have clicked through its menus
thousands of times since. It's a dinosaur that refuses to die, and plenty of businesses still rely
on it to a greater or lesser extent. It was built when a GUI was *the* modern way to manage things.
That's no longer true, and while Group Policy isn't going anywhere, I think it should evolve.

So if you built it fresh today, what would you give it? A review before a change goes out. A
history of who changed what, and why. A diff between what's in the domain and what everyone thinks
is in it. And a way to catch a wrong click before it reaches every client in an OU.

## What is GPOHammer?

**TLDR - It's a bit like Terraform for Windows Group Policy.**

**GPOHammer fixes this.** It's a modern, idempotent, YAML-based manager for Group Policy: every
policy is a file and every change is a pull request. Import the GPOs you already have in about a
minute and bring them into the modern world. Use it to manage Group Policy day to day, and to back
up, share and copy GPOs.

Microsoft's support for AGPM ended in April 2026. GPOHammer is also a modern alternative for teams that need to propose, review
and approve policy changes that can reach thousands of users. It supports delegation and team
ownership of different policies and OUs.

**Yuck, Another Markup Language!** Having your policy as YAML is great, and it allows some really
powerful automation, but writing YAML by hand is a pain in the ass. So I built the [Studio](docs/studio.md). It looks
and works like the GPMC and uses the same name for every setting, but it edits your files, not the
domain. It's better than the GPMC too: it has search, and you can edit a setting right there in the
settings view. It checks every change before it saves it, shows you drift and modeling results,
and can roll a change back. Nobody has to touch the YAML unless they want to.

GPOHammer has been tested extensively to make sure it writes changes exactly as the GPMC does, so
clients and the GPMC pick them up as normal.

```text
Plan of C:\GPOHammer\contoso\policy on dc01.contoso.com: Drift, exit 2
  1 drift item in 1 definition; 0 GPOs not in policy/; 0 bindings matched by name

[GPO] workstation-baseline
    [CHANGE] computer.policies
        Administrative Templates > Windows Components > Windows Update
        Configure Automatic Updates
            state: Enabled
            AutoUpdateMode: '4 - Auto download and schedule the install'
            ScheduledInstallTime: 2  ->  1
            AllowMUUpdateService: false  ->  true
```

## Why should I use GPOHammer?

Because this is how we do things these days. I've even built a pretty front end, the Studio, so you
don't have to write YAML.

It was built for domain admins who know better. You know how easy it is to mess up: a setting
changed in the wrong GPO, or a link in the wrong order.
You might want to let other teams manage some of it, but you don't want to be the one cleaning up
after them, or explaining why half the company can't log on.
With GPOHammer they propose a change and you review it. **Plus** you can revoke their standing
privileges to Group Policy, which is a big win.

| In the GPMC | With GPOHammer |
|---|---|
| You click through dialogs and hope it's the right GPO | You change a line in a file, or fill in a form in the Studio |
| Nobody sees your change until the clients do | Every change can be a pull request, and someone reviews the plan first |
| History is a version number that tells you nothing | History is `git log`, `git blame` and `git revert`, so you know who, when and why |
| You find drift when something breaks | `plan` shows you every difference, and the next apply puts it back |
| You find the typo when clients start misbehaving | GPOHammer points you at its `file:line:column` before it writes anything |
| Rebuilding a GPO means clicking it all back in from memory | `import` turns your domain into files, and `apply` rebuilds any GPO from them |

## What you can do with it

So some dude has vibe coded a thing. Am I really going to trust my core infrastructure to it?

Hell no. Start small and work up.

**Start with a mirror.** Run GPOHammer as a *mirror* and it backs up every GPO without needing any
privileges: it reads the domain as an ordinary user and never writes to it. Every hour (or every
day) it keeps a readable, searchable, dated copy of every GPO, in a folder or a git repository.
Open the files in the Studio, check them out and see if they all make sense. The GPMC stays the way
you edit.

**Then run a plan.** Import your domain into files and run `plan`. It shows you everything
GPOHammer would change if you let it apply, and writes nothing. Expect a few small drift items the
first time round. These are cleanups: leftovers from old edits, forms the GPMC no longer writes, or
accounts that no longer exist. Apply rewrites them the way the GPMC writes them today, and
[Cleanup items](docs/patterns/cleanup-items.md) says what each one does and whether a client would
notice.

**Try an apply yourself.** You don't need setup or a gMSA for this. Import into a lab folder, change
a GPO, plan it and run apply by hand as yourself. [Run it yourself](docs/run-it-yourself.md) has the
steps.

**Now let it apply.** If the plan looks right, apply it. From then on the files are the source of
truth: edit a GPO's file, or use the Studio, and GPOHammer makes the domain match. You choose how
much process you want:

- **folder:** save a file and a watcher applies it within five minutes.
- **git-push:** every change is a commit, with an author and a reason.
- **git-pr:** GitOps for Group Policy. A workflow posts the plan on every pull request, someone
  approves it, and the merge applies it from a server. Nobody needs rights to edit GPOs on their
  own account.

**Delegate to the teams.** In git-pr mode, use the [delegation model](docs/guide.md#teams) to give
each team its own policies and OUs. The Studio looks like the GPMC but edits your files, so nobody
has to learn YAML. Settings have the same names they have in the GPMC, and it does item-level targeting,
WMI filters, links and GPO permissions. It checks every draft before it saves it, and each change is
proposed for you to review.

**Copy GPOs between domains.** A [blueprint](docs/what-is-a-blueprint.md) is a GPO with the domain taken out. Export it from
production, import it into a lab or a new domain with that domain's groups filled in, and keep the
copy up to date. If a group doesn't exist in the target domain the import refuses, so nothing leaks
either way.

**Automate it.** It has exit codes made for CI, JSON and Markdown output, typed objects in
PowerShell, an offline validator, and modeling and settings reports. Run it from a pipeline, a
scheduler or an Ansible playbook.

### What it manages

- GPOs: create, rename, delete, status, comments, security filtering, delegation and deny-apply
- Links on the domain, OUs and sites: order, enabled, enforced, block inheritance
- WMI filters, with WQL checked on every run
- Administrative Templates (ADMX), with raw registry values as a fallback
- Security settings: account policies, Kerberos, audit and Advanced Audit Policy, user rights,
  security options, restricted groups, services, file system, registry keys, event logs
- Windows Defender Firewall, AppLocker, wired and wireless network policies, Public Key Policies
- Scripts, Folder Redirection, deployed printers
- Preferences: Drive Maps, Registry, Files, Folders, Shortcuts, Scheduled Tasks, Local Users and
  Groups, Services, Environment, Ini Files, Network Shares, Printers, Power Options, Data Sources,
  Devices, Folder Options, Network Options, Regional Options, with item-level targeting

The [settings catalog](docs/catalog/) describes every setting GPOHammer manages.

A few things it will never manage, mostly Windows XP-era leftovers: the XP preference kinds,
Internet Settings and Software Installation. A GPO that holds one is refused by name, and
GPOHammer never writes half of it, so you find out at import, not after an apply. The full list is
in [Before you test it](docs/install.md#before-you-test-it). If you find these settings in your
domain, you probably want to get rid of them anyway.

## How it works

```mermaid
flowchart LR
    domain[("Active Directory<br/>and SYSVOL")] -- import --> repo["policy/<br/>YAML definitions"]
    repo -- "review<br/>(pull request)" --> repo
    repo -- plan --> drift["Drift report<br/>(table, JSON, Markdown)"]
    repo -- apply --> dc["Domain controller"]
    dc --> domain
```

- **`import`** reads every GPO, WMI filter and link into one YAML file each, plus a
  `bindings.yaml` that ties each file to its GPO's GUID. Rename the file whenever you like; the GPO
  keeps its identity.
- **`plan`** compares the files with the domain and lists each difference: what apply would do,
  where, and the value before and after.
- **`apply`** writes the differences to a domain controller, to both Active Directory and SYSVOL.
  By default that's the PDC emulator, the same DC the GPMC uses, and you can name another one (see
  [Settings](docs/settings.md)). It bumps each GPO's version last, as the GPMC does, then plans
  again to prove nothing is left.

A definition is **total**: it states everything the GPO holds. A setting someone added by hand
shows up as drift, and the next `apply` removes it. Your files are the source of truth.

A GPO definition looks like this:

```yaml
kind: gpo
name: Workstation Baseline
status: UserSettingsDisabled
wmiFilter: workstations-only

permissions:
  securityFiltering:
    - { sid: S-1-5-11, name: NT AUTHORITY\Authenticated Users }
  denyApply: []
  delegation:
    - principal: { sid: S-1-5-21-...-512, name: CONTOSO\Domain Admins }
      level: EditDeleteModifySecurity

computer:
  policies:
    - policy: W32Time:W32TIME_POLICY_CONFIGURE_NTPCLIENT
      display: System > Windows Time Service > Time Providers > Configure Windows NTP Client
      state: Enabled
      elements:
        W32TIME_NtpServer: time.windows.com,0x9
        W32TIME_Type: NT5DS
```

### How I've ensured it doesn't break shit

This thing writes to your domain controllers, so I've been paranoid about it:

- **If it doesn't understand something, it stops.** No guessing. It tells you the file, the GPO and
  why, and writes nothing.
- **It only applies what's committed.** In a git mode `apply` refuses to run with an uncommitted
  change, so every change in your domain has a commit behind it.
- **It only deletes a GPO when you tell it to.** Even then it won't delete one that's still linked
  somewhere you don't manage.
- **It writes exactly what the GPMC writes.** I captured real GPMC files, and every file format has
  to read and write them back byte for byte. I ran every kind of write against a real domain before
  I called it done.
- **It leaves your other GPOs alone.** If a GPO isn't in your files it gets listed, never touched.
- **Apply doesn't need Domain Admins.** By default it runs as a gMSA with only the rights it needs.
  Setup shows you each one, and nothing is granted until you agree.

## Get started

You need Windows 10 or Server 2019 or later, PowerShell 7.4 or later, RSAT's `ActiveDirectory` and
`GroupPolicy` modules and Microsoft Edge.

1. **Install.** Download the release zip from the Releases page, extract it, and in an elevated
   `pwsh` run `pwsh -NoProfile -File .\install.ps1`.
2. **Set up.** Run `pwsh -NoProfile -File 'C:\Program Files\GPOHammer\setup.ps1'`. It asks
   whether to manage or mirror the domain, the working mode and the folder, then imports your
   domain and shows a first plan.
3. **Open the Studio** from the Start menu, and point it at the folder.

> **This is a release for testing,** in a lab or a non-production domain. Read
> [Before you test it](docs/install.md#before-you-test-it) first: what it writes, what it refuses
> and what is untested.

## Documentation

| Page | What it covers |
|---|---|
| [Install and set up](docs/install.md) | Requirements, `install.ps1`, `setup.ps1`, the gMSA's rights, the runner |
| [Run it yourself](docs/run-it-yourself.md) | Import, plan and apply by hand as yourself, with no setup, gMSA or schedule |
| [Roles and working modes](docs/modes.md) | Manage or mirror; `folder`, `git-push` and `git-pr`; the watcher; the mirror; the script's run modes |
| [The Studio](docs/studio.md) | The GPMC-shaped editor: changes, saving and proposing, rollback, drift and modeling |
| [What is a blueprint?](docs/what-is-a-blueprint.md) | Blueprints in short: what they keep, what they take out, and why an import is safe |
| [GPO blueprints](docs/blueprints.md) | Portable GPOs: export, import, placeholders, copying a policy set between domains |
| [Settings](docs/settings.md) | `gpohammer.yaml` setting by setting, with defaults; which domain and domain controller it uses |
| [Changing GPOs through pull requests](docs/pull-request-flow.md) | The `git-pr` loop, its workflows, and setting the repository up |
| [Guide](docs/guide.md) | Running the script and commands by hand, import → plan → apply → delete, every file format |
| [What you can do with GPOHammer](docs/use-cases.md) | Everyday jobs step by step, and driving GPOHammer from other tools |
| [Using GPOHammer with Ansible](docs/using-gpohammer-with-ansible.md) | A playbook that installs GPOHammer, plans and applies |
| [Settings catalog](docs/catalog/) | Every setting GPOHammer manages, by the GPMC's name |
| [How it was built](docs/how-we-built-it.md) | The Microsoft specifications, GPMC probes and live runs behind every file it writes |

## Reporting a problem

Open a GitHub issue with GPOHammer's version, your working mode, and the run's `-Output Json`, with
your domain's names redacted. Quote a refusal's message exactly: it names what to fix.

GPOHammer is developed in a private repository, where more than 5,000 Pester specs run against
files captured from a real domain, with every AD call stubbed. The captures hold that domain's
data, so the specs are not published.

| Path | What it holds |
|---|---|
| `src/` | The module: `cli/` (the exported commands), `codecs/` (pure file formats), `engine/` (pure logic), `adapters/` (every AD, SYSVOL and RSAT call), `schema/`, `data/` |
| `installer/` | `install.ps1`, `setup.ps1` and `runner.ps1` |
| `studio/` | The Studio |
| `docs/` | The documentation above, and the workflow patterns |

## Licence

Copyright (C) 2026 Matthew Shortland.

GPOHammer is free software: you can redistribute it and/or modify it under the terms of the GNU
General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version (SPDX: `GPL-3.0-or-later`). It is distributed in
the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. The full text is in [LICENSE](LICENSE).

GPOHammer carries two third-party parts under their own licences: Terminal.Gui and NStack (MIT,
in `src/lib/terminal-gui/`) and, in the release zip, powershell-yaml 0.4.12 (Apache-2.0).
