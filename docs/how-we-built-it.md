# How GPOHammer was built

GPOHammer writes straight into Active Directory and SYSVOL, the files every domain-joined machine reads at startup. Get a byte wrong there and you don't get an error message. Group Policy processing on the clients just quietly stops.

So I built the project around one rule: **no fact goes into the code until I check it against Microsoft's specifications, a real GPMC capture, or a live run on a domain.**

This page explains how I did that. The evidence itself (the captures, the measurement record and the design records) stays in the private repository, because it holds a real domain's data.

## Where it started

I'm a Lead IAM Engineer and Architect, and I've spent a long time in enterprise identity, including Fortune 10 companies and some big-name tech firms. The day job is directories that whole global workforces sign in through. It is also authentication that can't go down, and access models that stand up to an auditor.

I came up the usual way. I started on the support desk. Then I became a sysadmin and infrastructure team lead. Then I ran directory and authentication services for one of the largest enterprises in the world and architected its access services. Now I lead IAM. These days that means managing cloud IdPs like Okta as code in GitHub, and building tooling that automates Google Workspace with GitHub Actions. If a change to identity can't happen in a pull request, I want to know why.

Through all of it, Group Policy was the thing everyone depends on and nobody wants to touch. It's the security baseline of the whole domain, and it gets edited by hand in the GPMC with no review, no history and no diff. Frankly that's not good enough for me, and GPOHammer is my attempt to fix it.

It didn't start from a blank page, or from a prompt. It started years ago. The console couldn't do what large estates needed, so I worked below the GPMC, with Group Policy's files directly.

### Bumping the version by hand

The first thing you learn when you edit a GPO outside the GPMC is that clients ignore the change unless the version number goes up. That number lives in two places, Active Directory's `versionNumber` and the `gpt.ini` file on SYSVOL, and they have to agree. It packs two counters into one integer: the computer version in the lower 16 bits and the user version in the upper 16, as the [MS-GPOL glossary](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/2f362c13-9a2d-469b-8c4b-7b4045258995) defines.

My `Step-MSGPOVersion` does this in production, and it has done so for years. It's part of an AD tiering toolkit I wrote that manages restricted groups and GPO status across a domain:

```powershell
switch ($IncrementType) {
    'Computer' { $increment = 1 }        # computer version: lower 16 bits
    'User'     { $increment = 65536 }    # user version: upper 16 bits
    'Both'     { $increment = 65537 }
    'ViewOnly' { $increment = 0 }
}

# Read both copies. Take each half from whichever copy is ahead, so neither half goes backwards
# when AD and SYSVOL disagree (replication lag, or an edit someone made by hand).
$adVersion     = [int]"$($GPOProps.versionnumber)"
$sysvolVersion = [int](((Get-Content -Path $GptIniPath) -match '^Version=') -replace 'Version=', '')
$computer      = [math]::Max($adVersion -band 0xFFFF, $sysvolVersion -band 0xFFFF)
$user          = [math]::Max($adVersion -shr 16, $sysvolVersion -shr 16)
$newVersion    = ($user -shl 16) + $computer + $increment

# Write the same number to both places, so they agree again
$gpc = [adsi]"$($GPOProps.adspath)"
$gpc.Properties.versionnumber[0] = $newVersion
$gpc.CommitChanges()
(Get-Content -Path $GptIniPath) -replace '^Version=\d+', "Version=$newVersion" |
    Set-Content -Path $GptIniPath
```

GPOHammer's version bump follows the same rule, built into the write model (rule 12 of the SYSVOL write model's ADR). It runs last, after GPOHammer writes every file and directory attribute, which is exactly what the GPMC does.

### Taking the files apart

Ask Windows admins about editing SYSVOL by hand and most will tell you the same thing: don't. Never touch SYSVOL, never mess with the policy files, always use the GPMC. You hear it from juniors, and you hear it from senior engineers who ran domains for years. They treat the files as a black box that only Microsoft's console may open.

I opened it anyway, and put the result into production. My tiering toolkit builds a restricted-groups GPO for every computer OU in the tier model, entirely by script:

1. It creates the OU's local-admin and Remote Desktop groups.
2. It creates the GPO on the PDC emulator.
3. It writes the `GptTmpl.inf` straight into SYSVOL. That file replaces the members of the local Administrators and Remote Desktop Users groups. It uses the OU's own groups, by SID.
4. It registers the security extension in the GPO's `gPCMachineExtensionNames` in AD.
5. It links the GPO to the OU and turns off its user settings.
6. It bumps the computer version so clients pick it up.

No GPMC, no clicking, and the same result on every OU, every time.

That's GPOHammer's write model in miniature: content first, extension names next, version last, all on the PDC emulator. The version bump and the template were the simple part though. The harder question was what the GPMC writes for everything else, and there's no shortcut there. You open the files and take them apart.

`Registry.pol`, the binary file behind every Administrative Template, was first. I pulled it apart as raw bytes. I worked out where each record's key, value name, type, size and data started and ended. Then I turned it back into readable registry settings, deletions included. That code was already reading real GPOs correctly before GPOHammer existed.

Then the rest of the security template. Beyond group membership, `GptTmpl.inf` hides file-system and registry permissions inside SDDL strings, so I decoded them by hand, piece by piece: the owner, the protected DACL, the inheritance flags, and each ACE's type, flags, rights and trustee. I mapped all of that against every well-known SID and the domain's own RIDs. I had the AskDS classic [The Security Descriptor Definition Language of Love](https://learn.microsoft.com/en-us/archive/blogs/askds/the-security-descriptor-definition-language-of-love-part-2) open alongside (still the best explanation out there).

Then preferences. I scraped every preference file across a production SYSVOL. That gave me a catalogue of each element type and CLSID in real use. I also wrote tools to generate and merge Drive Maps and Registry preferences, instead of clicking them in one at a time. To understand how a GPO tells clients which extensions to run, I built a table of every client-side extension: its DLL, its GUID, its editor's GUID and the files it owns. That table became GPOHammer's [extension manifest](../src/data/extension-manifest.json).

So by the time GPOHammer started, I already knew the hard questions, and a lot of the answers. What it needed was rigour at scale: every format checked against Microsoft's specs, proved against real captures byte for byte, and tested live before it touched a production domain.

### Me in charge, an AI on the keyboard

I wrote GPOHammer with Claude Code, Anthropic's AI coding agent, and I ran it the way a lead runs a team. I set the direction, made every call that mattered, and checked the work. What makes that hold up over 100,000 lines isn't good intentions, it's the harness.

I treat the documentation as a harness the machine enforces, not prose nobody reads. Each layer has one job:

- **The glossary** (`CONTEXT.md`) says what our words mean, and nothing about implementation.
- **ADRs** say why it's built this way: one decision, the alternatives, and how it's enforced.
- **PRDs** say what we're building and why: problem, goal, scope in and out, key decisions.
- **`AGENTS.md`** is the index the agent starts from, pointing at all of the above.
- **Enforcement** is lint and tests, run as a pre-commit hook and in CI, through the same two scripts.

The one non-negotiable rule is the enforcement loop: **a decision isn't done until an ADR records it *and* the harness enforces it**. The failure message links back to the ADR that explains why. When the agent (or I) trips a rule, it gets pointed at the reasoning, not just told "no".

Every feature then goes round the same loop:

1. **Plan** the feature without touching any files.
2. **Grill** the plan against the glossary and the ADRs, one question at a time. Continue until every overloaded word has one meaning and the plan names everything out of scope.
3. **Record** it as a PRD, plus an ADR for anything hard to reverse.
4. **Implement** it.
5. **Enforce** it: lint and tests green.
6. **Review** it on two axes: does it follow the standards, and does it meet the spec?

Inside that loop, the split between me and the agent is simple:

- **The agent wrote the code,** the codecs included. The codecs are the small part. Most of the code is for each kind of setting: how to read it, compare it and write it the way the GPMC does.
- **I took every decision,** with the agent bringing a recommendation and the alternatives. I wrote down more than 600, along with what I rejected.
- **I made every probe** by hand, in the GPMC, on my own domain. The agent copied each capture into the test fixtures the same way every time. The agent doesn't decide what the GPMC writes. The captures decide.
- **I did every live run on my own domain** on the PDC emulator, and checked the result in the GPMC. In the throwaway lab the agent runs applies too, and I check what it did.
- **I take nothing on trust, the agent's work included.** An early scaffold contained invented GUIDs and an attribute that doesn't exist. I caught it, and that's where the project's first rule came from: verify every fact against the spec, a capture or a live run.

## Evenings and weekends

I built GPOHammer in my evenings and weekends, from 6 October to late December: about two and a half months, on top of the day job. Most of that time went on testing, not on writing code. I read the Microsoft specification for each format, captured real files from a domain controller, and made the code reproduce those captures byte for byte. I didn't guess a single byte layout. Then I built a lab of three domains (a forest root, a child domain and a separate forest joined by a trust). In it I could run plan and apply against real Active Directory, across domains and across a trust, without risking a production domain. Every bug the lab found became a test. There are now more than 5,000 of them, and they all run before every commit.

## By the numbers

| | |
|---|---|
| Time | About two and a half months of evenings and weekends |
| Microsoft Open Specifications read and kept | 26, chosen from the full set of 451 |
| Probe GPOs made by hand and captured | about 200 |
| Settings and registry values in the captured probes | more than 2,000 |
| Probe and live-run entries in the measurement record | more than 200 |
| Domains in the test lab | 3: a forest root, a child domain and a trusted forest |
| Real files captured from a domain as test fixtures | 405 |
| Decisions taken and written down, one file each | more than 600 |
| Architectural decision records (ADRs) | 15 |
| Feature designs (PRDs) | 36 |
| Pester spec files / specs | 144 / more than 5,000 |
| Custom lint rules on top of PSScriptAnalyzer | 18 |
| Lines of PowerShell in the module | about 100,000 |
| Lines of TypeScript in the Studio, the web front end | about 27,500 |

## 1. Start from Microsoft's specifications

Microsoft's Open Specifications document Group Policy. I downloaded the whole Windows Protocols set (451 documents) and kept the 26 that describe something GPOHammer reads or writes. A note in the design records lists them and why each one made the cut.

These are the ones the code leans on most:

| Specification | What it covers |
|---|---|
| [MS-GPOL](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b0e5c9e8-e858-4a7a-a94a-4a3d0a9d87a2) | The core protocol: GPO objects, `gpt.ini`, version numbers, extension names, links |
| [MS-GPOD](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpod/51e9b2b6-d6f4-44a1-ae7d-442afa9c0a7c) | How GPOs get created, updated and versioned |
| [MS-GPREG](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpreg/5c092c22-bf6b-4e7f-b180-b20743d368f5) | The `Registry.pol` binary format behind Administrative Templates |
| MS-GPSB | Security template (`GptTmpl.inf`) sections and values |
| [MS-GPPREF](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/232e3242-e88a-45b5-a02f-dede30917279) | Group Policy Preferences: the XML, [CLSIDs](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/12512ed6-0632-4e90-a112-d3d2cd41df6c) and [common attributes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/55d49337-d652-4268-95b2-cfdf21e99ca4) |
| MS-GPEF, MS-GPSCR, MS-GPFR | Public key policies, scripts, Folder Redirection |
| MS-DTYP | SIDs, security descriptors and SDDL |
| MS-ADTS, MS-ADA1–3, MS-ADSC | The Active Directory objects and attributes (`gPLink`, `versionNumber`, …) |
| MS-WMI | WQL, the query language of WMI filters |
| [Registry Policy File Format](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/registry-policy-file-format) (archived) | How `**Del.` values delete registry settings |

The project's data-sources record tags every claim from them **[cited]** or **[verified]**, with the exact page it came from.

## 2. Don't trust the spec alone

Specs leave gaps, and my own early notes were wrong in places. Some things the checking caught:

- **The spec's main text is ambiguous about the version.** MS-GPOL says a GPO's version is "16 bits of user GPO version and 16 bits of machine GPO version" without saying which half is which. Only the glossary settles it, so GPOHammer follows the glossary.
- **Extension names must be in sorted order.** MS-GPOL says "Group Policy processing terminates at the first CSE GUID out of sequence." An unsorted list isn't cosmetic, it stops clients applying policy. A lint rule and a spec now enforce it.
- **The AI-generated scaffold invented facts.** It contained made-up extension GUIDs, a `gPCContentVersion` attribute that doesn't exist, and lint settings that did nothing. Checking caught each one, and they're gone. That's why the project's agent instructions tell every contributor, human or AI, not to trust a fact just because someone wrote it down.

## 3. Probe the GPMC: make one setting, capture the result

Where a spec was silent or ambiguous, I got the answer from the GPMC itself. A *probe* is a GPO made by hand in the GPMC to answer a question: what does the GPMC write for this setting, in this state? Most probes hold many settings, each set to a known state, so one capture answers many questions. A firewall probe holds about 40 registry values on average, and a preference probe about five items. I copy the files and directory attributes byte for byte into the test fixtures, and the code has to reproduce them exactly.

I made about 200 probe GPOs this way. Between them they hold more than 2,000 settings and registry values, covering:

- **Administrative Templates:** enabled, disabled and not-configured states, lists, enums and deletions.
- **Raw registry values,** firewall, IPsec, AppLocker and certificate content in `Registry.pol`. The firewall and IPsec probes alone hold more than 1,000 values.
- **Security templates,** advanced audit policy, permissions, links, WMI filters and `gpt.ini`.
- **Every Group Policy Preference type** and its item-level targeting: about 590 preference items in 125 captured files. I worked out the default value the GPMC gives every field of a new preference item from these captures, a 424-row table.
- **Scripts** and **Folder Redirection**.

I wrote scripts of my own to read a domain's GPOs and check the captures.

## 4. Measure it live, then write it down

Before I called any kind of write done, I ran it against a real domain on the PDC emulator. Then I compared the result with what the GPMC writes. A measurement record holds every probe and live run. It is more than 6,000 lines and more than 200 entries. The code and fixtures cite those entries as the evidence for each write's exact shape.

A few things the live runs turned up:

- `New-GPO` gives a new GPO the same permissions as the GPMC, but writes a 22-byte `gpt.ini` with no `displayName` line, where the GPMC writes one.
- `Set-GPPermission` writes the exact access-control entries the GPMC's Delegation and Security Filtering tabs write, right down to the SYSVOL file rights.
- An admin account that was in Domain Admins couldn't create a GPO, because its sign-in token predated the membership. That one confused me for a while. The CLI now checks rights at the start of a run and tells you what's missing.

I ran live applies one step at a time: content writes, empty files, permissions, names and status, WMI filters, links, creates, deletes, certificates, each preference type, scripts and advanced audit policy. The **v1 milestone run** imported a real production domain, planned with no unexpected drift, and applied a changed setting. That setting then appeared correctly in the GPMC.

From mid-November, live runs also went to the three-domain lab. It's driven remotely from my PC, and it's disposable, so a bad apply there costs a rebuild, not an outage. It's where I proved the cross-domain work: links to GPOs in another domain, principals from a trusted forest, and runs that have to reach a second domain controller. Each bug it found became a spec before the fix went in.

Surveys of real domains sized the work before it began. A survey of preference usage measured which preference types and targeting actually get used, and so what to build first.

## 5. Record every decision

I wrote down each choice the same day I made it, along with what I rejected:

- **More than 600 decisions,** one file each.
- **15 ADRs** for the hard-to-reverse ones: the SYSVOL write model, GPO identity, output and errors, and more.
- **36 PRDs,** one per feature, from the `Registry.pol` codec to modeling reports and the installer.
- **A glossary** of every domain term. Function names can only use its nouns, and a lint rule fails the build otherwise.

## 6. Enforce it in the build

A decision isn't done until a check enforces it. Every commit runs the same two scripts as CI:

- **`lint.ps1`:** PSScriptAnalyzer 1.25.0 plus 18 custom rules. For example, they forbid a hard-coded extension GUID, GPMC assemblies or COM, and a noun that isn't in the glossary. Each failure names the ADR it enforces.
- **`test.ps1`:** more than 5,000 Pester specs. The codecs have to round-trip every captured file byte for byte. The specs stub every AD call, so the whole suite runs on any machine without a domain controller.

## Timeline

| Date (2026) | Milestone |
|---|---|
| Years before | My own tooling: version bumps, `Registry.pol` and security-template decoding, preference generation, the CSE table |
| 6 October | Scaffold and the first decision: a PowerShell style standard (ADR-0001) |
| 16 October | Protocol set pruned to 26 specs. First ADMX probe batch captured |
| 17 October | Codecs for `Registry.pol`, `gpt.ini`, security templates and WMI filters. YAML schema designed |
| 18–19 October | Read adapters, drift comparison, `import`, `plan` and the CLI |
| 20 October | First apply probes, live on the PDC emulator |
| 21 October | Apply built and the **v1 milestone run**: a production domain imported, planned and applied |
| 22–23 October | Links, GPO creates and deletes, certificates, portable GPO blueprints |
| 24–29 October | Group Policy Preferences, item-level targeting, Scripts and advanced audit policy, each probed then applied live |
| 30 October – 2 November | Folder Redirection, firewall rules, IPsec, site link order and GPO comments, applied live |
| 3–5 November | The settings catalog. The Studio, a web front end that proposes changes as pull requests for a GitHub workflow to apply. A settings report in the GPMC's own words |
| 7–11 November | Offline validate, the ADMX catalog, a plan summary for each PR, and the scopes file |
| 12–13 November | Versions 0.1.0 to 0.3.0 tagged. The three-domain lab built, and the cross-domain work proved in it |
| 13–14 November | Modeling reports: the policy a user or computer gets, run live |
| 15–16 November | WMI filters and item-level targeting to the GPMC's level, the installer with its delegated rights, safer deletes, and Propose from a terminal |

The full history, with what each change proved, is in the private repository's `git log`.

If you read this far and spot something I got wrong, open an issue and tell me. I'd rather you correct me than leave me quietly wrong in SYSVOL.
