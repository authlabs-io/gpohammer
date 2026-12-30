# Using GPOHammer with Ansible

This page shows how to run GPOHammer from an Ansible playbook: install PowerShell 7, install
GPOHammer from a copy of this repository, then plan and apply a policy folder. You do not need to
publish anything to the PowerShell Gallery first.

There is no GPOHammer Ansible collection yet. One is on the roadmap. The playbook below drives the
command-line script instead. This works today because the script returns meaningful exit codes.
It is an example, not a tested role. Read it, change the names, and try it on a lab first.

## What the playbook does

1. Installs PowerShell 7.4 from Microsoft's MSI, and the RSAT `GroupPolicy` and `ActiveDirectory`
   modules (a domain controller already has them).
2. Installs GPOHammer by copying the repository's `src/` folder into the PowerShell module path,
   under a folder named for its version. A module is just a folder in the right place.
3. Installs `powershell-yaml` 0.4.12 the same way, from the copy checked into this repository at
   `installer/lib/powershell-yaml/0.4.12/`. GPOHammer refuses any other version.
4. Copies your policy folder to the host.
5. Runs `plan`. If plan finds drift, runs `apply`, then a second `plan` that must find none.

## What you need

On the Ansible controller:

- The `ansible.windows` collection: `ansible-galaxy collection install ansible.windows`.
- A clone of this repository. It carries everything GPOHammer needs, `powershell-yaml` 0.4.12
  included, so nothing comes from the PowerShell Gallery. [Seed a new domain](#seed-a-new-domain)
  needs a version after 0.9.12: release 0.9.12 has no `Requirements` or `Seed` mode. Until a
  later release, use a clone of `main`.
- A policy folder for the target domain. Make it by importing that domain, or by importing
  blueprints into it (see [GPO blueprints](blueprints.md)).

Lay them out beside the playbook:

```text
gpohammer-lab.yml
inventory.yml
GPOHammer/                        a clone of this repository
lab/policy/                       the policy folder to apply
```

On the target host:

- Windows, reachable over WinRM, joined to the domain, with RSAT installed (a domain controller
  has it). The commands do not need `-Domain`: they use the domain of the settings file, then the
  domain of the signed-in user, then the domain of the computer. They refuse a computer in no
  domain. Pass `-Domain` only for such a computer.
- An account that can edit GPOs in the domain.
- Internet access to download the PowerShell MSI, or see [Offline hosts](#offline-hosts).

## The inventory

```yaml
# inventory.yml
lab_dc:
  hosts:
    dc01:
      ansible_host: dc01.lab.example
  vars:
    ansible_connection: winrm
    ansible_winrm_transport: ntlm
    ansible_port: 5985
    ansible_user: 'LAB\gpohammer-admin'
    ansible_password: "{{ vault_lab_password }}"
    ansible_become_password: "{{ vault_lab_password }}"
```

Keep the password in Ansible Vault. NTLM over port 5985 is acceptable for a disposable lab only.
Use HTTPS (5986) or Kerberos anywhere else.

## The playbook

```yaml
# gpohammer-lab.yml
- name: Install GPOHammer and apply a policy folder
  hosts: lab_dc
  gather_facts: false

  vars:
    pwsh_version: '7.4.6'
    pwsh_msi_url: "https://github.com/PowerShell/PowerShell/releases/download/v{{ pwsh_version }}/PowerShell-{{ pwsh_version }}-win-x64.msi"
    pwsh: 'C:\Program Files\PowerShell\7\pwsh.exe'

    gpohammer_repo: "{{ playbook_dir }}/GPOHammer"
    # Read the version from the module manifest, so the folder name always matches it.
    gpohammer_version: >-
      {{ lookup('file', gpohammer_repo ~ '/src/GPOHammer.psd1')
         | regex_search("ModuleVersion\s*=\s*'([^']+)'", '\1') | first }}
    modules_root: 'C:\Program Files\PowerShell\Modules'
    gpohammer_script: '{{ modules_root }}\GPOHammer\{{ gpohammer_version }}\GPOHammer.ps1'

    policy_path: 'C:\GPOHammer-lab\policy'

  tasks:
    # ---------------------------------------------------------------- PowerShell 7
    - name: Install PowerShell {{ pwsh_version }}
      ansible.windows.win_package:
        path: "{{ pwsh_msi_url }}"
        arguments: /quiet ADD_PATH=1 REGISTER_MANIFEST=1
        creates_path: "{{ pwsh }}"
        state: present

    - name: Install the RSAT GroupPolicy and ActiveDirectory modules (already there on a DC)
      ansible.windows.win_feature:
        name:
          - GPMC
          - RSAT-AD-PowerShell
        state: present

    # ---------------------------------------------------------------- GPOHammer
    - name: Remove other GPOHammer versions (the script loads the newest one installed)
      ansible.windows.win_shell: |
        Get-ChildItem -LiteralPath '{{ modules_root }}\GPOHammer' -Directory -ErrorAction SilentlyContinue |
            Where-Object -Property Name -NE -Value '{{ gpohammer_version }}' |
            Remove-Item -Recurse -Force
      args:
        executable: "{{ pwsh }}"
      changed_when: false

    - name: Copy the GPOHammer module from the repo's src folder
      ansible.windows.win_copy:
        src: "{{ gpohammer_repo }}/src/"
        dest: '{{ modules_root }}\GPOHammer\{{ gpohammer_version }}\'

    - name: Copy powershell-yaml 0.4.12 from the repo (GPOHammer refuses any other version)
      ansible.windows.win_copy:
        src: "{{ gpohammer_repo }}/installer/lib/powershell-yaml/0.4.12/"
        dest: '{{ modules_root }}\powershell-yaml\0.4.12\'

    - name: Check the module loads
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -Command
        "Import-Module -Name GPOHammer -RequiredVersion {{ gpohammer_version }} -ErrorAction Stop"
      changed_when: false

    # ---------------------------------------------------------------- The policy folder
    - name: Copy the policy folder
      ansible.windows.win_copy:
        src: "{{ playbook_dir }}/lab/policy/"
        dest: '{{ policy_path }}\'

    # ---------------------------------------------------------------- Plan and apply
    # Use pwsh -File, never -Command: -Command turns every exit code into 0 or 1.
    # Exit codes: 0 no drift / applied, 2 drift, 4 refused (nothing written), 5 partly applied, 1 a bug.
    - name: Plan
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Plan -Path "{{ policy_path }}" -Output Json
      register: plan
      changed_when: plan.rc == 2
      failed_when: plan.rc not in [0, 2]
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Show what plan found
      ansible.builtin.debug:
        msg: "{{ (plan.stdout | from_json).Drift | length }} drift item(s)"
      when: plan.rc == 2

    - name: Apply
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Apply -Path "{{ policy_path }}" -Output Json
      register: apply
      when: plan.rc == 2
      changed_when: apply.rc == 0
      failed_when: apply.rc != 0
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Plan again, to prove the domain now matches the folder
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Plan -Path "{{ policy_path }}" -Output Json
      register: replan
      when: plan.rc == 2
      changed_when: false
      failed_when: replan.rc != 0
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"
```

Run it with:

```bash
ansible-playbook -i inventory.yml gpohammer-lab.yml --ask-vault-pass
```

## How it maps onto GPOHammer

**Plan is check mode, apply is the change.** A plan that finds drift exits 2, which the playbook
reports as `changed`. Apply runs only then. A refusal (exit 4) or a partial apply (exit 5) fails
the play, and the JSON on stdout says why: the refusal names its category and its reason.

| Exit code | Plan | Apply | The playbook |
|---|---|---|---|
| 0 | no drift | applied, the domain matches | ok |
| 2 | drift found | (not used) | changed, and apply runs |
| 4 | refused, nothing written | refused, nothing written | failed |
| 5 | (not used) | some writes made, the domain does not match yet | failed |
| 1 | a bug in GPOHammer | a bug in GPOHammer | failed |

**The second plan is the proof.** After an apply, a plan of the same folder must exit 0. If it
doesn't, something in the domain did not take, and the play fails.

**The folder is in `folder` mode.** A folder copied onto a host is a plain folder, not a git
repository, so apply's clean-tree gate does not apply. If the folder's settings file says
`git-push` or `git-pr`, apply refuses it on a plain folder (exit 4). Set it with
`Set-SettingsFile -Path <policy> -WorkingMode folder` before you copy it. See
[Roles and working modes](modes.md#working-modes).

## Things that catch people out

- **The script loads the newest GPOHammer installed, by name,** not the copy beside it. That is why
  the playbook removes other versions. If you keep several, the newest one runs.
- **A remote session may have no credentials to pass on.** WinRM signed in with NTLM cannot reach
  Active Directory Web Services on a second domain controller. A run that needs another DC (the
  forest root, or a domain across a trust) fails after a two-minute timeout. The `become: runas`
  on the GPOHammer tasks gives the process a real logon. Run the play against a domain
  controller of the domain you are changing to avoid most of it.
- **The playbook calls `pwsh` by its full path,** because the WinRM session that installed it does
  not see the new `PATH`.
- **Always `pwsh -File`, never `pwsh -Command`,** for plan and apply. `-Command` turns every exit
  code into 0 or 1, so drift looks like a failure and a refusal looks like success.
- **The domain must hold what the policy names.** The OUs of the link orders and the groups of the
  blueprints' placeholders must exist before apply. Do not keep a list of them by hand. Ask
  `-Mode Requirements` what is missing. See [Seed a new domain](#seed-a-new-domain).
- **`installer/install.ps1` is not for this.** It installs from an extracted release zip (with the
  Studio and a Start menu shortcut), not from a copy of the repository.

## Building the lab domain too

To build the domain in the same play, add tasks from the `microsoft.ad` collection
(`ansible-galaxy collection install microsoft.ad`) before the task that copies the policy folder:

```yaml
    - name: Make the domain
      microsoft.ad.domain:
        dns_domain_name: lab.example
        safe_mode_password: "{{ vault_dsrm_password }}"
        reboot: true

    - name: Make the OU the link orders name
      microsoft.ad.ou:
        name: Workstations
        path: DC=lab,DC=example

    - name: Make the group the blueprints' placeholders name
      microsoft.ad.group:
        name: Workstation-Admins
        scope: global
        path: OU=Workstations,DC=lab,DC=example
```

The same play then rebuilds a lab from nothing, so a lab you break is a re-run, not a weekend.

### Optional: every OU from the scopes file

To copy the whole OU tree of a real domain into the lab, make the OUs from the policy folder's
scopes file instead of one task per OU. `policy/scopes.yaml` lists the domain, every OU and every
site by distinguished name, parents before children. `Import-ScopesFile` writes it, or the
`sync-scopes.yml` workflow.

```yaml
    - name: Make every OU in the scopes file (optional)
      microsoft.ad.ou:
        name: "{{ item.split(',')[0][3:] }}"
        path: "{{ item.split(',', 1)[1] | regex_replace(scopes_source_dn ~ '$', scopes_target_dn) }}"
        state: present
      loop: >-
        {{ (lookup('ansible.builtin.file', playbook_dir ~ '/lab/policy/scopes.yaml') | from_yaml).scopes
           | map(attribute='dn') | select('match', '^OU=') | list }}
      vars:
        scopes_source_dn: DC=contoso,DC=com   # the domain the scopes file came from
        scopes_target_dn: DC=lab,DC=example   # the lab domain
```

- **Keep the file's order.** The loop makes each parent before its children.
- **Only OUs.** The `^OU=` filter leaves out the domain itself and the sites.
- **An OU name with an escaped comma** (`OU=Sales\, EMEA`) breaks the split. Make that OU with
  its own task.
- **`state: present` changes nothing** for an OU that already exists, so a re-run is safe.

## Seed a new domain

A lab you rebuild from nothing starts with an empty policy folder. You can seed that folder from
blueprints and link orders in one run. You keep no list of OUs and groups by hand.
GPOHammer never makes an OU, group, user or computer. It tells you which are missing, and your
play makes them.

The pipeline has two parts. Git holds the blueprints and a seed file template. The lab's domain
controller holds the policy folder.

### Write the seed file

You do not write the seed file by hand. Run `New-SeedFile` once on a folder of blueprints. It
writes a starter seed file with one `gpos:` entry for each blueprint.

```powershell
New-SeedFile -BlueprintPath .\blueprints -Destination .\lab\seed.yaml
```

Rename the result to `seed.yaml.j2` and commit it. The play renders it on each run. Do not run
`New-SeedFile` in the pipeline. It has no CLI mode.

`New-SeedFile` reads the `*.yaml` files in the folder, not its subfolders. The folder name and each
file name may hold only letters, digits, `.`, `_` and `-`. Otherwise it refuses and lists each
fault. It never overwrites `-Destination`. Under `-WhatIf` it writes nothing. Keep the blueprints
folder beside `policy/`, because each `blueprint:` path starts with the folder name.

Above each placeholder, comments copy the blueprint's header: its value, its description and
where it appears. A placeholder becomes one of these:

| The header holds | The starter file holds |
|---|---|
| A group, user or computer name with no domain | The name, copied as it is |
| A name with another domain in front | `{{ }}` variable, shared by each blueprint that names it |
| A redacted hint such as `<group>` | `{{ }}` variable of that blueprint |
| A value | `{{ }}` variable of that blueprint |
| A certificate | Two `{{ }}` variables, `_file` and `_thumbprint` |

A bare name means the domain that the seed runs in. One file therefore serves any number of
domains. If a blueprint name holds `${value01}`, `New-SeedFile` puts that value's variable in its
place.

Values are not shared between blueprints. Equal values are often chance, such as `03:00`.

```yaml
kind: seed
gpos:
  - blueprint: 'blueprints/workstation-baseline.yaml'
    name: 'Workstation Baseline'
    placeholders:
      # Header: Workstation-Admins
      group01: 'Workstation-Admins'
      # Header: FABRIKAM\Domain Admins
      group02: '{{ group_fabrikam_domain_admins }}'
      # Header: <group>
      group03: '{{ workstation_baseline_group03 }}'
      # Header: pool.ntp.org
      value01: '{{ workstation_baseline_value01 }}'
linkOrders: []
```

Give each `{{ }}` variable a value in the inventory. You can also write a literal in its place,
such as `value01: 'pool.ntp.org'`. Seed refuses a file that still holds `{{`, so an unfilled
variable fails the run.

The file ends with `linkOrders: []` and a commented example. Edit it when the GPOs are right.

### The seed file

The seed file lists the GPOs to import and the link orders to write. It has `kind: seed` and two
lists:

```yaml
kind: seed
gpos:
  - blueprint: blueprints/workstation-baseline.yaml
    name: Workstation Baseline
    placeholders:
      group01: LAB\lab-Workstation-Admins
linkOrders:
  - scope: OU=Workstations,${domainDn}
    blockInheritance: false
    links:
      - { gpo: workstation-baseline, enabled: true, noOverride: false }
```

- Each `gpos:` entry is a [blueprint import request](blueprints.md#requests-blueprints-through-a-pull-request).
  The `blueprint:` path is relative to the folder that holds `policy/`.
- Each `linkOrders:` entry is a link order. Its scope is an OU or the domain head. Seed refuses a
  site, because a site belongs to the forest.
- `blockInheritance` is optional. If you omit it, Seed copies the current value of the scope.
- Seed keeps the links that a scope already holds. It writes them below the links of the seed
  file, in their current order, with their enabled and enforced flags unchanged. The GPOs of the
  seed therefore take precedence. At the domain head, a seeded password, lockout or Kerberos
  policy wins over the Default Domain Policy. Seed keeps each existing link by what it names:
    - A GPO in this domain: Seed writes a reference definition for it. GPOHammer keeps the link
      and never changes the settings.
    - A GPO in another domain: Seed writes a cross-domain link item.
    - A GPO that no longer exists: Seed keeps no link. It lists a cleanup, and apply removes the
      link.
    - A GPO that this seed makes: Seed keeps one link, where the seed file puts it.
- A blueprint takes over an existing GPO that has the same name. It writes the settings of the
  blueprint over that GPO. Use this to seed the Default Domain Policy. Plan and apply never
  delete the Default Domain Policy or the Default Domain Controllers Policy.
- Each `gpo:` in a link must be the definition name of a GPO that this seed makes. GPOHammer
  makes that name from `name:`. It writes `name:` in lower case and changes each run of other
  characters to one hyphen. For example, `prd_comp_x` becomes `prd-comp-x`. If you change `name:`,
  change the `gpo:` too.
- You cannot link a GPO to `CN=Computers`. A computer that joins with no OU path lands there.
  Before the computers join, run `redircmp` to send new computers to an OU. Do this if the
  computer settings of the seed must reach them.
- Every placeholder that a blueprint uses needs a value in the seed file. GPOHammer does not use
  the blueprint's header. The three reserved names (`domainNetBios`, `domainDns` and `domainDn`)
  come from the domain.
- A seed file may use the three reserved names, such as `${domainDn}`. Requirements and Seed fill
  them in each scope and each text value. They use the domain that Seed runs in.
- GPOHammer refuses a value that still holds `{{` or an unknown `${...}`. It reads values and
  keys, not comments. Ansible renders a `{{` in a comment too, so keep `{{` out of each comment.
  Render the file first.

### Export the blueprints with their ADMX files

A definition can name ADMX files that a clean Windows Server install lacks. For these files,
`Export-GpoBlueprint` copies them from the central store of the domain. It writes them, with
their en-US ADML files, to an `extra-admx` folder beside the blueprints. Put that folder in git
with the blueprints. It does not copy files that Windows has already.

### The play

Use an Ansible `template` task to make the seed file from your inventory variables. Then run
these steps in order:

1. `-Mode SetCentralStore` makes the central store on the PDC emulator, or adds the files that it
   lacks. It never replaces a file. It exits 4 if it refuses, for example when an extra file
   clashes with a namespace that the store holds. Seed refuses a domain that has no central store.
2. `-Mode Requirements` lists what the domain lacks. It exits 2 if only creatable items are
   missing.
3. `microsoft.ad.ou` and `microsoft.ad.group` make those items.
4. `-Mode Requirements` runs again and exits 0.
5. `-Mode Seed` writes the definitions and link orders. It also writes `gpohammer.yaml` if the
   policy folder has none.
6. Plan exits 2, apply exits 0, and a second plan exits 0. Run these three only if the Seed
   outcome is `Seeded`. A later run skips them, so the play changes nothing after the first seed.

`-Mode SetCentralStore` uses the `blueprints/extra-admx` folder beside the policy folder when it
exists. Pass `-ExtraAdmx` to name another folder.

```yaml
    - name: Render the seed file
      ansible.builtin.template:
        src: "{{ playbook_dir }}/lab/seed.yaml.j2"
        dest: 'C:\GPOHammer-lab\seed.yaml'

    - name: Make or extend the central store
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode SetCentralStore -Path "{{ policy_path }}" -Output Json
      register: store
      changed_when: (store.stdout | from_json).Outcome in ['Created', 'Extended']
      failed_when: store.rc != 0
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: What does the domain lack?
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Requirements -Path "{{ policy_path }}" -SeedFile 'C:\GPOHammer-lab\seed.yaml' -Output Json
      register: needs
      failed_when: needs.rc not in [0, 2]
      changed_when: false
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Make each missing OU
      microsoft.ad.ou:
        name: "{{ item.Name.split(',')[0][3:] }}"
        path: "{{ item.Name.split(',', 1)[1] }}"
        state: present
      loop: >-
        {{ (needs.stdout | from_json).Requirement
           | selectattr('State', 'eq', 'Creatable')
           | selectattr('Kind', 'eq', 'OrganizationalUnit') | list }}

    - name: Make each missing group
      microsoft.ad.group:
        name: '{{ item.Name.split("\\")[1] }}'
        scope: global
        path: "{{ lab_group_ou }}"
        state: present
      loop: >-
        {{ (needs.stdout | from_json).Requirement
           | selectattr('State', 'eq', 'Creatable')
           | selectattr('Kind', 'eq', 'Group') | list }}

    - name: Check again. Nothing may be missing now.
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Requirements -Path "{{ policy_path }}" -SeedFile 'C:\GPOHammer-lab\seed.yaml' -Output Json
      changed_when: false
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Seed the policy folder
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Seed -Path "{{ policy_path }}" -SeedFile 'C:\GPOHammer-lab\seed.yaml' -Output Json
      register: seed
      changed_when: (seed.stdout | from_json).Outcome == 'Seeded'
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Plan the seeded folder
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Plan -Path "{{ policy_path }}" -Output Json
      register: plan
      when: (seed.stdout | from_json).Outcome == 'Seeded'
      changed_when: plan.rc == 2
      failed_when: plan.rc not in [0, 2]
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Apply the seeded folder
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Apply -Path "{{ policy_path }}" -Output Json
      register: apply
      when: (seed.stdout | from_json).Outcome == 'Seeded'
      changed_when: apply.rc == 0
      failed_when: apply.rc != 0
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"

    - name: Plan again, to prove the domain now matches the folder
      ansible.windows.win_command: >-
        "{{ pwsh }}" -NoProfile -File "{{ gpohammer_script }}"
        -Mode Plan -Path "{{ policy_path }}" -Output Json
      register: replan
      when: (seed.stdout | from_json).Outcome == 'Seeded'
      changed_when: false
      failed_when: replan.rc != 0
      become: true
      become_method: runas
      become_user: "{{ ansible_user }}"
```

The task "Make each missing group" puts its Jinja in single quotes. In double quotes, YAML
changes `\\` to one `\`, and Jinja then fails on `split('\')`.

Two labs can use one template. Each lab needs only its own names in the inventory. The bare names
and `${domainDn}` follow the domain that Seed runs in. You need no file for each lab.

Put these tasks in place of the task "Copy the policy folder". Also remove the Plan, Apply and
second Plan tasks of the first playbook. The last three tasks above replace them.

- **Keep the list's order.** The `microsoft.ad` tasks make an OU only if its parent exists.
  Requirements also lists each missing parent of an OU that it lists, and it puts each parent
  before its children. A seed file scope `OU=Laptops,OU=Workstations,${domainDn}` in a new
  domain gives two items: first `OU=Workstations`, then `OU=Laptops`. A parent that exists is
  not in the list.
- **A missing parent has the `NamedBy` of its child**, unless something names the parent too.
- **An OU name with an escaped comma** (`OU=Sales\, EMEA`) breaks the split in the task "Make
  each missing OU". Requirements reads it correctly. Make that OU with its own task.
- **`state: present` changes nothing** for an OU that already exists, so a re-run is safe.

The `Requirement` list in the JSON holds `Kind`, `Name`, `NamedBy` and `State` for each item.
`State` is `Present`, `Creatable` or `NotCreatable`. The play makes only the `Creatable` items.
Requirements also lists three kinds that only report. They change no exit code:

- `TakenOver`: an existing GPO that a blueprint of the seed will write over.
- `KeptLink`: an existing link on a scope of the seed that Seed will keep.
- `CentralStore`: the PolicyDefinitions folder of the PDC emulator. Its state is `Present` when
  the folder exists and `Creatable` when it does not. The task "Make or extend the central store"
  makes it.

Once the domain is seeded, Requirements lists no `TakenOver` and no `KeptLink`. It still lists
`CentralStore`.

To stop the play before a take-over, filter the list on `Kind` and fail if `TakenOver` is there.

Requirements marks only two kinds as creatable:

- An OU under this domain's own head, and each missing parent OU of it.
- A group of this domain that a placeholder names.

A missing user, computer, site or domain-head scope is `NotCreatable`. So are a group and an OU of
another domain. Requirements exits 4 for each of these. It lists no parent of an OU in another
domain, and no parent that is a container (`CN=Computers`): a domain has its containers already.

### Where the folder lives

The policy folder lives on a domain controller of the lab domain, in `folder` working mode. Do
not copy it from git. Git holds the blueprints and the seed file template only. It never holds
`bindings.yaml` or the seed record, so a rebuilt lab starts from an empty folder and no binding
names a GPO that is gone.

### A re-run

Seed writes only into a folder that holds no GPO definition. It also writes the seed record,
`policy/blueprint-seed.yaml`, with the definitions. A second run finds the record and changes
nothing. It exits 0 with the outcome `AlreadySeeded`, and lists what the record holds. A changed
blueprint or seed file has no effect on a seeded folder.

Seed refuses (exit 4) in these cases:

- The folder holds definitions and no seed record. To add one blueprint to such a folder, use
  `Import-GpoBlueprint`. See [Import a blueprint](blueprints.md#import-a-blueprint).
- The seed record names another domain's SID. The folder outlived its domain. Clear the folder
  yourself. GPOHammer never clears a folder.
- Any entry of the seed file fails. Seed lists every failure and writes nothing.

After seeding, the folder is an ordinary policy folder. You change it with the Studio, with edits
to a definition, or with plan and apply. Those changes never go back into the blueprints. For a
new seed, update the blueprints and rebuild the domain.

### The account that runs apply

Apply writes the permissions of each GPO as its definition declares them. It removes each entry
that the definition does not declare, and the entries of the account that runs apply are not
excepted. When an account outside Domain Admins makes a GPO, Windows gives that account an entry
with full control. The definition does not declare that entry, so apply removes it.

Apply writes the settings of a GPO before its permissions. If no entry that stays gives the
account the right to edit the GPO, the settings and links are written, but these steps fail:

- The status and the WMI filter of that GPO.
- The read at the end of the run, if the account cannot read the GPO.

Apply then exits 5. Plan refuses that GPO until someone gives the account its access again.
GPOHammer does not check for this before apply. The definition must declare the account.

Blueprints from another domain do not name the account of your lab. Do one of these:

- Run the GPOHammer tasks as a member of Domain Admins.
- Put the account in a group that the delegation of each blueprint names. A blueprint exported
  from a domain with an apply group holds that group as a placeholder. Give the placeholder the
  name of a lab group in the seed file, and add the account to that group before apply. A bare
  name is a group of the domain that Seed runs in:

  ```yaml
  gpos:
    - blueprint: blueprints/prd-comp-secure-domain.yaml
      placeholders:
        group01: GPOHammer-Apply
  ```

## Offline hosts

If the host cannot reach GitHub, download the PowerShell MSI on the controller, copy it over first,
and install from the copy:

```yaml
    - name: Copy the PowerShell MSI
      ansible.windows.win_copy:
        src: "{{ playbook_dir }}/vendor/PowerShell-{{ pwsh_version }}-win-x64.msi"
        dest: 'C:\Windows\Temp\'

    - name: Install PowerShell {{ pwsh_version }}
      ansible.windows.win_package:
        path: 'C:\Windows\Temp\PowerShell-{{ pwsh_version }}-win-x64.msi'
        arguments: /quiet ADD_PATH=1 REGISTER_MANIFEST=1
        creates_path: "{{ pwsh }}"
        state: present
```

GPOHammer and `powershell-yaml` already come from the repository on the controller, so nothing else
needs internet access.

## Running it on a schedule

Run the play from a scheduler (AWX, Ansible Automation Platform, cron on the controller) to get
what the watcher gives a `folder`-mode team: drift found and put back on a timetable. A run that
finds no drift changes nothing, so it is safe to repeat. Note this: only the watcher writes
`policy/last-apply.json`. If the Studio uses the same folder, its "last apply" status will
not show runs that Ansible made.
