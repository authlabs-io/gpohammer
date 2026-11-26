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
  included, so nothing comes from the PowerShell Gallery.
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

- Windows, reachable over WinRM.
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
- **Groups first, blueprints second.** If you built your policy folder from blueprints, the groups
  their placeholders name must exist in the domain before apply. Create them with the
  `microsoft.ad.group` module earlier in the play.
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
