# Run it yourself, without setup

You can run GPOHammer by hand, with your own account. You do not need setup, a gMSA, a watcher or
a workflow. Use this to try apply in a lab, or on a small number of GPOs, before you run setup.

- [What you need](#what-you-need)
- [1. Install](#1-install)
- [2. Import your domain](#2-import-your-domain)
- [3. Plan](#3-plan)
- [4. Apply](#4-apply)
- [What you do not get](#what-you-do-not-get)

## What you need

- The requirements in [What you need](install.md#what-you-need).
- For import and plan: an account that can read every GPO, WMI filter and OU link.
- For apply: an account in Domain Admins.

## 1. Install

Run `install.ps1` as [Install](install.md#install) shows. Do not start setup at the end.

## 2. Import your domain

Import into a folder that does not exist yet, or is empty. Import only reads the domain.

```powershell
$script = 'C:\Program Files\GPOHammer\GPOHammer.ps1'
pwsh -NoProfile -File $script -Mode Import -Path 'C:\GPOHammer\lab\policy'
```

Import also writes the settings file, `gpohammer.yaml`. The working mode depends on the folder:

- **A plain folder** gets `workingMode: folder`. You do not need git.
- **A folder in a git repository** gets `workingMode: git-pr`. Apply then applies only committed
  changes, so commit the folder after the import.

To change the working mode, use `Set-SettingsFile`. For each setting, see [Settings](settings.md).

## 3. Plan

```powershell
pwsh -NoProfile -File $script -Mode Plan -Path 'C:\GPOHammer\lab\policy'
```

Plan writes nothing. Immediately after an import, it shows only cleanups. For each kind of
cleanup, see [Cleanup items](patterns/cleanup-items.md).

Change a GPO file, then plan again. The plan shows what apply will write.

## 4. Apply

Sign in with your Domain Admins account, then run apply:

```powershell
pwsh -NoProfile -File $script -Mode Apply -Path 'C:\GPOHammer\lab\policy'
```

Apply plans first. If it finds a problem, it stops before it writes anything. Then it writes the
changes and plans again, to make sure that no drift remains. For each refusal and parameter, see
[4. Apply](guide.md#4-apply) in the guide.

If apply changed `bindings.yaml` and you use git, commit it.

## What you do not get

Without setup, nothing runs on a schedule:

- Nothing applies your changes when you save or merge them. You run apply.
- Nothing undoes a change that someone makes in the GPMC. The next plan shows it as drift, and the
  next apply removes it.
- Apply runs as you, not as a gMSA with limited rights.

When you are ready for these, run setup. See [Set up](install.md#set-up).
