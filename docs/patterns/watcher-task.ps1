# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4
#Requires -RunAsAdministrator

# The watcher's scheduled task, for a policy folder in workingMode folder (decisions 409, 411 items 1
# and 13). Copy it, set the four values below, and run it once, elevated, on the server that holds the
# policy folder. Every five minutes the task runs GPOHammer.ps1 -Mode Watch: one tick, which applies
# when policy/ changed, failed last time, or is older than its reapplyInterval, and writes
# policy/last-apply.json. Before it applies it writes the saved settings reports that are missing or stale
# (Export-SettingsReport, decision 459), so the Studio does not show them stale; that needs no domain,
# and a report it cannot write never stops the apply. A tick never starts while the last one runs.
# There is no register command: this is the whole of it.
#
# The task runs as a group managed service account, which must be allowed to retrieve its password on
# this server (Test-ADServiceAccount) and must be able to apply: a member of a group that may edit
# every managed GPO, link at every managed scope and write SYSVOL on the PDC emulator (decision 108).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$domainName = 'corp.example.com'  # the domain the folder manages (decision 521)
$taskName = "GPOHammer watcher $domainName"
$policyFolder = 'D:\gpo\policy'
$account = 'CORP\gpohammer$'  # the gMSA, with its trailing $
# The stable script install.ps1 keeps: it loads the newest installed module, so an upgrade changes no task
# (decision 458 item 1).
$script = 'C:\Program Files\GPOHammer\GPOHammer.ps1'

# -AllowUnboundGpo: the domain holds GPOs this folder does not declare; apply never touches them.
# -AllowDelete: a definition deleted in the Studio deletes its GPO at the next tick (decisions 491, 494).
# No GPMC backup is taken; folder mode keeps a retired copy in .gpohammer\retired\. Folder mode has no
# review; the Studio's confirmation is the gate.
$argument = "-NoProfile -NonInteractive -File `"$script`" -Mode Watch -Path `"$policyFolder`"" +
" -Domain $domainName -AllowUnboundGpo -AllowDelete -InformationAction Continue"
# pwsh by its full path: as a gMSA, Task Scheduler did not find a bare pwsh.exe (0x80070002, lab 2026-11-13).
$pwsh = Join-Path -Path $PSHOME -ChildPath 'pwsh.exe'
$action = New-ScheduledTaskAction -Execute $pwsh -Argument $argument -WorkingDirectory $policyFolder

# Every five minutes from now, without end.
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)

# IgnoreNew: no tick starts while one runs (a whole-domain read takes minutes). The time limit ends a
# tick that hangs; the apply lock goes with its process.
$taskSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (
    New-TimeSpan -Hours 1) -StartWhenAvailable

$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Password -RunLevel Highest

$task = @{
    TaskName    = $taskName
    Action      = $action
    Trigger     = $trigger
    Settings    = $taskSettings
    Principal   = $principal
    Description = "Applies $policyFolder when it changes, and re-applies it on its reapplyInterval (GPOHammer)."
}
Register-ScheduledTask @task -Force

# The first tick now, not one repetition later: a trigger at (Get-Date) is already past once the task
# is registered, so Task Scheduler waits for the next repetition (decision 430). It writes
# <repo>/.gpohammer/watcher-tick.json within seconds.
Start-ScheduledTask -TaskName $taskName
