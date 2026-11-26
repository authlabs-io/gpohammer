# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4
#Requires -RunAsAdministrator

# The mirror's scheduled task, for a policy folder holding role: mirror (PRD-0038). Copy it, set the
# values below, and run it once, elevated, on the server that holds the policy folder. Every interval the
# task runs GPOHammer.ps1 -Mode Mirror: it imports the domain, copies it over policy/, and writes a mirror
# copy (folder mode) or commits and pushes (git-push mode), and writes .gpohammer/last-mirror.json.
# A run never starts while the last one runs. setup.ps1 -Role Mirror does all of this itself; this is the
# whole of the task, for a reader who wants to see it.
#
# The task runs as SYSTEM, which has no domain account to name and no $env:UserDnsDomain, so the argument
# always carries -Domain. SYSTEM is the computer's account: it reads every GPO that Domain Computers may
# read, and a GPO it cannot read is skipped and listed by the run, not failed.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$domain = 'corp.example'
$taskName = "GPOHammer mirror $domain"
$policyFolder = 'D:\gpo\policy'
$interval = 'PT1H'  # PT1H or PT24H, the settings file's mirrorInterval
# The stable script install.ps1 keeps: it loads the newest installed module, so an upgrade changes no task.
$script = 'C:\Program Files\GPOHammer\GPOHammer.ps1'

$argument = "-NoProfile -NonInteractive -File `"$script`" -Mode Mirror -Path `"$policyFolder`" -Domain $domain"
# pwsh by its full path: a task of another account did not find a bare pwsh.exe (0x80070002, lab 2026-11-13).
$pwsh = Join-Path -Path $PSHOME -ChildPath 'pwsh.exe'
$action = New-ScheduledTaskAction -Execute $pwsh -Argument $argument -WorkingDirectory $policyFolder

# Every interval from now, without end.
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (
    [System.Xml.XmlConvert]::ToTimeSpan($interval))

# IgnoreNew: no run starts while one runs (a whole-domain read takes minutes). The time limit ends a run
# that hangs; the apply lock goes with its process.
$taskSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (
    New-TimeSpan -Hours 1) -StartWhenAvailable

$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest

$task = @{
    TaskName    = $taskName
    Action      = $action
    Trigger     = $trigger
    Settings    = $taskSettings
    Principal   = $principal
    Description = "Keeps a copy of the domain in $policyFolder every $interval (GPOHammer mirror)."
}
Register-ScheduledTask @task -Force

# The first run now, not one repetition later: a trigger at (Get-Date) is already past once the task is
# registered, so Task Scheduler waits for the next repetition.
Start-ScheduledTask -TaskName $taskName

# git-push mode only: the deploy key the push uses, at the path src\cli\Mirror.ps1 reads. Its folder is
# for SYSTEM and Administrators only, inheritance removed, set before the key exists. Never replace a key
# that is there.
$keyFile = 'C:\ProgramData\GPOHammer\mirror-key\id_ed25519'
$workingMode = 'folder'  # set to git-push to make the key

if ($workingMode -eq 'git-push' -and -not (Test-Path -LiteralPath $keyFile -PathType Leaf)) {
    $keyFolder = Split-Path -Path $keyFile -Parent
    $null = New-Item -ItemType Directory -Force -Path $keyFolder
    $keyAcl = [System.Security.AccessControl.DirectorySecurity]::new()
    $keyAcl.SetAccessRuleProtection($true, $false)

    foreach ($sidType in 'LocalSystemSid', 'BuiltinAdministratorsSid') {
        $keySid = [System.Security.Principal.SecurityIdentifier]::new(
            [System.Security.Principal.WellKnownSidType]$sidType, $null)
        $keyRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $keySid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $keyAcl.AddAccessRule($keyRule)
    }

    Set-Acl -LiteralPath $keyFolder -AclObject $keyAcl
    ssh-keygen -q -t ed25519 -N '' -C "gpohammer-mirror@$env:COMPUTERNAME" -f $keyFile

    # Add the public key to the GitHub repository as a deploy key WITH write access, then add origin:
    #   git -C <repo> remote add origin git@github.com:<owner>/<repo>.git
    Get-Content -LiteralPath "$keyFile.pub"
}
