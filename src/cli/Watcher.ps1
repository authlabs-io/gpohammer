# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The watcher - decisions 407 (R15's second step), 409, 410 and 411. One tick of a scheduled task on the
# server that holds a workingMode: folder policy folder: apply when the folder changed since the last
# successful apply, when that apply failed, or when it is older than the settings file's
# reapplyInterval; then write policy/last-apply.json for the Studio. Its own state is
# <repo>/.gpohammer/watcher.json, beside the apply lock, and is no contract.

$script:WatcherAdr = 'docs/adr/0006-output-and-errors.md'
$script:WatcherLastApplyLeaf = 'last-apply.json'
$script:WatcherStateLeaf = 'watcher.json'
# The last-apply file's FormatVersion (src/schema/last-apply.schema.json, urn:gpohammer:schema:last-apply:1).
$script:WatcherFormatVersion = 1
$script:WatcherResultMark = '{{result}}'
# The tick file (src/schema/watcher-tick.schema.json, urn:gpohammer:schema:watcher-tick:1), beside the
# state: written on every tick, quiet and locked-out ones included (decision 430).
$script:WatcherTickLeaf = 'watcher-tick.json'
$script:WatcherTickFormatVersion = 1

# A UTC time as the watcher writes it (decision 411 item 11).
$script:WatcherTime = {
    [CmdletBinding()]
    param ([datetime]$At)

    $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
}

# The policy folder's content fingerprint (decision 409 item 2): the SHA-256 of one line per file under
# policy/, its relative path with / and its own SHA-256, in ordinal order of path; last-apply.json at
# the top of policy/ is left out. A new, deleted or renamed file changes it; a Save of the same bytes
# does not.
$script:WatcherFingerprint = {
    [CmdletBinding()]
    param ([string]$PolicyPath)

    $root = [System.IO.Path]::GetFullPath($PolicyPath).TrimEnd('\', '/')
    $line = [System.Collections.Generic.List[string]]::new()

    foreach ($file in [System.IO.Directory]::EnumerateFiles($root, '*', 'AllDirectories')) {
        $relative = $file.Substring($root.Length + 1).Replace('\', '/')

        if ($relative -cne $script:WatcherLastApplyLeaf) {
            $sum = [System.Security.Cryptography.SHA256]::HashData([System.IO.File]::ReadAllBytes($file))
            $line.Add($relative + "`t" + [System.Convert]::ToHexString($sum))
        }
    }

    $line.Sort([System.Comparison[string]] { param ($a, $b) [string]::CompareOrdinal($a, $b) })
    $all = [System.Text.UTF8Encoding]::new($false).GetBytes(($line -join "`n") + "`n")
    [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($all))
}

# Writes text as UTF-8 without a BOM: to a file beside the target, then over it, so a reader never sees
# half a file (decision 411 item 9).
$script:WatcherWrite = {
    [CmdletBinding()]
    param ([string]$File, [string]$Text)

    $staged = $File + '.new'
    [System.IO.File]::WriteAllText($staged, $Text, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::Move($staged, $File, $true)
}

# The watcher's state, or $null when it has none or cannot read it (the next tick is then a change).
# Times come back as text, as written.
$script:WatcherStateRead = {
    [CmdletBinding()]
    param ([string]$File)

    $state = $null
    if (Test-Path -LiteralPath $File -PathType Leaf) {
        $text = [System.IO.File]::ReadAllText($File)

        if (Test-Json -Json $text -ErrorAction Ignore) {
            $state = $text | ConvertFrom-Json -AsHashtable
        }
    }

    $isState = $state -is [System.Collections.IDictionary] -and
    $state['LastAttempt'] -is [System.Collections.IDictionary]
    if ($isState) {
        if ($state['LastSuccessAt'] -is [datetime]) {
            $state['LastSuccessAt'] = & $script:WatcherTime -At $state['LastSuccessAt']
        }
        $state
    }
}

# Why a tick applies (decision 409 items 1 and 3), or nothing for a quiet tick: Retry when the last
# attempt failed on this content, Changed when the content is not what last applied, Scheduled when
# the last success is older than the interval.
$script:WatcherTrigger = {
    [CmdletBinding()]
    param ([object]$State, [string]$Fingerprint, [object]$Interval, [datetime]$Now)

    if ($null -eq $State) {
        'Changed'
    } elseif (-not $State['LastAttempt']['Succeeded'] -and
        $State['LastAttempt']['Fingerprint'] -ceq $Fingerprint) {
        'Retry'
    } elseif ($State['Fingerprint'] -cne $Fingerprint -or $null -eq $State['LastSuccessAt']) {
        'Changed'
    } elseif ($null -ne $Interval -and
        $Now -ge ([datetime]$State['LastSuccessAt']).ToUniversalTime() + $Interval) {
        'Scheduled'
    }
}

# Writes policy/last-apply.json and the watcher's state after an attempt (decision 409 items 3 and 6).
# The fingerprint and the last success advance only when the run exits 0; any other exit clears the
# fingerprint and keeps the last success. A run result is written as
# the result JSON, verbatim; a bug as its Type and Message.
$script:WatcherRecord = {
    [CmdletBinding()]
    param (
        [string]$PolicyPath, [string]$StateFile, [object]$State, [string]$Trigger, [datetime]$StartedAt,
        [object]$Run, [object]$Bug
    )

    $finishedAt = [datetime]::UtcNow
    $after = & $script:WatcherFingerprint -PolicyPath $PolicyPath
    $succeeded = $null -ne $Run -and $Run.ExitCode -eq 0
    $lastSuccess = $null
    $applied = $null

    if ($succeeded) {
        $lastSuccess = & $script:WatcherTime -At $finishedAt
        $applied = $after
    } elseif ($null -ne $State) {
        # A failed apply may have written part of its content (exit 5), so the domain no longer
        # matches the content of the last success: forget it, and saving that content again applies.
        $lastSuccess = $State['LastSuccessAt']
    }

    $envelope = [ordered]@{
        FormatVersion = $script:WatcherFormatVersion
        StartedAt     = & $script:WatcherTime -At $StartedAt
        FinishedAt    = & $script:WatcherTime -At $finishedAt
        Trigger       = $Trigger
        Account       = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Computer      = [Environment]::MachineName
        LastSuccessAt = $lastSuccess
        Bug           = $null
        Result        = $null
    }

    $text = if ($null -ne $Bug) {
        $envelope.Bug = [ordered]@{ Type = $Bug.GetType().FullName; Message = $Bug.Message }
        $envelope | ConvertTo-Json -Depth 4
    } else {
        # The result JSON spliced in as text: read back, its times would turn into DateTimes.
        $envelope.Result = $script:WatcherResultMark
        $resultText = (ConvertTo-ResultJson -RunResult $Run).Trim()
        ($envelope | ConvertTo-Json -Depth 4).Replace('"' + $script:WatcherResultMark + '"', $resultText)
    }

    $stateEntry = [ordered]@{
        Fingerprint   = $applied
        LastSuccessAt = $lastSuccess
        LastAttempt   = [ordered]@{
            At          = & $script:WatcherTime -At $finishedAt
            Fingerprint = $after
            Succeeded   = $succeeded
        }
    }

    $null = New-Item -Path (Split-Path -Path $StateFile -Parent) -ItemType Directory -Force
    $lastApplyFile = Join-Path -Path $PolicyPath -ChildPath $script:WatcherLastApplyLeaf
    & $script:WatcherWrite -File $lastApplyFile -Text ($text.Replace("`r", '') + "`n")
    $stateText = ($stateEntry | ConvertTo-Json -Depth 4).Replace("`r", '') + "`n"
    & $script:WatcherWrite -File $StateFile -Text $stateText
}

# Writes the tick file at the end of a tick (decision 430): when it started, what it did, and as whom
# on which computer, so a reader can tell a running watcher on a quiet folder from a stopped one.
$script:WatcherTickWrite = {
    [CmdletBinding()]
    param ([string]$File, [datetime]$At, [string]$Outcome)

    $written = [ordered]@{
        FormatVersion = $script:WatcherTickFormatVersion
        At            = & $script:WatcherTime -At $At
        Outcome       = $Outcome
        Account       = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Computer      = [Environment]::MachineName
    }

    $null = New-Item -Path (Split-Path -Path $File -Parent) -ItemType Directory -Force
    & $script:WatcherWrite -File $File -Text (($written | ConvertTo-Json).Replace("`r", '') + "`n")
}


# Writes the settings reports of a policy folder that changed (decision 459), before its apply. It reads no
# domain, so a failure here never stops the apply: a refused definition (a GpoHammerException) or a write
# the disk refuses (a non-terminating error under -ErrorAction SilentlyContinue) becomes one information
# line, "not written". Says nothing when it wrote none.
$script:WatcherReports = {
    [CmdletBinding()]
    param ([string]$PolicyPath, [string]$Trigger)

    $problem = $null
    $written = @()

    try {
        $reportArgs = @{ Path = $PolicyPath; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'diskError' }
        $written = @(Export-SettingsReport @reportArgs)
    } catch [GpoHammerException] {
        $problem = $_.Exception.Message
    }

    if ($null -eq $problem -and $diskError.Count -gt 0) {
        $problem = $diskError[0].Exception.Message
    }

    if ($null -ne $problem) {
        Write-Information -MessageData "Reports ($Trigger): not written: $problem"
    } elseif ($written.Count -gt 0) {
        Write-Information -MessageData "Reports ($Trigger): $($written.Count) written"
    }
}


function Invoke-Watcher {
    <#
        .SYNOPSIS
            Runs one tick of the watcher: applies a workingMode: folder policy folder when it needs it.

        .DESCRIPTION
            For a scheduled task on the server that holds the policy folder, running every five
            minutes as a gMSA (setup.ps1, installed beside GPOHammer.ps1, registers it when the
            working mode is folder). A tick applies when the folder's content
            changed since the last successful apply (Trigger Changed), when the last apply of this
            content did not succeed (Retry), or when the last success is older than the settings
            file's reapplyInterval (Scheduled). Otherwise it is quiet: it writes one line to the
            information stream and emits nothing.

            An apply is Invoke-GpoHammer -Mode Apply, which takes the apply lock. When another
            apply holds it, the tick is skipped: one information line, nothing emitted, only the tick
            file written. Otherwise the tick writes policy/last-apply.json, a last-apply file
            (urn:gpohammer:schema:last-apply:1): StartedAt, FinishedAt, Trigger, Account, Computer,
            LastSuccessAt, Bug and Result, the run result as the result JSON. Its state, the
            content fingerprint and the last success, goes to <repo>/.gpohammer/watcher.json. Both
            are written beside the file and moved over it. Times are UTC.

            Every tick, quiet and skipped ones too, ends by writing <repo>/.gpohammer/watcher-tick.json
            (urn:gpohammer:schema:watcher-tick:1): FormatVersion, At (when it started), Outcome
            (Quiet, LockedOut, Applied, Refused or Failed), Account and Computer.

            A tick that applies first runs Export-SettingsReport on the folder, so the
            Studio's saved reports are current by the next tick. It reads no domain; a report that
            cannot be written is one information line, "Reports (Trigger): not written: ...", and the
            apply goes on. When it wrote reports the line says how many.

            Emits the apply's GpoHammer.RunResult. A bug in the apply is written as Bug, a Type and
            a Message, with Result null, and is then thrown again.

            A folder whose settings file declares workingMode git-push or git-pr is applied by its
            git apply workflow, not the watcher: the tick emits a Refused run result, Category
            Precondition, and writes nothing, not even the tick file.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's domain,
            else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            A DC to use in place of the PDC emulator.

        .PARAMETER AllowUnboundGpo
            Apply when the domain holds GPOs no definition binds; they are listed, not counted.

        .PARAMETER AllowDelete
            Delete each orphan.

        .PARAMETER BackupPath
            Back each GPO up here before deleting it.

        .EXAMPLE
            Invoke-Watcher -Path 'D:\policy' -Domain 'corp.example.com'

            Applies D:\policy when it changed, failed last time, or is due, and writes
            D:\policy\last-apply.json.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.RunResult')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator,

        # Apply around GPOs no definition binds.
        [Parameter()]
        [switch]$AllowUnboundGpo,

        # Delete each orphan.
        [Parameter()]
        [switch]$AllowDelete,

        # Back each GPO up here before deleting it.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$BackupPath
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $settingsPath = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
        $workingMode = $null
        $interval = $null

        # A settings file the reader refuses is not the watcher's to judge: apply refuses it, and
        # last-apply.json shows that.
        $mirrorText = $null
        try {
            $settings = Get-SettingsFile -Path $settingsPath

            if ($settings.Role -ceq 'mirror') {
                $mirrorText = "'$full' is a mirror (role: mirror): GPMC changes the domain, and nothing plans" +
                ' or applies it'
            }

            $workingMode = $settings.WorkingMode
            $interval = & $script:SettingsFileInterval -Text $settings.ReapplyInterval
        } catch [GpoHammerException] {
            $workingMode = $null
        }

        $isGitMode = $null -ne $workingMode -and $workingMode -cne 'folder'

        if ($null -ne $mirrorText -or $isGitMode) {
            $text = $mirrorText
            if ($null -eq $text) {
                $text = "workingMode: $workingMode in '$settingsPath' is applied by the git apply workflow, not" +
                ' the watcher; the watcher applies only workingMode: folder. Nothing was written'
            }
            $refused = [GpoHammerException]::new($text, 'Precondition', $script:WatcherAdr)
            [pscustomobject]@{
                PSTypeName       = 'GpoHammer.RunResult'
                Mode             = 'Apply'
                Outcome          = 'Refused'
                ExitCode         = $script:GpoHammerExitCode['Refused']
                Path             = $full
                WorkingMode      = $null
                ReapplyInterval  = $null
                CleanTreeGate    = $null
                Server           = $null
                Drift            = [object[]]@()
                EmptyContentFile = [object[]]@()
                Binding          = [object[]]@()
                Write            = [object[]]@()
                Remaining        = [object[]]@()
                Note             = [string[]]@()
                Refusal          = New-RefusalRecord -Exception $refused
            }
        } else {
            $lockFolder = Split-Path -Path (& $script:ApplyLockFile -PolicyPath $full) -Parent
            $stateFile = Join-Path -Path $lockFolder -ChildPath $script:WatcherStateLeaf
            $tickFile = Join-Path -Path $lockFolder -ChildPath $script:WatcherTickLeaf
            $startedAt = [datetime]::UtcNow
            $state = & $script:WatcherStateRead -File $stateFile
            $before = & $script:WatcherFingerprint -PolicyPath $full
            $triggerArgs = @{ State = $state; Fingerprint = $before; Interval = $interval; Now = $startedAt }
            $trigger = & $script:WatcherTrigger @triggerArgs

            if ($null -eq $trigger) {
                $since = [datetime]$state['LastSuccessAt']
                $due = & $script:WatcherTime -At ($since.ToUniversalTime() + $interval)
                $text = "Quiet: no change since the apply at $(& $script:WatcherTime -At $since); re-applied" +
                " after $due"
                Write-Information -MessageData $text
                & $script:WatcherTickWrite -File $tickFile -At $startedAt -Outcome 'Quiet'
            } else {
                $applyArgs = @{
                    Mode            = 'Apply'
                    Path            = $full
                    AllowUnboundGpo = $AllowUnboundGpo.IsPresent
                    AllowDelete     = $AllowDelete.IsPresent
                }
                # The domain setting (decision 521): only a -Domain the user gave is handed on, so a folder's
                # own domain is used otherwise.
                foreach ($bound in 'Domain', 'OverridePdcEmulator', 'BackupPath') {
                    if ($PSBoundParameters.ContainsKey($bound)) {
                        $applyArgs[$bound] = $PSBoundParameters[$bound]
                    }
                }
                $recordArgs = @{
                    PolicyPath = $full
                    StateFile  = $stateFile
                    State      = $state
                    Trigger    = $trigger
                    StartedAt  = $startedAt
                }

                & $script:WatcherReports -PolicyPath $full -Trigger $trigger

                # A bug is recorded for the Studio, then thrown again (decision 411 item 12).
                try {
                    $run = Invoke-GpoHammer @applyArgs
                } catch {
                    & $script:WatcherRecord @recordArgs -Run $null -Bug $_.Exception
                    & $script:WatcherTickWrite -File $tickFile -At $startedAt -Outcome 'Failed'
                    Write-Information -MessageData "Bug ($trigger): $($_.Exception.Message)"
                    throw
                }

                $isLocked = $null -ne $run.Refusal -and
                $run.Refusal.Message.StartsWith($script:ApplyLockHeldText, [System.StringComparison]::Ordinal)

                if ($isLocked) {
                    Write-Information -MessageData "Skipped ($trigger): $($run.Refusal.Message)"
                    & $script:WatcherTickWrite -File $tickFile -At $startedAt -Outcome 'LockedOut'
                } else {
                    & $script:WatcherRecord @recordArgs -Run $run -Bug $null
                    $outcome = if ($run.ExitCode -eq 0) {
                        'Applied'
                    } elseif ($null -ne $run.Refusal) {
                        'Refused'
                    } else {
                        'Failed'
                    }
                    & $script:WatcherTickWrite -File $tickFile -At $startedAt -Outcome $outcome
                    $said = "$($run.Outcome) ($trigger): exit $($run.ExitCode), $($run.Write.Count) writes"
                    Write-Information -MessageData $said
                    $run
                }
            }
        }
    }
}
