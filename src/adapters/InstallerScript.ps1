# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The installer script as a view runs it - project decision 497 items 1, 2 and 9.
#
# The one place a view starts a program: install.ps1 or setup.ps1 in a child pwsh, -NoProfile, its arguments one
# element each, so no shell reads them; its input closed, so a question fails instead of waiting for keys nobody
# sees; NO_COLOR=1, so its lines hold no escape codes. What it prints is read line by line while it runs, never
# drawn on the console, where the terminal UI is. $script:InstallerScriptStart is the seam the views' specs
# replace: it returns a handle whose Read gives the lines printed since the last Read.

$script:InstallerScriptAdr = 'docs/adr/0006-output-and-errors.md'

# How long Invoke-InstallerScript waits between two reads of a running script.
$script:InstallerScriptWaitMs = 20

# The pwsh that runs the script: this process's own. A spec replaces it.
$script:InstallerScriptHost = {
    [CmdletBinding()]
    param ()
    [System.Environment]::ProcessPath
}

# The encoding a child pwsh writes its lines in: the code page of its console, which, for a console with no
# window, is the system's OEM code page (HKLM Nls\CodePage OEMCP: 437 on a machine whose culture says 850).
$script:InstallerScriptEncoding = {
    [CmdletBinding()]
    param ()
    $codePage = 0
    $nls = 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage'
    $stored = Get-ItemProperty -LiteralPath $nls -Name 'OEMCP' -ErrorAction Ignore

    if ($null -ne $stored -and [int]::TryParse([string]$stored.OEMCP, [ref]$codePage) -and $codePage -gt 0) {
        [System.Text.Encoding]::GetEncoding($codePage)
    } else {
        [System.Text.UTF8Encoding]::new($false)
    }
}

# Takes the lines one stream of a running script has finished, from the state Start keeps. Emits them.
$script:InstallerScriptDrain = {
    [CmdletBinding()]
    param ([hashtable]$State, [string]$Stream)

    $taskKey = $Stream + 'Task'
    $openKey = $Stream + 'Open'

    while ($State[$openKey] -and $State[$taskKey].IsCompleted) {
        $line = $State[$taskKey].Result

        if ($null -eq $line) {
            $State[$openKey] = $false
        } else {
            $line
            $State[$taskKey] = $State[$Stream].ReadLineAsync()
        }
    }
}

# Starts the script and returns @{ Read }: Read, called again and again, emits @{ Output; Error; Done; ExitCode },
# the lines each stream printed since the last call, and, once both streams have ended, Done and the exit code.
# Refuses when pwsh cannot be started. A spec replaces it.
$script:InstallerScriptStart = {
    [CmdletBinding()]
    param ([string]$Script, [string[]]$Argument = @())

    $program = & $script:InstallerScriptHost
    $encoding = & $script:InstallerScriptEncoding
    $start = [System.Diagnostics.ProcessStartInfo]::new($program)

    foreach ($word in @(@('-NoProfile', '-File', $Script) + @($Argument))) {
        $start.ArgumentList.Add($word)
    }

    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $encoding
    $start.StandardErrorEncoding = $encoding
    $start.Environment['NO_COLOR'] = '1'
    $process = $null

    try {
        $process = [System.Diagnostics.Process]::Start($start)
    } catch [System.ComponentModel.Win32Exception] {
        $text = "pwsh could not be started to run ${Script}: $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:InstallerScriptAdr, $_.Exception)
    }

    $process.StandardInput.Close()
    $state = @{
        Process    = $process
        Output     = $process.StandardOutput
        Error      = $process.StandardError
        OutputTask = $process.StandardOutput.ReadLineAsync()
        ErrorTask  = $process.StandardError.ReadLineAsync()
        OutputOpen = $true
        ErrorOpen  = $true
        ExitCode   = $null
    }
    $drain = $script:InstallerScriptDrain

    $read = {
        $printed = @(& $drain -State $state -Stream 'Output')
        $failed = @(& $drain -State $state -Stream 'Error')
        $done = -not $state.OutputOpen -and -not $state.ErrorOpen

        if ($done -and $null -eq $state.ExitCode) {
            $state.Process.WaitForExit()
            $state.ExitCode = $state.Process.ExitCode
            $state.Process.Dispose()
        }

        @{ Output = [string[]]$printed; Error = [string[]]$failed; Done = $done; ExitCode = $state.ExitCode }
    }.GetNewClosure()

    @{ Read = $read }
}

# The DNS names of the domains of this computer's forest.
$script:InstallerScriptForest = {
    [CmdletBinding()]
    param ()
    @((Get-ADForest -Current LocalComputer).Domains)
}

# Runs the script with -Check and the answers, and emits @{ ExitCode; Report }: the JSON object it printed, read.
# Refuses an exit code other than 0 or 4 (quoting its last error line), output that is not JSON, and JSON of
# another format version.
$script:InstallerScriptCheck = {
    [CmdletBinding()]
    param ([string]$Script, [string[]]$Argument = @())

    $checked = Invoke-InstallerScript -Script $Script -ArgumentList (@('-Check') + @($Argument))
    $leaf = Split-Path -Path $Script -Leaf
    $json = ($checked.Output -join "`n").Trim()
    $report = $null
    $problem = ''

    if ($checked.ExitCode -ne 0 -and $checked.ExitCode -ne 4) {
        $problem = "$leaf -Check ended with exit code $($checked.ExitCode)"

        if ($checked.Error.Count -gt 0) {
            $problem += ': ' + $checked.Error[-1]
        } else {
            $problem += '.'
        }
    } elseif ($json.Length -eq 0 -or -not (Test-Json -Json $json -ErrorAction Ignore)) {
        $problem = "$leaf -Check printed no JSON."
    } else {
        $report = ConvertFrom-Json -InputObject $json
        $version = $null

        if ($report -is [pscustomobject]) {
            $version = $report.PSObject.Properties['FormatVersion']
        }

        if ($null -eq $version -or $version.Value -ne 1) {
            $problem = "$leaf -Check printed JSON that is not FormatVersion 1."
        }
    }

    if ($problem.Length -gt 0) {
        throw [GpoHammerException]::new($problem, 'Precondition', $script:InstallerScriptAdr)
    }

    @{ ExitCode = $checked.ExitCode; Report = $report }
}


function Invoke-InstallerScript {
    <#
        .SYNOPSIS
            Runs install.ps1 or setup.ps1 in a child pwsh and returns its exit code and every line it printed.

        .DESCRIPTION
            Starts this process's own pwsh with -NoProfile -File, the script, then each argument as its own
            element, so no shell reads them. Its input is closed and NO_COLOR=1 is set, so it asks nothing
            and prints no escape codes, and nothing it prints reaches the console. Each line is handed to
            -OnLine as it is read, standard output and standard error alike, and the command waits for the
            script to end.

            Emits one GPOHammer.InstallerScriptResult: Script, ArgumentList (as given), ExitCode, Output (the
            standard output's lines), Error (the standard error's) and Line (both, in the order read).

            Refused with a GpoHammerException, Category Precondition, when pwsh cannot be started.

        .PARAMETER Script
            The script's full path.

        .PARAMETER ArgumentList
            The script's arguments, one element each.

        .PARAMETER OnLine
            Called with -Line for each line as it is read.

        .EXAMPLE
            $ran = Invoke-InstallerScript -Script $setupPath -ArgumentList @('-Check')

            $ran.Output holds the JSON setup printed; $ran.ExitCode is 0, or 4 with failures. Under -WhatIf
            nothing is started and nothing is emitted.

        .LINK
            docs/decisions/0497-install-and-setup-as-a-terminal-ui-wizard.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GPOHammer.InstallerScriptResult')]
    param (
        # The script.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Script,

        # Its arguments.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$ArgumentList,

        # Called for each line.
        [Parameter()]
        [scriptblock]$OnLine
    )

    process {
        if ($PSCmdlet.ShouldProcess($Script, "Run pwsh -File $Script $($ArgumentList -join ' ')")) {
            $handle = & $script:InstallerScriptStart -Script $Script -Argument $ArgumentList
            $printed = [System.Collections.Generic.List[string]]::new()
            $failed = [System.Collections.Generic.List[string]]::new()
            $every = [System.Collections.Generic.List[string]]::new()
            $got = @{ Done = $false; ExitCode = $null }

            while (-not $got.Done) {
                $got = & $handle.Read
                $printed.AddRange([string[]]@($got.Output))
                $failed.AddRange([string[]]@($got.Error))

                foreach ($line in @(@($got.Output) + @($got.Error))) {
                    $every.Add($line)

                    if ($null -ne $OnLine) {
                        & $OnLine -Line $line
                    }
                }

                if (-not $got.Done) {
                    Start-Sleep -Milliseconds $script:InstallerScriptWaitMs
                }
            }

            [pscustomobject]@{
                PSTypeName   = 'GPOHammer.InstallerScriptResult'
                Script       = $Script
                ArgumentList = [string[]]$ArgumentList
                ExitCode     = [int]$got.ExitCode
                Output       = $printed.ToArray()
                Error        = $failed.ToArray()
                Line         = $every.ToArray()
            }
        }
    }
}
