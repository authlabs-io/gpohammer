# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The git and gh side of a proposal - project decision 496 items 3 and 6.
#
# The one place Invoke-Proposal starts a program. A command runs as a process of its own: its arguments one
# element each, so no shell reads them; its working folder the clone; what it prints read as UTF-8 and kept,
# never drawn on the console, where the terminal UI may be; its input closed, and git and gh told not to
# prompt, so a command that wants a password fails instead of waiting for keys nobody sees. Also finds a
# clone's top, and reads the clone list setup records in %ProgramData%\GPOHammer\clones.json.

$script:ProposalGitAdr = 'docs/adr/0006-output-and-errors.md'

# Splatted by a caller that has already asked the admin once for the whole run (Invoke-Proposal), and by the
# checks, which only read: no -WhatIf or -Confirm reaches each command.
$script:ProposalGitNoAsk = @{ WhatIf = $false; Confirm = $false }

# Where a program is on PATH: its full path, or nothing. A spec replaces it.
$script:ProposalGitWhere = {
    [CmdletBinding()]
    param ([string]$Program)

    $found = @(Get-Command -Name $Program -CommandType Application -ErrorAction Ignore)

    if ($found.Count -gt 0) {
        $found[0].Source
    }
}

# Runs a program in a folder and waits for it. Emits its exit code and what it printed, standard output then
# standard error, as one text. A spec replaces it.
$script:ProposalGitProcess = {
    [CmdletBinding()]
    param ([string]$Program, [string[]]$Argument, [string]$Folder)

    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $start = [System.Diagnostics.ProcessStartInfo]::new($Program)

    foreach ($word in $Argument) {
        $start.ArgumentList.Add($word)
    }

    $start.WorkingDirectory = $Folder
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8
    $start.Environment['GIT_TERMINAL_PROMPT'] = '0'
    $start.Environment['GH_PROMPT_DISABLED'] = '1'
    $process = $null

    try {
        $process = [System.Diagnostics.Process]::Start($start)
    } catch [System.ComponentModel.Win32Exception] {
        $text = "$Program could not be started: $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ProposalGitAdr, $_.Exception)
    }

    try {
        $process.StandardInput.Close()
        $standard = $process.StandardOutput.ReadToEndAsync()
        $failure = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $printed = @(@($standard.Result, $failure.Result) | Where-Object -FilterScript { $_.Length -gt 0 })

        @{
            ExitCode = $process.ExitCode
            Output   = ($printed -join "`n").TrimEnd()
        }
    } finally {
        $process.Dispose()
    }
}

# The clone list setup records. A spec replaces it.
$script:ProposalGitClonesFile = {
    [CmdletBinding()]
    param ()
    Join-Path -Path $env:ProgramData -ChildPath 'GPOHammer\clones.json'
}

# The folders the clone list names, in its order; none when there is no list. Refuses a list it cannot read.
$script:ProposalGitClones = {
    [CmdletBinding()]
    param ()
    $listFile = & $script:ProposalGitClonesFile

    if (Test-Path -LiteralPath $listFile -PathType Leaf) {
        $listText = [System.IO.File]::ReadAllText($listFile)
        $problem = ''
        $stored = $null

        if (Test-Json -Json $listText -ErrorAction Ignore) {
            $stored = ConvertFrom-Json -InputObject $listText
        } else {
            $problem = 'it is not JSON'
        }

        if ($problem.Length -eq 0) {
            $version = $null
            $listed = $null

            if ($stored -is [pscustomobject]) {
                $version = $stored.PSObject.Properties['FormatVersion']
                $listed = $stored.PSObject.Properties['Clones']
            }

            if ($null -eq $version -or $version.Value -ne 1 -or $null -eq $listed -or $null -eq $listed.Value) {
                $problem = 'it is not a version 1 clone list'
            } else {
                foreach ($entry in @($listed.Value)) {
                    [string]$entry
                }
            }
        }

        if ($problem.Length -gt 0) {
            $text = "The clone list '$listFile' cannot be read ($problem): fix or remove it, or pass -Path."
            throw [GpoHammerException]::new($text, 'Precondition', $script:ProposalGitAdr)
        }
    }
}

# The top of the clone a folder is in, as a Windows path; nothing when git is not on PATH or the folder is in
# no clone.
$script:ProposalGitTop = {
    [CmdletBinding()]
    param ([string]$Folder)

    if ($null -ne (& $script:ProposalGitWhere -Program 'git')) {
        $noAsk = $script:ProposalGitNoAsk
        $topWords = @('rev-parse', '--show-toplevel')
        $asked = Invoke-ProposalGit -Repository $Folder -FilePath 'git' -ArgumentList $topWords @noAsk
        $named = $asked.Output.Trim()

        if ($asked.Succeeded -and $named.Length -gt 0) {
            [System.IO.Path]::GetFullPath($named)
        }
    }
}


function Invoke-ProposalGit {
    <#
        .SYNOPSIS
            Runs one git or gh command in a clone and returns its exit code and what it printed.

        .DESCRIPTION
            Starts git (with -C and the clone first) or gh in the clone's folder, each argument
            passed as its own element, so no shell reads it, and waits for it. Its input is closed,
            and GIT_TERMINAL_PROMPT=0 and GH_PROMPT_DISABLED=1 are set, so a command that would ask
            for a password fails instead. What it prints is read as UTF-8, standard output then
            standard error, and nothing reaches the console.

            Emits one GPOHammer.ProposalGitResult: FilePath, ArgumentList (as given), ExitCode,
            Succeeded (exit code 0) and Output.

            Refused with a GpoHammerException, Category Precondition, when the program is not on
            PATH or cannot be started.

        .PARAMETER Repository
            The clone's folder, as a full path.

        .PARAMETER FilePath
            The program: git or gh.

        .PARAMETER ArgumentList
            The arguments, one element each.

        .EXAMPLE
            $words = @('rev-parse', 'HEAD')
            $ran = Invoke-ProposalGit -Repository 'C:\GPOHammer\repo' -FilePath 'git' -ArgumentList $words

            $ran.Output is the commit the clone is on. Under -WhatIf nothing is started and nothing
            is emitted.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>

    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GPOHammer.ProposalGitResult')]
    param (
        # The clone's folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Repository,

        # git or gh.
        [Parameter(Mandatory)]
        [ValidateSet('git', 'gh', IgnoreCase = $false)]
        [string]$FilePath,

        # The arguments.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$ArgumentList
    )

    process {
        $program = & $script:ProposalGitWhere -Program $FilePath

        if ($null -eq $program) {
            $text = "$FilePath was not found on PATH."
            throw [GpoHammerException]::new($text, 'Precondition', $script:ProposalGitAdr)
        }

        $words = [string[]]$ArgumentList

        if ($FilePath -ceq 'git') {
            $words = [string[]](@('-C', $Repository) + $ArgumentList)
        }

        if ($PSCmdlet.ShouldProcess($Repository, "Run $FilePath $($ArgumentList -join ' ')")) {
            $ran = & $script:ProposalGitProcess -Program $program -Argument $words -Folder $Repository

            [pscustomobject]@{
                PSTypeName   = 'GPOHammer.ProposalGitResult'
                FilePath     = $FilePath
                ArgumentList = [string[]]$ArgumentList
                ExitCode     = [int]$ran.ExitCode
                Succeeded    = [int]$ran.ExitCode -eq 0
                Output       = [string]$ran.Output
            }
        }
    }
}
