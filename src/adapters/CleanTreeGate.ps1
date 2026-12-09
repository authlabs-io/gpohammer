# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The clean-tree gate - ADR-0006 rule 3a, project decision 106. Apply refuses unless every file
# under policy/ but bindings.yaml is committed, so every apply matches a commit. Git is asked through
# its porcelain status, which is stable across git versions; the paths come back relative to the
# repository's top, so the policy/ folder's own place in it is read as git spells it (--show-prefix)
# and never computed from two Windows paths, which can differ by an 8.3 short name.

$script:CleanTreeGateAdr = 'docs/adr/0006-output-and-errors.md'

# Runs git in the policy/ folder and emits its standard output as one string, or throws a refusal
# when git exits non-zero, with what it wrote to standard error.
$script:CleanTreeGateGit = {
    [CmdletBinding()]
    param ([string]$Path, [string[]]$Argument, [string]$Failure)

    $output = @(& git -C $Path @Argument 2>&1)
    $code = $LASTEXITCODE
    $isError = { $_ -is [System.Management.Automation.ErrorRecord] }
    $said = [string]::Join(' ', @($output | Where-Object -FilterScript $isError))

    if ($code -ne 0) {
        $text = "$Failure (git: $($said.Trim()))"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CleanTreeGateAdr)
    }

    $isOutput = { $_ -isnot [System.Management.Automation.ErrorRecord] }
    [string]::Join("`n", @($output | Where-Object -FilterScript $isOutput))
}

# Emits $true when policy/ or a folder above it holds a .git entry, a folder or (for a worktree or
# a submodule) a file; decision 408 item 9. Git is not asked: a plain folder needs no git at all,
# and a repo found here that git then cannot read is refused rather than taken for a plain folder.
$script:CleanTreeGateInRepository = {
    [CmdletBinding()]
    param ([string]$Path)

    $folder = [System.IO.DirectoryInfo]::new($Path)
    $found = $false

    while ($null -ne $folder -and -not $found) {
        $found = Test-Path -LiteralPath (Join-Path -Path $folder.FullName -ChildPath '.git')
        $folder = $folder.Parent
    }

    $found
}

# Porcelain v1 status codes as the refusal names them.
$script:CleanTreeGateState = {
    [CmdletBinding()]
    param ([string]$Code)

    if ($Code -ceq '??') {
        'untracked'
    } elseif ($Code -ceq '!!') {
        'ignored'
    } elseif ($Code[0] -ne ' ') {
        'staged'
    } else {
        'modified'
    }
}


function Test-CleanTreeGate {
    <#
        .SYNOPSIS
            Refuses an apply when policy/ holds anything uncommitted but bindings.yaml.

        .DESCRIPTION
            Asks git for the status of every file under the policy/ folder, untracked and
            git-ignored files included, and emits $true when the only one listed, if any, is the
            folder's bindings.yaml (ADR-0004 rule 6). Otherwise refuses with a GpoHammerException,
            Category Precondition, listing each file relative to policy/ with its state: modified,
            staged, untracked or ignored. Files outside policy/ are not looked at (project decision
            106).

            With -SettingsFileOnly, the gate for workingMode: folder in a git repo (decision 408
            item 8): only policy/gpohammer.yaml must be committed, and every other file is left
            alone.

            Also refused, Category Precondition: git not found; a folder that is not in a git
            working tree.

        .PARAMETER Path
            The policy/ folder, as a full path.

        .PARAMETER SettingsFileOnly
            Checks policy/gpohammer.yaml alone.

        .EXAMPLE
            $null = Test-CleanTreeGate -Path 'C:\repos\gpo\policy'

            Returns $true when policy/ is committed, or refuses.

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: it reads git's status and changes nothing.
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Checks the settings file alone.
        [switch]$SettingsFileOnly
    )

    process {
        try {
            $null = Get-Command -Name 'git' -CommandType Application -ErrorAction Stop
        } catch [System.Management.Automation.CommandNotFoundException] {
            $text = 'Apply needs git to check that policy/ is committed, and git was not found on PATH'
            throw [GpoHammerException]::new($text, 'Precondition', $script:CleanTreeGateAdr, $_.Exception)
        }

        $where = "'$Path' is not in a git working tree; apply runs only on a committed policy/ folder"
        $prefix = & $script:CleanTreeGateGit -Path $Path -Argument @('rev-parse', '--show-prefix') -Failure $where
        $prefix = $prefix.Trim()
        $bindings = $prefix + 'bindings.yaml'
        $pathspec = '.'

        if ($SettingsFileOnly.IsPresent) {
            $pathspec = 'gpohammer.yaml'
        }

        $statusArgs = @('status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching', '--')
        $statusArgs += $pathspec
        $status = & $script:CleanTreeGateGit -Path $Path -Argument $statusArgs -Failure $where

        if ($SettingsFileOnly.IsPresent -and $status.Length -gt 0) {
            $state = & $script:CleanTreeGateState -Code $status.Substring(0, 2)
            $text = "policy/gpohammer.yaml is $state, and in a git repo its workingMode: folder counts only"
            $text += ' once it is committed; commit it first. Nothing was written'
            throw [GpoHammerException]::new($text, 'Precondition', $script:CleanTreeGateAdr)
        }

        # -z separates entries with NUL and quotes nothing; a rename or copy carries its old path as
        # the next entry, which is skipped.
        $entries = @($status -split "`0" | Where-Object -FilterScript { $_.Length -gt 0 })
        $listed = [System.Collections.Generic.List[string]]::new()
        $index = 0

        while ($index -lt $entries.Count) {
            $entry = $entries[$index]
            $code = $entry.Substring(0, 2)
            $file = $entry.Substring(3)
            $index++

            if ($code[0] -eq 'R' -or $code[0] -eq 'C') {
                $index++
            }

            if ([string]::Equals($file, $bindings, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }

            $shown = $file
            $inside = $file.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)

            if ($prefix.Length -gt 0 -and $inside) {
                $shown = $file.Substring($prefix.Length)
            }

            $state = & $script:CleanTreeGateState -Code $code
            $listed.Add(('{0,-10} {1}' -f $state, $shown))
        }

        if ($listed.Count -gt 0) {
            $text = "policy/ has $($listed.Count) uncommitted file(s), and every apply must match a commit;"
            $text += ' commit them first (bindings.yaml aside). Nothing was written:'

            foreach ($line in $listed) {
                $text += "`n  " + $line
            }

            throw [GpoHammerException]::new($text, 'Precondition', $script:CleanTreeGateAdr)
        }

        $true
    }
}
