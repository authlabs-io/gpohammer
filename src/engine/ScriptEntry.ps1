# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Scripts drift (PRD-0014, decisions 200 to 203). The held side is what Get-GroupPolicyTemplate reads,
# the declared side what ConvertFrom-GpoDefinition builds, in the same shapes: a scripts ini per tab
# and the stored scripts. A missing ini reads as one listing no script entry and no PowerShell order.

# Each side's definition block, and its script events in the order the codec lists them.
$script:ScriptEntryBlock = @{ Machine = 'computer'; User = 'user' }
$script:ScriptEntryEvent = @{ Machine = @('Startup', 'Shutdown'); User = @('Logon', 'Logoff') }
# Each tab's scripts ini, as Get-GroupPolicyTemplate names the file.
$script:ScriptEntryFile = @{ scripts = 'scripts.ini'; powerShellScripts = 'psscripts.ini' }

# The script entries a scripts ini lists for one script event; none for a missing ini.
$script:ScriptEntryOf = {
    [CmdletBinding()]
    param ([object]$Ini, [string]$Of)

    if ($null -ne $Ini) {
        foreach ($one in @($Ini.ScriptEvent)) {
            if ($one.Name -ceq $Of) {
                $one.ScriptEntry
            }
        }
    }
}


function Compare-ScriptEntry {
    <#
        .SYNOPSIS
            Compares one tab of a GPO's scripts with its definition's, as drift items.

        .DESCRIPTION
            For each script event the side declares, then any other the held file lists, pairs the
            two lists of script entries by meaning, in order (project decision 127): the command
            line and the parameters, each exactly. Emits a GpoHammer.DriftItem, Part
            <block>.scripts.<event>.<tab>, for each entry not paired: Remove for a held one, Add
            for a declared one, in the order of the merged list. Subject is the command line and
            its number in its own list, from 0, as the ini numbers it. An entry changed in one
            field is one Remove and one Add.

            Then, for each PowerShell order that differs, one Change, Part
            <block>.scripts.<event>.powerShellOrder, Subject the stored key and file
            (StartExecutePSFirst in psscripts.ini), Current and Desired First, Last or
            NotConfigured. A missing file reads as no entries and no order.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Tab
            scripts (scripts.ini) or powerShellScripts (psscripts.ini).

        .PARAMETER Current
            The GPO's scripts ini for the tab, from Get-GroupPolicyTemplate; null when there is none.

        .PARAMETER Desired
            The definition's scripts ini for the tab, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $compareArgs = @{ Gpo = 'probe-scripts'; Side = 'Machine'; Tab = 'scripts' }
            $compareArgs['Current'] = $template.MachineScriptsIni
            Compare-ScriptEntry @compareArgs -Desired $declared.MachineScriptsIni

            Emits the script entries apply adds and removes, and the orders it changes.

        .LINK
            docs/prd/0014-scripts.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The tab.
        [Parameter(Mandatory)]
        [ValidateSet('scripts', 'powerShellScripts')]
        [string]$Tab,

        # The GPO's scripts ini, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$Current,

        # The definition's scripts ini.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$Desired
    )

    process {
        $block = $script:ScriptEntryBlock[$Side]
        $events = [System.Collections.Generic.List[string]]::new([string[]]$script:ScriptEntryEvent[$Side])

        foreach ($one in @(if ($null -ne $Current) { $Current.ScriptEvent })) {
            if (-not $events.Contains($one.Name)) {
                $events.Add($one.Name)
            }
        }

        $meaning = {
            param ([object[]]$Of)

            foreach ($entry in $Of) {
                "$($entry.CommandLine)`n$($entry.Parameters)"
            }
        }
        $subject = {
            param ([object[]]$Of)

            for ($index = 0; $index -lt $Of.Count; $index++) {
                "$($Of[$index].CommandLine) at $index"
            }
        }

        foreach ($eventName in $events) {
            $held = @(& $script:ScriptEntryOf -Ini $Current -Of $eventName)
            $wanted = @(& $script:ScriptEntryOf -Ini $Desired -Of $eventName)
            $part = "$block.scripts.$($eventName.ToLowerInvariant()).$Tab"
            $driftArgs = @{
                Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
                Current        = $held
                Desired        = $wanted
                CurrentMeaning = [string[]]@(& $meaning -Of $held)
                DesiredMeaning = [string[]]@(& $meaning -Of $wanted)
                CurrentSubject = [string[]]@(& $subject -Of $held)
                DesiredSubject = [string[]]@(& $subject -Of $wanted)
            }
            & $script:PreferenceFileEngineDrift @driftArgs
        }

        $orderEvent = [ordered]@{
            StartPowerShellOrder = $script:ScriptEntryEvent[$Side][0]
            EndPowerShellOrder   = $script:ScriptEntryEvent[$Side][1]
        }

        foreach ($order in $orderEvent.Keys) {
            $heldOrder = if ($null -ne $Current) { $Current.$order } else { 'NotConfigured' }

            if ($heldOrder -cne $Desired.$order) {
                $orderArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = "$block.scripts.$($orderEvent[$order].ToLowerInvariant()).powerShellOrder"
                    Subject    = "$($script:ScriptsIniOrderKey[$order]) in $($script:ScriptEntryFile[$Tab])"
                }
                New-DriftItem @orderArgs -Action Change -Current $heldOrder -Desired $Desired.$order
            }
        }
    }
}


function Compare-StoredScript {
    <#
        .SYNOPSIS
            Compares the stored scripts in a GPO's event folders with its definition's.

        .DESCRIPTION
            Pairs the two lists by GPT file, ignoring case, as Windows names files (decision 200).
            Emits a GpoHammer.DriftItem, Part <block>.scripts.<event>, Subject the stored name: first
            Remove for each held file no entry stores, in the held order (an orphan GPMC leaves
            behind is one); then, in the declared order, Add for each declared file not held, and
            Change for one whose bytes differ or whose name differs in case. Current and Desired are
            the GpoHammer.StoredScript objects.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Current
            The GPO's stored scripts, from Get-GroupPolicyTemplate.

        .PARAMETER Desired
            The definition's stored scripts, from ConvertFrom-GpoDefinition.

        .PARAMETER Folder
            The GPO's empty script folders (GpoHammer.StoredScriptFolder, decision 616). Each one no
            declared file lies below is a Remove, after the held files' Removes, Subject the folder's
            path in its event folder; Current is the folder object, Desired null.

        .EXAMPLE
            $compareArgs = @{ Gpo = 'probe-scripts'; Side = 'User' }
            $compareArgs['Current'] = $template.UserStoredScript
            Compare-StoredScript @compareArgs -Desired $declared.UserStoredScript

            Emits the stored scripts apply writes and deletes.

        .LINK
            docs/prd/0014-scripts.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The GPO's stored scripts.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.StoredScript')]
        [object[]]$Current,

        # The definition's stored scripts.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.StoredScript')]
        [object[]]$Desired,

        # The GPO's empty script folders.
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.StoredScriptFolder')]
        [object[]]$Folder = @()
    )

    process {
        $block = $script:ScriptEntryBlock[$Side]
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $heldOf = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
        $wantedFiles = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        # A local, as the analyzer cannot see a parameter read only inside a scriptblock.
        $storedDefinition = $Gpo
        $where = {
            param ([object]$Stored)

            @{
                Kind       = 'gpo'
                Definition = $storedDefinition
                Part       = "$block.scripts.$($Stored.ScriptEvent.ToLowerInvariant())"
                Subject    = $Stored.Name
            }
        }

        foreach ($held in $Current) {
            $heldOf[$held.File] = $held
        }

        foreach ($wanted in $Desired) {
            $null = $wantedFiles.Add($wanted.File)
        }

        foreach ($held in $Current) {
            if (-not $wantedFiles.Contains($held.File)) {
                $place = & $where -Stored $held
                New-DriftItem @place -Action Remove -Current $held -Desired $null
            }
        }

        foreach ($emptyFolder in $Folder) {
            $below = $emptyFolder.File + '\'
            $isUsed = $false

            foreach ($wantedFile in $wantedFiles) {
                if ($wantedFile.StartsWith($below, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $isUsed = $true
                }
            }

            if (-not $isUsed) {
                $place = @{
                    Kind       = 'gpo'
                    Definition = $storedDefinition
                    Part       = "$block.scripts.$($emptyFolder.ScriptEvent.ToLowerInvariant())"
                    Subject    = $emptyFolder.Folder
                }
                New-DriftItem @place -Action Remove -Current $emptyFolder -Desired $null
            }
        }

        foreach ($wanted in $Desired) {
            $place = & $where -Stored $wanted

            if (-not $heldOf.ContainsKey($wanted.File)) {
                New-DriftItem @place -Action Add -Current $null -Desired $wanted
                continue
            }

            $held = $heldOf[$wanted.File]
            $same = $held.Name -ceq $wanted.Name -and
            [System.Linq.Enumerable]::SequenceEqual([byte[]]$held.Content, [byte[]]$wanted.Content)

            if (-not $same) {
                New-DriftItem @place -Action Change -Current $held -Desired $wanted
            }
        }
    }
}
