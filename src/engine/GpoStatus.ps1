# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO status - PRD-0006 decision 9, project decision 49.
#
# The status a definition declares, as Get-GPO names the container's flags (MS-GPOL 2.2.4: bit 0
# disables the user settings, bit 1 the computer settings). This file owns the names; the GPO
# definition mapping (src/engine/GpoDefinition.ps1) reads and writes them, and plan compares them.

$script:GpoStatusAdr = 'docs/adr/0003-declaration-model.md'
$script:GpoStatusPart = 'status'

# Keyed by number, so a plain hashtable: an ordered dictionary indexed by an integer reads by position.
$script:GpoStatusName = @{
    0 = 'AllSettingsEnabled'
    1 = 'UserSettingsDisabled'
    2 = 'ComputerSettingsDisabled'
    3 = 'AllSettingsDisabled'
}


function Compare-GpoStatus {
    <#
        .SYNOPSIS
            Compares a GPO's status with the declared one, as a drift item.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) when the flags differ: Part status
            (its YAML path), Subject status, Action Change, and Current and Desired the two statuses
            as Get-GPO names them (AllSettingsEnabled, ...). Every GPO has a status and every
            definition declares one, so there is never an Add or a Remove. Nothing when they match.

            Refused (Category Precondition): flags other than 0 to 3, which have no name (MS-GPOL
            2.2.4 defines two bits).

        .PARAMETER Gpo
            The GPO, by definition name, for the drift item.

        .PARAMETER Current
            The GPO's flags, from Get-GroupPolicyContainer.

        .PARAMETER Desired
            The declared flags, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $drift = Compare-GpoStatus -Gpo 'prd_comp_example' -Current $container.Flags -Desired $desired.Flags

            Returns the GPO's status drift; nothing when the statuses match.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's flags.
        [Parameter(Mandatory)]
        [int]$Current,

        # The declared flags.
        [Parameter(Mandatory)]
        [int]$Desired
    )

    process {
        $sides = [ordered]@{ current = $Current; desired = $Desired }

        foreach ($side in $sides.Keys) {
            if (-not $script:GpoStatusName.ContainsKey($sides[$side])) {
                $text = "The $side flags $($sides[$side]) of GPO '$Gpo' are not a status; only the two " +
                'status bits (MS-GPOL 2.2.4) are defined'
                throw [GpoHammerException]::new($text, 'Precondition', $script:GpoStatusAdr)
            }
        }

        if ($Current -ne $Desired) {
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:GpoStatusPart
                Subject    = $script:GpoStatusPart
                Action     = 'Change'
                Current    = $script:GpoStatusName[$Current]
                Desired    = $script:GpoStatusName[$Desired]
            }
            New-DriftItem @itemArgs
        }
    }
}
