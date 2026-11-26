# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO display name - ADR-0004, project decision 63.
#
# A bound GPO is its GUID, so the display name a definition declares as name: is an ordinary field:
# any difference, case included, renames the GPO in place, as a WMI filter's name does (decision 60).

$script:GpoDisplayNamePart = 'name'


function Compare-GpoDisplayName {
    <#
        .SYNOPSIS
            Compares a GPO's display name with the declared one, as a drift item.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) when the names differ exactly, case
            included: Part name (its YAML path), Subject name, Action Change, and Current and Desired
            the two names. Every GPO has a display name and every definition declares one, so there
            is never an Add or a Remove. Nothing when they match.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift item.

        .PARAMETER Current
            The GPO's display name, from Get-GroupPolicyContainer.

        .PARAMETER Desired
            The declared display name, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $compareArgs = @{
                Gpo     = 'prd-comp-example'
                Current = $container.DisplayName
                Desired = $desired.DisplayName
            }
            $drift = Compare-GpoDisplayName @compareArgs

            Returns the GPO's display name drift; nothing when the names match.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's display name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Current,

        # The declared display name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Desired
    )

    process {
        if ($Current -cne $Desired) {
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:GpoDisplayNamePart
                Subject    = $script:GpoDisplayNamePart
                Action     = 'Change'
                Current    = $Current
                Desired    = $Desired
            }
            New-DriftItem @itemArgs
        }
    }
}
