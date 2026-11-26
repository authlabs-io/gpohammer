# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO comment - decisions 300 and 301.
#
# The comment a definition declares, compared with the GPO.cmt the GPO holds (src/codecs/GpoComment.ps1
# reads and writes the file). The field is optional: left out, the GPO has no comment, and a GPO with
# no GPO.cmt and one with an empty file both hold none. Saving a comment bumps no version, so apply
# writes the file alone (live-probes, section GPO comment).

$script:GpoCommentPart = 'comment'


function Compare-GpoComment {
    <#
        .SYNOPSIS
            Compares a GPO's comment with the declared one, as a drift item.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) when the texts differ, compared
            exactly: Part and Subject comment, Current and Desired the two texts, or null for none.
            Action Add when the GPO holds none, Remove when none is declared, else Change. No GPO.cmt
            and an empty one both hold none (project decision 300). Nothing when they match.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift item.

        .PARAMETER Current
            The GPO's GPO.cmt, from Get-GpoComment, or null when it has none.

        .PARAMETER Desired
            The declared comment, from ConvertFrom-GpoDefinition, or null when none is declared.

        .EXAMPLE
            $compareArgs = @{ Current = $template.GpoComment; Desired = $desired.Comment }
            $drift = Compare-GpoComment -Gpo 'prd_comp_example' @compareArgs

            Returns the GPO's comment drift; nothing when the comments match.

        .LINK
            docs/decisions/0300-gpo-comment-optional-field.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's GPO.cmt, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.GpoComment')]
        [object]$Current,

        # The declared comment, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Desired
    )

    process {
        $held = if ($null -ne $Current) { [string]$Current.Text } else { '' }
        $declared = if ($null -ne $Desired) { [string]$Desired } else { '' }

        if ($held -cne $declared) {
            $action = 'Change'

            if ($held.Length -eq 0) {
                $action = 'Add'
            } elseif ($declared.Length -eq 0) {
                $action = 'Remove'
            }

            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:GpoCommentPart
                Subject    = $script:GpoCommentPart
                Action     = $action
                Current    = if ($held.Length -gt 0) { $held } else { $null }
                Desired    = if ($declared.Length -gt 0) { $declared } else { $null }
            }
            New-DriftItem @itemArgs
        }
    }
}
