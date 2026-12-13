# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The drift item - project decision 49, ADR-0006 (one typed output per command).
#
# One difference a compare finds, as one flat object: the definition's kind and definition name
# (project decision 62), the part of the definition, the subject within that part, the action that
# removes the difference, the current and desired values, and, for a cleanup, the reason. A cleanup
# keeps its real action, so filtering on Cleanup never hides what apply will do. Every compare
# builds its items here, so they all have one shape.

$script:DriftItemAdr = 'docs/adr/0006-output-and-errors.md'


function New-DriftItem {
    <#
        .SYNOPSIS
            Builds one drift item.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem with Kind, Definition, Part, Subject, Action, Current,
            Desired, Cleanup and Note, in that order. An Add has a desired value and no current
            one, a Remove, an Import or an Unbind the reverse, and a Change both; anything else is refused
            (Category Precondition): it is a compare's mistake, not the user's.

        .PARAMETER Kind
            The kind of definition the difference is in, as its kind: field spells it: gpo,
            wmi-filter or link-order (project decisions 62 and 74).

        .PARAMETER Definition
            The definition the difference is in, by definition name.

        .PARAMETER Part
            The part of the definition, as import's cleanups name it: its YAML path
            (permissions.delegation, computer.securityTemplate, computer.policies, user.registry,
            ...), or file for a content file (project decisions 53 to 55).

        .PARAMETER Subject
            What within the part differs: a principal, a setting, a registry value.

        .PARAMETER Action
            What removes the difference: Add, Change or Remove, which apply does; or Import, for a
            GPO no definition binds, which only a human can do (project decision 76); or Unbind, for
            a reference GPO whose definition was deleted: apply drops its binding and keeps the GPO
            (project decision 572 item 3).

        .PARAMETER Current
            The value the domain holds; null for an Add.

        .PARAMETER Desired
            The value the definition declares; null for a Remove.

        .PARAMETER Cleanup
            For a cleanup, the reason import listed; otherwise null.

        .PARAMETER Note
            An explanation that is not a cleanup, such as why a GPO apply would create shows as
            one item (project decision 76); otherwise null.

        .EXAMPLE
            $where = @{
                Kind       = 'gpo'
                Definition = 'prd-comp-example'
                Part       = 'permissions.delegation'
                Subject    = 'CONTOSO\Staff'
            }
            $item = New-DriftItem @where -Action Add -Current $null -Desired $permission

            Returns the drift item.

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The kind of definition.
        [Parameter(Mandatory)]
        [ValidateSet('gpo', 'wmi-filter', 'link-order')]
        [string]$Kind,

        # The definition, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # The part of the definition.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Part,

        # What within the part differs.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Subject,

        # What removes the difference.
        [Parameter(Mandatory)]
        [ValidateSet('Add', 'Change', 'Remove', 'Import', 'Unbind')]
        [string]$Action,

        # The domain's value.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Current,

        # The declared value.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Desired,

        # The cleanup's reason.
        [Parameter()]
        [AllowNull()]
        [string]$Cleanup = $null,

        # An explanation that is not a cleanup.
        [Parameter()]
        [AllowNull()]
        [string]$Note = $null
    )

    process {
        $problem = switch ($Action) {
            'Add' {
                if ($null -ne $Current) { 'a current value' } elseif ($null -eq $Desired) { 'no desired value' }
            }
            { $_ -in 'Remove', 'Import', 'Unbind' } {
                if ($null -ne $Desired) { 'a desired value' } elseif ($null -eq $Current) { 'no current value' }
            }
            default {
                if ($null -eq $Current) { 'no current value' } elseif ($null -eq $Desired) { 'no desired value' }
            }
        }

        if ($null -ne $problem) {
            $text = "A drift item for $Action has $problem; an Add has only a desired value, a Remove or an " +
            'Import or an Unbind only a current one, a Change both'
            throw [GpoHammerException]::new($text, 'Precondition', $script:DriftItemAdr)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.DriftItem'
            Kind       = $Kind
            Definition = $Definition
            Part       = $Part
            Subject    = $Subject
            Action     = $Action
            Current    = $Current
            Desired    = $Desired
            Cleanup    = if ([string]::IsNullOrEmpty($Cleanup)) { $null } else { $Cleanup }
            Note       = if ([string]::IsNullOrEmpty($Note)) { $null } else { $Note }
        }
    }
}
