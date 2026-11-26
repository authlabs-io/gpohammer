# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The write - project decision 105. One change apply made, recorded in the order made, so a run
# result shows exactly what apply did, the version bump included, and on a partial apply what it got
# through before it stopped.

$script:WriteAdr = 'docs/adr/0006-output-and-errors.md'


function New-Write {
    <#
        .SYNOPSIS
            Makes one write: a change apply made to the domain or to bindings.yaml.

        .DESCRIPTION
            Emits one GpoHammer.Write with Kind, Definition, Target, Action, Current and Desired, in
            that order. Target is what was written: a file in the GPO's template by its path there
            (Machine\Registry.pol), an AD attribute by its name (gPCMachineExtensionNames), or
            bindings.yaml. Action is Set (written, or set to a value), Remove (deleted, or taken
            away) or New (made). A New has a desired value and no current one, a Remove the
            reverse; a Set has a desired value, and a current one unless the target did not exist.
            Anything else is refused (Category Precondition).

        .PARAMETER Kind
            The kind of definition written for: gpo, wmi-filter or link-order.

        .PARAMETER Definition
            The definition, by definition name.

        .PARAMETER Target
            What was written.

        .PARAMETER Action
            Set, Remove or New.

        .PARAMETER Current
            The value before the write, or null.

        .PARAMETER Desired
            The value after it, or null.

        .EXAMPLE
            New-Write -Kind 'gpo' -Definition 'a' -Target 'versionNumber' -Action Set -Current 4 -Desired 5

            Records a computer-half version bump from 4 to 5.

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: it records a write and makes none (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.Write')]
    param (
        # The kind of definition.
        [Parameter(Mandatory)]
        [ValidateSet('gpo', 'wmi-filter', 'link-order')]
        [string]$Kind,

        # The definition, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # What was written.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Target,

        # What was done.
        [Parameter(Mandatory)]
        [ValidateSet('Set', 'Remove', 'New')]
        [string]$Action,

        # The value before.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Current,

        # The value after.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Desired
    )

    process {
        $problem = switch ($Action) {
            'New' {
                if ($null -ne $Current) { 'a current value' } elseif ($null -eq $Desired) { 'no desired value' }
            }
            'Remove' {
                if ($null -ne $Desired) { 'a desired value' } elseif ($null -eq $Current) { 'no current value' }
            }
            default {
                if ($null -eq $Desired) { 'no desired value' }
            }
        }

        if ($null -ne $problem) {
            $text = "A write for $Action has $problem; a New has only a desired value, a Remove only a current" +
            ' one, a Set a desired one'
            throw [GpoHammerException]::new($text, 'Precondition', $script:WriteAdr)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.Write'
            Kind       = $Kind
            Definition = $Definition
            Target     = $Target
            Action     = $Action
            Current    = $Current
            Desired    = $Desired
        }
    }
}
