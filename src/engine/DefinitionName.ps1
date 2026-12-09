# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Definition names - ADR-0004 rules 7, 10 and 11.
#
# Import names each new GPO definition and WMI filter definition from the object's name: lower case,
# each run of characters outside a-z0-9 turned into '-', '-' trimmed from the ends. Pure; two
# objects giving one definition name is a clash across the import, refused by its caller. The same
# rule finds GPO names that clash (rule 7), for its three callers to refuse.

$script:DefinitionNameAdr = 'docs/adr/0004-gpo-identity.md'
$script:DefinitionNameOther = '[^a-z0-9]+'
$script:DefinitionNameMaximum = 64

# The rule itself, shared with the link order file name: lower case, runs outside a-z0-9 as '-'.
$script:DefinitionNameNormal = {
    [CmdletBinding()]
    param ([string]$Text)

    ($Text.ToLowerInvariant() -creplace $script:DefinitionNameOther, '-').Trim('-')
}

# ADR-0004 rule 7 (project decision 111 item 3), the one rule for definitions, the domain and
# apply's renames: names clash when the rule above maps them to one definition name. Each item has
# a Name; a name that makes no definition name clashes with nothing. Emits one object per
# definition name two or more items make, in the order its first item came: Name, the definition
# name, and Item, those items in the order given.
$script:DefinitionNameClash = {
    [CmdletBinding()]
    param ([object[]]$Item)

    $ordinal = [System.StringComparer]::Ordinal
    $byName = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new(
        $ordinal)
    $order = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $Item) {
        $name = & $script:DefinitionNameNormal -Text ([string]$one.Name)

        if ($name.Length -eq 0) {
            continue
        }

        if (-not $byName.ContainsKey($name)) {
            $byName[$name] = [System.Collections.Generic.List[object]]::new()
            $order.Add($name)
        }

        $byName[$name].Add($one)
    }

    foreach ($name in $order) {
        if ($byName[$name].Count -gt 1) {
            [pscustomobject]@{ Name = $name; Item = $byName[$name].ToArray() }
        }
    }
}


function New-DefinitionName {
    <#
        .SYNOPSIS
            Makes the definition name import gives a GPO or WMI filter from its name.

        .DESCRIPTION
            Returns the name lower-cased, each run of characters outside a-z and 0-9 turned into
            '-', and '-' trimmed from the ends (ADR-0004 rule 10): 'Tier 0 - User Rights
            Assignments' is 'tier-0-user-rights-assignments'. Letters outside a-z are not
            transliterated: an accented letter becomes '-'.

            Refused with a GpoHammerException, Category Precondition, naming the object, when the
            result is empty or longer than 64 characters: the object's name has to change in the
            directory before import can name it. Two objects giving one definition name is the
            caller's to refuse.

        .PARAMETER Name
            The GPO's display name, or the WMI filter's name.

        .EXAMPLE
            $definitionName = New-DefinitionName -Name $container.DisplayName

            Returns the file name, without .yaml, for the GPO's definition.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The GPO's display name or the WMI filter's name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    process {
        $definitionName = & $script:DefinitionNameNormal -Text $Name

        if ($definitionName.Length -eq 0) {
            $message = "'$Name' has no letter or digit in a-z or 0-9, so import cannot make a definition name"
            $message += ' from it; rename it in the directory'
            throw [GpoHammerException]::new($message, 'Precondition', $script:DefinitionNameAdr)
        }

        if ($definitionName.Length -gt $script:DefinitionNameMaximum) {
            $message = "'$Name' makes the definition name '$definitionName', $($definitionName.Length)"
            $message += " characters long; at most $script:DefinitionNameMaximum are allowed, so rename it"
            $message += ' in the directory'
            throw [GpoHammerException]::new($message, 'Precondition', $script:DefinitionNameAdr)
        }

        $definitionName
    }
}
