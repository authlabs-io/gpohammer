# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# WMI filter compares - project decisions 59 to 62, PRD-0006 decision 8, ADR-0003 rule 9.
#
# A WMI filter is declared once, in its own WMI filter definition, bound to the filter's GUID
# (decision 60), and a GPO definition refers to it by definition name (decision 61). So there are
# two compares, and a changed shared filter shows once, not once per GPO using it (decision 62):
#   Compare-WmiFilter:          a WMI filter definition against the filter its binding names,
#                               one item per field;
#   Compare-WmiFilterReference: a GPO's WMI filter reference against its definition's wmiFilter.
# Finding the filter a definition is bound to, or would bind to by name, is orchestration's work.
#
# Pure. The codec and the read adapter share this module's script scope and own the
# $script:WmiFilter* and $script:WmiFilterRead* names, hence the WmiFilterDrift prefix.

$script:WmiFilterDriftKind = 'wmi-filter'
$script:WmiFilterDriftPart = 'wmiFilter'


function Compare-WmiFilter {
    <#
        .SYNOPSIS
            Compares a WMI filter definition with the filter it is bound to, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) per field that differs, Kind
            wmi-filter, Definition the definition name, and Part and Subject the field, in the
            order name, description, queries (project decisions 62 and 474). Current and Desired
            are the field's two values; for queries, the list decoded by Get-WmiFilterQuery, one
            line per query as '<namespace>: <query>', in order, joined by line feeds.
              - Change: the name or description differs exactly, so a name differing only in case
                is a rename in place (project decision 59); the queries differ when their count
                differs, or any one, in order, differs in its namespace ignoring case, as WMI does,
                or its query text exactly. A reorder is a change; the filter is one item, not one
                item per query.
              - Add: no filter is bound and none matches, so apply creates one; one item per
                field.
            There is no Remove: a filter no definition uses is left alone (PRD-0006 decision 8).
            An absent description is the empty one, as AD keeps no empty string (project
            decision 48). Nothing when the filter matches.

            The codec's refusals of either query (Category Codec) pass through: the bound filter
            is one the run uses, so it must decode (PRD-0006 decision 8).

        .PARAMETER Definition
            The WMI filter definition, by definition name, for the drift items.

        .PARAMETER Current
            The filter the definition is bound to, from Get-WmiFilter; null when there is none
            yet.

        .PARAMETER Desired
            The declared filter, from ConvertFrom-WmiFilterDefinition.

        .EXAMPLE
            $compareArgs = @{
                Definition = 'pdc-emulator'
                Current    = $filter
                Desired    = ConvertFrom-WmiFilterDefinition -Content $declaration.Content
            }
            $drift = Compare-WmiFilter @compareArgs

            Returns the filter's drift; nothing when it matches.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The WMI filter definition, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # The bound filter. Mandatory, and null when there is none yet.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.WmiFilter')]
        [object]$Current,

        # The declared filter.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.WmiFilter')]
        [object]$Desired
    )

    process {
        # Each side's fields, in the order the items come in.
        $fieldsOf = {
            param ([object]$Filter)

            $decoded = Get-WmiFilterQuery -Text $Filter.Query
            [ordered]@{
                name        = [string]$Filter.Name
                description = [string]$Filter.Description
                queries     = $decoded.Queries
            }
        }

        # A side's queries as the item's text: one line per query, '<namespace>: <query>'.
        $textOf = {
            param ([object[]]$Query)

            @($Query | ForEach-Object -Process { $_.Namespace + ': ' + $_.Query }) -join "`n"
        }

        # Whether two sides' queries are the same, in order: namespaces ignoring case, queries exactly.
        $sameQuery = {
            param ([object[]]$HeldQuery, [object[]]$DeclaredQuery)

            $same = $HeldQuery.Count -eq $DeclaredQuery.Count

            for ($index = 0; $same -and $index -lt $HeldQuery.Count; $index++) {
                $same = $HeldQuery[$index].Namespace -eq $DeclaredQuery[$index].Namespace -and
                $HeldQuery[$index].Query -ceq $DeclaredQuery[$index].Query
            }

            $same
        }

        $declared = & $fieldsOf -Filter $Desired
        $held = if ($null -eq $Current) { $null } else { & $fieldsOf -Filter $Current }

        foreach ($field in $declared.Keys) {
            $isQuery = $field -ceq 'queries'
            $itemArgs = @{
                Kind       = $script:WmiFilterDriftKind
                Definition = $Definition
                Part       = $field
                Subject    = $field
                Desired    = if ($isQuery) { & $textOf -Query $declared[$field] } else { $declared[$field] }
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action 'Add' -Current $null
                continue
            }

            $same = if ($isQuery) {
                & $sameQuery -HeldQuery $held[$field] -DeclaredQuery $declared[$field]
            } else {
                $held[$field] -ceq $declared[$field]
            }

            if (-not $same) {
                $heldText = if ($isQuery) { & $textOf -Query $held[$field] } else { $held[$field] }
                New-DriftItem @itemArgs -Action 'Change' -Current $heldText
            }
        }
    }
}


function Compare-WmiFilterReference {
    <#
        .SYNOPSIS
            Compares the WMI filter a GPO points at with the one its definition names, as a
            drift item.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 62) when they differ: Kind gpo,
            Definition the GPO's definition name, Part and Subject wmiFilter, and Current and
            Desired the two filters' definition names.
              - Add: the definition names a filter, and the GPO points at none;
              - Remove: the GPO points at a filter, and the definition names none;
              - Change: it points at another filter.
            Definition names compare exactly. Nothing when both are absent or they match. The
            filter's own fields are Compare-WmiFilter's, so a changed shared filter shows once.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift item.

        .PARAMETER Current
            The definition name bound to the filter the GPO's WMI filter reference points at;
            null or empty when it points at none. For a filter bound to no definition, the
            caller passes the filter's ID, which no definition name can equal.

        .PARAMETER Desired
            The definition's wmiFilter, from ConvertFrom-GpoDefinition; null or empty for none.

        .EXAMPLE
            $compareArgs = @{
                Gpo     = 'prd-comp-pdcemulator-settings'
                Current = 'pdc-emulator'
                Desired = $desired.WmiFilter
            }
            $drift = Compare-WmiFilterReference @compareArgs

            Returns the GPO's WMI filter reference drift; nothing when it points at the filter
            its definition names.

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

        # The filter the GPO points at, by definition name. Mandatory, and null or empty for none.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Current,

        # The filter the definition names. Mandatory, and null or empty for none.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Desired
    )

    process {
        $held = if ([string]::IsNullOrEmpty($Current)) { $null } else { $Current }
        $declared = if ([string]::IsNullOrEmpty($Desired)) { $null } else { $Desired }

        if ($held -cne $declared) {
            $action = if ($null -eq $held) { 'Add' } elseif ($null -eq $declared) { 'Remove' } else { 'Change' }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:WmiFilterDriftPart
                Subject    = $script:WmiFilterDriftPart
                Action     = $action
                Current    = $held
                Desired    = $declared
            }
            New-DriftItem @itemArgs
        }
    }
}
