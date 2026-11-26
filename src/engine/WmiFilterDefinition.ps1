# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# WMI filter definition mapping - project decisions 59 to 61, PRD-0006 decision 8, ADR-0003 rule 9.
#
# Two directions over one WMI filter definition's content (policy/wmi-filters/<definition name>.yaml):
#   ConvertTo-WmiFilterDefinition:   a filter as Get-WmiFilter reads it -> content, for import;
#   ConvertFrom-WmiFilterDefinition: content -> the filter in Get-WmiFilter's shape, for plan.
# The filter's GUID is never declared: it is the binding (project decision 60).
#
# Pure: the queries are decoded and built by the WMI filter codec (src/codecs/WmiFilter.ps1), so only
# WQL queries, the captured shape, get through either way. A filter declares `queries`, a list of
# { namespace, query } in GPMC's order, one item for a one-query filter (decision 474).

$script:WmiFilterDefinitionAdr = 'docs/adr/0003-declaration-model.md'
$script:WmiFilterDefinitionKind = 'wmi-filter'
$script:WmiFilterDefinitionField = @('name', 'description', 'queries')


function ConvertTo-WmiFilterDefinition {
    <#
        .SYNOPSIS
            Turns a WMI filter, as the domain holds it, into a WMI filter definition's content.

        .DESCRIPTION
            Emits one GpoHammer.WmiFilterDefinitionContent whose Content is an ordered dictionary in
            the schema's shape: kind wmi-filter; name; description, empty when the filter has none
            (AD keeps no empty string, project decision 48); and queries, the list of { namespace,
            query } decoded by Get-WmiFilterQuery, in the order the filter holds them. The codec's
            refusals (Category Codec), such as a query that is not WQL, pass through: a GPO uses this
            filter, so import cannot leave it out (PRD-0006 decision 8).

        .PARAMETER WmiFilter
            The filter, from Get-WmiFilter.

        .EXAMPLE
            $content = (ConvertTo-WmiFilterDefinition -WmiFilter $filter).Content

            Returns the content import writes to policy/wmi-filters/<definition name>.yaml.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WmiFilterDefinitionContent')]
    param (
        # The filter, as the domain holds it.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.WmiFilter')]
        [object]$WmiFilter
    )

    process {
        $decoded = Get-WmiFilterQuery -Text $WmiFilter.Query
        $queries = [object[]]@(foreach ($one in $decoded.Queries) {
                [ordered]@{ namespace = $one.Namespace; query = $one.Query }
            })

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.WmiFilterDefinitionContent'
            Content    = [ordered]@{
                kind        = $script:WmiFilterDefinitionKind
                name        = $WmiFilter.Name
                description = [string]$WmiFilter.Description
                queries     = $queries
            }
        }
    }
}


function ConvertFrom-WmiFilterDefinition {
    <#
        .SYNOPSIS
            Turns a WMI filter definition's content into the filter it declares.

        .DESCRIPTION
            Emits one GpoHammer.WmiFilter in Get-WmiFilter's shape, so it compares with the
            domain's: Name and Description as declared, Query the WMI filter query text the codec
            builds (WQL), and Id, DistinguishedName, Author and the dates null, as they belong to
            the tool and the binding (PRD-0006 decision 8, project decision 60).

            Refused, Category Schema (ADR-0003): content that is not a WMI filter definition, or
            that lacks one of name, description and queries, or whose queries are not a list of
            items each with a namespace and a query. The codec's refusals of the queries (Category
            Codec), such as an empty list or non-ASCII text, pass through.

        .PARAMETER Content
            A WMI filter definition's content, from Get-Declaration.

        .EXAMPLE
            $desired = ConvertFrom-WmiFilterDefinition -Content $declaration.Content

            Returns the declared filter, to compare with the one its binding names.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WmiFilter')]
    param (
        # The definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content
    )

    process {
        if ([string]$Content['kind'] -cne $script:WmiFilterDefinitionKind) {
            $text = "The declaration's kind is '$($Content['kind'])', not $script:WmiFilterDefinitionKind"
            throw [GpoHammerException]::new($text, 'Schema', $script:WmiFilterDefinitionAdr)
        }

        foreach ($field in $script:WmiFilterDefinitionField) {
            if (-not $Content.Contains($field)) {
                $text = "The WMI filter definition has no $field; it states name, description and queries"
                throw [GpoHammerException]::new($text, 'Schema', $script:WmiFilterDefinitionAdr)
            }
        }

        $given = $Content['queries']

        if ($given -is [string] -or $given -is [System.Collections.IDictionary] -or
            $given -isnot [System.Collections.IEnumerable]) {
            $text = 'The WMI filter definition''s queries must be a list of namespace and query'
            throw [GpoHammerException]::new($text, 'Schema', $script:WmiFilterDefinitionAdr)
        }

        $queries = [System.Collections.Generic.List[object]]::new()
        $number = 0

        foreach ($one in $given) {
            $number++

            if ($one -isnot [System.Collections.IDictionary]) {
                $text = "The WMI filter definition's query $number must have a namespace and a query"
                throw [GpoHammerException]::new($text, 'Schema', $script:WmiFilterDefinitionAdr)
            }

            foreach ($field in 'namespace', 'query') {
                if (-not $one.Contains($field)) {
                    $text = "The WMI filter definition's query $number has no $field"
                    throw [GpoHammerException]::new($text, 'Schema', $script:WmiFilterDefinitionAdr)
                }
            }

            $queries.Add(@{
                    Language  = $script:WmiFilterLanguage
                    Namespace = [string]$one['namespace']
                    Query     = [string]$one['query']
                })
        }

        [pscustomobject]@{
            PSTypeName        = 'GpoHammer.WmiFilter'
            Id                = $null
            DistinguishedName = $null
            Name              = [string]$Content['name']
            Description       = [string]$Content['description']
            Query             = (Get-WmiFilterQuery -Queries $queries.ToArray()).Raw
            Author            = $null
            ChangeDate        = $null
            CreationDate      = $null
        }
    }
}
