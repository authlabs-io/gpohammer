# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Seed link order merge - project decision 589 items 3 to 5, ADR-0003 rule 5, ADR-0004.
#
# A seed's link order for one scope plus the links the scope already holds -> the link order Seed
# writes: the seed's links first, in its order, then each existing link below them, in the domain's
# order, with its enabled and noOverride as read. The existing links come from ConvertTo-LinkOrder,
# so a link to another domain's GPO is kept as domain and gpoId (decision 439) and a link to a GPO
# that no longer exists is left out and listed as a cleanup (decision 73).
#
# A GPO this seed makes is matched by display name, ignoring case, as Import-GpoBlueprint matches:
# its existing link is named by the seeded definition name, so a seed link naming it covers it, and
# when the seed does not name it the link is kept below under that name, with no reference GPO.
#
# Pure: the caller passes every GPO in the domain, and what the seed makes.

$script:SeedLinkOrderAdr = 'docs/adr/0004-gpo-identity.md'

function New-SeedLinkOrder {
    <#
        .SYNOPSIS
            Makes a seed's link order, merged for a scope with the links the scope already holds.

        .DESCRIPTION
            Emits one GpoHammer.SeedLinkOrder. Content is the link order Seed writes, in the
            schema's shape: kind, scope, blockInheritance, links. The links are the seed's, in its
            order, then each existing link whose gpo the seed's links do not name, in the domain's
            order, with enabled and noOverride as read; a link to another domain's GPO is always
            kept. blockInheritance is the seed's when it states one, else the scope's current
            value, else false when the scope does not exist yet; a site has none (decision 303).

            Kept holds one GpoHammer.KeptLink (Scope, Gpo, Id, Enabled, NoOverride) for each
            existing link kept: Gpo is the definition name, or '<domain>/{GUID}' for another
            domain's GPO. Reference holds one object (Id, DisplayName, Definition) for each kept
            link to a GPO of this domain that the seed does not make, for which Seed writes a
            reference definition (decision 572). Cleanup holds the GpoHammer.Cleanup items
            ConvertTo-LinkOrder gives.

            Refused with a GpoHammerException, Category Precondition, naming both GUIDs, when two
            kept GPOs of different IDs give one definition name, or a kept GPO the seed does not
            make gives a definition name the seed makes (ADR-0004).

        .PARAMETER SeedLinkOrder
            The seed's link order for the scope: scope, links, and blockInheritance when stated.

        .PARAMETER Scope
            The scope, from Get-Scope, or $null when it does not exist yet.

        .PARAMETER Container
            Every GPO in the domain: objects with Id and DisplayName.

        .PARAMETER Seeded
            Each GPO this seed makes: its definition name to its display name.

        .EXAMPLE
            $merged = New-SeedLinkOrder -SeedLinkOrder $item -Scope $scope -Container $all -Seeded $made

            Returns the link order to write, the links kept, and the reference GPOs those need.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SeedLinkOrder')]
    param (
        # The seed's link order for the scope.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$SeedLinkOrder,

        # The scope as the domain holds it, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.Scope')]
        [pscustomobject]$Scope,

        # Every GPO in the domain.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Container,

        # Definition name to display name, for each GPO this seed makes.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Seeded
    )

    process {
        $seedLink = @(if ($SeedLinkOrder.Contains('links')) { $SeedLinkOrder['links'] })
        $scopeName = [string]$SeedLinkOrder['scope']
        $content = [ordered]@{
            kind  = 'link-order'
            scope = $scopeName
        }
        $existing = @()
        $cleanup = @()
        $block = $false
        $isSite = $false
        $idByName = @{}
        $containerById = @{}

        if ($null -ne $Scope) {
            $scopeName = $Scope.DistinguishedName
            $content['scope'] = $scopeName
            $isSite = $Scope.ObjectClass -ceq 'site'
            $block = [bool]$Scope.LinkOrder.BlockInheritance

            # Seeded display name (lower case) to its seeded definition name.
            $seededByDisplay = @{}

            foreach ($definitionName in $Seeded.Keys) {
                $seededByDisplay[([string]$Seeded[$definitionName]).ToLowerInvariant()] = [string]$definitionName
            }

            $nameById = [System.Collections.Generic.Dictionary[guid, string]]::new()
            $linkedId = @($Scope.LinkOrder.Link | ForEach-Object -Process { [guid]$_.GpoId })

            foreach ($gpoContainer in $Container) {
                $containerId = [guid]$gpoContainer.Id

                # Only a linked GPO needs a name: an unrelated GPO's odd name is not this seed's to refuse.
                if ($containerId -notin $linkedId) {
                    continue
                }

                $containerById[$containerId] = $gpoContainer
                $displayKey = ([string]$gpoContainer.DisplayName).ToLowerInvariant()

                if ($seededByDisplay.ContainsKey($displayKey)) {
                    $nameById[$containerId] = $seededByDisplay[$displayKey]
                } else {
                    $nameById[$containerId] = New-DefinitionName -Name $gpoContainer.DisplayName
                }
            }

            $converted = ConvertTo-LinkOrder -Scope $Scope -DefinitionName $nameById
            $existing = @($converted.Content['links'])
            $cleanup = @($converted.Cleanup)

            foreach ($link in $Scope.LinkOrder.Link) {
                $linkId = [guid]$link.GpoId

                if ($nameById.ContainsKey($linkId)) {
                    $idByName[$linkId] = $nameById[$linkId]
                }
            }
        }

        if ($SeedLinkOrder.Contains('blockInheritance')) {
            $block = [bool]$SeedLinkOrder['blockInheritance']
            $isSite = $false
        }

        if (-not $isSite) {
            $content['blockInheritance'] = $block
        }

        $named = @($seedLink | ForEach-Object -Process {
                if ($_.Contains('gpo')) { [string]$_['gpo'] }
            })
        $links = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $seedLink) {
            $links.Add($item)
        }

        $kept = [System.Collections.Generic.List[object]]::new()
        $reference = [System.Collections.Generic.List[object]]::new()
        $keptIdByName = @{}
        $seededNames = @($Seeded.Keys | ForEach-Object -Process { [string]$_ })
        $sameDomainId = @()

        if ($null -ne $Scope) {
            $domainPattern = '(?i)(?:^|,)(?<domain>dc=.*)$'
            $ownDomain = [regex]::Match($Scope.DistinguishedName, $domainPattern).Groups['domain'].Value
            $sameDomainId = @($Scope.LinkOrder.Link | Where-Object -FilterScript {
                    $_.Domain -eq $ownDomain
                } | ForEach-Object -Process { [guid]$_.GpoId })
        }

        $position = 0

        foreach ($item in $existing) {
            if ($item.Contains('gpo')) {
                $gpoName = [string]$item['gpo']

                # The same-domain links, in the order ConvertTo-LinkOrder left them, minus dangling ones.
                $id = $null

                while ($position -lt $sameDomainId.Count -and $null -eq $id) {
                    if ($idByName.ContainsKey($sameDomainId[$position])) {
                        $id = $sameDomainId[$position]
                    }

                    $position++
                }

                $display = [string]$containerById[$id].DisplayName
                $isSeeded = $false

                if ($gpoName -cin $seededNames) {
                    $isSeeded = $display.ToLowerInvariant() -ceq ([string]$Seeded[$gpoName]).ToLowerInvariant()
                }

                if ($keptIdByName.ContainsKey($gpoName) -and $keptIdByName[$gpoName] -ne $id) {
                    $message = "GPOs {$($keptIdByName[$gpoName])} and {$id} both give the definition name "
                    $message += "'$gpoName'; rename one in the directory before Seed links them"
                    throw [GpoHammerException]::new($message, 'Precondition', $script:SeedLinkOrderAdr)
                }

                if (-not $isSeeded -and $gpoName -cin $seededNames) {
                    $message = "GPO {$id} ('$display') is linked on '$scopeName' and gives the definition name "
                    $message += "'$gpoName' of a GPO this seed makes; rename it in the directory"
                    throw [GpoHammerException]::new($message, 'Precondition', $script:SeedLinkOrderAdr)
                }

                $keptIdByName[$gpoName] = $id

                if ($gpoName -cin $named) {
                    continue
                }
                $kept.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.KeptLink'
                        Scope      = $scopeName
                        Gpo        = $gpoName
                        Id         = $id
                        Enabled    = [bool]$item['enabled']
                        NoOverride = [bool]$item['noOverride']
                    })

                if (-not $isSeeded) {
                    $reference.Add([pscustomobject]@{
                            Id          = $id
                            DisplayName = $display
                            Definition  = $gpoName
                        })
                }
            } else {
                $guidText = [string]$item['gpoId']
                $kept.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.KeptLink'
                        Scope      = $scopeName
                        Gpo        = [string]$item['domain'] + '/' + $guidText
                        Id         = [guid]$guidText
                        Enabled    = [bool]$item['enabled']
                        NoOverride = [bool]$item['noOverride']
                    })
            }

            $links.Add($item)
        }

        $content['links'] = $links

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SeedLinkOrder'
            Content    = $content
            Kept       = $kept.ToArray()
            Reference  = $reference.ToArray()
            Cleanup    = $cleanup
        }
    }
}
