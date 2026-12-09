# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modeling walk - PRD-0037, project decision 469 (items 2, 3, 8 and 9).
#
# One side of a modeling report's GPOs, from the policy repo's link orders: the scopes above the
# modeling subject in walk order (the site, only when given; the domain; each OU of its path, top
# down), each scope's links in link order (1 first, as the link order codec reads gPLink).
#
# A link is dropped, in this order:
#   - LinkDisabled: its link is not enabled;
#   - Blocked: it is not enforced, and an OU or the domain below its scope blocks inheritance (a site
#     has no Block Inheritance, project decision 303);
#   - LinkedAgain: its GPO is linked again with higher precedence, by a link not dropped above;
#   then, for a GPO of this domain, by its definition:
#   - AllDisabled: status AllSettingsDisabled;
#   - SideDisabled: ComputerSettingsDisabled on the Computer side, UserSettingsDisabled on the User;
#   - Denied: a denyApply principal is the subject or one of its groups (a deny beats an allow);
#     Group names that principal;
#   - NotFiltered: no securityFiltering principal is the subject or one of its groups.
# A GPO with a WMI filter still applies; Condition names the filter (decision 469 item 8). A link to
# another domain's GPO (decision 439) is not filtered: that GPO's definition is in that domain's repo.
#
# Precedence, as GPMC's Group Policy Inheritance tab orders it: enforced links first, the higher
# scope first (site, domain, top OU ...); then the rest, the deepest scope first; within a scope,
# link order 1 first. Precedence 1 is the highest among the GPOs that apply.
#
# Pure: the caller reads the link orders, definitions and subject.

$script:ModelingWalkAdr = 'docs/adr/0003-declaration-model.md'

# The status that turns off each side's settings.
$script:ModelingWalkSideOff = @{
    Computer = 'ComputerSettingsDisabled'
    User     = 'UserSettingsDisabled'
}

# One side's GpoHammer.ModelingGpo items: those that apply, in precedence order, then those dropped,
# in walk order.
#   -LinkOrder  each scope's distinguished name to its link order's content (Get-Declaration's);
#   -Gpo        each definition name to its GPO definition's content;
#   -Path       the subject's scopes: the domain's distinguished name, then each OU's, top down;
#   -SiteScope  the site's distinguished name, or $null to leave site links out;
#   -Side       Computer or User;
#   -Subject    the GpoHammer.ModelingSubject.
# Refused (Precondition) for a link to a definition -Gpo does not hold, which the declaration set's
# reader refuses first.
$script:ModelingWalk = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$LinkOrder,
        [System.Collections.IDictionary]$Gpo,
        [string[]]$Path,
        [object]$SiteScope,
        [ValidateSet('Computer', 'User')]
        [string]$Side,
        [object]$Subject
    )

    # A scope's distinguished name is matched as AD matches it, the case ignored.
    $orderByScope = [System.Collections.Generic.Dictionary[string, object]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)

    foreach ($scopeKey in $LinkOrder.Keys) {
        $orderByScope[[string]$scopeKey] = $LinkOrder[$scopeKey]
    }

    $definitionByName = [System.Collections.Generic.Dictionary[string, object]]::new(
        [System.StringComparer]::Ordinal)

    foreach ($nameKey in $Gpo.Keys) {
        $definitionByName[[string]$nameKey] = $Gpo[$nameKey]
    }

    # The SIDs the subject holds: its own and its groups'.
    $heldSid = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    [void]$heldSid.Add([string]$Subject.Sid)

    foreach ($groupSid in @($Subject.GroupSid)) {
        [void]$heldSid.Add([string]$groupSid)
    }

    $walked = [System.Collections.Generic.List[string]]::new()

    if (-not [string]::IsNullOrEmpty([string]$SiteScope)) {
        $walked.Add([string]$SiteScope)
    }

    foreach ($scopeDn in $Path) {
        $walked.Add($scopeDn)
    }

    # Every link, in walk order; and the deepest scope that blocks inheritance.
    $walkLinks = [System.Collections.Generic.List[object]]::new()
    $blockDepth = -1

    for ($depth = 0; $depth -lt $walked.Count; $depth++) {
        $declared = $null

        if (-not $orderByScope.TryGetValue($walked[$depth], [ref]$declared)) {
            continue
        }

        # A site's link order has no blockInheritance, and nothing is above a site to block.
        if ([bool]$declared['blockInheritance']) {
            $blockDepth = $depth
        }

        $position = 0

        foreach ($entry in @($declared['links'])) {
            $position++
            $foreign = $entry.Contains('domain')
            $definitionName = $null
            $dnsName = $null
            $bracedId = $null
            $condition = $null

            if ($foreign) {
                $dnsName = ([string]$entry['domain']).ToLowerInvariant()
                $bracedId = '{' + ([guid]$entry['gpoId']).ToString().ToUpperInvariant() + '}'
                $identity = $dnsName + '/' + $bracedId
            } else {
                $definitionName = [string]$entry['gpo']

                if (-not $definitionByName.ContainsKey($definitionName)) {
                    $message = "The link order for '$($walked[$depth])' links GPO definition" +
                    " '$definitionName', which the policy folder does not hold."
                    throw [GpoHammerException]::new($message, 'Precondition', $script:ModelingWalkAdr)
                }

                $definition = $definitionByName[$definitionName]

                if ($definition.Contains('wmiFilter')) {
                    $condition = [string]$definition['wmiFilter']
                }

                $identity = $definitionName
            }

            $walkLinks.Add([pscustomobject]@{
                    Depth      = $depth
                    Identity   = $identity
                    Definition = $definitionName
                    Item       = [pscustomobject]@{
                        PSTypeName = 'GpoHammer.ModelingGpo'
                        Side       = $Side
                        Name       = $definitionName
                        Domain     = $dnsName
                        GpoId      = $bracedId
                        Scope      = $walked[$depth]
                        LinkOrder  = $position
                        Enforced   = [bool]$entry['noOverride']
                        Applies    = $false
                        Reason     = $null
                        Group      = $null
                        Condition  = $condition
                        Foreign    = $foreign
                        Precedence = $null
                    }
                    Enabled    = [bool]$entry['enabled']
                })
        }
    }

    foreach ($walkLink in $walkLinks) {
        if (-not $walkLink.Enabled) {
            $walkLink.Item.Reason = 'LinkDisabled'
        } elseif (-not $walkLink.Item.Enforced -and $walkLink.Depth -lt $blockDepth) {
            $walkLink.Item.Reason = 'Blocked'
        }
    }

    # Precedence order: enforced links in walk order, then the rest, the deepest scope first.
    $ranked = [System.Collections.Generic.List[object]]::new()

    foreach ($walkLink in $walkLinks) {
        if ($walkLink.Item.Enforced) {
            $ranked.Add($walkLink)
        }
    }

    for ($depth = $walked.Count - 1; $depth -ge 0; $depth--) {
        foreach ($walkLink in $walkLinks) {
            if (-not $walkLink.Item.Enforced -and $walkLink.Depth -eq $depth) {
                $ranked.Add($walkLink)
            }
        }
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $applying = [System.Collections.Generic.List[object]]::new()

    foreach ($walkLink in $ranked) {
        $item = $walkLink.Item

        if ($null -ne $item.Reason) {
            continue
        }

        if (-not $seen.Add($walkLink.Identity)) {
            $item.Reason = 'LinkedAgain'

            continue
        }

        if (-not $item.Foreign) {
            $definition = $definitionByName[$walkLink.Definition]
            $status = [string]$definition['status']
            $permissions = $definition['permissions']
            $denying = @(@($permissions['denyApply']) | Where-Object -FilterScript {
                    $heldSid.Contains([string]$_['sid'])
                })
            $allowing = @(@($permissions['securityFiltering']) | Where-Object -FilterScript {
                    $heldSid.Contains([string]$_['sid'])
                })

            if ($status -ceq 'AllSettingsDisabled') {
                $item.Reason = 'AllDisabled'
            } elseif ($status -ceq $script:ModelingWalkSideOff[$Side]) {
                $item.Reason = 'SideDisabled'
            } elseif ($denying.Count -gt 0) {
                $item.Reason = 'Denied'
                $item.Group = [string]$denying[0]['name']
            } elseif ($allowing.Count -eq 0) {
                $item.Reason = 'NotFiltered'
            }
        }

        if ($null -eq $item.Reason) {
            $item.Applies = $true
            $item.Precedence = $applying.Count + 1
            $applying.Add($item)
        }
    }

    foreach ($item in $applying) {
        $item
    }

    foreach ($walkLink in $walkLinks) {
        if (-not $walkLink.Item.Applies) {
            $walkLink.Item
        }
    }
}
