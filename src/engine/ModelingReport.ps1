# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Composing the modeling report - PRD-0037, project decision 469 (items 4, 5 and 9). Pure: the link
# orders, definitions, settings report rows, bindings, subjects and the live link orders are read already.
#
# Needs the modeling walk (engine/ModelingWalk.ps1) and the modeling settings (engine/ModelingSetting.ps1).

$script:ModelingReportNoSiteNote = 'Site links not modelled: no site given.'
$script:ModelingReportNoComputerNote = 'Loopback not modelled: no computer given.'
$script:ModelingReportGroupNote = 'Groups in other domains are not read; a GPO filtered on one may also apply.'

# A GPO as one walk item names it, the same GPO whatever scope links it.
$script:ModelingReportIdentity = {
    [CmdletBinding()]
    param ([object]$Item)

    if ($Item.Foreign) {
        '{0}/{1}' -f $Item.Domain, $Item.GpoId
    } else {
        [string]$Item.Name
    }
}

# One side's walk, with the side's subject, the path walked and the site scope.
$script:ModelingReportWalk = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Order,
        [System.Collections.IDictionary]$Definition,
        [string[]]$Scope,
        [object]$SiteScope,
        [string]$Half,
        [object]$Who
    )

    $walkArgs = @{
        LinkOrder = $Order
        Gpo       = $Definition
        Path      = $Scope
        SiteScope = $SiteScope
        Side      = $Half
        Subject   = $Who
    }
    , @(& $script:ModelingWalk @walkArgs)
}

# Two walks of one side as one: the First's GPOs take higher precedence than the Second's, numbered on
# from it; a GPO the Second walk has that the First already applies is linked again (decision 469 item 5,
# loopback Merge). Gives the applying items in precedence order, then the dropped ones.
$script:ModelingReportMerge = {
    [CmdletBinding()]
    param ([object[]]$First, [object[]]$Second)

    $applying = [System.Collections.Generic.List[object]]::new()
    $dropped = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($item in $First) {
        if ($item.Applies) {
            $null = $seen.Add((& $script:ModelingReportIdentity -Item $item))
            $applying.Add($item)
        } else {
            $dropped.Add($item)
        }
    }

    foreach ($item in $Second) {
        if (-not $item.Applies) {
            $dropped.Add($item)
        } elseif ($seen.Add((& $script:ModelingReportIdentity -Item $item))) {
            $applying.Add($item)
        } else {
            $item.Applies = $false
            $item.Precedence = $null
            $item.Reason = 'LinkedAgain'
            $dropped.Add($item)
        }
    }

    $place = 0

    foreach ($item in $applying) {
        $place++
        $item.Precedence = $place
    }

    foreach ($item in $applying) {
        $item
    }

    foreach ($item in $dropped) {
        $item
    }
}

# One side's items without the own-domain GPOs that set nothing on that side (no row whose pointer starts
# '/computer/' or '/user/'; a definition absent from Row counts as none), applying or dropped; foreign
# items stay. The applying items are numbered 1..n again, in their order.
$script:ModelingReportTrim = {
    [CmdletBinding()]
    param ([object[]]$Item, [string]$Half, [System.Collections.IDictionary]$RowByName)

    $prefix = if ($Half -ceq 'Computer') { '/computer/' } else { '/user/' }
    $kept = [System.Collections.Generic.List[object]]::new()
    $place = 0

    foreach ($one in $Item) {
        if (-not $one.Foreign) {
            $has = $false

            if ($RowByName.Contains([string]$one.Name)) {
                foreach ($settingRow in @($RowByName[[string]$one.Name])) {
                    if ([string]$settingRow.Pointer -clike ($prefix + '*')) {
                        $has = $true

                        break
                    }
                }
            }

            if (-not $has) {
                continue
            }
        }

        if ($one.Applies) {
            $place++
            $one.Precedence = $place
        }

        $kept.Add($one)
    }

    , $kept.ToArray()
}

# The differences between the repo's link orders and the live ones on the scopes walked (decision 469
# item 4): per scope, Block Inheritance, then each repo link (not linked live, enabled, enforced), then each
# live link the repo does not declare. A live link is matched to a repo link by GUID, through the bindings.
$script:ModelingReportDifference = {
    [CmdletBinding()]
    param (
        [string[]]$Scope,
        [System.Collections.IDictionary]$Repo,
        [System.Collections.IDictionary]$Live,
        [System.Collections.IDictionary]$Bound
    )

    $repoByScope = [System.Collections.Generic.Dictionary[string, object]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $liveByScope = [System.Collections.Generic.Dictionary[string, object]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)

    foreach ($scopeKey in $Repo.Keys) {
        $repoByScope[[string]$scopeKey] = $Repo[$scopeKey]
    }

    foreach ($scopeKey in $Live.Keys) {
        $liveByScope[[string]$scopeKey] = $Live[$scopeKey]
    }

    $nameById = [System.Collections.Generic.Dictionary[guid, string]]::new()

    foreach ($boundName in $Bound.Keys) {
        $nameById[[guid]$Bound[$boundName]] = [string]$boundName
    }

    $differ = {
        param ([string]$At, [object]$Who, [string]$Words)

        [pscustomobject]@{ Scope = $At; Gpo = $Who; Text = $Words }
    }

    # What a link's GPO is called: its definition name, or its braced GUID when no definition is bound to it.
    $called = {
        param ([guid]$Id)

        $found = $null

        if ($nameById.TryGetValue($Id, [ref]$found)) {
            $found
        } else {
            '{' + $Id.ToString().ToUpperInvariant() + '}'
        }
    }

    $done = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($at in $Scope) {
        if (-not $done.Add($at)) {
            continue
        }

        $declared = $null
        $held = $null
        $null = $repoByScope.TryGetValue($at, [ref]$declared)
        $null = $liveByScope.TryGetValue($at, [ref]$held)

        $repoBlocks = ($null -ne $declared) -and $declared.Contains('blockInheritance') -and
        [bool]$declared['blockInheritance']
        $liveBlocks = ($null -ne $held) -and [bool]$held.BlockInheritance

        if ($repoBlocks -and -not $liveBlocks) {
            & $differ -At $at -Who $null -Words 'Block Inheritance is on in the repo, off in the domain.'
        } elseif ($liveBlocks -and -not $repoBlocks) {
            & $differ -At $at -Who $null -Words 'Block Inheritance is off in the repo, on in the domain.'
        }

        $liveById = [System.Collections.Generic.Dictionary[guid, object]]::new()

        if ($null -ne $held) {
            foreach ($liveLink in @($held.Link)) {
                $liveById[[guid]$liveLink.GpoId] = $liveLink
            }
        }

        $declaredId = [System.Collections.Generic.HashSet[guid]]::new()

        if ($null -ne $declared) {
            foreach ($entry in @($declared['links'])) {
                $linkId = $null
                $label = $null

                if ($entry.Contains('domain')) {
                    $linkId = [guid]$entry['gpoId']
                    $label = & $called -Id $linkId
                } else {
                    $label = [string]$entry['gpo']

                    if ($Bound.Contains($label)) {
                        $linkId = [guid]$Bound[$label]
                    }
                }

                $other = $null

                if ($null -eq $linkId -or -not $liveById.TryGetValue($linkId, [ref]$other)) {
                    $words = '{0}: declared in the repo, not linked in the domain.' -f $label
                    & $differ -At $at -Who $label -Words $words

                    continue
                }

                $null = $declaredId.Add($linkId)

                $repoEnabled = [bool]$entry['enabled']

                if ($repoEnabled -and -not $other.Enabled) {
                    $words = '{0}: link is enabled in the repo, disabled in the domain.' -f $label
                    & $differ -At $at -Who $label -Words $words
                } elseif (-not $repoEnabled -and $other.Enabled) {
                    $words = '{0}: link is disabled in the repo, enabled in the domain.' -f $label
                    & $differ -At $at -Who $label -Words $words
                }

                $repoEnforced = [bool]$entry['noOverride']

                if ($repoEnforced -and -not $other.NoOverride) {
                    $words = '{0}: link is enforced in the repo, not in the domain.' -f $label
                    & $differ -At $at -Who $label -Words $words
                } elseif (-not $repoEnforced -and $other.NoOverride) {
                    $words = '{0}: link is enforced in the domain, not in the repo.' -f $label
                    & $differ -At $at -Who $label -Words $words
                }
            }
        }

        foreach ($liveId in $liveById.Keys) {
            if (-not $declaredId.Contains($liveId)) {
                $label = & $called -Id $liveId
                $words = '{0}: linked in the domain, not declared in the repo.' -f $label
                & $differ -At $at -Who $label -Words $words
            }
        }
    }
}

function ConvertTo-ModelingReport {
    <#
        .SYNOPSIS
            Composes a modeling report from the policy repo's declarations, the subjects and the live links.

        .DESCRIPTION
            Emits one GpoHammer.ModelingReport (PRD-0037; project decision 469): for each subject given,
            the GPOs from the modeling walk (those that apply in precedence order, then those dropped, with
            their reasons) and the winning settings. The Computer side comes first. With a computer and a
            user, the computer's winning loopback setting shapes the user side: Replace walks the
            computer's scopes for the user, Merge walks the user's scopes and then the computer's, whose
            GPOs take higher precedence; a GPO both walks apply counts once, at its higher place. Both
            walks filter on the user, whose groups the user policy is read on. A GPO of this domain with
            no setting on a side is left out of that side, applying or dropped.

            Difference lists, per scope the walks cover, what the repo declares that the domain's gPLink
            and gPOptions do not say: a link in one and not the other, a link enabled or enforced in one
            and not the other, Block Inheritance in one and not the other. A live link is matched to a
            repo link by GUID, through Binding. Without -Live there are no differences.

            Note holds, in this order: that site links are not modelled when no site scope is given; that
            loopback is not modelled when no computer is given; the loopback mode and GPO when only a
            computer is given and loopback is on; one line for each GPO in another domain that applies;
            and that groups in other domains are not read.

            Refusal is $null: the command that reads the domain sets it.

        .PARAMETER LinkOrder
            Each scope's distinguished name to its link order's content, as Get-Declaration reads it.

        .PARAMETER Gpo
            Each GPO definition name to its definition's content.

        .PARAMETER Row
            Each GPO definition name to its settings report rows.

        .PARAMETER Binding
            Each GPO definition name to its GUID.

        .PARAMETER Computer
            The computer's GpoHammer.ModelingSubject, or $null.

        .PARAMETER User
            The user's GpoHammer.ModelingSubject, or $null.

        .PARAMETER Site
            The site's name, or $null.

        .PARAMETER SiteScope
            The site's distinguished name, or $null to leave site links out.

        .PARAMETER Live
            Each scope's distinguished name to its GpoHammer.LinkOrder in the domain, from Get-Scope, or
            $null to list no differences.

        .EXAMPLE
            ConvertTo-ModelingReport -LinkOrder $order -Gpo $gpo -Row $row -Binding $bound -Computer $pc

            Models what would apply to the computer.

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ModelingReport')]
    param (
        # Each scope's link order content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$LinkOrder,

        # Each definition name's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Gpo,

        # Each definition name's settings report rows.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Row,

        # Each definition name's GUID.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Binding,

        # The computer.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Computer,

        # The user.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$User,

        # The site's name.
        [AllowNull()]
        [object]$Site = $null,

        # The site's distinguished name.
        [AllowNull()]
        [object]$SiteScope = $null,

        # The live link orders by scope.
        [AllowNull()]
        [System.Collections.IDictionary]$Live = $null
    )

    process {
        # Rows by definition name, in a hashtable the winner reads.
        $rowByName = @{}

        foreach ($rowKey in $Row.Keys) {
            $rowByName[[string]$rowKey] = $Row[$rowKey]
        }

        $computerGpo = [object[]]@()
        $computerSetting = [object[]]@()
        $loopback = $null

        if ($null -ne $Computer) {
            $walkArgs = @{
                Order = $LinkOrder; Definition = $Gpo; Scope = $Computer.Path; SiteScope = $SiteScope
                Half = 'Computer'; Who = $Computer
            }
            $computerGpo = [object[]](& $script:ModelingReportWalk @walkArgs)
            $trimArgs = @{ Item = $computerGpo; Half = 'Computer'; RowByName = $rowByName }
            $computerGpo = [object[]](& $script:ModelingReportTrim @trimArgs)
            $applied = @($computerGpo | Where-Object -Property Applies -EQ -Value $true)
            $computerSetting = [object[]]@(& $script:ModelingWinner -Applied $applied -Row $rowByName)
            $found = @(& $script:ModelingLoopback -Setting $computerSetting)

            if ($found.Count -gt 0) {
                $loopback = $found[0]
            }
        }

        $userGpo = [object[]]@()
        $userSetting = [object[]]@()

        if ($null -ne $User) {
            $ownArgs = @{
                Order = $LinkOrder; Definition = $Gpo; Scope = $User.Path; SiteScope = $SiteScope
                Half = 'User'; Who = $User
            }
            $mode = if ($null -ne $loopback) { $loopback.Mode } else { '' }

            if ($mode -ceq 'Replace') {
                $replaceArgs = @{
                    Order = $LinkOrder; Definition = $Gpo; Scope = $Computer.Path; SiteScope = $SiteScope
                    Half = 'User'; Who = $User
                }
                $userGpo = [object[]](& $script:ModelingReportWalk @replaceArgs)
            } elseif ($mode -ceq 'Merge') {
                $computerWalkArgs = @{
                    Order = $LinkOrder; Definition = $Gpo; Scope = $Computer.Path; SiteScope = $SiteScope
                    Half = 'User'; Who = $User
                }
                $viaComputer = [object[]](& $script:ModelingReportWalk @computerWalkArgs)
                $viaUser = [object[]](& $script:ModelingReportWalk @ownArgs)
                $userGpo = [object[]](& $script:ModelingReportMerge -First $viaComputer -Second $viaUser)
            } else {
                $userGpo = [object[]](& $script:ModelingReportWalk @ownArgs)
            }

            $userTrimArgs = @{ Item = $userGpo; Half = 'User'; RowByName = $rowByName }
            $userGpo = [object[]](& $script:ModelingReportTrim @userTrimArgs)
            $applied = @($userGpo | Where-Object -Property Applies -EQ -Value $true)
            $userSetting = [object[]]@(& $script:ModelingWinner -Applied $applied -Row $rowByName)
        }

        $note = [System.Collections.Generic.List[string]]::new()

        if ([string]::IsNullOrEmpty([string]$SiteScope)) {
            $note.Add($script:ModelingReportNoSiteNote)
        }

        if ($null -eq $Computer) {
            $note.Add($script:ModelingReportNoComputerNote)
        } elseif ($null -eq $User -and $null -ne $loopback) {
            $note.Add(('Loopback is on ({0}, from {1}): add -User to model a user on this computer.' -f
                    $loopback.Mode, $loopback.Gpo))
        }

        $foreignSeen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

        foreach ($item in @($computerGpo) + @($userGpo)) {
            if ($item.Foreign -and $item.Applies -and
                $foreignSeen.Add((& $script:ModelingReportIdentity -Item $item))) {
                $text = '{0} from {1}: its settings are in that domain''s repo, not modelled here; a setting' +
                ' it also sets may win over those shown.'
                $note.Add(($text -f $item.GpoId, $item.Domain))
            }
        }

        $note.Add($script:ModelingReportGroupNote)

        $difference = [object[]]@()

        if ($null -ne $Live) {
            $walkedScope = [System.Collections.Generic.List[string]]::new()

            if (-not [string]::IsNullOrEmpty([string]$SiteScope)) {
                $walkedScope.Add([string]$SiteScope)
            }

            foreach ($subject in @($Computer, $User)) {
                if ($null -ne $subject) {
                    foreach ($scopeDn in $subject.Path) {
                        $walkedScope.Add($scopeDn)
                    }
                }
            }

            $boundByName = @{}

            foreach ($boundKey in $Binding.Keys) {
                $boundByName[[string]$boundKey] = $Binding[$boundKey]
            }

            $differenceArgs = @{
                Scope = [string[]]$walkedScope; Repo = $LinkOrder; Live = $Live; Bound = $boundByName
            }
            $difference = [object[]]@(& $script:ModelingReportDifference @differenceArgs)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.ModelingReport'
            Computer   = $Computer
            User       = $User
            Site       = $Site
            Loopback   = $loopback
            Gpo        = [object[]](@($computerGpo) + @($userGpo))
            Setting    = [object[]](@($computerSetting) + @($userSetting))
            Difference = $difference
            Note       = [string[]]$note
            Refusal    = $null
        }
    }
}
