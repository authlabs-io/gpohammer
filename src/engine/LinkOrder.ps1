# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Link order mapping - ADR-0003 rules 4, 7 and 12, project decisions 70 and 73.
#
# A scope as Get-Scope reads it -> a link order's content, for import: the scope's distinguished
# name, Block Inheritance, and its links in link order, each naming its GPO by definition name. A
# scope with no links is still a link order (decision 70): links: [], so it is managed.
#
# A link to a GPO of the scope's own domain that the caller's map does not hold is a dangling link:
# import reads every GPO in the domain (decision 71), so that GPO no longer exists. It is left out
# and listed as a cleanup (decision 73 item 6), as a dead SID is; plan then shows it as a link to
# remove. A link to another domain's GPO is kept as the domain holds it, named by that domain's DNS
# name and the GPO's braced GUID (project decision 439): import reads only its own domain, so it
# cannot tell whether that GPO exists, and apply must never remove a working link.
#
# Pure: the GPO's definition name comes from the caller's map, from each GPO's ID to the name
# import gave its definition.

$script:LinkOrderMappingAdr = 'docs/adr/0003-declaration-model.md'
$script:LinkOrderMappingKind = 'link-order'
$script:LinkOrderMappingPart = 'links'
$script:LinkOrderMappingSite = 'site'
$script:LinkOrderMappingDomain = '(?i)(?:^|,)(?<domain>dc=.*)$'
$script:LinkOrderDanglingReason = 'links a GPO that no longer exists in the domain; the link is left out'

# A domain's DNS name, lower case, from its DC= distinguished name, and back (project decision 439).
$script:LinkOrderDnsName = {
    [CmdletBinding()]
    param ([string]$DomainDn)

    (($DomainDn -split ',' | ForEach-Object -Process { ($_ -split '=', 2)[1] }) -join '.').ToLowerInvariant()
}
$script:LinkOrderDomainDn = {
    [CmdletBinding()]
    param ([string]$DnsName)

    ($DnsName.Split('.') | ForEach-Object -Process { 'DC=' + $_ }) -join ','
}

# A held link's subject: its definition name from the map, else its braced upper-case GUID, and
# for another domain's GPO that domain's DNS name, a slash and the braced GUID (decision 439).
$script:LinkOrderForeignSubject = {
    [CmdletBinding()]
    param ([string]$DnsName, [guid]$GpoId)

    $DnsName.ToLowerInvariant() + '/{' + $GpoId.ToString().ToUpperInvariant() + '}'
}

# A declared link's subject: gpo, or for another domain's GPO the foreign subject. A link naming the
# scope's own domain by domain and gpoId is refused: an own GPO is named by its definition (decision
# 439), so that the bindings stay its only link to a GPO.
$script:LinkOrderWantedSubject = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Link, [string]$OwnDomainDn, [string]$LinkOrderName)

    if (-not $Link.Contains('domain')) {
        [string]$Link['gpo']
    } else {
        $dnsName = [string]$Link['domain']

        if ($dnsName -eq (& $script:LinkOrderDnsName -DomainDn $OwnDomainDn)) {
            $message = "Link order '$LinkOrderName' links GPO $($Link['gpoId']) by domain $dnsName,"
            $message += " its own scope's domain; name a GPO of this domain by its definition, with gpo"
            throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderMappingAdr)
        }

        & $script:LinkOrderForeignSubject -DnsName $dnsName -GpoId ([guid]$Link['gpoId'])
    }
}

# GPMC's leftovers (project decision 115 item 5): the single space it leaves in gPLink when it removes
# the last link, and the 0 it leaves in gPOptions when it clears Block Inheritance. Each means what
# its absence means, so import lists it as a cleanup, plan shows it as a Remove, and apply clears it.
# Parentheses are not in a definition name or a braced GUID, so no link's subject can be these.
$script:LinkOrderLeftoverText = ' '
$script:LinkOrderTextSubject = '(gPLink)'
$script:LinkOrderTextReason = "holds a single space, GPMC's form for no links; apply clears it"
$script:LinkOrderOptionSubject = '(gPOptions)'
$script:LinkOrderOptionReason = "holds 0, GPMC's form for not blocked; apply clears it"

# The leftovers a scope holds, as GpoHammer.Cleanup objects, gPOptions first; with -Desired, only
# those the declaration leaves in place (a declared link or Block Inheritance rewrites the attribute).
$script:LinkOrderLeftover = {
    [CmdletBinding()]
    param ([object]$Scope, [System.Collections.IDictionary]$Desired)

    $option = $Scope.LinkOrder.Option
    $keepsOption = $null -eq $Desired -or -not [bool]$Desired['blockInheritance']
    $keepsText = $null -eq $Desired -or @($Desired['links']).Count -eq 0

    if ($null -ne $option -and $option -eq 0 -and $keepsOption) {
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.Cleanup'
            Part       = 'blockInheritance'
            Subject    = $script:LinkOrderOptionSubject
            Reason     = $script:LinkOrderOptionReason
            Current    = 0
        }
    }

    if ($Scope.LinkOrder.Raw -ceq $script:LinkOrderLeftoverText -and $keepsText) {
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.Cleanup'
            Part       = 'links'
            Subject    = $script:LinkOrderTextSubject
            Reason     = $script:LinkOrderTextReason
            Current    = $script:LinkOrderLeftoverText
        }
    }
}


function ConvertTo-LinkOrder {
    <#
        .SYNOPSIS
            Turns a scope, as the domain holds it, into a link order's content.

        .DESCRIPTION
            Emits one GpoHammer.LinkOrderContent. Content is an ordered dictionary in the
            schema's shape: kind link-order; scope, the distinguished name as read;
            blockInheritance, except on a site, which has none (project decision 303); and links,
            link order 1 first, each with gpo (the definition name), enabled and noOverride. A
            scope with no links gets links: [] (project decision 70).

            Cleanup holds a GpoHammer.Cleanup (Part links, Subject the GPO's braced upper-case
            GUID, Reason) for each dangling link: a link to a GPO of the scope's domain with no
            definition name in the map. The map must therefore hold every GPO in the domain, as
            import reads them all (decision 71). The link is left out of Content (decision 73).
            Then one for each of GPMC's leftovers (project decision 115 item 5): a gPOptions of 0
            (Part blockInheritance, Subject (gPOptions)) and a gPLink of a single space (Part
            links, Subject (gPLink)), which Content declares as not blocked and links: [].

            A link to a GPO of another domain, which import does not read, is kept as held: domain
            (that domain's DNS name, lower case) and gpoId (the braced upper-case GUID) in place of
            gpo, then enabled and noOverride (project decision 439).

        .PARAMETER Scope
            The scope, from Get-Scope.

        .PARAMETER DefinitionName
            Every GPO in the domain: its ID ([guid]) to the definition name import gave it.

        .EXAMPLE
            $linkOrder = ConvertTo-LinkOrder -Scope $scope -DefinitionName $nameById

            Returns the content import writes to policy/links/<link order file name>.yaml, and the
            cleanups it lists.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.LinkOrderContent')]
    param (
        # The scope, as the domain holds it.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.Scope')]
        [pscustomobject]$Scope,

        # Every GPO in the domain, by ID, to its definition name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$DefinitionName
    )

    process {
        $links = [System.Collections.Generic.List[object]]::new()
        $cleanup = [System.Collections.Generic.List[object]]::new()
        $domain = [regex]::Match($Scope.DistinguishedName, $script:LinkOrderMappingDomain).Groups['domain'].Value

        foreach ($link in $Scope.LinkOrder.Link) {
            $id = '{' + ([guid]$link.GpoId).ToString().ToUpperInvariant() + '}'

            if ($link.Domain -ne $domain) {
                $links.Add([ordered]@{
                        domain     = & $script:LinkOrderDnsName -DomainDn $link.Domain
                        gpoId      = $id
                        enabled    = [bool]$link.Enabled
                        noOverride = [bool]$link.NoOverride
                    })

                continue
            }

            $gpo = $DefinitionName[[guid]$link.GpoId]

            if ([string]::IsNullOrEmpty($gpo)) {
                $cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = $script:LinkOrderMappingPart
                        Subject    = $id
                        Reason     = $script:LinkOrderDanglingReason
                    })

                continue
            }

            $links.Add([ordered]@{
                    gpo        = [string]$gpo
                    enabled    = [bool]$link.Enabled
                    noOverride = [bool]$link.NoOverride
                })
        }

        foreach ($leftover in @(& $script:LinkOrderLeftover -Scope $Scope -Desired $null)) {
            $cleanup.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Cleanup'
                    Part       = $leftover.Part
                    Subject    = $leftover.Subject
                    Reason     = $leftover.Reason
                })
        }

        $content = [ordered]@{
            kind  = $script:LinkOrderMappingKind
            scope = $Scope.DistinguishedName
        }

        # A site has no Block Inheritance (project decision 303 item 3).
        if ($Scope.ObjectClass -cne $script:LinkOrderMappingSite) {
            $content['blockInheritance'] = [bool]$Scope.LinkOrder.BlockInheritance
        }

        $content['links'] = $links

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.LinkOrderContent'
            Content    = $content
            Cleanup    = $cleanup.ToArray()
        }
    }
}


# The link order compare - ADR-0003 rules 5 and 12, project decisions 62, 73 and 74.
$script:LinkOrderDriftKind = 'link-order'
$script:LinkOrderBlockPart = 'blockInheritance'
# Parentheses are not in a definition name or a braced GUID, so no link's subject can be this.
$script:LinkOrderOrderSubject = '(order)'


function Compare-LinkOrder {
    <#
        .SYNOPSIS
            Compares a scope's links, as the domain holds them, with its link order, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects (project decision 74), Kind link-order and Definition
            the link order file name, in this order:
              - Part and Subject blockInheritance, Change, when Block Inheritance differs;
              - Part blockInheritance, Subject (gPOptions), Remove, Current 0, when the scope holds
                GPMC's gPOptions 0 and the file says not blocked (project decision 115 item 5);
              - Part links, Subject the GPO's definition name, for each link the file lists: Add
                when the scope does not link it (Desired order, enabled and noOverride), Change
                when its enabled or noOverride differs (Current and Desired the two);
              - Part links, a Remove for each link the scope holds and the file does not list, in
                link order (Current order, enabled and noOverride);
              - Part links, Subject (order), Change, when the links on both sides are in another
                order: Current and Desired those links' names, link order 1 first. A move is one
                item, however many links it shifts;
              - Part links, Subject (gPLink), Remove, Current a single space, when the scope holds
                GPMC's empty gPLink and the file lists no links (decision 115 item 5).
            Each leftover item carries import's cleanup reason, as import lists it.
            A link's GPO is named by the definition name bound to it, or, bound to none, by its
            braced upper-case GUID. A link to a GPO of the scope's domain that the domain no longer
            holds is a dangling link: its Remove carries import's cleanup reason (decision 73).
            Nothing when the two match.

            A link to a GPO of another domain is named by that domain's DNS name, a slash and the
            braced GUID, on both sides (project decision 439); plan does not read that domain, so
            such a link is never dangling.

            Refused with a GpoHammerException, Category Precondition, naming the link order: a link
            that names the scope's own domain by domain and gpoId. A link order listing one GPO
            twice is the declaration reader's to refuse (Get-Declaration), so validate finds it too.

        .PARAMETER Definition
            The link order, by link order file name, for the drift items.

        .PARAMETER Scope
            The scope the link order declares, from Get-Scope.

        .PARAMETER Desired
            The link order's content, from Get-Declaration.

        .PARAMETER Binding
            The bindings file's GPO bindings: each definition name to its GPO's ID.

        .PARAMETER DomainGpo
            The ID of every GPO in the domain.

        .EXAMPLE
            $compareArgs = @{
                Definition = 'domain'
                Scope      = $scope
                Desired    = $declaration.Content
                Binding    = $bindings.Gpo
                DomainGpo  = $containers.Id
            }
            $drift = Compare-LinkOrder @compareArgs

            Returns the scope's link order drift; nothing when the scope holds what the file
            declares.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The link order, by link order file name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # The scope, as the domain holds it.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.Scope')]
        [pscustomobject]$Scope,

        # The link order's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Desired,

        # Each definition name to its GPO's ID.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Binding,

        # Every GPO in the domain, by ID.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [guid[]]$DomainGpo
    )

    process {
        $where = @{
            Kind       = $script:LinkOrderDriftKind
            Definition = $Definition
            Part       = $script:LinkOrderMappingPart
        }
        $domain = [regex]::Match($Scope.DistinguishedName, $script:LinkOrderMappingDomain).Groups['domain'].Value
        $exists = [System.Collections.Generic.HashSet[guid]]::new($DomainGpo)
        $nameById = [System.Collections.Generic.Dictionary[guid, string]]::new()

        foreach ($name in $Binding.Keys) {
            $nameById[[guid]$Binding[$name]] = [string]$name
        }

        # Each side's links by subject, in link order.
        $have = [ordered]@{}
        $want = [ordered]@{}

        foreach ($link in $Scope.LinkOrder.Link) {
            $id = [guid]$link.GpoId
            $braced = '{' + $id.ToString().ToUpperInvariant() + '}'

            $foreign = $link.Domain -ne $domain

            $subject = if ($foreign) {
                $dnsName = & $script:LinkOrderDnsName -DomainDn $link.Domain
                & $script:LinkOrderForeignSubject -DnsName $dnsName -GpoId $id
            } elseif ($nameById.ContainsKey($id)) {
                $nameById[$id]
            } else {
                $braced
            }
            $have[$subject] = [pscustomobject]@{
                Value    = [ordered]@{
                    order      = $have.Count + 1
                    enabled    = [bool]$link.Enabled
                    noOverride = [bool]$link.NoOverride
                }
                Dangling = -not $foreign -and -not $exists.Contains($id)
            }
        }

        # The declaration reader refuses a GPO listed twice, so each subject is new here.
        foreach ($link in $Desired['links']) {
            $subject = & $script:LinkOrderWantedSubject -Link $link -OwnDomainDn $domain -LinkOrderName $Definition
            $want[$subject] = [ordered]@{
                order      = $want.Count + 1
                enabled    = [bool]$link['enabled']
                noOverride = [bool]$link['noOverride']
            }
        }

        $held = [bool]$Scope.LinkOrder.BlockInheritance
        $declared = [bool]$Desired['blockInheritance']

        if ($held -ne $declared) {
            $itemArgs = @{
                Kind       = $script:LinkOrderDriftKind
                Definition = $Definition
                Part       = $script:LinkOrderBlockPart
                Subject    = $script:LinkOrderBlockPart
                Action     = 'Change'
                Current    = $held
                Desired    = $declared
            }
            New-DriftItem @itemArgs
        }

        $leftovers = @(& $script:LinkOrderLeftover -Scope $Scope -Desired $Desired)

        foreach ($leftover in @($leftovers | Where-Object -Property Part -CEQ -Value $script:LinkOrderBlockPart)) {
            $itemArgs = @{
                Kind       = $script:LinkOrderDriftKind
                Definition = $Definition
                Part       = $script:LinkOrderBlockPart
                Subject    = $leftover.Subject
                Action     = 'Remove'
                Current    = $leftover.Current
                Desired    = $null
                Cleanup    = $leftover.Reason
            }
            New-DriftItem @itemArgs
        }

        foreach ($subject in $want.Keys) {
            if (-not $have.Contains($subject)) {
                New-DriftItem @where -Subject $subject -Action Add -Current $null -Desired $want[$subject]

                continue
            }

            $current = $have[$subject].Value
            $wanted = $want[$subject]

            if ($current['enabled'] -ne $wanted['enabled'] -or $current['noOverride'] -ne $wanted['noOverride']) {
                $itemArgs = @{
                    Subject = $subject
                    Action  = 'Change'
                    Current = [ordered]@{ enabled = $current['enabled']; noOverride = $current['noOverride'] }
                    Desired = [ordered]@{ enabled = $wanted['enabled']; noOverride = $wanted['noOverride'] }
                }
                New-DriftItem @where @itemArgs
            }
        }

        foreach ($subject in $have.Keys) {
            if (-not $want.Contains($subject)) {
                $reason = if ($have[$subject].Dangling) { $script:LinkOrderDanglingReason } else { $null }
                $itemArgs = @{
                    Subject = $subject
                    Action  = 'Remove'
                    Current = $have[$subject].Value
                    Desired = $null
                    Cleanup = $reason
                }
                New-DriftItem @where @itemArgs
            }
        }

        # The links on both sides, each side in its own link order.
        $heldOrder = [string[]]@($have.Keys | Where-Object -FilterScript { $want.Contains($_) })
        $declaredOrder = [string[]]@($want.Keys | Where-Object -FilterScript { $have.Contains($_) })

        if (($heldOrder -join ',') -cne ($declaredOrder -join ',')) {
            $itemArgs = @{
                Subject = $script:LinkOrderOrderSubject
                Action  = 'Change'
                Current = $heldOrder
                Desired = $declaredOrder
            }
            New-DriftItem @where @itemArgs
        }

        $textLeftovers = @($leftovers | Where-Object -Property Part -CEQ -Value $script:LinkOrderMappingPart)

        foreach ($leftover in $textLeftovers) {
            $itemArgs = @{
                Subject = $leftover.Subject
                Action  = 'Remove'
                Current = $leftover.Current
                Desired = $null
                Cleanup = $leftover.Reason
            }
            New-DriftItem @where @itemArgs
        }
    }
}


function ConvertFrom-LinkOrder {
    <#
        .SYNOPSIS
            Builds the link order apply writes to a scope from its declaration.

        .DESCRIPTION
            Emits one GpoHammer.LinkOrder from the link order codec, for Set-LinkOrder to encode:
            the declared links, link order 1 first, and Block Inheritance (project decision 115).
            A link the scope already holds with the same enabled and No Override keeps its exact
            stored entry text (item 2); any other is built as GPMC writes it, an upper-case GUID
            under cn=policies,cn=system of the scope's domain (Get-Link -GpoId). No links is an
            empty gPLink and not blocked a null gPOptions: both are cleared, not written in GPMC's
            leftover forms (items 3 and 4).

            A link to another domain's GPO (domain and gpoId) is built under cn=policies,cn=system
            of that domain (project decision 439); apply does not check that the GPO exists.

            Refused with a GpoHammerException, Category Precondition, naming the link order and
            every such GPO definition: a link to a definition no GPO is bound to yet, which apply
            cannot make; and a link that names the scope's own domain by domain and gpoId.

        .PARAMETER Definition
            The link order, by link order file name, for the refusal.

        .PARAMETER Scope
            The scope the link order declares, from Get-Scope.

        .PARAMETER Desired
            The link order's content, from Get-Declaration.

        .PARAMETER Binding
            The bound GPO definitions: each definition name to its GPO's ID.

        .EXAMPLE
            $built = ConvertFrom-LinkOrder -Definition 'domain' -Scope $scope -Desired $content -Binding $ids
            $written = Set-LinkOrder -LinkOrder $built

            Returns the gPLink and gPOptions to write to the domain head.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.LinkOrder')]
    param (
        # The link order, by link order file name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # The scope, as the domain holds it.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.Scope')]
        [pscustomobject]$Scope,

        # The link order's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Desired,

        # Each bound definition name to its GPO's ID.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Binding
    )

    process {
        $domain = [regex]::Match($Scope.DistinguishedName, $script:LinkOrderMappingDomain).Groups['domain'].Value
        $heldById = [System.Collections.Generic.Dictionary[guid, object]]::new()

        foreach ($link in $Scope.LinkOrder.Link) {
            $heldById[[guid]$link.GpoId] = $link
        }

        # A generic dictionary passed as IDictionary has no Contains (.claude/rules/traps-powershell.md).
        $idByName = [System.Collections.Generic.Dictionary[string, guid]]::new([System.StringComparer]::Ordinal)

        foreach ($name in $Binding.Keys) {
            if ($null -ne $Binding[$name]) {
                $idByName[[string]$name] = [guid]$Binding[$name]
            }
        }

        $links = [System.Collections.Generic.List[object]]::new()
        $unbound = [System.Collections.Generic.List[string]]::new()

        foreach ($wanted in $Desired['links']) {
            $name = & $script:LinkOrderWantedSubject -Link $wanted -OwnDomainDn $domain -LinkOrderName $Definition
            $gpoDomain = $domain

            if ($wanted.Contains('domain')) {
                $id = [guid]$wanted['gpoId']
                $gpoDomain = & $script:LinkOrderDomainDn -DnsName ([string]$wanted['domain'])
            } elseif (-not $idByName.ContainsKey($name)) {
                $unbound.Add("'$name'")

                continue
            } else {
                $id = $idByName[$name]
            }

            $enabled = [bool]$wanted['enabled']
            $noOverride = [bool]$wanted['noOverride']
            $held = $null

            if ($heldById.TryGetValue($id, [ref]$held) -and $held.Enabled -eq $enabled -and
                $held.NoOverride -eq $noOverride) {
                $links.Add($held)
            } else {
                $links.Add((Get-Link -GpoId $id -Domain $gpoDomain -Enabled $enabled -NoOverride $noOverride))
            }
        }

        if ($unbound.Count -gt 0) {
            $text = "Link order '$Definition' links GPO definitions no GPO is bound to yet, and apply cannot" +
            " make a GPO yet: $($unbound -join ', ')"
            throw [GpoHammerException]::new($text, 'Precondition', $script:LinkOrderMappingAdr)
        }

        Get-LinkOrder -Link $links.ToArray() -BlockInheritance ([bool]$Desired['blockInheritance'])
    }
}
