# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Scope reads - ADR-0003 rules 6 and 12, ADR-0002 rule 2a (links are read through the
# ActiveDirectory module as the gPLink attribute).
#
# A scope's link order is its gPLink and gPOptions, decoded by the link order codec. Three reads:
#   - every scope in the domain holding either attribute, for import and apply's delete check;
#   - the scopes named, for plan, where a managed scope that does not exist is refused rather than
#     read as having no links (rule 6: a missing file is not "no links", and neither is a missing
#     OU);
#   - every site holding gPLink or gPOptions, in the configuration partition's Sites container, for
#     import and apply's delete check (project decisions 117 item 2 and 303);
#   - every scope, holding links or not: the domain head, every OU, and every site in a one-domain
#     forest, each with its objectGUID, for the scopes file (PRD-0033, decision 405 item 4).
# The domain head (domainDNS), OUs and sites are the scopes a link order names (decision 303). The
# domain read refuses a site, and the site read anything but a site. A site holding gPOptions is
# refused: GPMC offers no Block Inheritance on a site, and no capture shows one (item 3).
#
# Measured in a test domain, 2026-10-18: 11 scopes, the domain head and 10 OUs; gPOptions absent on all.
# 2026-11-02: GPMC writes a site's gPLink as an OU's (live-probes, "Site link probe").
# A missing object throws ADIdentityNotFoundException and an unreachable DC ADServerDownException.

$script:ScopeAdr = 'docs/adr/0003-declaration-model.md'
$script:ScopeProperty = @('gPLink', 'gPOptions')
$script:ScopeClass = @('domainDNS', 'organizationalUnit')
$script:ScopeSiteClass = @('site')
$script:ScopeAnyClass = @('domainDNS', 'organizationalUnit', 'site')
$script:ScopeNotFound = 'Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException'
$script:ScopeEveryFilter = '(|(objectClass=domainDNS)(objectClass=organizationalUnit))'

# One directory object to a GpoHammer.Scope, refusing an object of a class not given, a site holding
# gPOptions, and naming the scope in a codec refusal.
$script:ScopeConvert = {
    [CmdletBinding()]
    param ($Item, [string[]]$Allowed)

    $name = [string]$Item.DistinguishedName
    $class = [string]$Item.ObjectClass

    if ($Allowed -cnotcontains $class) {
        $what = switch ($Allowed.Count) {
            1 { if ($Allowed[0] -ceq 'site') { 'a site' } else { 'the domain or an OU' } }
            2 { 'the domain or an OU' }
            default { 'the domain, an OU or a site' }
        }
        $text = "'$name' holds links but is a $class, not $what; GPMC links nothing else"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr)
    }

    $option = $null

    if ($null -ne $Item.gPOptions) {
        $option = [int]$Item.gPOptions
    }

    if ($class -ceq 'site' -and $null -ne $option) {
        $text = "Site '$name' holds gPOptions $option; GPMC offers no Block Inheritance on a site, and no" +
        ' capture shows one, so it is refused'
        throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr)
    }

    try {
        $linkOrder = Get-LinkOrder -Text ([string]$Item.gPLink) -Option $option
    } catch [GpoHammerException] {
        $text = "Scope '$name': $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, $_.Exception.Category, $_.Exception.Adr, $_.Exception)
    }

    # The objectGUID, which every read asks for by default; null where the object carries none.
    $id = $null

    if ($null -ne $Item.PSObject.Properties['ObjectGUID'] -and $null -ne $Item.ObjectGUID) {
        $id = [guid]$Item.ObjectGUID
    }

    [pscustomobject]@{
        PSTypeName        = 'GpoHammer.Scope'
        DistinguishedName = $name
        ObjectClass       = $class
        Id                = $id
        LinkOrder         = $linkOrder
    }
}


function Get-Scope {
    <#
        .SYNOPSIS
            Reads scopes and their link order from the server given.

        .DESCRIPTION
            Emits one GpoHammer.Scope per scope: DistinguishedName, ObjectClass (domainDNS,
            organizationalUnit or site), Id (its objectGUID, a [guid], or null when the directory
            returned none) and LinkOrder, a GpoHammer.LinkOrder from the link order codec.

            Without -DistinguishedName or -Site, it reads every object in the domain holding gPLink
            or gPOptions, ordered by distinguished name. With -DistinguishedName, it reads each
            scope named, in the order named, the domain, an OU or a site; one with neither
            attribute has no links and does not block inheritance. With -Site, it reads every
            object under the configuration partition's Sites container holding gPLink or
            gPOptions, ordered by distinguished name, each a site (project decisions 117 item 2
            and 303). With -Every, it reads every scope, holding links or not, for the scopes file
            (PRD-0033, decision 405 item 4): the domain head and every OU, and, when the domain is
            the forest root, every site directly under the Sites container; in any other domain of
            the forest, no site (decisions 346 item 7 and 441). They are in tree order: the domain, OUs
            a parent before its children and siblings by name ignoring case, then sites by name.

            Refused with a GpoHammerException:
              - Precondition: the directory cannot be read (Active Directory Web Services, TCP
                9389), with the cause as the inner exception;
              - Precondition: a scope named that does not exist;
              - Precondition: an object holding links that is not the domain or an OU, under -Site
                not a site, or named not the domain, an OU or a site;
              - Precondition: a site holding gPOptions, which GPMC never writes (decision 303);
              - Codec: a gPLink or gPOptions the link order codec refuses, with the scope named.

        .PARAMETER Server
            The DC to read from: the PDC emulator, from Get-PdcEmulator.

        .PARAMETER DistinguishedName
            The scopes to read. Omit it to read every scope holding links.

        .PARAMETER Site
            Read every site holding links instead.

        .PARAMETER Every
            Read every scope, holding links or not, in tree order.

        .EXAMPLE
            $scopes = @(Get-Scope -Server $pdc.Name)

            Returns the domain's 11 scopes with links, for import.

        .EXAMPLE
            $scopes = @(Get-Scope -Server $pdc.Name -DistinguishedName $managed)

            Returns the managed scopes, refusing one that does not exist.

        .EXAMPLE
            $sites = @(Get-Scope -Server $pdc.Name -Site)

            Returns every site holding links, for import and apply's delete check.

        .EXAMPLE
            $all = @(Get-Scope -Server $pdc.Name -Every)

            Returns the domain head, its 80 OUs and its one site, for the scopes file.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'All')]
    [OutputType('GpoHammer.Scope')]
    param (
        # The DC to read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The scopes to read.
        [Parameter(Mandatory, ParameterSetName = 'Named')]
        [ValidateNotNullOrEmpty()]
        [string[]]$DistinguishedName,

        # Read every site holding links.
        [Parameter(Mandatory, ParameterSetName = 'Site')]
        [switch]$Site,

        # Read every scope.
        [Parameter(Mandatory, ParameterSetName = 'Every')]
        [switch]$Every
    )

    process {
        $found = @()
        $allowed = $script:ScopeClass

        if ($Every.IsPresent) {
            $allowed = $script:ScopeAnyClass

            try {
                $domain = Get-ADDomain -Server $Server -ErrorAction Stop
                $everyArgs = @{
                    Server      = $Server
                    SearchBase  = $domain.DistinguishedName
                    SearchScope = 'Subtree'
                    LDAPFilter  = $script:ScopeEveryFilter
                    Properties  = $script:ScopeProperty
                    ErrorAction = 'Stop'
                }
                $read = [System.Collections.Generic.List[object]]::new()
                $read.AddRange([object[]]@(Get-ADObject @everyArgs | Where-Object -FilterScript {
                            $_.ObjectClass -cne 'domainDNS' -or $_.DistinguishedName -eq $domain.DistinguishedName
                        }))
                $forest = Get-ADForest -Server $Server -ErrorAction Stop

                # Decision 441: sites are recorded only in the forest root domain.
                if ([string]::Equals([string]$forest.RootDomain, [string]$domain.DNSRoot,
                        [System.StringComparison]::OrdinalIgnoreCase)) {
                    $rootDse = Get-ADRootDSE -Server $Server -ErrorAction Stop
                    $siteArgs = @{
                        Server      = $Server
                        SearchBase  = 'CN=Sites,' + [string]$rootDse.configurationNamingContext
                        SearchScope = 'OneLevel'
                        LDAPFilter  = '(objectClass=site)'
                        Properties  = $script:ScopeProperty
                        ErrorAction = 'Stop'
                    }
                    $read.AddRange([object[]]@(Get-ADObject @siteArgs))
                }
            } catch {
                $text = "Cannot read the scopes from '$Server' through Active Directory Web Services"
                $text += " (TCP 9389): $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr, $_.Exception)
            }

            $found = & $script:ScopesFileSorted -Scope $read.ToArray()
        } elseif ($PSCmdlet.ParameterSetName -ne 'Named') {
            try {
                $searchArgs = @{
                    Server      = $Server
                    SearchScope = 'Subtree'
                    Properties  = $script:ScopeProperty
                    ErrorAction = 'Stop'
                }

                if ($Site.IsPresent) {
                    $rootDse = Get-ADRootDSE -Server $Server -ErrorAction Stop
                    $searchArgs['SearchBase'] = 'CN=Sites,' + [string]$rootDse.configurationNamingContext
                    $searchArgs['LDAPFilter'] = '(|(gPLink=*)(gPOptions=*))'
                    $allowed = $script:ScopeSiteClass
                } else {
                    $domain = Get-ADDomain -Server $Server -ErrorAction Stop
                    $searchArgs['SearchBase'] = $domain.DistinguishedName
                    $searchArgs['LDAPFilter'] = '(|(gPLink=*)(gPOptions=*))'
                }

                $found = @(Get-ADObject @searchArgs)
            } catch {
                $text = "Cannot read the scopes from '$Server' through Active Directory Web Services"
                $text += " (TCP 9389): $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr, $_.Exception)
            }

            # Ordinal, ignoring case, so the order does not depend on the machine's culture.
            # [array]::Sort(keys, items) is no use here: PowerShell passes the items as a copy.
            $sorted = [System.Collections.Generic.List[object]]::new([object[]]$found)
            $sorted.Sort([System.Comparison[object]] {
                    param ($left, $right)

                    [string]::Compare(
                        [string]$left.DistinguishedName,
                        [string]$right.DistinguishedName,
                        [System.StringComparison]::OrdinalIgnoreCase
                    )
                })
            $found = $sorted
        } else {
            $allowed = $script:ScopeAnyClass
            $found = foreach ($name in $DistinguishedName) {
                try {
                    $readArgs = @{
                        Server      = $Server
                        Identity    = $name
                        Properties  = $script:ScopeProperty
                        ErrorAction = 'Stop'
                    }
                    Get-ADObject @readArgs
                } catch {
                    if ($_.Exception.GetType().FullName -ceq $script:ScopeNotFound) {
                        $text = "Scope '$name' does not exist on '$Server'"
                        throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr, $_.Exception)
                    }

                    $text = "Cannot read scope '$name' from '$Server' through Active Directory Web Services"
                    $text += " (TCP 9389): $($_.Exception.Message)"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr, $_.Exception)
                }
            }
        }

        foreach ($item in $found) {
            & $script:ScopeConvert -Item $item -Allowed $allowed
        }
    }
}


# A filter value escaped as RFC 4515 asks: a backslash, *, (, ) and NUL as \ and two hex digits, so a
# DN's escaped comma and a typed * match only themselves.
$script:ScopeFilterValue = {
    [CmdletBinding()]
    param ([string]$Text)

    $escaped = [System.Text.StringBuilder]::new()

    foreach ($character in $Text.ToCharArray()) {
        if ($character -in [char]'\', [char]'*', [char]'(', [char]')', [char]0) {
            $null = $escaped.Append('\').Append(([int]$character).ToString('x2'))
        } else {
            $null = $escaped.Append($character)
        }
    }

    $escaped.ToString()
}


function Test-Scope {
    <#
        .SYNOPSIS
            Tests which of the distinguished names and site names given the domain holds.

        .DESCRIPTION
            Emits one GpoHammer.ScopePresence per name given, distinguished names first, each in
            the order given: Kind (distinguishedName or site), Name, as given, and Present.

            A distinguished name is present when a search of the domain partition for it finds an
            object, of any class: the directory decides, so case and a space after a comma do not
            matter (measured 2026-11-02, live-probes, "OU and site target existence"). A name of
            another domain, or text that is no DN, is not present. A site name is present when the
            configuration partition's Sites container holds a site of that name, ignoring case;
            every site is read once. A preference target's OU and site are checked against this
            (project decision 295).

            Refused with a GpoHammerException, Precondition, when the directory cannot be read
            (Active Directory Web Services, TCP 9389), with the cause as the inner exception.

        .PARAMETER Server
            The DC to read from: the PDC emulator, from Get-PdcEmulator.

        .PARAMETER DistinguishedName
            The distinguished names to test.

        .PARAMETER SiteName
            The site names to test.

        .EXAMPLE
            $present = @(Test-Scope -Server $pdc.Name -DistinguishedName $ous -SiteName $sites)

            Tests the OUs and sites the preference targets name.

        .LINK
            docs/decisions/0295-missing-ou-or-site-target-refused.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ScopePresence')]
    param (
        # The DC to read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The distinguished names to test.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$DistinguishedName = @(),

        # The site names to test.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$SiteName = @()
    )

    process {
        $presence = {
            param ([string]$Kind, [string]$Name, [bool]$Present)

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.ScopePresence'
                Kind       = $Kind
                Name       = $Name
                Present    = $Present
            }
        }

        try {
            if ($DistinguishedName.Count -gt 0) {
                $domain = Get-ADDomain -Server $Server -ErrorAction Stop

                foreach ($name in $DistinguishedName) {
                    $searchArgs = @{
                        Server      = $Server
                        SearchBase  = $domain.DistinguishedName
                        SearchScope = 'Subtree'
                        LDAPFilter  = '(distinguishedName=' + (& $script:ScopeFilterValue -Text $name) + ')'
                        ErrorAction = 'Stop'
                    }
                    $found = @(Get-ADObject @searchArgs)
                    & $presence -Kind 'distinguishedName' -Name $name -Present ($found.Count -gt 0)
                }
            }

            if ($SiteName.Count -gt 0) {
                $rootDse = Get-ADRootDSE -Server $Server -ErrorAction Stop
                $siteArgs = @{
                    Server      = $Server
                    SearchBase  = 'CN=Sites,' + [string]$rootDse.configurationNamingContext
                    SearchScope = 'OneLevel'
                    LDAPFilter  = '(objectClass=site)'
                    ErrorAction = 'Stop'
                }
                $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
                $held = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

                foreach ($site in @(Get-ADObject @siteArgs)) {
                    $null = $held.Add([string]$site.Name)
                }

                foreach ($name in $SiteName) {
                    & $presence -Kind 'site' -Name $name -Present $held.Contains($name)
                }
            }
        } catch {
            $text = "Cannot read the scopes from '$Server' through Active Directory Web Services"
            $text += " (TCP 9389): $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ScopeAdr, $_.Exception)
        }
    }
}


# The attributes apply writes on a scope (project decision 115), spelled exactly.
$script:ScopeWritable = [string[]]@('gPLink', 'gPOptions')


function Set-Scope {
    <#
        .SYNOPSIS
            Sets a scope's gPLink and gPOptions, on the server given.

        .DESCRIPTION
            Replaces each attribute given with its value, or clears it when the value is null or
            empty, in one Set-ADObject call on the server, which is the PDC emulator (ADR-0005 rule
            1): the whole gPLink in one write (project decision 115 item 1), and an empty gPLink or
            null gPOptions cleared, as a new OU holds them (items 3 and 4). Only gPLink and
            gPOptions, spelled exactly; any other is refused, Category Write. A failed write is
            refused, Category Write, naming the scope, with the cause as the inner exception
            (item 10: the right to write a scope is not checked beforehand). Emits the scope's
            distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The scope, from Get-Scope.

        .PARAMETER Attribute
            Each attribute to set, to its value; null or empty clears it.

        .EXAMPLE
            $written = Set-LinkOrder -LinkOrder $built
            $attribute = @{ gPLink = $written.Text; gPOptions = $written.Option }
            $null = Set-Scope -Server $pdc -DistinguishedName $scope.DistinguishedName -Attribute $attribute

            Writes the scope's declared links and Block Inheritance.

        .LINK
            docs/adr/0003-declaration-model.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The scope.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        # Each attribute to its value.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Attribute
    )

    process {
        $replace = @{}
        $clear = [System.Collections.Generic.List[string]]::new()

        foreach ($name in @($Attribute.Keys)) {
            if ($name -cnotin $script:ScopeWritable) {
                $text = "'$name' is not an attribute apply sets on a scope"
                throw [GpoHammerException]::new($text, 'Write', $script:ScopeAdr)
            }

            $value = $Attribute[$name]

            if ($null -eq $value -or [string]$value -eq '') {
                $clear.Add($name)
            } else {
                $replace[$name] = $value
            }
        }

        $names = @($Attribute.Keys) -join ', '

        if ($PSCmdlet.ShouldProcess($DistinguishedName, "Set $names")) {
            $setArgs = @{ Server = $Server; Identity = $DistinguishedName; ErrorAction = 'Stop' }

            if ($replace.Count -gt 0) {
                $setArgs['Replace'] = $replace
            }

            if ($clear.Count -gt 0) {
                $setArgs['Clear'] = $clear.ToArray()
            }

            try {
                Set-ADObject @setArgs
            } catch {
                $text = "Cannot set $names on scope '$DistinguishedName' at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $script:ScopeAdr, $_.Exception)
            }

            $DistinguishedName
        }
    }
}
