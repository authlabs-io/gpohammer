# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Requirements - decisions 581 (items 1 to 3), 583 and 584 (items 1 to 4); PRD-0043. What a policy
# folder, and a seed file, need the domain to hold before seed, import and apply can succeed. Read
# only: GPOHammer never creates an OU, group, user or computer; it says which are missing and which
# of those the caller can create. What a folder names comes from validate's collector
# ($script:ValidationNamed), not a second walk of the definitions.

$script:RequirementAdr = 'docs/adr/0003-declaration-model.md'

# A seed file placeholder's prefix and the requirement kind and account class it names; value and cert
# placeholders name no account and are not requirements.
$script:RequirementPlaceholderKind = [ordered]@{
    group    = 'Group'
    user     = 'User'
    computer = 'Computer'
}

# A site's distinguished name, as a link order holds one: its name is the first RDN's value.
$script:RequirementSiteDn = [regex]::new('^CN=([^,]+),CN=Sites,CN=Configuration,', 'IgnoreCase')

# One requirement.
$script:RequirementItem = {
    [CmdletBinding()]
    param ([string]$Kind, [string]$Name, [string]$NamedBy, [string]$State)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.Requirement'
        Kind       = $Kind
        Name       = $Name
        NamedBy    = $NamedBy
        State      = $State
    }
}

# A scope's requirement kind and how it is looked up: { Kind, Site }, Site the site's name for a site
# (a preference target's, or a link order's site DN), else $null for a distinguished name. A DN whose
# first RDN is a domain component is the domain head; anything else is an OU.
$script:RequirementScope = {
    [CmdletBinding()]
    param ([string]$Name, [bool]$IsSite)

    $siteMatch = $script:RequirementSiteDn.Match($Name)

    if ($IsSite) {
        [pscustomobject]@{ Kind = 'Site'; Site = $Name }
    } elseif ($siteMatch.Success) {
        [pscustomobject]@{ Kind = 'Site'; Site = $siteMatch.Groups[1].Value }
    } elseif ($Name -match '^DC=') {
        [pscustomobject]@{ Kind = 'Domain'; Site = $null }
    } else {
        [pscustomobject]@{ Kind = 'OrganizationalUnit'; Site = $null }
    }
}

# One scope to look up: { Name, NamedBy, Kind, Site }.
$script:RequirementScopeAsk = {
    [CmdletBinding()]
    param ([string]$Name, [string]$NamedBy, [bool]$IsSite)

    $shape = & $script:RequirementScope -Name $Name -IsSite $IsSite
    [pscustomobject]@{
        Name    = $Name
        NamedBy = $NamedBy
        Kind    = $shape.Kind
        Site    = $shape.Site
        Parent  = $false
    }
}

# Whether a missing scope can be made by the caller: only an OU under this domain's head.
$script:RequirementScopeCreatable = {
    [CmdletBinding()]
    param ([string]$Name, [string]$DomainDn)

    $Name -match '^OU=' -and $Name.EndsWith(',' + $DomainDn, [System.StringComparison]::OrdinalIgnoreCase)
}

# A distinguished name's RDNs, split on the commas a backslash does not escape, each kept as written.
$script:RequirementRdn = {
    [CmdletBinding()]
    param ([string]$Name)

    $rdns = [System.Collections.Generic.List[string]]::new()
    $start = 0

    for ($at = 0; $at -lt $Name.Length; $at++) {
        if ($Name[$at] -eq '\') {
            $at++
        } elseif ($Name[$at] -eq ',') {
            $rdns.Add($Name.Substring($start, $at - $start))
            $start = $at + 1
        }
    }

    $rdns.Add($Name.Substring($start))
    , $rdns.ToArray()
}

# The parent OUs of an OU under this domain's head (decision 588 item 1), nearest first: each parent
# whose first RDN is an OU, up to the domain head. An OU of another domain has none; a container
# parent is not an OU and is skipped.
$script:RequirementParentOu = {
    [CmdletBinding()]
    param ([string]$Name, [string]$DomainDn)

    if (& $script:RequirementScopeCreatable -Name $Name -DomainDn $DomainDn) {
        $rdns = & $script:RequirementRdn -Name $Name

        for ($at = 1; $at -lt $rdns.Count; $at++) {
            $parentName = $rdns[$at..($rdns.Count - 1)] -join ','

            if ($parentName -ieq $DomainDn) {
                break
            }

            if ($rdns[$at] -match '^OU=') {
                $parentName
            }
        }
    }
}

# Whether a principal value names an account of this domain: no prefix, or the domain's NetBIOS name.
$script:RequirementOwnDomain = {
    [CmdletBinding()]
    param ([string]$Value, [string]$NetBiosName)

    $slash = $Value.IndexOf('\')
    $slash -lt 0 -or $Value.Substring(0, $slash) -ieq $NetBiosName
}

# What a seed will meet in the domain (decision 589 items 3, 4 and 6): { Kind, Name, NamedBy } for each
# existing GPO a gpos entry takes over (TakenOver, matched by display name ignoring case) and each
# existing link Seed keeps on a link order's scope (KeptLink, from New-SeedLinkOrder). DnHeld says which
# scopes exist. A GpoHammerException from New-SeedLinkOrder passes up, as Seed would refuse the file.
$script:RequirementSeedMeet = {
    [CmdletBinding()]
    param ([object]$Seed, [object]$Pdc, [string]$RepoFolder, [object]$DnHeld)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $server = $Pdc.Name
    $container = @(Get-GroupPolicyContainer -Server $server)
    $byDisplay = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

    foreach ($gpoContainer in $container) {
        $byDisplay[[string]$gpoContainer.DisplayName] = $gpoContainer
    }

    # Each gpos entry's GPO name: the request's, else the blueprint's.
    $seeded = @{}
    $gpoAt = 1

    foreach ($request in $Seed.Gpo) {
        $gpoName = ''

        if ($request.Contains('name')) {
            $gpoName = [string]$request['name']
        } else {
            $blueprintPath = [System.IO.Path]::Combine($RepoFolder, [string]$request['blueprint'])

            if (Test-Path -LiteralPath $blueprintPath -PathType Leaf) {
                $gpoName = [string](Get-GpoBlueprint -Path $blueprintPath).Name
            }
        }

        if ($gpoName.Length -gt 0) {
            $seeded[(New-DefinitionName -Name $gpoName)] = $gpoName

            if ($byDisplay.ContainsKey($gpoName)) {
                [pscustomobject]@{
                    Kind    = 'TakenOver'
                    Name    = [string]$byDisplay[$gpoName].DisplayName
                    NamedBy = "gpos[$gpoAt]"
                }
            }
        }

        $gpoAt++
    }

    $scopeName = [string[]]@($Seed.LinkOrder | ForEach-Object -Process { [string]$_['scope'] } |
            Where-Object -FilterScript {
                $DnHeld.ContainsKey($_) -and $DnHeld[$_]
            })
    $scopeName = [string[]]@($scopeName | Select-Object -Unique)
    $scopeRead = @()

    if ($scopeName.Count -gt 0) {
        $scopeRead = @(Get-Scope -Server $server -DistinguishedName $scopeName)
    }

    $linkAt = 1

    foreach ($linkOrder in $Seed.LinkOrder) {
        $scope = $scopeRead | Where-Object -FilterScript {
            $_.DistinguishedName -ieq [string]$linkOrder['scope']
        } | Select-Object -First 1

        if ($null -ne $scope) {
            $mergeArgs = @{ SeedLinkOrder = $linkOrder; Scope = $scope; Container = $container; Seeded = $seeded }

            foreach ($kept in @((New-SeedLinkOrder @mergeArgs).Kept)) {
                [pscustomobject]@{
                    Kind    = 'KeptLink'
                    Name    = $kept.Scope + ': ' + $kept.Gpo
                    NamedBy = "linkOrders[$linkAt]"
                }
            }
        }

        $linkAt++
    }
}

# Every requirement the set and the seed file name, looked up and given its state (decision 581 item
# 2), one per kind and name (ignoring case), the first to name it giving NamedBy. A seed file group
# placeholder naming an account of another class is refused, every one listed.
$script:RequirementCollect = {
    [CmdletBinding()]
    param ([object]$Set, [object]$Seed, [object]$Pdc, [string]$SeedPath, [string]$RepoFolder,
        [bool]$Seeded)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $server = $Pdc.Name
    $named = & $script:ValidationNamed -Set $Set
    # Each scope asked: { Name, NamedBy, Kind, Site, Parent }, Parent true for a parent OU added below.
    $scopeAsk = [System.Collections.Generic.List[object]]::new()

    foreach ($scopeName in $named.LinkOrderScope) {
        $scopeAsk.Add((& $script:RequirementScopeAsk -Name $scopeName -NamedBy 'LinkOrder' -IsSite $false))
    }

    foreach ($place in $named.TargetPlace) {
        $isSite = $place.Kind -ceq 'site'
        $scopeAsk.Add((& $script:RequirementScopeAsk -Name $place.Name -NamedBy 'Definition' -IsSite $isSite))
    }

    # Each seed file principal asked: { Name, Kind, Placeholder }.
    $seedAsk = [System.Collections.Generic.List[object]]::new()

    if ($null -ne $Seed) {
        foreach ($linkOrder in $Seed.LinkOrder) {
            $scopeName = [string]$linkOrder['scope']
            $scopeAsk.Add((& $script:RequirementScopeAsk -Name $scopeName -NamedBy 'SeedFile' -IsSite $false))
        }

        foreach ($request in $Seed.Gpo) {
            $values = if ($request.Contains('placeholders')) { $request['placeholders'] } else { $null }

            if ($values -is [System.Collections.IDictionary]) {
                foreach ($placeholderName in @($values.get_Keys())) {
                    $prefix = ([string]$placeholderName) -replace '[0-9]+$', ''
                    $value = $values[$placeholderName]

                    if ($script:RequirementPlaceholderKind.Contains($prefix) -and $value -is [string]) {
                        $seedAsk.Add([pscustomobject]@{
                                Name        = $value
                                Kind        = $script:RequirementPlaceholderKind[$prefix]
                                Placeholder = [string]$placeholderName
                            })
                    }
                }
            }
        }
    }

    # Each named OU's parent OUs, after every named scope so a parent named itself keeps its own NamedBy
    # (decision 588 item 1); listed only when missing.
    foreach ($one in @($scopeAsk)) {
        if ($one.Kind -ceq 'OrganizationalUnit') {
            $parentArgs = @{ Name = $one.Name; DomainDn = $Pdc.DistinguishedName }

            foreach ($parentName in @(& $script:RequirementParentOu @parentArgs)) {
                $parentAsk = & $script:RequirementScopeAsk -Name $parentName -NamedBy $one.NamedBy -IsSite $false
                $parentAsk.Parent = $true
                $scopeAsk.Add($parentAsk)
            }
        }
    }

    # The lookups, each asked once and only when there is something to ask.
    $dnHeld = [System.Collections.Generic.Dictionary[string, bool]]::new($ignoreCase)
    $siteHeld = [System.Collections.Generic.Dictionary[string, bool]]::new($ignoreCase)
    $dnAsked = [string[]]@($scopeAsk | Where-Object -FilterScript { $null -eq $_.Site } |
            ForEach-Object -Process { $_.Name } | Select-Object -Unique)
    $siteAsked = [string[]]@($scopeAsk | Where-Object -FilterScript { $null -ne $_.Site } |
            ForEach-Object -Process { $_.Site } | Select-Object -Unique)

    if ($dnAsked.Count + $siteAsked.Count -gt 0) {
        foreach ($presence in @(Test-Scope -Server $server -DistinguishedName $dnAsked -SiteName $siteAsked)) {
            $held = if ($presence.Kind -ceq 'site') { $siteHeld } else { $dnHeld }
            $held[[string]$presence.Name] = [bool]$presence.Present
        }
    }

    $sidHeld = [System.Collections.Generic.Dictionary[string, bool]]::new($ignoreCase)

    if ($named.Sid.Count -gt 0) {
        foreach ($answer in @(Get-NtAccountName -Server $server -Sid $named.Sid)) {
            $sidHeld[[string]$answer.Sid] = $null -ne $answer.Name
        }
    }

    $accountHeld = [System.Collections.Generic.Dictionary[string, bool]]::new($ignoreCase)

    if ($named.AccountName.Count -gt 0) {
        foreach ($answer in @(Get-NtAccountName -Server $server -Name $named.AccountName)) {
            $accountHeld[[string]$answer.Name] = $null -ne $answer.Sid
        }
    }

    $classOf = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
    $seedNames = [string[]]@($seedAsk | ForEach-Object -Process { $_.Name } | Select-Object -Unique)

    if ($seedNames.Count -gt 0) {
        foreach ($answer in @(Get-PrincipalClass -Server $server -Sid @() -Name $seedNames)) {
            $classOf[[string]$answer.Key] = $answer.Class
        }
    }

    # What the seed will meet (decision 589 item 6): GPOs it takes over and links it keeps.
    $seedMeet = @()

    if ($null -ne $Seed -and -not $Seeded) {
        $meetArgs = @{ Seed = $Seed; Pdc = $Pdc; RepoFolder = $RepoFolder; DnHeld = $dnHeld }
        $seedMeet = @(& $script:RequirementSeedMeet @meetArgs)
    }

    # The states, one requirement per kind and name.
    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $items = [System.Collections.Generic.List[object]]::new()
    $wrongGroup = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $scopeAsk) {
        if ($seen.Add($one.Kind + "`n" + $one.Name)) {
            $isHeld = if ($null -ne $one.Site) { $siteHeld[$one.Site] } else { $dnHeld[$one.Name] }

            if ($isHeld -and $one.Parent) {
                continue
            }

            $state = 'Present'

            if (-not $isHeld) {
                $creatableArgs = @{ Name = $one.Name; DomainDn = $Pdc.DistinguishedName }
                $state = 'NotCreatable'

                if (& $script:RequirementScopeCreatable @creatableArgs) {
                    $state = 'Creatable'
                }
            }

            $itemArgs = @{ Kind = $one.Kind; Name = $one.Name; NamedBy = $one.NamedBy }
            $items.Add((& $script:RequirementItem @itemArgs -State $state))
        }
    }

    foreach ($sid in $named.Sid) {
        if ($seen.Add("Principal`n" + $sid)) {
            $state = if ($sidHeld[$sid]) { 'Present' } else { 'NotCreatable' }
            $itemArgs = @{ Kind = 'Principal'; Name = $sid; NamedBy = 'Definition' }
            $items.Add((& $script:RequirementItem @itemArgs -State $state))
        }
    }

    foreach ($account in $named.AccountName) {
        if ($seen.Add("Principal`n" + $account)) {
            $state = if ($accountHeld[$account]) { 'Present' } else { 'NotCreatable' }
            $itemArgs = @{ Kind = 'Principal'; Name = $account; NamedBy = 'Definition' }
            $items.Add((& $script:RequirementItem @itemArgs -State $state))
        }
    }

    foreach ($one in $seedMeet) {
        if ($seen.Add($one.Kind + "`n" + $one.Name)) {
            $itemArgs = @{ Kind = $one.Kind; Name = $one.Name; NamedBy = $one.NamedBy }
            $items.Add((& $script:RequirementItem @itemArgs -State 'Present'))
        }
    }

    foreach ($one in $seedAsk) {
        $class = $classOf[$one.Name]
        $wanted = $one.Kind.ToLowerInvariant()

        if ($one.Kind -ceq 'Group' -and $null -ne $class -and $class -cne $wanted) {
            $wrongGroup.Add("$($one.Placeholder) '$($one.Name)' is a $class, not a group")
        } elseif ($seen.Add($one.Kind + "`n" + $one.Name)) {
            $state = 'NotCreatable'

            if ($class -ceq $wanted) {
                $state = 'Present'
            } elseif ($null -eq $class -and $one.Kind -ceq 'Group' -and
                (& $script:RequirementOwnDomain -Value $one.Name -NetBiosName $Pdc.NetBiosName)) {
                $state = 'Creatable'
            }

            $itemArgs = @{ Kind = $one.Kind; Name = $one.Name; NamedBy = 'SeedFile' }
            $items.Add((& $script:RequirementItem @itemArgs -State $state))
        }
    }

    # The PDC's central store, report-only (decision 591 item 3): listed whenever a seed file is given,
    # Present or Creatable, and left out of Outcome by Get-Requirement.
    if ($null -ne $Seed) {
        $storePath = & $script:CentralStoreCopySysvol -Server $Pdc.Name -DnsRoot $Pdc.Domain
        $storeState = 'Creatable'

        if (Test-Path -LiteralPath $storePath -PathType Container) {
            $storeState = 'Present'
        }

        $itemArgs = @{ Kind = 'CentralStore'; Name = $storePath; NamedBy = 'SeedFile' }
        $items.Add((& $script:RequirementItem @itemArgs -State $storeState))
    }

    if ($wrongGroup.Count -gt 0) {
        $text = "Seed file '$SeedPath' names an account of another class for a group placeholder: " +
        ($wrongGroup -join '; ') + '. Name a group, or a name no account holds yet'
        throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0009-security-template-settings.md')
    }

    # By kind, then name, ordinal ignoring case; OUs by RDN count first, so a parent comes before its
    # children and a play creates them in list order (decision 588 item 2).
    $rdnCount = [System.Collections.Generic.Dictionary[string, int]]::new($ignoreCase)

    foreach ($item in $items) {
        if ($item.Kind -ceq 'OrganizationalUnit' -and -not $rdnCount.ContainsKey($item.Name)) {
            $rdnCount[$item.Name] = (& $script:RequirementRdn -Name $item.Name).Count
        }
    }

    $items.Sort([System.Comparison[object]] {
            param ($left, $right)

            $byKind = [string]::CompareOrdinal($left.Kind, $right.Kind)

            if ($byKind -eq 0 -and $left.Kind -ceq 'OrganizationalUnit') {
                $byKind = $rdnCount[$left.Name].CompareTo($rdnCount[$right.Name])
            }

            if ($byKind -ne 0) {
                $byKind
            } else {
                [string]::Compare($left.Name, $right.Name, [System.StringComparison]::OrdinalIgnoreCase)
            }
        })

    , $items.ToArray()
}

function Get-Requirement {
    <#
        .SYNOPSIS
            Lists what a policy folder, and a seed file, need the domain to hold, and whether each is there.

        .DESCRIPTION
            Emits one GpoHammer.RequirementResult: Outcome and ExitCode, Met (0) when the domain holds
            everything, Creatable (2) when only items the caller can create are missing, Unmet (4) when
            an item that cannot be created is missing, Refused (4); Path, the policy/ folder as a full
            path; SeedFile, the seed file as a full path or $null; Requirement, one GpoHammer.Requirement
            (Kind, Name, NamedBy, State) per item, sorted by Kind then Name, OUs by depth first so a
            parent comes before its children; Refusal, null or the refusal
            record. Writes nothing, to the folder or the domain.

            Finds the PDC emulator as a run does (Get-PdcEmulator), checks the prerequisites on it
            (Test-Prerequisite), reads policy/ whole (Get-DeclarationSet) and its seed record
            (Test-SeedRecord): a folder seeded for another domain is refused, naming both domain SIDs.
            With -SeedFile, reads the seed file (Get-SeedFile).

            The items, each named by a LinkOrder, a Definition or the SeedFile:
              - each link order's scope and each preference target's OU and site, checked with
                Test-Scope: Kind OrganizationalUnit, Domain (a domain head) or Site (a site is looked
                up by its name). A missing OU under this domain's head is Creatable; any other missing
                scope is NotCreatable. Each missing parent OU of an OU under this domain's head is
                an item too, Creatable, named by what names its child; a container parent is not;
              - each SID the definitions declare (Get-NtAccountName) and each account a scheduled task
                names (Get-NtAccountName -Name): Kind Principal, NotCreatable when missing, since an
                account made again gets a new SID;
              - each seed file scope, and each group, user and computer placeholder's value, the
                domain's own names filled in, checked with Get-PrincipalClass: Kind Group, User or
                Computer. A missing group of this domain is Creatable; a missing user or computer, a
                group of another domain, or a user or computer of the wrong class is NotCreatable. A
                group placeholder naming an account of another class is refused. Value and cert
                placeholders are not items;
              - with -SeedFile, what the seed will meet in the domain, named by a gpos or linkOrders
                entry, both always Present, so neither changes Outcome or ExitCode: Kind TakenOver,
                each existing GPO a seed entry will write over (matched by display name, ignoring
                case; a blueprint is read only to find the name of an entry that gives none), and
                Kind KeptLink, each existing link on a seed link order's scope that Seed keeps
                below the seed's own links, Name '<scope>: <definition name>' or
                '<scope>: <domain>/{GUID}'. A seed whose kept links give two GPOs one definition
                name is refused. Once the folder is seeded for this domain, neither kind is listed;
              - with -SeedFile, the domain's central store, report-only: Kind CentralStore, Name the
                PDC emulator's SYSVOL PolicyDefinitions path, Present when the folder exists and
                Creatable when not, so it never changes Outcome or ExitCode. It is listed when the
                folder is seeded too.
            State is Present, Creatable or NotCreatable.

            A GpoHammerException from any step is a refusal: a Refused result with no items, and no
            error record. Any other exception is a bug and passes through.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER SeedFile
            A seed file, whose link orders and principal placeholders are checked as well.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's domain,
            else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain controller of the domain instead,
            by DNS host name or short name.

        .EXAMPLE
            $result = Get-Requirement -Path '.\policy' -SeedFile '.\seed.yaml'

            Lists every OU and principal the folder and the seed file need; ExitCode 2 means the
            caller can create what is missing and run again.

        .EXAMPLE
            Get-Requirement -Path '.\policy' -Domain 'test.example' | ForEach-Object -MemberName Requirement

            Lists what a test domain lacks for a folder imported from production.
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RequirementResult')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # A seed file.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$SeedFile,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $seedFull = $null

        if ($PSBoundParameters.ContainsKey('SeedFile')) {
            $seedFull = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SeedFile)
        }

        $found = [object[]]@()
        $refusal = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the result.
        # Every other exception passes through untouched.
        try {
            # The seed file first: a file its schema refuses is refused before the domain is asked.
            $seed = $null

            if ($null -ne $seedFull) {
                $seed = Get-SeedFile -Path $seedFull
            }

            # The domain setting (decision 521), and the DC, as a run finds them.
            $dcFile = [System.IO.Path]::Combine($full, $script:SettingsFileLeaf)
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileRunDomain -Path $dcFile -Domain $givenDomain

            $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            $null = Test-Prerequisite -Server $pdc.Name
            $set = Get-DeclarationSet -Path $full
            $seeded = Test-SeedRecord -Path $full -Server $pdc.Name

            if ($seeded.State -ceq 'OtherDomain') {
                $text = "'$full' was seeded for the domain whose SID is $($seeded.Record.DomainSid), not this" +
                " domain ($($seeded.DomainSid)); seed an empty folder for this domain"
                throw [GpoHammerException]::new($text, 'Precondition', $script:RequirementAdr)
            }

            if ($null -ne $seed) {
                $fillArgs = @{ Seed = $seed; NetBiosName = $pdc.NetBiosName; DnsName = $pdc.Domain }
                $fillArgs.DistinguishedName = $pdc.DistinguishedName
                $seed = & $script:SeedFileFill @fillArgs
            }

            $collectArgs = @{ Set = $set; Seed = $seed; Pdc = $pdc; SeedPath = [string]$seedFull }
            $collectArgs.RepoFolder = Split-Path -Path $full -Parent
            $collectArgs.Seeded = $seeded.State -ceq 'ThisDomain'
            $found = [object[]](& $script:RequirementCollect @collectArgs)
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
        }

        # The central store item is report-only: it never changes Outcome (decision 591 item 3).
        $counted = @($found | Where-Object -FilterScript { $_.Kind -cne 'CentralStore' })

        $outcome = if ($null -ne $refusal) {
            'Refused'
        } elseif (@($counted | Where-Object -Property State -CEQ -Value 'NotCreatable').Count -gt 0) {
            'Unmet'
        } elseif (@($counted | Where-Object -Property State -CEQ -Value 'Creatable').Count -gt 0) {
            'Creatable'
        } else {
            'Met'
        }

        [pscustomobject]@{
            PSTypeName  = 'GpoHammer.RequirementResult'
            Outcome     = $outcome
            ExitCode    = $script:GpoHammerExitCode[$outcome]
            Path        = $full
            SeedFile    = $seedFull
            Requirement = $found
            Refusal     = $refusal
        }
    }
}
