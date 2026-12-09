# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Team ownership's rules - project decision 512, PRD-0039.
#
# Ownership is derived from the teams file alone (decision 512 item 3): a GPO or WMI filter definition
# is the team's whose prefix starts its definition name; a scope is the team's when it is inside or
# equal to one of the team's scopes and not inside or equal to one of its excludes. Everything else
# is the AD team's. Distinguished names are compared RDN by RDN, as src/engine/LinkOrderFileName.ps1
# splits them (escapes undone, spaces around a type dropped), ignoring case as AD does.
#
# Each finding is an error record made by src/adapters/Declaration.ps1's $script:DeclarationError,
# at the value that breaks the rule: a teams file value (File 0, as the other policy files' readers
# use) or a declaration's field. The caller sets the records' ADR and sorts them with its own.

$script:TeamOwnershipAd = 'the AD team'
$script:TeamOwnershipScopesFile = 'scopes.yaml'

# A distinguished name's RDNs, leaf first, each type and unescaped value lower-cased, as one string[];
# nothing when the text is not a distinguished name of single-valued RDNs.
$script:TeamOwnershipRdn = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $whole = '^(?:' + $script:LinkOrderFileNameRdn + ')+$'
    $parsed = [regex]::Match($DistinguishedName, $whole)

    if ($parsed.Success -and @($parsed.Groups['end'].Captures.Value) -notcontains '+') {
        $split = @(& $script:LinkOrderFileNameSplit -DistinguishedName $DistinguishedName)
        , [string[]]@($split | ForEach-Object -Process { ($_.Type + [char]1 + $_.Value).ToLowerInvariant() })
    }
}

# Whether the RDNs Inner name a scope inside or equal to the scope Outer names.
$script:TeamOwnershipWithin = {
    [CmdletBinding()]
    param ([string[]]$Inner, [string[]]$Outer)

    $gap = $Inner.Count - $Outer.Count
    $isWithin = $gap -ge 0

    for ($index = 0; $isWithin -and $index -lt $Outer.Count; $index++) {
        $isWithin = $Inner[$gap + $index] -ceq $Outer[$index]
    }

    $isWithin
}

# Whether the RDNs Inner name a scope inside or equal to any of the scopes in Outer.
$script:TeamOwnershipWithinAny = {
    [CmdletBinding()]
    param ([string[]]$Inner, [object[]]$Outer)

    $isWithinAny = $false

    foreach ($outerKey in $Outer) {
        if (-not $isWithinAny) {
            $isWithinAny = & $script:TeamOwnershipWithin -Inner $Inner -Outer ([string[]]$outerKey)
        }
    }

    $isWithinAny
}

# Each team as Team (the teams file's), Name, Prefix, and Scope and Exclude as the RDNs of each value
# that is a distinguished name.
$script:TeamOwnershipPrepared = {
    [CmdletBinding()]
    param ([object[]]$Team)

    foreach ($one in $Team) {
        $keys = @{}

        foreach ($list in @('Scopes', 'Exclude')) {
            $keys[$list] = [System.Collections.Generic.List[object]]::new()

            foreach ($value in @($one.$list)) {
                $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$value.Value)

                if ($null -ne $key) {
                    $keys[$list].Add($key)
                }
            }
        }

        [pscustomobject]@{
            Team    = $one
            Name    = [string]$one.Name.Value
            Prefix  = [string]$one.Prefix.Value
            Scope   = $keys['Scopes'].ToArray()
            Exclude = $keys['Exclude'].ToArray()
        }
    }
}

# The team owning a scope by its RDNs: the first whose subtrees hold it; nothing for the AD team.
$script:TeamOwnershipScopeOwner = {
    [CmdletBinding()]
    param ([object]$Key, [object[]]$Prepared)

    $scopeOwner = $null

    if ($null -ne $Key) {
        foreach ($one in $Prepared) {
            $isOwned = $null -eq $scopeOwner -and
            (& $script:TeamOwnershipWithinAny -Inner $Key -Outer $one.Scope) -and
            -not (& $script:TeamOwnershipWithinAny -Inner $Key -Outer $one.Exclude)

            if ($isOwned) {
                $scopeOwner = $one
            }
        }
    }

    $scopeOwner
}

# The team owning a definition by its name: the first whose prefix starts it; nothing for the AD team.
$script:TeamOwnershipDefinitionOwner = {
    [CmdletBinding()]
    param ([string]$Name, [object[]]$Prepared)

    $definitionOwner = $null

    foreach ($one in $Prepared) {
        if ($null -eq $definitionOwner -and $Name.StartsWith($one.Prefix, [System.StringComparison]::Ordinal)) {
            $definitionOwner = $one
        }
    }

    $definitionOwner
}

# A owner as messages name it.
$script:TeamOwnershipLabel = {
    [CmdletBinding()]
    param ([object]$Owner)

    if ($null -eq $Owner) {
        $script:TeamOwnershipAd
    } else {
        "team '$($Owner.Name)'"
    }
}

# 'the domain root' or 'the site' for such a scope's RDNs; nothing for an OU.
$script:TeamOwnershipHead = {
    [CmdletBinding()]
    param ([string[]]$Key)

    $dc = 'dc' + [char]1
    $notDc = @($Key | Where-Object -FilterScript { -not $_.StartsWith($dc, [System.StringComparison]::Ordinal) })
    $isSite = $Key.Count -ge 3 -and $Key[1] -ceq ('cn' + [char]1 + 'sites') -and
    $Key[2] -ceq ('cn' + [char]1 + 'configuration')

    if ($notDc.Count -eq 0) {
        'the domain root'
    } elseif ($isSite) {
        'the site'
    }
}

# The link order file name import gives a scope, by New-LinkOrderFileName; nothing for a scope it
# refuses (the same shape checks, made first so that nothing is thrown).
$script:TeamOwnershipFileName = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    if ($null -ne (& $script:TeamOwnershipRdn -DistinguishedName $DistinguishedName)) {
        $rdns = @(& $script:LinkOrderFileNameSplit -DistinguishedName $DistinguishedName)
        $isSite = $rdns.Count -ge 3 -and $rdns[0].Type -eq 'CN' -and $rdns[1].Type -eq 'CN' -and
        $rdns[1].Value -eq 'Sites' -and $rdns[2].Type -eq 'CN' -and $rdns[2].Value -eq 'Configuration'
        $isNamed = $true
        $inDomain = $false
        $start = 0

        if ($isSite) {
            $isNamed = (& $script:DefinitionNameNormal -Text $rdns[0].Value).Length -gt 0
            $start = 3
        }

        for ($index = $start; $index -lt $rdns.Count; $index++) {
            $rdn = $rdns[$index]

            if ($rdn.Type -eq 'DC') {
                $inDomain = $true
            } elseif ($rdn.Type -eq 'OU' -and -not $inDomain -and -not $isSite) {
                $isNamed = $isNamed -and (& $script:DefinitionNameNormal -Text $rdn.Value).Length -gt 0
            } else {
                $isNamed = $false
            }
        }

        if ($isNamed -and $inDomain) {
            New-LinkOrderFileName -DistinguishedName $DistinguishedName
        }
    }
}

# A finding at a teams file value.
$script:TeamOwnershipFileFinding = {
    [CmdletBinding()]
    param ([string]$Path, [object]$At, [string]$Location, [string]$Text)

    $errorArgs = @{
        File    = 0
        Path    = $Path
        Line    = $At.Line
        Column  = $At.Column
        Message = $Location + ': ' + $Text
    }
    & $script:DeclarationError @errorArgs
}

# A finding at a declaration's field.
$script:TeamOwnershipEntryFinding = {
    [CmdletBinding()]
    param ([object]$Declaration, [string[]]$Segment, [string]$Text)

    $location = & $script:DeclarationLocation -Content $Declaration.Content -Segment $Segment
    $position = & $script:DeclarationPosition -Root $Declaration.Root -Segment $Segment -Key $false
    $errorArgs = @{
        File    = $Declaration.File
        Path    = $Declaration.Path
        Line    = $position.Line
        Column  = $position.Column
        Message = $location + ': ' + $Text
    }
    & $script:DeclarationError @errorArgs
}

# The teams file's prefixes and subtrees: no prefix starts another team's, and no scope of one team
# is inside, equal to or holding a scope of another. Each at the later team's value.
$script:TeamOwnershipOverlap = {
    [CmdletBinding()]
    param ([object]$Owned, [object[]]$Prepared)

    $prefixRule = ', so a definition name could belong to both teams; no team''s prefix may start another''s'
    $overlapRule = ', so the two teams'' subtrees overlap; a scope belongs to one team, whatever either excludes'
    $ordinal = [System.StringComparison]::Ordinal

    for ($later = 1; $later -lt $Prepared.Count; $later++) {
        $second = $Prepared[$later]

        for ($earlier = 0; $earlier -lt $later; $earlier++) {
            $first = $Prepared[$earlier]
            $text = $null

            if ($second.Prefix.StartsWith($first.Prefix, $ordinal)) {
                $text = "'$($second.Prefix)' starts with the prefix '$($first.Prefix)' of team '$($first.Name)'"
            } elseif ($first.Prefix.StartsWith($second.Prefix, $ordinal)) {
                $text = "the prefix '$($first.Prefix)' of team '$($first.Name)' starts with '$($second.Prefix)'"
            }

            if ($null -ne $text) {
                $findingArgs = @{
                    Path     = $Owned.Path
                    At       = $second.Team.Prefix
                    Location = "teams.$($second.Name).prefix"
                    Text     = $text + $prefixRule
                }
                & $script:TeamOwnershipFileFinding @findingArgs
            }
        }

        $scopes = @($second.Team.Scopes)

        for ($index = 0; $index -lt $scopes.Count; $index++) {
            $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$scopes[$index].Value)

            for ($earlier = 0; $null -ne $key -and $earlier -lt $later; $earlier++) {
                $first = $Prepared[$earlier]

                foreach ($value in @($first.Team.Scopes)) {
                    $otherKey = & $script:TeamOwnershipRdn -DistinguishedName ([string]$value.Value)
                    $text = $null

                    if ($null -eq $otherKey) {
                        continue
                    } elseif (& $script:TeamOwnershipWithin -Inner $key -Outer $otherKey) {
                        $text = "is inside or equal to the scope '$($value.Value)' of team '$($first.Name)'"
                    } elseif (& $script:TeamOwnershipWithin -Inner $otherKey -Outer $key) {
                        $text = "holds the scope '$($value.Value)' of team '$($first.Name)'"
                    }

                    if ($null -ne $text) {
                        $findingArgs = @{
                            Path     = $Owned.Path
                            At       = $scopes[$index]
                            Location = "teams.$($second.Name).scopes[$($index + 1)]"
                            Text     = "'$($scopes[$index].Value)' $text" + $overlapRule
                        }
                        & $script:TeamOwnershipFileFinding @findingArgs
                    }
                }
            }
        }
    }
}

# The teams file's own scopes, excludes, pins and shared names: each scope and exclude recorded in
# the scopes file, each exclude inside its own team's scopes, each pin on a scope with a link order,
# and each shared name a GPO definition carrying no team's prefix.
$script:TeamOwnershipValue = {
    [CmdletBinding()]
    param ([object]$Owned, [object[]]$Prepared, [object]$Recorded, [object]$LinkScope, [object]$GpoName)

    foreach ($one in $Prepared) {
        foreach ($list in @('Scopes', 'Exclude')) {
            $values = @($one.Team.$list)

            for ($index = 0; $index -lt $values.Count; $index++) {
                $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$values[$index].Value)
                $findingArgs = @{
                    Path     = $Owned.Path
                    At       = $values[$index]
                    Location = "teams.$($one.Name).$($list.ToLowerInvariant())[$($index + 1)]"
                }

                if ($null -eq $key -or -not $Recorded.Contains($key -join [char]0)) {
                    $text = "'$($values[$index].Value)' is not a scope recorded in" +
                    " $script:TeamOwnershipScopesFile; team '$($one.Name)' can own or exclude only a" +
                    ' recorded scope'
                    & $script:TeamOwnershipFileFinding @findingArgs -Text $text
                }

                $isOutside = $list -ceq 'Exclude' -and $null -ne $key -and
                @($one.Scope | Where-Object -FilterScript {
                        $key.Count -gt $_.Count -and (& $script:TeamOwnershipWithin -Inner $key -Outer $_)
                    }).Count -eq 0

                if ($isOutside) {
                    $text = "'$($values[$index].Value)' is not inside a scope of team '$($one.Name)'; an exclude" +
                    ' can only carve a part out of the team''s own subtree'
                    & $script:TeamOwnershipFileFinding @findingArgs -Text $text
                }
            }
        }
    }

    $pins = @($Owned.Pins)

    for ($index = 0; $index -lt $pins.Count; $index++) {
        $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$pins[$index].Scope.Value)

        if ($null -eq $key -or -not $LinkScope.Contains($key -join [char]0)) {
            $pinOwner = & $script:TeamOwnershipScopeOwner -Key $key -Prepared $Prepared
            $owner = & $script:TeamOwnershipLabel -Owner $pinOwner
            $findingArgs = @{
                Path     = $Owned.Path
                At       = $pins[$index].Scope
                Location = "blockInheritance[$($index + 1)].scope"
                Text     = "'$($pins[$index].Scope.Value)' (owned by $owner) is pinned, but no link order has" +
                ' that scope; pin only a scope with a link order file'
            }
            & $script:TeamOwnershipFileFinding @findingArgs
        }
    }

    $shared = @($Owned.Shared)

    for ($index = 0; $index -lt $shared.Count; $index++) {
        $name = [string]$shared[$index].Value
        $findingArgs = @{ Path = $Owned.Path; At = $shared[$index]; Location = "shared[$($index + 1)]" }

        if (-not $GpoName.Contains($name)) {
            $text = "'$name' is no GPO definition; shared lists only the AD team's GPO definitions"
            & $script:TeamOwnershipFileFinding @findingArgs -Text $text
        }

        $prefixOwner = & $script:TeamOwnershipDefinitionOwner -Name $name -Prepared $Prepared

        if ($null -ne $prefixOwner) {
            $text = "'$name' carries the prefix '$($prefixOwner.Prefix)' of team '$($prefixOwner.Name)', so it" +
            ' is that team''s GPO; the AD team takes it over first, renaming it out of the prefix'
            & $script:TeamOwnershipFileFinding @findingArgs -Text $text
        }
    }
}

# One link order's rules: its file name, the GPOs it links, and its blockInheritance.
$script:TeamOwnershipLinkOrder = {
    [CmdletBinding()]
    param ([object]$Declaration, [object[]]$Prepared, [object]$Shared, [object]$Pin)

    $scope = [string]$Declaration.Content['scope']
    $key = & $script:TeamOwnershipRdn -DistinguishedName $scope
    $scopeOwner = & $script:TeamOwnershipScopeOwner -Key $key -Prepared $Prepared
    $owner = & $script:TeamOwnershipLabel -Owner $scopeOwner
    $expected = & $script:TeamOwnershipFileName -DistinguishedName $scope
    $name = [System.IO.Path]::GetFileNameWithoutExtension($Declaration.Path)
    $at = @{ Declaration = $Declaration }

    if ($null -eq $expected) {
        $text = 'with a teams file, a link order is named for its scope, and import makes no file name from' +
        " '$scope' (owned by $owner)"
        & $script:TeamOwnershipEntryFinding @at -Segment @('scope') -Text $text
    } elseif ($name -cne $expected) {
        $text = "with a teams file, a link order is named for its scope: '$scope' (owned by $owner) makes" +
        " '$expected.yaml', not '$name.yaml'"
        & $script:TeamOwnershipEntryFinding @at -Segment @('scope') -Text $text
    }

    $links = @($Declaration.Content['links'])

    for ($index = 0; $index -lt $links.Count; $index++) {
        # Another domain's GPO names no definition (project decision 439).
        if ($links[$index].Contains('domain')) {
            continue
        }

        $gpo = [string]$links[$index]['gpo']
        $gpoOwner = & $script:TeamOwnershipDefinitionOwner -Name $gpo -Prepared $Prepared
        $segment = @('links', [string]$index, 'gpo')
        $isOther = $null -eq $gpoOwner -or $null -eq $scopeOwner -or $gpoOwner.Name -cne $scopeOwner.Name

        if ($null -ne $scopeOwner -and $isOther -and -not $Shared.Contains($gpo)) {
            $gpoLabel = & $script:TeamOwnershipLabel -Owner $gpoOwner
            $text = "'$gpo' is a GPO of $gpoLabel not listed in shared; the link order of team" +
            " '$($scopeOwner.Name)' names only that team's GPOs and the shared ones"
            & $script:TeamOwnershipEntryFinding @at -Segment $segment -Text $text
        }

        if ($null -ne $gpoOwner -and $isOther) {
            $head = $null

            if ($null -ne $key) {
                $head = & $script:TeamOwnershipHead -Key $key
            }

            $text = "'$gpo' is a GPO of team '$($gpoOwner.Name)', linked at "

            if ($null -ne $head) {
                $text += "$head '$scope', which no team owns; the AD team takes the GPO over first, renaming it" +
                " out of the prefix '$($gpoOwner.Prefix)'"
            } else {
                $text += "'$scope', outside its subtrees ($owner owns that scope); a team's GPO is linked only" +
                ' inside its own subtrees, by any link order'
            }

            & $script:TeamOwnershipEntryFinding @at -Segment $segment -Text $text
        }
    }

    # A site's link order has no blockInheritance (project decision 303).
    if ($Declaration.Content.Contains('blockInheritance')) {
        $isBlocked = [bool]$Declaration.Content['blockInheritance']
        $pinned = $null

        if ($null -ne $key -and $Pin.ContainsKey($key -join [char]0)) {
            $pinned = $Pin[$key -join [char]0]
        }

        if ($null -ne $pinned -and $isBlocked -ne [bool]$pinned.Value.Value) {
            $given = ([string]$isBlocked).ToLowerInvariant()
            $wanted = ([string][bool]$pinned.Value.Value).ToLowerInvariant()
            $text = "is $given, but teams.yaml pins '$scope' (owned by $owner) to $wanted; a pinned scope's link" +
            ' order holds the pinned value'
            & $script:TeamOwnershipEntryFinding @at -Segment @('blockInheritance') -Text $text
        } elseif ($null -eq $pinned -and $isBlocked -and $null -ne $scopeOwner) {
            $text = "is true at '$scope', in the subtree of team '$($scopeOwner.Name)', with no pin; Block" +
            ' Inheritance in a team''s subtree is false unless the AD team pins it in teams.yaml'
            & $script:TeamOwnershipEntryFinding @at -Segment @('blockInheritance') -Text $text
        }
    }
}


function Test-TeamOwnership {
    <#
        .SYNOPSIS
            Checks a policy folder against its teams file's ownership rules.

        .DESCRIPTION
            Emits one error record per broken rule (project decision 512 items 5-7, 10, 15), each
            made by the declaration reader's $script:DeclarationError: File, Path, Line, Column,
            Message and Text ('file:line:column  message'), its Adr left for the caller to set.
            Each message names the rule in words and the owning team. Nothing when TeamsFile is
            null: without a teams file there are no teams (item 18).

            A GPO or WMI filter definition belongs to the team whose prefix starts its definition
            name; a scope to the team whose scopes hold it (inside or equal) and whose excludes do
            not; anything else to the AD team. Distinguished names compare RDN by RDN, escapes
            undone, ignoring case.

            At a teams file value (File 0): a team's prefix starting an earlier team's or started by
            it, equal included, at the later prefix; a scope of a team inside, equal to or holding a
            scope of an earlier team, whatever either excludes; a scope or exclude the scopes file
            does not record; an exclude not strictly inside one of its own team's scopes; a pin on a
            scope no link order has; a shared name that is no GPO definition, or that carries a
            team's prefix.

            At a declaration's field: a link order's scope: when its file name is not the one
            New-LinkOrderFileName gives the scope, or the scope gives none; a link's gpo: when a
            team's link order names a GPO neither the team's nor shared; a link's gpo: naming a
            team's GPO at a scope outside that team's subtrees, by any link order (a site or the
            domain root says the AD team must take it over by a rename out of the prefix first); a
            team's GPO's wmiFilter: naming another team's WMI filter; a link order's
            blockInheritance: true in a team's subtree with no pin, or differing from its scope's
            pin. A link to another domain's GPO is not checked.

        .PARAMETER TeamsFile
            The teams file, as Get-TeamsFile reads it; null when there is none.

        .PARAMETER ScopesFile
            The scopes file, as Get-ScopesFile reads it.

        .PARAMETER Entry
            The parsed declarations to check (File, Path, Root and Content each), those that passed
            their own checks. Their definition names are the GPO definitions shared may list.

        .EXAMPLE
            $findings = @(Test-TeamOwnership -TeamsFile $teams -ScopesFile $recorded -Entry $checked)

            Returns one error record per broken ownership rule, none when every rule holds.

        .LINK
            docs/prd/0039-team-ownership.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        # The teams file, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.TeamsFile')]
        [object]$TeamsFile,

        # The scopes file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.ScopesFile')]
        [object]$ScopesFile,

        # The parsed declarations.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Entry
    )

    process {
        if ($null -ne $TeamsFile) {
            $prepared = @(& $script:TeamOwnershipPrepared -Team @($TeamsFile.Teams))
            $ordinal = [System.StringComparer]::Ordinal
            $recordedKey = [System.Collections.Generic.HashSet[string]]::new($ordinal)
            $linkScope = [System.Collections.Generic.HashSet[string]]::new($ordinal)
            $gpoName = [System.Collections.Generic.HashSet[string]]::new($ordinal)
            $sharedName = [System.Collections.Generic.HashSet[string]]::new($ordinal)
            $pinByScope = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $gpos = [System.Collections.Generic.List[object]]::new()
            $linkOrders = [System.Collections.Generic.List[object]]::new()

            foreach ($recordedScope in @($ScopesFile.Scope)) {
                $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$recordedScope.DistinguishedName)

                if ($null -ne $key) {
                    $null = $recordedKey.Add($key -join [char]0)
                }
            }

            foreach ($declaration in $Entry) {
                $kind = [string]$declaration.Content['kind']

                if ($kind -ceq 'gpo') {
                    $gpos.Add($declaration)
                    $null = $gpoName.Add([System.IO.Path]::GetFileNameWithoutExtension($declaration.Path))
                } elseif ($kind -ceq 'link-order') {
                    $linkOrders.Add($declaration)
                    $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$declaration.Content['scope'])

                    if ($null -ne $key) {
                        $null = $linkScope.Add($key -join [char]0)
                    }
                }
            }

            foreach ($value in @($TeamsFile.Shared)) {
                $null = $sharedName.Add([string]$value.Value)
            }

            foreach ($pinned in @($TeamsFile.Pins)) {
                $key = & $script:TeamOwnershipRdn -DistinguishedName ([string]$pinned.Scope.Value)

                if ($null -ne $key -and -not $pinByScope.ContainsKey($key -join [char]0)) {
                    $pinByScope.Add($key -join [char]0, $pinned)
                }
            }

            & $script:TeamOwnershipOverlap -Owned $TeamsFile -Prepared $prepared
            $valueArgs = @{
                Owned     = $TeamsFile
                Prepared  = $prepared
                Recorded  = $recordedKey
                LinkScope = $linkScope
                GpoName   = $gpoName
            }
            & $script:TeamOwnershipValue @valueArgs

            foreach ($declaration in $linkOrders) {
                $linkArgs = @{
                    Declaration = $declaration
                    Prepared    = $prepared
                    Shared      = $sharedName
                    Pin         = $pinByScope
                }
                & $script:TeamOwnershipLinkOrder @linkArgs
            }

            foreach ($declaration in $gpos) {
                if ($declaration.Content.Contains('wmiFilter')) {
                    $name = [System.IO.Path]::GetFileNameWithoutExtension($declaration.Path)
                    $filter = [string]$declaration.Content['wmiFilter']
                    $gpoOwner = & $script:TeamOwnershipDefinitionOwner -Name $name -Prepared $prepared
                    $filterOwner = & $script:TeamOwnershipDefinitionOwner -Name $filter -Prepared $prepared
                    $isOther = $null -ne $gpoOwner -and $null -ne $filterOwner -and
                    $filterOwner.Name -cne $gpoOwner.Name

                    if ($isOther) {
                        $text = "'$filter' is a WMI filter of team '$($filterOwner.Name)'; the GPO '$name' of" +
                        " team '$($gpoOwner.Name)' uses only its own or the AD team's WMI filters"
                        $findingArgs = @{ Declaration = $declaration; Segment = @('wmiFilter'); Text = $text }
                        & $script:TeamOwnershipEntryFinding @findingArgs
                    }
                }
            }
        }
    }
}
