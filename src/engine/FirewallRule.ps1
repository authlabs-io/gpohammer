# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Firewall rules - PRD-0017, decisions 242 to 246 and 250 to 254.
#
# The value layer over the firewall rule string codec: each rule under WindowsFirewall\FirewallRules
# in the words of GPMC's rule dialog (decisions 243 and 250), and back to the fields GPMC writes, in
# its order (decision 254 item 3: the ranks in src/data/firewall.json, fields sharing a rank in
# declared order). Pure: principals are named from the SID-to-name map the adapter built (ADR-0009
# rule 8), app packages from the run machine's AppContainer mappings (decision 252).
#
# A rule's words are its declaration, as a definition holds it: an ordered dictionary keyed in
# $script:FirewallRuleKeyOrder, principals as { sid, name }. Rules have no ID in a definition; a
# declared rule pairs with a held one by its meaning, the sorted fields it writes (decision 242).

$script:FirewallRuleAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:FirewallRulePrincipalAdr = 'docs/adr/0009-security-template-settings.md'
$script:FirewallRuleData = $script:FirewallRuleStringData
$script:FirewallRuleList = @{ In = 'inboundRules'; Out = 'outboundRules' }
$script:FirewallRuleKeyOrder = [string[]]@(
    'predefined', 'name', 'description', 'group', 'enabled', 'action', 'secure', 'program', 'service',
    'applicationPackages', 'applicationPackageSid', 'protocol', 'icmpTypes', 'localPorts', 'remotePorts',
    'localIpAddresses', 'remoteIpAddresses', 'profiles', 'interfaceTypes', 'edgeTraversal', 'localPrincipals',
    'remoteComputers', 'remoteUsers', 'owner', 'localOnlyMapping', 'looseSourceMapping'
)
$script:FirewallRuleOnce = [HashSet[string]]::new([string[]]@(
        'Action', 'Active', 'Dir', 'Protocol', 'App', 'Svc', 'Name', 'Desc', 'AppPkgId', 'LUAuth', 'RMauth',
        'RUAuth', 'EmbedCtxt', 'Edge', 'Defer', 'Security', 'Security2_9', 'Security2', 'Platform2', 'LUOwn',
        'LOM', 'LSM'),
    [StringComparer]::Ordinal)
$script:FirewallRuleRank = [Dictionary[string, int]]::new([StringComparer]::Ordinal)

foreach ($fieldRow in $script:FirewallRuleData.fields) {
    $script:FirewallRuleRank[$fieldRow.name] = [int]$fieldRow.rank
}

$script:FirewallRuleGuidPattern = '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
$script:FirewallRulePackagePattern = '^S-1-15-2(-\d+){7}$'
$script:FirewallRuleSddlPattern = '^O:LSD:(\((A|D);;CC;;;S-1-\d+(-\d+)+\))+$'
$script:FirewallRuleNewest = [version]$script:FirewallRuleData.ruleVersion.Substring(1)
$script:FirewallRulePackagesOnly = 'applyToApplicationPackagesOnly'
$script:FirewallRuleServicesOnly = 'applyToServicesOnly'
$script:FirewallRuleLeftOut = @('any', 'all', 'notConfigured')
$script:FirewallRulePrincipalField = [ordered]@{}

foreach ($principalRow in $script:FirewallRuleData.principals) {
    $script:FirewallRulePrincipalField[$principalRow.word] = $principalRow.field
}

$script:FirewallRulePlatformReason = 'carries a Platform condition, which GPMC drops on any edit; apply ' +
'rewrites the rule under the same ID without it'

# One rule-string field.
$script:FirewallRulePair = {
    [CmdletBinding()]
    param ([string]$Name, [string]$Value)

    [pscustomobject]@{ PSTypeName = 'GpoHammer.FirewallRuleStringField'; Name = $Name; Value = $Value }
}

# Throws a firewall rule refusal.
$script:FirewallRuleRefuse = {
    [CmdletBinding()]
    param ([Parameter(Mandatory)][string]$Code, [string]$Text, [string]$Category)

    throw [GpoHammerException]::new($Text, $Category, $script:FirewallRuleAdr, $Code, $null)
}

# The SID Windows derives for an app package from its family name (decision 250): SHA-256 of the
# lower-cased name in UTF-16LE, its first 28 bytes as seven unsigned 32-bit numbers.
$script:FirewallRulePackageSid = {
    [CmdletBinding()]
    param ([string]$FamilyName)

    $bytes = [System.Text.Encoding]::Unicode.GetBytes($FamilyName.ToLowerInvariant())
    $hash = [System.Security.Cryptography.SHA256]::HashData($bytes)
    $parts = for ($at = 0; $at -lt 28; $at += 4) { [System.BitConverter]::ToUInt32($hash, $at) }
    'S-1-15-2-' + ($parts -join '-')
}

# An IPv4 mask for a prefix length, as GPMC stores a subnet.
$script:FirewallRuleMask = {
    [CmdletBinding()]
    param ([int]$Length)

    $all = [uint64]4294967295
    $bits = if ($Length -eq 0) { [uint64]0 } else { ($all -shl (32 - $Length)) -band $all }
    (@(24, 16, 8, 0) | ForEach-Object -Process { ($bits -shr $_) -band 255 }) -join '.'
}

# One address's family: 4, 6, or 0 when the text is not one address.
$script:FirewallRuleFamily = {
    [CmdletBinding()]
    param ([string]$Part)

    $parsed = $null

    if ($Part -match '^\d{1,3}(\.\d{1,3}){3}$' -and [ipaddress]::TryParse($Part, [ref]$parsed)) {
        4
    } elseif ($Part.Contains(':') -and -not $Part.Contains('%') -and
        [ipaddress]::TryParse($Part, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        6
    } else {
        0
    }
}

# A literal address as a scope list holds it: an address, a range 'a-b', or a subnet. Returns its
# Family, Word (declared: an IPv4 subnet as a prefix length) and Value (stored: an IPv4 subnet as a
# mask, probe-fw-03); $null when the text is not one. Stored says which form Text is in.
$script:FirewallRuleLiteral = {
    [CmdletBinding()]
    param ([string]$Text, [bool]$Stored)

    $family = 0
    $word = $Text
    $value = $Text
    $slash = $Text.IndexOf('/')

    if ($Text.Contains('-')) {
        $ends = $Text.Split('-')
        $low = if ($ends.Count -eq 2) { & $script:FirewallRuleFamily -Part $ends[0] } else { 0 }

        if ($low -ne 0 -and $low -eq (& $script:FirewallRuleFamily -Part $ends[1])) {
            $family = $low
        }
    } elseif ($slash -gt 0) {
        $base = $Text.Substring(0, $slash)
        $length = $Text.Substring($slash + 1)
        $baseFamily = & $script:FirewallRuleFamily -Part $base

        if ($baseFamily -eq 6 -and $length -match '^\d{1,3}$' -and [int]$length -le 128) {
            $family = 6
        } elseif ($baseFamily -eq 4 -and $Stored) {
            foreach ($prefix in 0..32) {
                if ((& $script:FirewallRuleMask -Length $prefix) -ceq $length) {
                    $family = 4
                    $word = "$base/$prefix"
                }
            }
        } elseif ($baseFamily -eq 4 -and $length -match '^\d{1,2}$' -and [int]$length -le 32) {
            $family = 4
            $value = $base + '/' + (& $script:FirewallRuleMask -Length ([int]$length))
        }
    } else {
        $family = & $script:FirewallRuleFamily -Part $Text
    }

    if ($family -ne 0) {
        [pscustomobject]@{ Family = $family; Word = $word; Value = $value }
    }
}

# A declared text field: a string with no '|', null or line break, which the rule string could not
# hold.
$script:FirewallRuleText = {
    [CmdletBinding()]
    param ([object]$Value, [string]$TextWhere)

    if ($Value -isnot [string] -or $Value.Length -eq 0) {
        & $script:FirewallRuleRefuse -Code 'fw.declared' -Text "$TextWhere is not text" -Category 'Schema'
    }

    if ($Value.Contains('|') -or $Value.IndexOfAny([char[]]@([char]0, "`r", "`n")) -ge 0) {
        $text = "$TextWhere holds a '|', a null or a line break"
        & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
    }

    $Value
}

# One rule's local or remote ports, in declared order: Word, the entries as text; Pair, their
# fields (a port LPort, a range LPort2_10, a keyword its fields, decision 250).
$script:FirewallRulePortPair = {
    [CmdletBinding()]
    param ([object[]]$Port, [string]$Side, [string]$PortWhere)

    $field = if ($Side -ceq 'local') { 'LPort' } else { 'RPort' }
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
    $words = [List[object]]::new()
    $pairs = [List[object]]::new()
    $offered = @($script:FirewallRuleData.portKeywords | Where-Object -FilterScript {
            $null -ne $_.PSObject.Properties[$Side]
        })

    foreach ($entry in $Port) {
        $text = $null

        if ($entry -is [int] -or $entry -is [long] -or $entry -is [string]) {
            $text = [string]$entry
        }

        if ($null -eq $text -or -not $seen.Add($text)) {
            $text = "$PortWhere holds '$entry' twice or not as text"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        $keyword = @($offered | Where-Object -Property word -CEQ -Value $text)

        if ($text -match '^\d{1,5}$' -and [int]$text -le 65535) {
            $pairs.Add((& $script:FirewallRulePair -Name $field -Value $text))
        } elseif ($text -match '^(\d{1,5})-(\d{1,5})$' -and [int]$Matches[1] -le [int]$Matches[2] -and
            [int]$Matches[2] -le 65535) {
            $pairs.Add((& $script:FirewallRulePair -Name "${field}2_10" -Value $text))
        } elseif ($keyword.Count -eq 1) {
            foreach ($stored in $keyword[0].$Side) {
                $pairs.Add((& $script:FirewallRulePair -Name $stored[0] -Value $stored[1]))
            }
        } else {
            $words = @($offered.word) -join ', '
            $text = "$PortWhere holds '$text': not a port, a range such as '8000-8010', or one of $words"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        $words.Add($text)
    }

    [pscustomobject]@{ Word = $words.ToArray(); Pair = $pairs.ToArray() }
}

# One rule's local or remote addresses: Word, the entries as declared; Pair, their fields in GPMC's
# order (probe-fw-03, -06): the v1 sets to RA4 then RA6, the literal IPv4 then IPv6 addresses, then
# each later family of sets to its IPv4 field then its IPv6 field. A set is remote only.
$script:FirewallRuleAddressPair = {
    [CmdletBinding()]
    param ([object[]]$Address, [string]$Side, [string]$AddressWhere)

    $sets = [HashSet[string]]::new([StringComparer]::Ordinal)
    $literal = [List[object]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pairs = [List[object]]::new()

    foreach ($entry in $Address) {
        if ($entry -isnot [string] -or -not $seen.Add($entry)) {
            $text = "$AddressWhere holds '$entry' twice or not as text"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        $set = @($script:FirewallRuleData.addressSets | Where-Object -Property word -CEQ -Value $entry)

        if ($set.Count -eq 1 -and $Side -ceq 'remote') {
            $null = $sets.Add($entry)
        } elseif ($set.Count -eq 1) {
            $text = "$AddressWhere holds '$entry', a predefined set of computers, which GPMC offers for remote " +
            'addresses only'
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        } else {
            $one = & $script:FirewallRuleLiteral -Text $entry -Stored $false

            if ($null -eq $one) {
                $words = @($script:FirewallRuleData.addressSets.word) -join ', '
                $text = "$AddressWhere holds '$entry': not an address, a range, a subnet such as '10.0.0.0/8', " +
                "or (remote only) one of $words"
                & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            $literal.Add($one)
        }
    }

    $prefix = if ($Side -ceq 'local') { 'LA' } else { 'RA' }
    $families = [List[object]]::new()

    if ($Side -ceq 'local') {
        $families.Add([pscustomobject]@{ v4 = 'LA4'; v6 = 'LA6' })
    }

    foreach ($row in $script:FirewallRuleData.addressSets) {
        if ($Side -ceq 'remote' -and @($families | Where-Object -Property v4 -CEQ -Value $row.v4).Count -eq 0) {
            $families.Add([pscustomobject]@{ v4 = $row.v4; v6 = $row.v6 })
        }
    }

    foreach ($family in $families) {
        $inFamily = @($script:FirewallRuleData.addressSets | Where-Object -FilterScript {
                $_.v4 -ceq $family.v4 -and $sets.Contains($_.word)
            })

        foreach ($fieldName in $family.v4, $family.v6) {
            foreach ($set in $inFamily) {
                $pairs.Add((& $script:FirewallRulePair -Name $fieldName -Value $set.stored))
            }
        }

        if ($family.v4 -ceq "${prefix}4") {
            foreach ($number in 4, 6) {
                foreach ($one in @($literal | Where-Object -Property Family -EQ -Value $number)) {
                    $pairs.Add((& $script:FirewallRulePair -Name "$prefix$number" -Value $one.Value))
                }
            }
        }
    }

    [pscustomobject]@{ Word = [object[]]@($Address); Pair = $pairs.ToArray() }
}

# One rule's ICMP types (decision 243): Word, the entries as declared; Pair, the named types in
# ascending number, then the custom rows in declared order, as GPMC writes them (probe-fw-05).
$script:FirewallRuleIcmpPair = {
    [CmdletBinding()]
    param ([object[]]$Type, [string]$Protocol, [int]$Number, [string]$IcmpWhere)

    $field = $script:FirewallRuleData.icmpProtocols."$Number"
    $named = [SortedSet[int]]::new()
    $custom = [List[string]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
    $words = [List[object]]::new()

    foreach ($entry in $Type) {
        if ($entry -is [string]) {
            $row = @($script:FirewallRuleData.icmpTypes | Where-Object -FilterScript {
                    $_.word -ceq $entry -and $null -ne $_.PSObject.Properties[$Protocol]
                })

            if ($row.Count -ne 1) {
                $text = "$IcmpWhere holds '$entry', which $Protocol has no type for"
                & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            $stored = "$($row[0].$Protocol):*"
            $null = $named.Add([int]$row[0].$Protocol)
            $words.Add($entry)
        } elseif ($entry -is [System.Collections.IDictionary]) {
            $typeValue = $entry['type']
            $codeValue = $entry['code']
            $isByte = {
                param ([object]$Value)
                ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -le 255
            }
            $extraKeys = @($entry.Keys | Where-Object -FilterScript { $_ -cnotin 'type', 'code' })
            $wellFormed = $extraKeys.Count -eq 0 -and
            (& $isByte -Value $typeValue) -and ($codeValue -ceq 'any' -or (& $isByte -Value $codeValue))

            if (-not $wellFormed) {
                $text = "$IcmpWhere holds a custom row that is not { type: 0-255, code: 0-255 or any }"
                & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            $code = if ($codeValue -ceq 'any') { '*' } else { [string]$codeValue }
            $stored = "${typeValue}:$code"
            $namedRow = @($script:FirewallRuleData.icmpTypes | Where-Object -FilterScript {
                    $null -ne $_.PSObject.Properties[$Protocol] -and [int]$_.$Protocol -eq $typeValue
                })

            if ($code -ceq '*' -and $namedRow.Count -eq 1) {
                $text = "$IcmpWhere holds type $typeValue with code any, which is '$($namedRow[0].word)'; " +
                'declare that'
                & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            $custom.Add($stored)
            $words.Add([ordered]@{ type = [int]$typeValue; code = $codeValue })
        } else {
            $text = "$IcmpWhere holds '$entry', not a type name or a custom row"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        if (-not $seen.Add($stored)) {
            $text = "$IcmpWhere lists $stored twice"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }
    }

    $pairs = @(
        foreach ($one in $named) { & $script:FirewallRulePair -Name $field -Value "${one}:*" }
        foreach ($one in $custom) { & $script:FirewallRulePair -Name $field -Value $one }
    )

    [pscustomobject]@{ Word = $words.ToArray(); Pair = $pairs }
}

# One rule's principals tab (decision 250, ADR-0009): Word, { authorized, exceptions } of
# { sid, name } as declared; Pair, the field's SDDL, an allow entry per authorized principal then a
# deny entry per exception.
$script:FirewallRulePrincipalPair = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$Field, [string]$PrincipalWhere)

    $map = [System.Collections.IDictionary]
    $extra = @(if ($Declaration -is $map) {
            $Declaration.Keys | Where-Object -FilterScript { $_ -cnotin 'authorized', 'exceptions' }
        })

    if ($Declaration -isnot $map -or $extra.Count -gt 0 -or $Declaration.Count -eq 0) {
        $text = "$PrincipalWhere is not { authorized, exceptions }, lists of { sid, name }"
        & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
    }

    $word = [ordered]@{}
    $sddl = [System.Text.StringBuilder]::new('O:LSD:')
    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($list in @(@('authorized', 'A'), @('exceptions', 'D'))) {
        if (-not $Declaration.Contains($list[0])) {
            continue
        }

        $entries = $Declaration[$list[0]]

        if ($entries -isnot [System.Collections.IList] -or $entries.Count -eq 0) {
            $text = "$PrincipalWhere.$($list[0]) is not a list of principals"
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        $word[$list[0]] = @(foreach ($entry in $entries) {
                $sid = if ($entry -is $map) { [string]$entry['sid'] } else { '' }

                if ($sid.Length -eq 0) {
                    $text = "$PrincipalWhere.$($list[0]) holds a principal with no SID; the field stores SIDs"
                    & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
                }

                $principal = New-Principal -Sid $sid -Name ([string]$entry['name'])

                if (-not $seen.Add($principal.Sid)) {
                    $text = "$PrincipalWhere lists $($principal.Sid) twice"
                    & $script:FirewallRuleRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
                }

                $null = $sddl.Append("($($list[1]);;CC;;;$($principal.Sid))")
                [ordered]@{ sid = $principal.Sid; name = $principal.Name }
            })
    }

    [pscustomobject]@{ Word = $word; Pair = @(& $script:FirewallRulePair -Name $Field -Value $sddl.ToString()) }
}

# What a rule is compared by (decision 254 item 5): the fields it writes, sorted, Platform left out.
$script:FirewallRuleMeaning = {
    [CmdletBinding()]
    param ([object[]]$Field)

    $texts = [List[string]]::new()

    foreach ($one in $Field) {
        if ($one.Name -cnotlike 'Platform*') {
            $texts.Add($one.Name + '=' + $one.Value)
        }
    }

    $texts.Sort([StringComparer]::Ordinal)
    $texts -join '|'
}

# A held rule string's fields in GPMC's dialog words: Direction, Rule (the declaration import
# writes), Platform (whether it carries one) and DeadSid (the principals left out). Refused, Category
# Precondition: anything no probe captured, and a principals tab whose every authorized SID is dead
# (decision 254 item 8).
$script:FirewallRuleWords = {
    [CmdletBinding()]
    param ([object[]]$Field, [string]$Id, [Dictionary[string, object]]$Names,
        [System.Collections.IDictionary]$Mapping, [string]$WordsWhere)

    $refuseHeld = {
        param ([Parameter(Mandatory)][string]$Code, [string]$Problem)
        $text = "$WordsWhere $Problem"
        throw [GpoHammerException]::new($text, 'Precondition', $script:FirewallRuleAdr, $Code, $null)
    }
    $value = [Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $counted = [Dictionary[string, int]]::new([StringComparer]::Ordinal)

    foreach ($one in $Field) {
        $counted[$one.Name] = 1 + $(if ($counted.ContainsKey($one.Name)) { $counted[$one.Name] } else { 0 })
        $value[$one.Name] = $one.Value

        if ($script:FirewallRuleOnce.Contains($one.Name) -and $counted[$one.Name] -gt 1) {
            & $refuseHeld -Code 'fw.field-twice' "holds $($one.Name) twice, which no probe captured"
        }
    }

    $single = {
        param ([string]$Name)
        if ($value.ContainsKey($Name)) { $value[$Name] }
    }
    $rule = @{}

    foreach ($name in 'Name', 'Active', 'Action', 'Dir') {
        if ($null -eq (& $single -Name $name)) {
            & $refuseHeld -Code 'fw.field-missing' "has no $name field"
        }
    }

    $direction = & $single -Name 'Dir'

    if ($direction -cnotin 'In', 'Out') {
        & $refuseHeld -Code 'fw.direction' "has Dir=$direction, not In or Out"
    }

    if ($Id -notmatch $script:FirewallRuleGuidPattern) {
        $rule.predefined = $Id
    }

    $rule.name = & $single -Name 'Name'

    switch ($value['Active']) {
        'TRUE' { $rule.enabled = $true }
        'FALSE' { $rule.enabled = $false }
        default { & $refuseHeld -Code 'fw.active' "has Active=$($value['Active']), not TRUE or FALSE" }
    }

    foreach ($pairing in @(@('Desc', 'description'), @('EmbedCtxt', 'group'), @('App', 'program'))) {
        $text = & $single -Name $pairing[0]

        if ($null -ne $text) {
            $rule[$pairing[1]] = $text
        }
    }

    $service = & $single -Name 'Svc'

    if ($null -ne $service) {
        $rule.service = if ($service -ceq '*') { $script:FirewallRuleServicesOnly } else { $service }
    }

    # Action, with Allow if secure (decision 250): Security says how; ByPass is override block rules.
    $security = & $single -Name 'Security'
    $require = $null

    if ($null -ne $security) {
        $stored = @(foreach ($name in 'Security', 'Security2_9', 'Security2') {
                if ($value.ContainsKey($name)) { "$name=$($value[$name])" }
            }) -join '|'
        $row = @($script:FirewallRuleData.security | Where-Object -FilterScript {
                (@($_.stored | ForEach-Object -Process { $_[0] + '=' + $_[1] }) -join '|') -ceq $stored
            })

        if ($row.Count -ne 1) {
            & $refuseHeld -Code 'fw.security' "holds the security fields $stored, which no probe captured"
        }

        $require = $row[0].word
    } elseif ($value.ContainsKey('Security2_9') -or $value.ContainsKey('Security2')) {
        & $refuseHeld -Code 'fw.security' (
            'holds Security2_9 or Security2 without Security, which no probe captured')
    }

    switch ($value['Action']) {
        'Allow' {
            $rule.action = 'allowTheConnection'

            if ($null -ne $require) {
                $rule.action = 'allowTheConnectionIfItIsSecure'
            }
        }
        'Block' { $rule.action = 'blockTheConnection' }
        'ByPass' { $rule.action = 'allowTheConnectionIfItIsSecure' }
        default { & $refuseHeld -Code 'fw.action' "has Action=$($value['Action']), which no probe captured" }
    }

    if ($null -ne $require -and $rule.action -cne 'allowTheConnectionIfItIsSecure') {
        & $refuseHeld -Code 'fw.security' 'blocks the connection and requires security, which no probe captured'
    }

    if ($value['Action'] -ceq 'ByPass' -and $null -eq $require) {
        & $refuseHeld -Code 'fw.security' 'has Action=ByPass without Security, which no probe captured'
    }

    if ($null -ne $require) {
        $rule.secure = [ordered]@{ require = $require }

        if ($value['Action'] -ceq 'ByPass') {
            $rule.secure.overrideBlockRules = $true
        }
    }

    $protocolText = & $single -Name 'Protocol'
    $protocolWord = $null

    if ($null -ne $protocolText) {
        if ($protocolText -notmatch '^\d{1,3}$' -or [int]$protocolText -gt 255) {
            & $refuseHeld -Code 'fw.protocol' "has Protocol=$protocolText, not a protocol number"
        }

        $protocolNumber = [int]$protocolText
        $row = @($script:FirewallRuleData.protocols | Where-Object -Property number -EQ -Value $protocolNumber)
        $protocolWord = if ($row.Count -eq 1) { $row[0].word } else { $null }
        $rule.protocol = if ($null -ne $protocolWord) { $protocolWord } else { [int]$protocolText }
    }

    # Ports, ICMP, addresses, profiles and interface types, each in stored order.
    $keywordOf = [Dictionary[string, object]]::new([StringComparer]::Ordinal)

    foreach ($row in $script:FirewallRuleData.portKeywords) {
        foreach ($portSide in 'local', 'remote') {
            if ($null -ne $row.PSObject.Properties[$portSide]) {
                foreach ($stored in $row.$portSide) {
                    $keywordOf[$stored[0] + '=' + $stored[1]] = [pscustomobject]@{
                        Word = $row.word; Side = $portSide; Count = @($row.$portSide).Count
                    }
                }
            }
        }
    }

    $ports = @{ local = [List[object]]::new(); remote = [List[object]]::new() }
    $keywordSeen = [Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $icmp = [List[object]]::new()
    $addresses = @{ local = [List[object]]::new(); remote = [List[object]]::new() }
    $setSeen = [Dictionary[string, List[string]]]::new([StringComparer]::Ordinal)
    $profiles = [HashSet[string]]::new([StringComparer]::Ordinal)
    $interfaces = [HashSet[string]]::new([StringComparer]::Ordinal)
    $platform = $false

    foreach ($one in $Field) {
        $pairText = $one.Name + '=' + $one.Value

        if ($one.Name -cmatch '^(L|R)Port(2_10|2_20)?$') {
            $portSide = if ($one.Name.StartsWith('L')) { 'local' } else { 'remote' }
            $keyword = $null
            $found = $keywordOf.TryGetValue($pairText, [ref]$keyword)

            if ($found -and $keyword.Side -ceq $portSide) {
                $before = 0
                $null = $keywordSeen.TryGetValue($pairText, [ref]$before)
                $keywordSeen[$pairText] = $before + 1

                if (-not $ports[$portSide].Contains($keyword.Word)) {
                    $ports[$portSide].Add($keyword.Word)
                }
            } elseif ($one.Name -cmatch 'Port$' -and $one.Value -match '^\d{1,5}$') {
                $ports[$portSide].Add($one.Value)
            } elseif ($one.Name -cmatch 'Port2_10$' -and $one.Value -match '^\d{1,5}-\d{1,5}$') {
                $ports[$portSide].Add($one.Value)
            } else {
                & $refuseHeld -Code 'fw.port' "holds $pairText, which no probe captured"
            }
        } elseif ($one.Name -cmatch '^ICMP[46]$') {
            $want = if ($one.Name -ceq 'ICMP4') { 'icmpv4' } else { 'icmpv6' }

            if ($protocolWord -cne $want -or $one.Value -notmatch '^(\d{1,3}):(\d{1,3}|\*)$') {
                & $refuseHeld -Code 'fw.icmp' "holds $pairText, which no probe captured for protocol $protocolText"
            }

            $typeNumber = [int]$Matches[1]
            $codeText = $Matches[2]
            $named = @($script:FirewallRuleData.icmpTypes | Where-Object -FilterScript {
                    $null -ne $_.PSObject.Properties[$want] -and [int]$_.$want -eq $typeNumber
                })

            if ($codeText -ceq '*' -and $named.Count -eq 1) {
                $icmp.Add($named[0].word)
            } else {
                $icmpCode = if ($codeText -ceq '*') { 'any' } else { [int]$codeText }
                $icmp.Add([ordered]@{ type = $typeNumber; code = $icmpCode })
            }
        } elseif ($one.Name -cmatch '^(L|R)A(4|6|42|62|43|63)$') {
            $set = @($script:FirewallRuleData.addressSets | Where-Object -FilterScript {
                    $_.stored -ceq $one.Value -and ($_.v4 -ceq $one.Name -or $_.v6 -ceq $one.Name)
                })

            if ($set.Count -eq 1) {
                if (-not $setSeen.ContainsKey($set[0].word)) {
                    $setSeen[$set[0].word] = [List[string]]::new()
                }

                $setSeen[$set[0].word].Add($one.Name)
                continue
            }

            $literal = & $script:FirewallRuleLiteral -Text $one.Value -Stored $true
            $family = if ($one.Name.EndsWith('6')) { 6 } else { 4 }

            if ($one.Name.Length -ne 3 -or $null -eq $literal -or $literal.Family -ne $family) {
                & $refuseHeld -Code 'fw.address' "holds $pairText, which no probe captured"
            }

            $scopeSide = if ($one.Name.StartsWith('L')) { 'local' } else { 'remote' }
            $addresses[$scopeSide].Add($literal.Word)
        } elseif ($one.Name -ceq 'Profile' -or $one.Name -ceq 'IFType') {
            $table = if ($one.Name -ceq 'Profile') { $script:FirewallRuleData.profiles } else {
                $script:FirewallRuleData.interfaceTypes
            }
            $row = @($table | Where-Object -Property stored -CEQ -Value $one.Value)
            $added = $row.Count -eq 1 -and $(if ($one.Name -ceq 'Profile') { $profiles.Add($row[0].word) } else {
                    $interfaces.Add($row[0].word)
                })

            if (-not $added) {
                & $refuseHeld -Code 'fw.profile-or-interface' (
                    "holds $pairText twice or as a value no probe captured")
            }
        } elseif ($one.Name -cin 'Platform', 'Platform2') {
            $platform = $true
        }
    }

    foreach ($pair in $keywordSeen.GetEnumerator()) {
        $keyword = $keywordOf[$pair.Key]
        $complete = @($keywordOf.GetEnumerator() | Where-Object -FilterScript {
                $_.Value.Word -ceq $keyword.Word -and $_.Value.Side -ceq $keyword.Side -and
                -not $keywordSeen.ContainsKey($_.Key)
            }).Count -eq 0

        if ($pair.Value -ne 1 -or -not $complete) {
            & $refuseHeld -Code 'fw.port' (
                "holds part of the port keyword $($keyword.Word), which no probe captured")
        }
    }

    foreach ($pair in $setSeen.GetEnumerator()) {
        $set = @($script:FirewallRuleData.addressSets | Where-Object -Property word -CEQ -Value $pair.Key)[0]
        $both = $pair.Value.Count -eq 2 -and $pair.Value.Contains($set.v4) -and $pair.Value.Contains($set.v6)

        if (-not $both) {
            $problem = "holds the address set $($set.stored) other than once in each of $($set.v4) and $($set.v6)"
            & $refuseHeld -Code 'fw.address' $problem
        }
    }

    foreach ($portSide in 'local', 'remote') {
        if ($ports[$portSide].Count -gt 0) {
            $rule["${portSide}Ports"] = $ports[$portSide].ToArray()
        }
    }

    if ($icmp.Count -gt 0) {
        $rule.icmpTypes = $icmp.ToArray()
    }

    foreach ($scopeSide in 'local', 'remote') {
        $words = @(
            foreach ($set in $script:FirewallRuleData.addressSets) {
                if ($scopeSide -ceq 'remote' -and $setSeen.ContainsKey($set.word)) { $set.word }
            }
            $addresses[$scopeSide]
        )

        if ($words.Count -gt 0) {
            $rule["${scopeSide}IpAddresses"] = $words
        }
    }

    foreach ($pairing in @(@('profiles', $profiles, $script:FirewallRuleData.profiles),
            @('interfaceTypes', $interfaces, $script:FirewallRuleData.interfaceTypes))) {
        $words = @($pairing[2].word | Where-Object -FilterScript { $pairing[1].Contains($_) })

        if ($words.Count -gt 0) {
            $rule[$pairing[0]] = $words
        }
    }

    # App packages (decision 252): named from the run machine's mappings when the name derives the SID.
    $package = & $single -Name 'AppPkgId'

    if ($package -ceq '*') {
        $rule.applicationPackages = $script:FirewallRulePackagesOnly
    } elseif ($null -ne $package) {
        if ($package -notmatch $script:FirewallRulePackagePattern) {
            & $refuseHeld -Code 'fw.package' "has AppPkgId=$package, not an app package SID"
        }

        $moniker = $null

        foreach ($entry in $Mapping.GetEnumerator()) {
            if ([string]::Equals([string]$entry.Key, $package, [StringComparison]::OrdinalIgnoreCase)) {
                $moniker = [string]$entry.Value
            }
        }

        $derived = if ($null -ne $moniker) { & $script:FirewallRulePackageSid -FamilyName $moniker }

        if ($null -ne $moniker -and $derived -eq $package) {
            $rule.applicationPackages = $moniker
        } else {
            $rule.applicationPackageSid = $package
        }
    }

    # Edge traversal (decision 250): Edge=TRUE, with Defer=App, or Defer=User alone.
    $edgeStored = @(foreach ($name in 'Edge', 'Defer') {
            if ($value.ContainsKey($name)) { "$name=$($value[$name])" }
        }) -join '|'

    if ($edgeStored.Length -gt 0) {
        $row = @($script:FirewallRuleData.edgeTraversal | Where-Object -FilterScript {
                (@($_.stored | ForEach-Object -Process { $_[0] + '=' + $_[1] }) -join '|') -ceq $edgeStored
            })

        if ($row.Count -ne 1) {
            & $refuseHeld -Code 'fw.edge' "holds the edge traversal fields $edgeStored, which no probe captured"
        }

        $rule.edgeTraversal = $row[0].word
    }

    # Principals (ADR-0009): a dead SID is left out; one that empties an authorized list is refused.
    $dead = [List[string]]::new()

    foreach ($pair in $script:FirewallRulePrincipalField.GetEnumerator()) {
        $sddl = & $single -Name $pair.Value

        if ($null -eq $sddl) {
            continue
        }

        if ($sddl -notmatch $script:FirewallRuleSddlPattern) {
            & $refuseHeld -Code 'fw.principal-form' (
                "has $($pair.Value)=$sddl, not the form O:LSD:(A;;CC;;;SID)(D;;CC;;;SID)")
        }

        $tab = [ordered]@{}
        $authorizedHeld = 0

        foreach ($entry in [regex]::Matches($sddl, '\((A|D);;CC;;;(S-1-\d+(?:-\d+)+)\)')) {
            $list = if ($entry.Groups[1].Value -ceq 'A') { 'authorized' } else { 'exceptions' }
            $sid = $entry.Groups[2].Value.ToUpperInvariant()
            $known = $null

            if ($list -ceq 'authorized') {
                $authorizedHeld++
            }

            if (-not $Names.TryGetValue($sid, [ref]$known)) {
                $text = "No name lookup result for $sid"
                throw [GpoHammerException]::new($text, 'Precondition', $script:FirewallRulePrincipalAdr,
                    'fw.guard-name-lookup', $null)
            }

            if ([string]::IsNullOrEmpty($known)) {
                $dead.Add($sid)
                continue
            }

            if (-not $tab.Contains($list)) {
                $tab[$list] = [List[object]]::new()
            }

            $tab[$list].Add([ordered]@{ sid = $sid; name = [string]$known })
        }

        if ($authorizedHeld -gt 0 -and -not $tab.Contains('authorized')) {
            $text = "$WordsWhere $($pair.Value) authorizes only SIDs that resolve to no account; removing them " +
            'would allow everyone, so it is refused'
            throw [GpoHammerException]::new($text, 'Precondition', $script:FirewallRulePrincipalAdr,
                'fw.all-principals-dead', $null)
        }

        if ($tab.Count -gt 0) {
            $rule[$pair.Key] = [ordered]@{}

            foreach ($list in 'authorized', 'exceptions') {
                if ($tab.Contains($list)) {
                    $rule[$pair.Key][$list] = $tab[$list].ToArray()
                }
            }
        }
    }

    # The rule's owner (decision 623): one SID, named like a principals tab's; a dead one is left out.
    $ownerField = $script:FirewallRuleData.owner.field
    $ownerText = & $single -Name $ownerField

    if ($null -ne $ownerText) {
        if ($ownerText -notmatch '^S-1-\d+(-\d+)+$') {
            & $refuseHeld -Code 'fw.principal-form' "has $ownerField=$ownerText, not a SID"
        }

        $ownerSid = $ownerText.ToUpperInvariant()
        $ownerName = $null

        if (-not $Names.TryGetValue($ownerSid, [ref]$ownerName)) {
            $text = "No name lookup result for $ownerSid"
            throw [GpoHammerException]::new($text, 'Precondition', $script:FirewallRulePrincipalAdr,
                'fw.guard-name-lookup', $null)
        }

        if ([string]::IsNullOrEmpty($ownerName)) {
            $dead.Add($ownerSid)
        } else {
            $rule[$script:FirewallRuleData.owner.word] = [ordered]@{ sid = $ownerSid; name = [string]$ownerName }
        }
    }

    # Local-only and loose source mapping hold TRUE alone: left out is not set (decision 623).
    foreach ($mapRow in $script:FirewallRuleData.mappings) {
        $mappingText = & $single -Name $mapRow.field

        if ($null -ne $mappingText) {
            if ($mappingText -cne 'TRUE') {
                & $refuseHeld -Code 'fw.mapping' "has $($mapRow.field)=$mappingText, not TRUE"
            }

            $rule[$mapRow.word] = $true
        }
    }

    $ordered = [ordered]@{}

    foreach ($key in $script:FirewallRuleKeyOrder) {
        if ($rule.ContainsKey($key)) {
            $ordered[$key] = $rule[$key]
        }
    }

    [pscustomobject]@{ Direction = $direction; Rule = $ordered; Platform = $platform; DeadSid = $dead.ToArray() }
}


function New-FirewallRule {
    <#
        .SYNOPSIS
            Builds one firewall rule from its declaration, in GPMC's dialog words.

        .DESCRIPTION
            Returns one GpoHammer.FirewallRule: Direction (In or Out), Id (a predefined rule's
            fixed ID, else $null), Version ($null), Name, Rule (the declaration, its keys in
            GPMC's tab order), Field (the GpoHammer.FirewallRuleStringField pairs it writes, in
            GPMC's order), Meaning (what plan pairs it by, decision 254 item 5), Platform ($false),
            DeadSid (none) and Record ($null).

            Refused, Category Schema, naming the rule (PRD-0017, decisions 244 and 250): a key the
            dialog does not have; a missing name, enabled or action; any, all, notConfigured or an
            empty list; an unknown word; ports without tcp or udp; ICMP types without icmpv4 or
            icmpv6, or a name that protocol lacks; a port keyword outside the five; a predefined set
            of computers as a local address; secure without allowTheConnectionIfItIsSecure, or
            that action without secure; applicationPackages beside applicationPackageSid; a
            predefined ID that is a GUID; a principal without a SID; anything listed twice.

        .PARAMETER Direction
            In for inboundRules, Out for outboundRules.

        .PARAMETER Declaration
            The rule's declaration, a dictionary.

        .EXAMPLE
            $rule = New-FirewallRule -Direction In -Declaration $content.computer.firewall.inboundRules[0]

            Returns the declared rule.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FirewallRule')]
    param (
        # In or Out.
        [Parameter(Mandatory)]
        [ValidateSet('In', 'Out')]
        [string]$Direction,

        # The rule's declaration.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $list = $script:FirewallRuleList[$Direction]
        $newWhere = "computer.firewall.$list rule"
        $refuseNew = {
            param ([string]$Problem)
            & $script:FirewallRuleRefuse -Code 'fw.declared' -Text "$newWhere $Problem" -Category 'Schema'
        }

        if ($Declaration -isnot [System.Collections.IDictionary]) {
            & $refuseNew 'is not a mapping'
        }

        if ($Declaration['name'] -is [string]) {
            $newWhere = "$newWhere '$($Declaration['name'])'"
        }

        foreach ($key in @($Declaration.Keys)) {
            $given = $Declaration[$key]

            if ($script:FirewallRuleKeyOrder -cnotcontains [string]$key) {
                & $refuseNew "has '$key', which the rule dialog does not have"
            }

            if ($null -eq $given -or ($given -is [string] -and $script:FirewallRuleLeftOut -ccontains $given) -or
                ($given -is [System.Collections.IList] -and $given.Count -eq 0)) {
                & $refuseNew "has $key '$given'; a field at Any, All or Not configured is left out"
            }
        }

        foreach ($key in 'name', 'enabled', 'action') {
            if (-not $Declaration.Contains($key)) {
                & $refuseNew "has no $key; every rule declares name, enabled and action"
            }
        }

        $rule = [ordered]@{}
        $fields = [List[object]]::new()
        $add = {
            param ([string]$Name, [string]$Value)
            $fields.Add((& $script:FirewallRulePair -Name $Name -Value $Value))
        }

        foreach ($key in 'predefined', 'name', 'description', 'group', 'program') {
            if ($Declaration.Contains($key)) {
                $rule[$key] = & $script:FirewallRuleText -Value $Declaration[$key] -TextWhere "$newWhere $key"
            }
        }

        $id = $null

        if ($rule.Contains('predefined')) {
            if ($rule.predefined -match $script:FirewallRuleGuidPattern) {
                $problem = "is predefined as '$($rule.predefined)', a GUID; a custom rule declares no ID"
                & $refuseNew $problem
            }

            $id = $rule.predefined
        }

        if ($Declaration['enabled'] -isnot [bool]) {
            & $refuseNew 'has enabled other than true or false'
        }

        $rule.enabled = $Declaration['enabled']
        $action = $Declaration['action']

        if ($action -isnot [string] -or $null -eq $script:FirewallRuleData.actions.PSObject.Properties[$action]) {
            $words = @($script:FirewallRuleData.actions.PSObject.Properties.Name) -join ', '
            & $refuseNew "has action '$action', not $words"
        }

        $rule.action = $action
        $secure = $Declaration['secure']
        $stored = $script:FirewallRuleData.actions.$action

        if ($Declaration.Contains('secure') -and $action -ceq 'blockTheConnection') {
            & $refuseNew 'blocks the connection and has secure; Windows refuses a block that requires security'
        }

        if ($Declaration.Contains('secure') -and $action -cne 'allowTheConnectionIfItIsSecure') {
            & $refuseNew 'has secure without action allowTheConnectionIfItIsSecure'
        }

        $securityPairs = @()

        if ($action -ceq 'allowTheConnectionIfItIsSecure') {
            $keys = if ($secure -is [System.Collections.IDictionary]) { @($secure.Keys) } else { @() }
            $row = @($script:FirewallRuleData.security | Where-Object -FilterScript {
                    $secure -is [System.Collections.IDictionary] -and $_.word -ceq $secure['require']
                })
            $override = if ($keys -ccontains 'overrideBlockRules') { $secure['overrideBlockRules'] } else { $null }

            $extraKeys = @($keys | Where-Object -FilterScript { $_ -cnotin 'require', 'overrideBlockRules' })

            if ($row.Count -ne 1 -or $extraKeys.Count -gt 0) {
                $words = @($script:FirewallRuleData.security.word) -join ', '
                & $refuseNew "allows if secure; it needs secure: { require: $words, overrideBlockRules: true }"
            }

            if ($null -ne $override -and $override -ne $true) {
                & $refuseNew 'has overrideBlockRules other than true; leave it out when not overriding'
            }

            $rule.secure = [ordered]@{ require = $row[0].word }

            if ($true -eq $override) {
                $rule.secure.overrideBlockRules = $true
                $stored = $script:FirewallRuleData.bypassAction
            }

            $securityPairs = @($row[0].stored)
        }

        & $add -Name 'Action' -Value $stored
        & $add -Name 'Active' -Value $(if ($rule.enabled) { 'TRUE' } else { 'FALSE' })
        & $add -Name 'Dir' -Value $Direction

        foreach ($pair in $securityPairs) {
            & $add -Name $pair[0] -Value $pair[1]
        }

        if ($Declaration.Contains('service')) {
            $serviceWhere = "$newWhere service"
            $rule.service = & $script:FirewallRuleText -Value $Declaration['service'] -TextWhere $serviceWhere
            $serviceText = if ($rule.service -ceq $script:FirewallRuleServicesOnly) { '*' } else { $rule.service }
            & $add -Name 'Svc' -Value $serviceText
        }

        $textFields = @(@('name', 'Name'), @('description', 'Desc'), @('group', 'EmbedCtxt'), @('program', 'App'))

        foreach ($pairing in $textFields) {
            if ($rule.Contains($pairing[0])) {
                & $add -Name $pairing[1] -Value $rule[$pairing[0]]
            }
        }

        if ($Declaration.Contains('applicationPackages') -and $Declaration.Contains('applicationPackageSid')) {
            & $refuseNew 'has applicationPackages and applicationPackageSid; a rule names one package'
        }

        if ($Declaration.Contains('applicationPackages')) {
            $packageArgs = @{
                Value     = $Declaration['applicationPackages']
                TextWhere = "$newWhere applicationPackages"
            }
            $package = & $script:FirewallRuleText @packageArgs
            $rule.applicationPackages = $package
            $sid = if ($package -ceq $script:FirewallRulePackagesOnly) { '*' } else {
                & $script:FirewallRulePackageSid -FamilyName $package
            }
            & $add -Name 'AppPkgId' -Value $sid
        }

        if ($Declaration.Contains('applicationPackageSid')) {
            $sid = $Declaration['applicationPackageSid']

            if ($sid -isnot [string] -or $sid -notmatch $script:FirewallRulePackagePattern) {
                $problem = "has applicationPackageSid '$sid', not an app package SID (S-1-15-2- and seven numbers)"
                & $refuseNew $problem
            }

            $rule.applicationPackageSid = $sid.ToUpperInvariant()
            & $add -Name 'AppPkgId' -Value $rule.applicationPackageSid
        }

        # Protocol, then what depends on it: ports for tcp and udp, ICMP types for icmpv4 and icmpv6.
        $number = $null

        if ($Declaration.Contains('protocol')) {
            $given = $Declaration['protocol']
            $row = @($script:FirewallRuleData.protocols | Where-Object -FilterScript {
                    ($given -is [string] -and $_.word -ceq $given) -or
                    (($given -is [int] -or $given -is [long]) -and $_.number -eq $given)
                })

            if ($row.Count -eq 1 -and $given -isnot [string]) {
                & $refuseNew "has protocol $given, which is '$($row[0].word)'; declare that"
            }

            if ($row.Count -eq 1) {
                $number = [int]$row[0].number
            } elseif (($given -is [int] -or $given -is [long]) -and $given -ge 0 -and $given -le 255) {
                $number = [int]$given
            } else {
                $words = @($script:FirewallRuleData.protocols.word) -join ', '
                & $refuseNew "has protocol '$given', not $words or a number 0-255"
            }

            $rule.protocol = $given
            & $add -Name 'Protocol' -Value ([string]$number)
        }

        foreach ($portSide in 'local', 'remote') {
            $key = "${portSide}Ports"

            if ($Declaration.Contains($key)) {
                if ($script:FirewallRuleData.portProtocols -notcontains $number) {
                    & $refuseNew "has $key without protocol tcp or udp"
                }

                if ($Declaration[$key] -isnot [System.Collections.IList]) {
                    & $refuseNew "has $key that is not a list"
                }

                $portArgs = @{
                    Port      = [object[]]@($Declaration[$key])
                    Side      = $portSide
                    PortWhere = "$newWhere $key"
                }
                $ports = & $script:FirewallRulePortPair @portArgs
                $rule[$key] = $ports.Word

                foreach ($pair in $ports.Pair) {
                    $fields.Add($pair)
                }
            }
        }

        if ($Declaration.Contains('icmpTypes')) {
            $protocolName = if ($number -eq 1) { 'icmpv4' } elseif ($number -eq 58) { 'icmpv6' }

            if ($null -eq $protocolName) {
                & $refuseNew 'has icmpTypes without protocol icmpv4 or icmpv6'
            }

            if ($Declaration['icmpTypes'] -isnot [System.Collections.IList]) {
                & $refuseNew 'has icmpTypes that is not a list'
            }

            $icmpArgs = @{
                Type      = [object[]]@($Declaration['icmpTypes'])
                Protocol  = $protocolName
                Number    = $number
                IcmpWhere = "$newWhere icmpTypes"
            }
            $icmp = & $script:FirewallRuleIcmpPair @icmpArgs
            $rule.icmpTypes = $icmp.Word

            foreach ($pair in $icmp.Pair) {
                $fields.Add($pair)
            }
        }

        foreach ($scopeSide in 'local', 'remote') {
            $key = "${scopeSide}IpAddresses"

            if ($Declaration.Contains($key)) {
                if ($Declaration[$key] -isnot [System.Collections.IList]) {
                    & $refuseNew "has $key that is not a list"
                }

                $scopeArgs = @{
                    Address      = [object[]]@($Declaration[$key])
                    Side         = $scopeSide
                    AddressWhere = "$newWhere $key"
                }
                $scope = & $script:FirewallRuleAddressPair @scopeArgs
                $rule[$key] = $scope.Word

                foreach ($pair in $scope.Pair) {
                    $fields.Add($pair)
                }
            }
        }

        foreach ($pairing in @(@('profiles', 'Profile', $script:FirewallRuleData.profiles),
                @('interfaceTypes', 'IFType', $script:FirewallRuleData.interfaceTypes))) {
            if (-not $Declaration.Contains($pairing[0])) {
                continue
            }

            $given = @($Declaration[$pairing[0]])
            $known = @($pairing[2].word)
            $unique = @($given | Select-Object -Unique)

            if ($Declaration[$pairing[0]] -isnot [System.Collections.IList] -or $unique.Count -ne $given.Count -or
                @($given | Where-Object -FilterScript { $known -cnotcontains $_ }).Count -gt 0) {
                & $refuseNew "has $($pairing[0]) other than a list of $($known -join ', '), each once"
            }

            $rule[$pairing[0]] = [object[]]$given

            foreach ($row in $pairing[2]) {
                if ($given -ccontains $row.word) {
                    & $add -Name $pairing[1] -Value $row.stored
                }
            }
        }

        if ($Declaration.Contains('edgeTraversal')) {
            $edgeWord = $Declaration['edgeTraversal']
            $row = @($script:FirewallRuleData.edgeTraversal | Where-Object -Property word -CEQ -Value $edgeWord)

            if ($row.Count -ne 1) {
                $words = @($script:FirewallRuleData.edgeTraversal.word) -join ', '
                & $refuseNew "has edgeTraversal '$($Declaration['edgeTraversal'])', not $words"
            }

            $rule.edgeTraversal = $row[0].word

            foreach ($pair in $row[0].stored) {
                & $add -Name $pair[0] -Value $pair[1]
            }
        }

        foreach ($pair in $script:FirewallRulePrincipalField.GetEnumerator()) {
            if ($Declaration.Contains($pair.Key)) {
                $tabArgs = @{
                    Declaration    = $Declaration[$pair.Key]
                    Field          = $pair.Value
                    PrincipalWhere = "$newWhere $($pair.Key)"
                }
                $tab = & $script:FirewallRulePrincipalPair @tabArgs
                $rule[$pair.Key] = $tab.Word
                $fields.Add($tab.Pair[0])
            }
        }

        # The owner and the two UDP mappings (decision 623); Windows refuses the mappings as noted.
        $ownerWord = $script:FirewallRuleData.owner.word

        if ($Declaration.Contains($ownerWord)) {
            $given = $Declaration[$ownerWord]
            $ownerKeys = if ($given -is [System.Collections.IDictionary]) { @($given.Keys) } else { @() }

            if ($given -isnot [System.Collections.IDictionary] -or
                @($ownerKeys | Where-Object -FilterScript { $_ -cnotin 'sid', 'name' }).Count -gt 0) {
                & $refuseNew "has $ownerWord that is not { sid, name }, one principal"
            }

            if ([string]$given['sid'] -eq '') {
                & $refuseNew "has $ownerWord with no SID; the field stores a SID"
            }

            $principal = New-Principal -Sid ([string]$given['sid']) -Name ([string]$given['name'])
            $rule[$ownerWord] = [ordered]@{ sid = $principal.Sid; name = $principal.Name }
            & $add -Name $script:FirewallRuleData.owner.field -Value $principal.Sid
        }

        foreach ($mapRow in $script:FirewallRuleData.mappings) {
            if (-not $Declaration.Contains($mapRow.word)) {
                continue
            }

            if ($Declaration[$mapRow.word] -isnot [bool] -or -not $Declaration[$mapRow.word]) {
                & $refuseNew "has $($mapRow.word) other than true; leave it out when not set"
            }

            if ($number -eq 6) {
                & $refuseNew "has $($mapRow.word) on a TCP rule; Windows refuses it, as it applies to UDP"
            }

            if ($mapRow.word -ceq 'looseSourceMapping' -and $Direction -ceq 'In') {
                & $refuseNew 'has looseSourceMapping on an inbound rule; Windows accepts it on outbound rules only'
            }

            $rule[$mapRow.word] = $true
            & $add -Name $mapRow.field -Value 'TRUE'
        }

        $ordered = [ordered]@{}

        foreach ($key in $script:FirewallRuleKeyOrder) {
            if ($rule.Contains($key)) {
                $ordered[$key] = $rule[$key]
            }
        }

        $byRank = @{ Expression = { $script:FirewallRuleRank[$_.Name] } }
        $sorted = @($fields | Sort-Object -Stable -Property $byRank)

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.FirewallRule'
            Direction  = $Direction
            Id         = $id
            Version    = $null
            Name       = $rule.name
            Rule       = $ordered
            Field      = $sorted
            Meaning    = & $script:FirewallRuleMeaning -Field $sorted
            Platform   = $false
            DeadSid    = [string[]]@()
            Record     = $null
        }
    }
}


function Get-FirewallRule {
    <#
        .SYNOPSIS
            Reads the firewall rules a GPO's Machine Registry.pol holds, in GPMC's dialog words.

        .DESCRIPTION
            Emits one GpoHammer.FirewallRule (see New-FirewallRule) per record, in file order, built
            from the words its rule string reads as, with Id (the value name), Version (the rule
            string's own, decision 246), Platform (whether it carries a Platform condition, decision
            251), DeadSid (principals whose SID resolves to no account, left out) and Record (the
            held record, written back unchanged when the rule is kept).

            Refused, Category Precondition, naming the rule: a record that is not one REG_SZ string;
            a version above v2.33; anything no probe captured; a principals tab whose every
            authorized SID is dead (decision 254 item 8); a SID the map has no entry for. What the
            codec refuses passes through, Category Codec.

        .PARAMETER Record
            The records under WindowsFirewall\FirewallRules.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName: $null or '' for a dead SID.

        .PARAMETER AppContainerMapping
            App package SID to family name, from Get-AppContainerMapping.

        .EXAMPLE
            $rules = Get-FirewallRule -Record $ruleRecords -NtAccountName $names -AppContainerMapping $packages

            Returns the GPO's firewall rules.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FirewallRule')]
    param (
        # The rule records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName,

        # App package SID to family name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$AppContainerMapping
    )

    process {
        $names = & $script:SettingNameMap -Names $NtAccountName

        foreach ($item in $Record) {
            $readWhere = "Firewall rule '$($item.Value)'"
            $data = [byte[]]$item.Data
            $text = if ($data.Length -ge 2 -and $data.Length % 2 -eq 0) {
                [System.Text.Encoding]::Unicode.GetString($data)
            } else {
                ''
            }

            if ($item.Type -ne 1 -or -not $text.EndsWith([char]0) -or $text.TrimEnd([char]0).Contains([char]0) -or
                $text.Length - $text.TrimEnd([char]0).Length -ne 1) {
                $text = "$readWhere is not one REG_SZ string"
                & $script:FirewallRuleRefuse -Code 'fw.not-reg-sz' -Text $text -Category 'Precondition'
            }

            $parsed = Get-FirewallRuleString -Text $text.TrimEnd([char]0)

            if ([version]$parsed.Version.Substring(1) -gt $script:FirewallRuleNewest) {
                $text = "$readWhere is $($parsed.Version), above $($script:FirewallRuleData.ruleVersion), the " +
                'newest a probe captured'
                & $script:FirewallRuleRefuse -Code 'fw.version-newer' -Text $text -Category 'Precondition'
            }

            $wordsArgs = @{
                Field      = @($parsed.Field)
                Id         = $item.Value
                Names      = $names
                Mapping    = $AppContainerMapping
                WordsWhere = $readWhere
            }
            $words = & $script:FirewallRuleWords @wordsArgs
            $built = New-FirewallRule -Direction $words.Direction -Declaration $words.Rule
            $built.Id = $item.Value
            $built.Version = $parsed.Version
            $built.Platform = $words.Platform
            $built.DeadSid = $words.DeadSid
            $built.Record = $item
            $built
        }
    }
}


# Why a held rule is rewritten though its words are declared as they are: its Platform condition
# and dead SIDs (decisions 251 and 254 item 8); $null when neither.
$script:FirewallRuleCleanupReason = {
    [CmdletBinding()]
    param ([object]$FirewallRule)

    $reasons = @(
        if ($FirewallRule.Platform) { $script:FirewallRulePlatformReason }
        foreach ($sid in $FirewallRule.DeadSid) { & $script:SettingDeadSidReason -Sid $sid }
    )

    if ($reasons.Count -gt 0) {
        $reasons -join '; '
    }
}

# Each held and each declared rule, paired (decision 242): a declared predefined rule with the held
# rule of its ID, a declared custom rule with the first unpaired held custom rule of its meaning.
# Emits { Held, Declared, Action, Reason } in held order, then declared order: Keep (written as
# held); Rewrite (under the held ID: a predefined rule whose content differs, Reason $null, or a
# held rule with a Platform condition or a dead SID, Reason why); Remove (held only, Reason for an
# identical copy of a kept rule); Add (declared only).
$script:FirewallRulePairing = {
    [CmdletBinding()]
    param ([object[]]$Held, [object[]]$Declared)

    $pairOf = [Dictionary[int, object]]::new()
    $declaredPaired = [HashSet[int]]::new()
    $isCustom = { param ([object]$One) $null -eq $One.Id -or $One.Id -match $script:FirewallRuleGuidPattern }

    for ($j = 0; $j -lt $Declared.Count; $j++) {
        for ($i = 0; $i -lt $Held.Count -and -not $declaredPaired.Contains($j); $i++) {
            $sameId = -not (& $isCustom -One $Declared[$j]) -and
            [string]::Equals($Held[$i].Id, $Declared[$j].Id, [StringComparison]::OrdinalIgnoreCase)

            if ($sameId -and -not $pairOf.ContainsKey($i)) {
                $pairOf[$i] = $Declared[$j]
                $null = $declaredPaired.Add($j)
            }
        }
    }

    for ($j = 0; $j -lt $Declared.Count; $j++) {
        for ($i = 0; $i -lt $Held.Count -and -not $declaredPaired.Contains($j); $i++) {
            $same = (& $isCustom -One $Declared[$j]) -and (& $isCustom -One $Held[$i]) -and
            $Held[$i].Meaning -ceq $Declared[$j].Meaning

            if ($same -and -not $pairOf.ContainsKey($i)) {
                $pairOf[$i] = $Declared[$j]
                $null = $declaredPaired.Add($j)
            }
        }
    }

    for ($i = 0; $i -lt $Held.Count; $i++) {
        $one = $Held[$i]

        if ($pairOf.ContainsKey($i)) {
            $wanted = $pairOf[$i]
            $reason = & $script:FirewallRuleCleanupReason -FirewallRule $one
            $action = 'Keep'

            if ($one.Meaning -cne $wanted.Meaning -or $one.Direction -cne $wanted.Direction) {
                $action = 'Rewrite'
                $reason = $null
            } elseif ($null -ne $reason) {
                $action = 'Rewrite'
            }

            [pscustomobject]@{ Held = $one; Declared = $wanted; Action = $action; Reason = $reason }
        } else {
            $reason = $null

            for ($k = 0; $k -lt $i -and $null -eq $reason; $k++) {
                $copy = (& $isCustom -One $one) -and (& $isCustom -One $Held[$k]) -and $pairOf.ContainsKey($k) -and
                $Held[$k].Meaning -ceq $one.Meaning

                if ($copy) {
                    $reason = "is an identical copy of rule $($Held[$k].Id); apply removes it"
                }
            }

            [pscustomobject]@{ Held = $one; Declared = $null; Action = 'Remove'; Reason = $reason }
        }
    }

    for ($j = 0; $j -lt $Declared.Count; $j++) {
        if (-not $declaredPaired.Contains($j)) {
            [pscustomobject]@{ Held = $null; Declared = $Declared[$j]; Action = 'Add'; Reason = $null }
        }
    }
}

# What plan and import call a rule: a predefined rule by its ID, a custom rule by its name.
$script:FirewallRuleSubject = {
    [CmdletBinding()]
    param ([object]$FirewallRule)

    if ($null -ne $FirewallRule.Id -and $FirewallRule.Id -notmatch $script:FirewallRuleGuidPattern) {
        $FirewallRule.Id
    } else {
        $FirewallRule.Name
    }
}


function Compare-FirewallRule {
    <#
        .SYNOPSIS
            Compares a GPO's firewall rules with its definition's, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.firewall.inboundRules or
            .outboundRules, Subject a predefined rule's ID or a custom rule's name, in the GPO's
            order then the definition's, as the rules pair (decision 242): Remove for a held rule no
            declared rule pairs with, its Cleanup saying so for an identical copy; Change for a
            predefined rule whose content differs, and for a kept rule apply rewrites to drop a
            Platform condition or a dead SID, its Cleanup saying which (decisions 251 and 254 item
            8); Add for a declared rule no held rule pairs with. A held rule differing only in field
            order, address form or version pairs and is not drift.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's firewall rules, from Get-FirewallRule.

        .PARAMETER Desired
            The definition's firewall rules, from New-FirewallRule.

        .EXAMPLE
            $drift = Compare-FirewallRule -Gpo 'tier0-dc' -Current $held -Desired $declared

            Returns one item per rule that differs.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's firewall rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.FirewallRule')]
        [object[]]$Current,

        # The definition's firewall rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.FirewallRule')]
        [object[]]$Desired
    )

    process {
        foreach ($entry in & $script:FirewallRulePairing -Held $Current -Declared $Desired) {
            if ($entry.Action -ceq 'Keep') {
                continue
            }

            $shown = if ($null -ne $entry.Declared) { $entry.Declared } else { $entry.Held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = 'computer.firewall.' + $script:FirewallRuleList[$shown.Direction]
                Subject    = & $script:FirewallRuleSubject -FirewallRule $shown
                Current    = $entry.Held
                Desired    = $entry.Declared
            }

            switch ($entry.Action) {
                'Add' { New-DriftItem @itemArgs -Action Add }
                'Remove' { New-DriftItem @itemArgs -Action Remove -Cleanup $entry.Reason }
                'Rewrite' { New-DriftItem @itemArgs -Action Change -Cleanup $entry.Reason }
            }
        }
    }
}
