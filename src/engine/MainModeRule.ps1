# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Main mode rules - decision 568.
#
# Each rule under WindowsFirewall\MainModeRules in the words of computer.firewall.mainModeRules, and
# back to the fields New-NetIPsecMainModeRule writes, in its order (src/data/firewall.json,
# ipsec.mainModeRuleFields). A rule's first authentication and main mode crypto set are declared on
# the rule, as a connection security rule declares its authentication (decision 272), and derived:
# a fresh set each, or the well-known default IDs for the word default. The sets themselves are
# read by src/engine/IpsecSettings.ps1, which also writes them.

$script:MainModeRuleData = $script:FirewallRuleStringData.ipsec
$script:MainModeRuleWhere = 'computer.firewall.mainModeRules'
$script:MainModeRulePlatformReason = 'carries a Platform condition, which GPOHammer does not declare; apply ' +
'rewrites the rule under the same ID without it'
$script:MainModeRuleKeyOrder = [string[]]@(
    'name', 'description', 'enabled', 'profiles', 'endpoint1', 'endpoint2', 'group', 'authentication',
    'keyExchange'
)
$script:MainModeRuleRank = [Dictionary[string, int]]::new([StringComparer]::Ordinal)

for ($rankAt = 0; $rankAt -lt $script:MainModeRuleData.mainModeRuleFields.Count; $rankAt++) {
    $script:MainModeRuleRank[$script:MainModeRuleData.mainModeRuleFields[$rankAt]] = $rankAt
}

# Fields in the order NetSecurity writes them, fields sharing a name in the order given.
$script:MainModeRuleSorted = {
    [CmdletBinding()]
    param ([object[]]$Field)

    $byRank = @{ Expression = { $script:MainModeRuleRank[$_.Name] } }
    @($Field | Sort-Object -Stable -Property $byRank)
}

# A main mode rule's string as apply writes it (decision 568 items 2 and 4): its fields and the IDs
# of the two sets it names, in NetSecurity's order, under Version.
$script:MainModeRuleString = {
    [CmdletBinding()]
    param ([object[]]$Field, [string]$Auth1Set, [string]$Crypto1Set, [string]$Version)

    $named = @(
        (& $script:FirewallRulePair -Name 'Auth1Set' -Value $Auth1Set)
        (& $script:FirewallRulePair -Name 'Crypto1Set' -Value $Crypto1Set)
    )
    $string = [pscustomobject]@{
        PSTypeName = 'GpoHammer.FirewallRuleString'
        Version    = $Version
        Field      = & $script:MainModeRuleSorted -Field (@($Field) + $named)
    }
    Set-FirewallRuleString -FirewallRuleString $string -Kind MainModeRule
}

function New-MainModeRule {
    <#
        .SYNOPSIS
            Builds the main mode rule a GPO definition declares.

        .DESCRIPTION
            Returns one GpoHammer.MainModeRule: Name; Rule, the declaration in its canonical form
            (keys in a fixed order, a field at Any left out, all three profiles left out); Field,
            the fields it writes in NetSecurity's order without its set references; Authentication
            and KeyExchange, the first authentication set and the main mode crypto set it derives,
            null for default; Auth1Set and Crypto1Set, the well-known IDs a default is written as,
            null for a derived set; Meaning, what it is paired by. Id, Version, Record, SetRef and
            Cleanup are a held rule's and are null or empty here.

            Refused, Category Schema, naming the rule: a missing name or enabled; a key outside the
            shape; a word outside the captured set (src/data/firewall.json); an authentication that
            is not default or a list of methods; a keyExchange that is not default or a mapping;
            and whatever the set codec refuses.

        .PARAMETER Declaration
            One entry of computer.firewall.mainModeRules.

        .EXAMPLE
            $rule = New-MainModeRule -Declaration $content.computer.firewall.mainModeRules[0]

            Returns the declared rule.

        .LINK
            docs/decisions/0568-ipsec-main-mode-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.MainModeRule')]
    param (
        # The declared rule.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $named = if ($Declaration -is [System.Collections.IDictionary] -and $Declaration['name'] -is [string]) {
            "Main mode rule '$($Declaration['name'])'"
        } else {
            'A main mode rule'
        }
        $reject = {
            param ([string]$Problem)
            & $script:IpsecRefuse -Text "$named $Problem" -Category 'Schema' -Code 'ipsec.declared-rule'
        }
        $shapeArgs = @{
            Value      = $Declaration
            Required   = @('name', 'enabled')
            Optional   = @($script:MainModeRuleKeyOrder | Where-Object -FilterScript {
                    $_ -cnotin 'name', 'enabled'
                })
            ShapeWhere = $named
        }
        & $script:IpsecShape @shapeArgs
        $rule = @{}
        $fields = [List[object]]::new()
        $add = {
            param ([string]$Name, [string]$Value)
            $fields.Add((& $script:FirewallRulePair -Name $Name -Value $Value))
        }

        $rule.name = & $script:FirewallRuleText -Value $Declaration['name'] -TextWhere "$named name"
        & $add -Name 'Name' -Value $rule.name

        if ($Declaration.Contains('description')) {
            $descriptionArgs = @{ Value = $Declaration['description']; TextWhere = "$named description" }
            $rule.description = & $script:FirewallRuleText @descriptionArgs
            & $add -Name 'Desc' -Value $rule.description
        }

        if ($Declaration['enabled'] -isnot [bool]) {
            & $reject 'has enabled other than true or false'
        }

        $rule.enabled = $Declaration['enabled']
        & $add -Name 'Active' -Value $(if ($rule.enabled) { 'TRUE' } else { 'FALSE' })

        if ($Declaration.Contains('profiles')) {
            $given = @($Declaration['profiles'])
            $known = @($script:FirewallRuleData.profiles.word)
            $unique = @($given | Select-Object -Unique)

            if ($Declaration['profiles'] -isnot [System.Collections.IList] -or $given.Count -eq 0 -or
                $unique.Count -ne $given.Count -or
                @($given | Where-Object -FilterScript { $known -cnotcontains $_ }).Count -gt 0) {
                & $reject "has profiles other than a list of $($known -join ', '), each once"
            }

            $givenRows = @($script:FirewallRuleData.profiles | Where-Object -FilterScript {
                    $given -ccontains $_.word
                })

            # All three is the same as none: NetSecurity writes no Profile for it.
            if ($givenRows.Count -lt $known.Count) {
                $rule.profiles = [object[]]@($givenRows | ForEach-Object -Process { $_.word })

                foreach ($row in $givenRows) {
                    & $add -Name 'Profile' -Value $row.stored
                }
            }
        }

        foreach ($side in '1', '2') {
            $key = "endpoint$side"

            if ($Declaration.Contains($key)) {
                $endpointArgs = @{ Address = $Declaration[$key]; Side = $side; EndpointWhere = "$named $key" }
                $endpoint = & $script:ConnectionSecurityRuleEndpoint @endpointArgs
                $rule[$key] = $endpoint.Word
                $fields.AddRange([object[]]@($endpoint.Pair))
            }
        }

        if ($Declaration.Contains('group')) {
            $rule.group = & $script:FirewallRuleText -Value $Declaration['group'] -TextWhere "$named group"
            & $add -Name 'EmbedCtxt' -Value $rule.group
        }

        $authentication = $null
        $authenticationMeaning = 'default'

        if ($Declaration.Contains('authentication')) {
            $given = $Declaration['authentication']

            if ($given -is [string] -and $given -ceq 'default') {
                $rule.authentication = 'default'
            } elseif ($given -is [System.Collections.IList]) {
                $authenticationArgs = @{
                    Declaration = $given
                    Side        = 'first'
                    SetWhere    = "$named authentication"
                }
                $authentication = & $script:IpsecAuthentication @authenticationArgs
                $rule.authentication = $authentication.Word
                $authenticationMeaning = $authentication.Meaning
            } else {
                & $reject 'authentication is not default or a list of methods'
            }
        }

        $keyExchange = $null
        $keyExchangeMeaning = 'default'

        if ($Declaration.Contains('keyExchange')) {
            $given = $Declaration['keyExchange']

            if ($given -is [string] -and $given -ceq 'default') {
                $rule.keyExchange = 'default'
            } elseif ($given -is [System.Collections.IDictionary]) {
                $exchangeArgs = @{ Declaration = $given; SetWhere = "$named keyExchange" }
                $keyExchange = & $script:IpsecKeyExchange @exchangeArgs
                $rule.keyExchange = $keyExchange.Word
                $keyExchangeMeaning = $keyExchange.Meaning
            } else {
                & $reject 'keyExchange is not default or a mapping'
            }
        }

        $ordered = [ordered]@{}

        foreach ($key in $script:MainModeRuleKeyOrder) {
            if ($rule.Contains($key)) {
                $ordered[$key] = $rule[$key]
            }
        }

        $sorted = & $script:MainModeRuleSorted -Field $fields.ToArray()
        $fieldMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field $sorted
        $ids = $script:MainModeRuleData.defaultIds

        [pscustomobject]@{
            PSTypeName     = 'GpoHammer.MainModeRule'
            Id             = $null
            Version        = $null
            Name           = $rule.name
            Rule           = $ordered
            Field          = $sorted
            Authentication = $authentication
            KeyExchange    = $keyExchange
            Auth1Set       = $(if ($null -eq $authentication) { $ids.firstAuthentication } else { $null })
            Crypto1Set     = $(if ($null -eq $keyExchange) { $ids.keyExchange } else { $null })
            Meaning        = "$fieldMeaning|auth:$authenticationMeaning|crypto:$keyExchangeMeaning"
            Record         = $null
            SetRef         = @()
            Cleanup        = $null
        }
    }
}


# A held record's rule string, or $null when it is not one REG_SZ string.
$script:MainModeRuleText = {
    [CmdletBinding()]
    param ([object]$Item)

    $data = [byte[]]$Item.Data
    $text = if ($data.Length -ge 2 -and $data.Length % 2 -eq 0) {
        [System.Text.Encoding]::Unicode.GetString($data)
    } else {
        ''
    }
    $trimmed = $text.TrimEnd([char]0)

    if ($Item.Type -eq 1 -and $text.Length - $trimmed.Length -eq 1 -and -not $trimmed.Contains([char]0)) {
        $trimmed
    }
}

# The main mode crypto sets the held rules name (their Crypto1Set), which Get-IpsecSettings reads
# (decision 568 item 3). A record that is not one string names none; Get-MainModeRule refuses it.
$script:MainModeRuleCryptoSet = {
    [CmdletBinding()]
    param ([object[]]$Record)

    foreach ($item in $Record) {
        $text = & $script:MainModeRuleText -Item $item

        if ($null -ne $text) {
            foreach ($one in (Get-FirewallRuleString -Text $text -Kind MainModeRule).Field) {
                if ($one.Name -ceq 'Crypto1Set') {
                    $one.Value
                }
            }
        }
    }
}

# A held rule's fields as the declaration they read as (decision 568): Rule; SetRef, the held sets
# it names as { Kind, Subkey }; Cleanup, why apply writes it again though its words are declared as
# they are (a Platform condition, a named set holding a Name), or $null. Refused, Category
# Precondition: a field missing, or twice where NetSecurity writes one; a value no probe captured;
# a set the GPO does not hold, or a default's own subkey.
$script:MainModeRuleWords = {
    [CmdletBinding()]
    param ([object[]]$Field, [object]$IpsecSettings, [string]$WordsWhere)

    $mainModeWhere = $WordsWhere
    $refuseHeld = {
        param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
        $held = "$mainModeWhere $Problem"
        throw [GpoHammerException]::new($held, 'Precondition', $script:IpsecAdr, $Code, $null)
    }
    $value = [Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $many = [HashSet[string]]::new([string[]]@('Profile', 'EP1_4', 'EP1_6', 'EP2_4', 'EP2_6'),
        [StringComparer]::Ordinal)
    $list = @{}
    $reasons = [List[string]]::new()
    $refs = [List[object]]::new()
    $platform = $false

    foreach ($one in $Field) {
        if ($one.Name -cin 'Platform', 'Platform2') {
            $platform = $true
        } elseif ($many.Contains($one.Name)) {
            if (-not $list.ContainsKey($one.Name)) {
                $list[$one.Name] = [List[string]]::new()
            }

            $list[$one.Name].Add($one.Value)
        } elseif ($value.ContainsKey($one.Name)) {
            & $refuseHeld "holds $($one.Name) twice, which no probe captured" -Code 'ipsec.duplicate'
        } else {
            $value[$one.Name] = $one.Value
        }
    }

    foreach ($name in 'Name', 'Active', 'Auth1Set', 'Crypto1Set') {
        if (-not $value.ContainsKey($name)) {
            & $refuseHeld "has no $name field" -Code 'ipsec.structure'
        }
    }

    if ($platform) {
        $reasons.Add($script:MainModeRulePlatformReason)
    }

    $rule = [ordered]@{ name = $value['Name'] }

    # The codec refuses an empty Desc in a main mode rule.
    if ($value.ContainsKey('Desc')) {
        $rule.description = $value['Desc']
    }

    switch -CaseSensitive ($value['Active']) {
        'TRUE' { $rule.enabled = $true }
        'FALSE' { $rule.enabled = $false }
        default { & $refuseHeld "has Active=$($value['Active']), not TRUE or FALSE" -Code 'ipsec.malformed-value' }
    }

    if ($list.ContainsKey('Profile')) {
        $rule.profiles = [object[]]@(foreach ($stored in $list['Profile']) {
                $row = @($script:FirewallRuleData.profiles | Where-Object -Property stored -CEQ -Value $stored)

                if ($row.Count -ne 1) {
                    & $refuseHeld "holds Profile=$stored, which no probe captured" -Code 'ipsec.uncaptured'
                }

                $row[0].word
            })
    }

    foreach ($side in '1', '2') {
        $words = [List[object]]::new()

        foreach ($number in 4, 6) {
            foreach ($stored in @(if ($list.ContainsKey("EP${side}_$number")) { $list["EP${side}_$number"] })) {
                $set = @($script:MainModeRuleData.endpointSets | Where-Object -Property stored -CEQ -Value $stored)
                $literal = & $script:FirewallRuleLiteral -Text $stored -Stored $true
                $word = if ($set.Count -eq 1) {
                    $set[0].word
                } elseif ($null -ne $literal -and $literal.Family -eq $number) {
                    $literal.Word
                } else {
                    $null
                }

                if ($null -eq $word) {
                    $shown = "holds EP${side}_$number=$stored, which no probe captured"
                    & $refuseHeld $shown -Code 'ipsec.uncaptured'
                }

                if (-not $words.Contains($word)) {
                    $words.Add($word)
                }
            }
        }

        if ($words.Count -gt 0) {
            $rule["endpoint$side"] = $words.ToArray()
        }
    }

    if ($value.ContainsKey('EmbedCtxt')) {
        $rule.group = $value['EmbedCtxt']
    }

    $ids = $script:MainModeRuleData.defaultIds

    foreach ($pairing in @(@('authentication', 'Auth1Set', 'firstAuthentication'),
            @('keyExchange', 'Crypto1Set', 'keyExchange'))) {
        $subkey = $value[$pairing[1]]
        $kind = $pairing[2]

        if ($subkey -ieq $ids.$kind) {
            $rule[$pairing[0]] = 'default'
        } else {
            $defaultSet = $IpsecSettings.Default[$kind]
            $held = $null

            if ($null -ne $defaultSet -and $defaultSet.Subkey -ieq $subkey) {
                $shown = "names the $kind default's own set $subkey, which no probe captured"
                & $refuseHeld $shown -Code 'ipsec.uncaptured'
            }

            if (-not $IpsecSettings.Set[$kind].TryGetValue($subkey, [ref]$held)) {
                & $refuseHeld "names $kind set $subkey, which the GPO does not hold" -Code 'ipsec.structure'
            }

            $refs.Add([pscustomobject]@{ Kind = $kind; Subkey = $held.Subkey })
            $rule[$pairing[0]] = $held.Word

            if ($null -ne $held.SetName) {
                $reasons.Add("names set $($script:MainModeRuleData.keys.$kind)\$($held.Subkey), whose Name " +
                    'GPOHammer does not declare; apply writes the set again without it')
            }
        }
    }

    [pscustomobject]@{
        Rule    = $rule
        SetRef  = $refs.ToArray()
        Cleanup = $(if ($reasons.Count -gt 0) { $reasons -join '; ' } else { $null })
    }
}


function Get-MainModeRule {
    <#
        .SYNOPSIS
            Reads the main mode rules a GPO's Machine Registry.pol holds, in the words of a definition.

        .DESCRIPTION
            Emits one GpoHammer.MainModeRule (see New-MainModeRule) per record under
            WindowsFirewall\MainModeRules, in file order, built from the words its rule string and
            the sets it names read as (decision 568), with Id (the value name), Version (the rule
            string's own), Record (the held record), SetRef (the held sets it names, as { Kind,
            Subkey }) and Cleanup (why apply writes it again: a Platform condition, or a set it
            names holding a Name, neither of which is declared). A rule naming the well-known first
            authentication or main mode crypto ID reads as default, whether or not the GPO holds a
            set under it.

            Refused, Category Precondition, naming the rule: a record that is not one REG_SZ string;
            a version above v2.33; a missing Name, Active, Auth1Set or Crypto1Set; a field twice
            where NetSecurity writes one; a set the GPO does not hold, or a default's own set;
            anything else no probe captured; and a rule whose fields are not exactly those its
            words write. What the codec refuses passes through, Category Codec.

        .PARAMETER Record
            The records under WindowsFirewall\MainModeRules.

        .PARAMETER IpsecSettings
            The GPO's IPsec settings, from Get-IpsecSettings, which hold the sets the rules name.

        .EXAMPLE
            $rules = Get-MainModeRule -Record $ruleRecords -IpsecSettings $held

            Returns the GPO's main mode rules.

        .LINK
            docs/decisions/0568-ipsec-main-mode-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.MainModeRule')]
    param (
        # The rule records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # The GPO's IPsec settings.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.IpsecSettings')]
        [pscustomobject]$IpsecSettings
    )

    process {
        foreach ($item in $Record) {
            $named = "Main mode rule '$($item.Value)'"
            $text = & $script:MainModeRuleText -Item $item

            if ($null -eq $text) {
                $shown = "$named is not one REG_SZ string"
                & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            $parsed = Get-FirewallRuleString -Text $text -Kind MainModeRule

            if ([version]$parsed.Version.Substring(1) -gt $script:IpsecNewest) {
                $newestText = "$named is $($parsed.Version), above $($script:MainModeRuleData.ruleVersion), " +
                'the newest a probe captured'
                & $script:IpsecRefuse -Text $newestText -Category 'Precondition' -Code 'ipsec.newer-version'
            }

            $wordsArgs = @{ Field = @($parsed.Field); IpsecSettings = $IpsecSettings; WordsWhere = $named }
            $words = & $script:MainModeRuleWords @wordsArgs
            $built = New-MainModeRule -Declaration $words.Rule
            $heldField = @($parsed.Field | Where-Object -FilterScript {
                    $_.Name -cnotin 'Auth1Set', 'Crypto1Set', 'Platform', 'Platform2'
                })
            $heldMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field $heldField
            $builtMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field $built.Field

            if ($heldMeaning -cne $builtMeaning) {
                $meaningText = "$named holds '$heldMeaning', not what its words write ('$builtMeaning'), " +
                'which no probe captured'
                & $script:IpsecRefuse -Text $meaningText -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            $built.Id = $item.Value
            $built.Version = $parsed.Version
            $built.Record = $item
            $built.SetRef = @($words.SetRef)
            $built.Cleanup = $words.Cleanup
            $built
        }
    }
}


function Compare-MainModeRule {
    <#
        .SYNOPSIS
            Compares a GPO's main mode rules with its definition's, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.firewall.mainModeRules, Subject the
            rule's name, in the GPO's order then the definition's, as the rules pair (decision 568
            item 6, as connection security rules do): Change for a paired held rule with a Cleanup
            (a Platform condition, a set holding a Name), carrying it; Remove for a held rule no
            declared rule pairs with, its Cleanup saying so for an identical copy; Add for a declared
            rule no held rule pairs with. A held rule differing only in field order, an empty Desc,
            a set's ID or a version pairs and is not drift.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's main mode rules, from Get-MainModeRule.

        .PARAMETER Desired
            The definition's main mode rules, from New-MainModeRule.

        .EXAMPLE
            $drift = Compare-MainModeRule -Gpo 'isolation' -Current $held -Desired $declared

            Returns one item per rule that differs.

        .LINK
            docs/decisions/0568-ipsec-main-mode-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.MainModeRule')]
        [object[]]$Current,

        # The definition's rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.MainModeRule')]
        [object[]]$Desired
    )

    process {
        foreach ($entry in & $script:ConnectionSecurityRulePairing -Held $Current -Declared $Desired) {
            $shown = if ($null -ne $entry.Declared) { $entry.Declared } else { $entry.Held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:MainModeRuleWhere
                Subject    = $shown.Name
                Current    = $entry.Held
                Desired    = $entry.Declared
            }

            switch ($entry.Action) {
                'Keep' {
                    if ($null -ne $entry.Held.Cleanup) {
                        New-DriftItem @itemArgs -Action Change -Cleanup $entry.Held.Cleanup
                    }
                }
                'Add' { New-DriftItem @itemArgs -Action Add }
                'Remove' { New-DriftItem @itemArgs -Action Remove -Cleanup $entry.Reason }
            }
        }
    }
}
