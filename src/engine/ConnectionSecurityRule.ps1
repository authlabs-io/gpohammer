# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Connection security rules - PRD-0018, decisions 272, 275 and 276.
#
# Each rule under WindowsFirewall\ConSecRules in the words of GPMC's wizard and Properties dialog,
# and back to the fields GPMC writes, in its order (src/data/firewall.json, ipsec.ruleFields). A
# rule's authentication is declared on the rule (decision 272) and its sets derived: the defaults'
# well-known IDs, GPMC's ComputerKerberos, UserKerberos and EmptySet, or a fresh GUID set per rule.
# The sets themselves are read by src/engine/IpsecSettings.ps1, which also writes them.
#
# Rules have no ID in a definition; a declared rule pairs with a held one by its meaning (decision
# 276 item 1): its fields, sorted, without an empty Desc, and its authentication's meaning.

$script:ConnectionSecurityRuleData = $script:FirewallRuleStringData.ipsec
$script:ConnectionSecurityRuleWhere = 'computer.firewall.connectionSecurityRules'

# The tunnel options that take true only, each as { word, stored field }.
$script:ConnectionSecurityRuleTunnelOption = @(
    @('exemptIpsecProtectedConnections', 'ByPassTunnel'),
    @('applyAuthorization', 'Authz'))
$script:ConnectionSecurityRuleKeyOrder = [string[]]@(
    'name', 'description', 'enabled', 'requirements', 'authentication', 'dataProtection', 'protocol',
    'endpoint1Port', 'endpoint2Port', 'endpoint1', 'endpoint2', 'profiles', 'interfaceTypes', 'tunnel'
)
$script:ConnectionSecurityRuleTunnelKey = [string[]]@(
    'type', 'localEndpoint', 'remoteEndpoint', 'keyingModule', 'exemptIpsecProtectedConnections',
    'applyAuthorization'
)

# The tunnel types GPMC's wizard offers (decision 610 item 1), each with the endpoints it takes and the
# stored name's suffix: a custom tunnel's two endpoints are LTunnel and RTunnel, the others' one is _2.
$script:ConnectionSecurityRuleTunnelType = [ordered]@{
    custom          = @{ Endpoint = @('localEndpoint', 'remoteEndpoint'); Suffix = '' }
    clientToGateway = @{ Endpoint = @('remoteEndpoint'); Suffix = '_2' }
    gatewayToClient = @{ Endpoint = @('localEndpoint'); Suffix = '_2' }
}

# What GPMC writes with an IKEv2 keying module (decision 610 item 2), in the order of ruleFields.
$script:ConnectionSecurityRuleIkev2Field = [ordered]@{
    SkipVer = '2.19'; KeyMod = 'IkeV2'; TunnelType = 'PointToSite'
}

# Decision 610 item 3: whether an authentication as declared (its word) is one IKEv2 takes: first
# authentication methods of computer certificate and computer Kerberos only, and no second.
$script:ConnectionSecurityRuleIkev2Allowed = {
    [CmdletBinding()]
    param ([object]$Word)

    $allowed = {
        param ($Entry)
        ($Entry -is [string] -and $Entry -ceq 'computerKerberos') -or
        ($Entry -is [System.Collections.IDictionary] -and $Entry.Count -eq 1 -and
        $Entry.Contains('computerCertificate'))
    }

    if ($Word -is [string]) {
        $Word -ceq 'computerKerberos'
    } elseif ($Word -is [System.Collections.IDictionary] -and $Word.Count -eq 1 -and
        $Word.Contains('computerCertificate')) {
        $true
    } elseif ($Word -is [System.Collections.IDictionary] -and $Word.Count -eq 1 -and $Word.Contains('advanced')) {
        $advanced = $Word['advanced']
        $first = $advanced['first']
        $methods = @(if ($first -is [System.Collections.IList]) { $first })
        $methods.Count -gt 0 -and -not $advanced.Contains('second') -and
        @($methods | Where-Object -FilterScript { -not (& $allowed -Entry $_) }).Count -eq 0
    } else {
        $false
    }
}
$script:ConnectionSecurityRuleForm = [string[]]@('default', 'computerAndUserKerberos', 'computerKerberos')
$script:ConnectionSecurityRuleSetField = [string[]]@('Auth1Set', 'Auth2Set', 'Crypto2Set')
$script:ConnectionSecurityRuleRank = [Dictionary[string, int]]::new([StringComparer]::Ordinal)

for ($rankAt = 0; $rankAt -lt $script:ConnectionSecurityRuleData.ruleFields.Count; $rankAt++) {
    $script:ConnectionSecurityRuleRank[$script:ConnectionSecurityRuleData.ruleFields[$rankAt]] = $rankAt
}

$script:ConnectionSecurityRuleUnusedReason = 'is an authentication set no connection security rule names; apply ' +
'removes it'
$script:ConnectionSecurityRuleUnusedCryptoReason = 'is a crypto set no connection security rule or main mode ' +
'rule names; apply removes it'
$script:ConnectionSecurityRuleReplacedReason = 'is a set holding a Name that only rules apply writes again ' +
'name; apply writes a new set in its place and removes it'

# Fields in GPMC's order (ipsec.ruleFields), fields sharing a name in the order given.
$script:ConnectionSecurityRuleSorted = {
    [CmdletBinding()]
    param ([object[]]$Field)

    $byRank = @{ Expression = { $script:ConnectionSecurityRuleRank[$_.Name] } }
    @($Field | Sort-Object -Stable -Property $byRank)
}

# What a rule's fields mean, without its set references: sorted, an empty Desc left out (decision
# 276 item 4).
$script:ConnectionSecurityRuleFieldMeaning = {
    [CmdletBinding()]
    param ([object[]]$Field)

    $texts = [List[string]]::new()

    foreach ($one in $Field) {
        $isSet = $script:ConnectionSecurityRuleSetField -ccontains $one.Name

        if (-not $isSet -and -not ($one.Name -ceq 'Desc' -and $one.Value.Length -eq 0)) {
            $texts.Add($one.Name + '=' + $one.Value)
        }
    }

    $texts.Sort([StringComparer]::Ordinal)
    $texts -join '|'
}

# A rule's authentication (decision 272): Form, one of default, computerAndUserKerberos,
# computerKerberos, computerCertificate, advanced; First and Second, the sets it writes (null for
# default, Second null for none, and null for an advanced side declared default); FirstDefault and
# SecondDefault, true for that side (decision 593 item 7); Word, as declared; Meaning, what it is
# compared by.
$script:ConnectionSecurityRuleAuthentication = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$AuthenticationWhere)

    $named = "$AuthenticationWhere is not one of $($script:ConnectionSecurityRuleForm -join ', '), nor " +
    '{ computerCertificate: {...} } or { advanced: { first, second } }'
    $first = $null
    $second = $null
    $firstDefault = $false
    $secondDefault = $false

    if ($Declaration -is [string]) {
        if ($script:ConnectionSecurityRuleForm -cnotcontains $Declaration) {
            & $script:IpsecRefuse -Text $named -Category 'Schema' -Code 'ipsec.declared-word'
        }

        $form = $Declaration
        $word = $Declaration

        if ($form -ceq 'computerAndUserKerberos' -or $form -ceq 'computerKerberos') {
            $firstArgs = @{ Declaration = @('computerKerberos'); Side = 'first'; SetWhere = $AuthenticationWhere }
            $first = & $script:IpsecAuthentication @firstArgs
        }

        if ($form -ceq 'computerAndUserKerberos') {
            $secondArgs = @{ Declaration = @('userKerberos'); Side = 'second'; SetWhere = $AuthenticationWhere }
            $second = & $script:IpsecAuthentication @secondArgs
        }

        if ($form -ceq 'computerKerberos') {
            $second = & $script:IpsecEmptySet
        }

        $meaning = $form
    } elseif ($Declaration -is [System.Collections.IDictionary] -and $Declaration.Count -eq 1 -and
        $Declaration.Contains('computerCertificate')) {
        $form = 'computerCertificate'
        $firstArgs = @{ Declaration = @($Declaration); Side = 'first'; SetWhere = $AuthenticationWhere }
        $first = & $script:IpsecAuthentication @firstArgs
        $second = & $script:IpsecEmptySet
        $word = $first.Word[0]
        $meaning = "computerCertificate:$($first.Meaning)"
    } elseif ($Declaration -is [System.Collections.IDictionary] -and $Declaration.Count -eq 1 -and
        $Declaration.Contains('advanced')) {
        $form = 'advanced'
        $advancedWhere = "$AuthenticationWhere.advanced"
        $advanced = $Declaration['advanced']
        $shapeArgs = @{
            Value      = $advanced
            Required   = @('first')
            Optional   = @('second')
            ShapeWhere = $advancedWhere
        }
        & $script:IpsecShape @shapeArgs
        $firstDefault = $advanced['first'] -is [string] -and $advanced['first'] -ceq 'default'
        $secondDefault = $advanced.Contains('second') -and $advanced['second'] -is [string] -and
        $advanced['second'] -ceq 'default'

        if ($firstDefault -and $secondDefault) {
            $both = "$advancedWhere has both first and second default; declare authentication: default instead"
            & $script:IpsecRefuse -Text $both -Category 'Schema' -Code 'ipsec.declared-word'
        }

        $firstMeaning = 'default'
        $kept = [ordered]@{ first = 'default' }

        if (-not $firstDefault) {
            $firstArgs = @{ Declaration = $advanced['first']; Side = 'first'; SetWhere = "$advancedWhere.first" }
            $first = & $script:IpsecAuthentication @firstArgs
            $kept.first = $first.Word
            $firstMeaning = $first.Meaning
        }

        $secondMeaning = ''

        if ($secondDefault) {
            $kept.second = 'default'
            $secondMeaning = 'default'
        } elseif ($advanced.Contains('second')) {
            $secondArgs = @{
                Declaration = $advanced['second']
                Side        = 'second'
                SetWhere    = "$advancedWhere.second"
            }
            $second = & $script:IpsecAuthentication @secondArgs
            $kept.second = $second.Word
            $secondMeaning = $second.Meaning
        }

        $word = [ordered]@{ advanced = $kept }
        $meaning = "advanced:$firstMeaning/$secondMeaning"
    } else {
        & $script:IpsecRefuse -Text $named -Category 'Schema' -Code 'ipsec.declared-word'
    }

    [pscustomobject]@{
        Form          = $form
        First         = $first
        Second        = $second
        FirstDefault  = $firstDefault
        SecondDefault = $secondDefault
        Word          = $word
        Meaning       = $meaning
    }
}

# A declared endpoint list: Word, as declared; Pair, its fields (each family's literals in declared
# order, a keyword to both the IPv4 and IPv6 field, probe-ipsec-06). Keywords are endpoint 2's only.
$script:ConnectionSecurityRuleEndpoint = {
    [CmdletBinding()]
    param ([object]$Address, [string]$Side, [string]$EndpointWhere)

    if ($Address -isnot [System.Collections.IList] -or $Address.Count -eq 0) {
        $shown = "$EndpointWhere is not a list of addresses"
        & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-address'
    }

    $sets = @($script:ConnectionSecurityRuleData.endpointSets)
    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $byFamily = @{ 4 = [List[object]]::new(); 6 = [List[object]]::new() }

    foreach ($entry in $Address) {
        if ($entry -isnot [string] -or -not $seen.Add($entry)) {
            $shown = "$EndpointWhere holds '$entry' twice or not as text"
            & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-address'
        }

        $set = @($sets | Where-Object -Property word -CEQ -Value $entry)

        if ($set.Count -eq 1 -and $Side -ceq '2') {
            $byFamily[4].Add($set[0].stored)
            $byFamily[6].Add($set[0].stored)
        } elseif ($set.Count -eq 1) {
            $text = "$EndpointWhere holds '$entry', a predefined set of computers, " +
            'which GPMC offers for endpoint 2 ' +
            'only'
            & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-address'
        } else {
            $one = & $script:FirewallRuleLiteral -Text $entry -Stored $false

            if ($null -eq $one) {
                $text = "$EndpointWhere holds '$entry': not an address, a range, " +
                'a subnet such as ''10.0.0.0/8'', or ' +
                "(endpoint 2 only) one of $(@($sets.word) -join ', ')"
                & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-address'
            }

            $byFamily[$one.Family].Add($one.Value)
        }
    }

    $pairs = @(
        foreach ($number in 4, 6) {
            foreach ($value in $byFamily[$number]) {
                & $script:FirewallRulePair -Name "EP${Side}_$number" -Value $value
            }
        }
    )

    [pscustomobject]@{ Word = [object[]]@($Address); Pair = $pairs }
}

# A declared tunnel endpoint: one address, its field LTunnel or RTunnel, its family and the type's suffix.
$script:ConnectionSecurityRuleTunnelPair = {
    [CmdletBinding()]
    param ([object]$Address, [string]$Prefix, [string]$TunnelWhere, [string]$Suffix = '')

    $family = if ($Address -is [string]) { & $script:FirewallRuleFamily -Part $Address } else { 0 }

    if ($family -eq 0) {
        $shown = "$TunnelWhere is not one IPv4 or IPv6 address"
        & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-address'
    }

    & $script:FirewallRulePair -Name "$Prefix$family$Suffix" -Value $Address
}


function New-ConnectionSecurityRule {
    <#
        .SYNOPSIS
            Builds the connection security rule a GPO definition declares, from GPMC's dialog words.

        .DESCRIPTION
            Returns one GpoHammer.ConnectionSecurityRule (PRD-0018): Name; Rule, the declaration in
            its canonical form (keys in a fixed order, a field at Any left out, decision 276 item 3);
            Field, the fields it writes in GPMC's order without its set references, Desc empty when
            no description is declared (decision 276 item 4); Authentication, its form and the sets
            it writes (decision 272), null under doNotAuthenticate; DataProtection, the quick mode set
            the rule names (null for default or none declared); Meaning, what it is paired by.
            Id, Version, Record, SetRef and Cleanup are a held rule's and are null or empty here.

            Refused, Category Schema, naming the rule: a missing name, enabled or requirements; a
            key outside the shape; authentication missing, or present under doNotAuthenticate; a
            port without protocol tcp or udp; a tunnel without endpoint1 and endpoint2, or under
            doNotAuthenticate; a word outside the captured set (src/data/firewall.json); and
            a dataProtection that is not default or a mapping, or under doNotAuthenticate; and
            whatever the authentication and data protection set codecs refuse.

        .PARAMETER Declaration
            One entry of computer.firewall.connectionSecurityRules.

        .EXAMPLE
            $rule = New-ConnectionSecurityRule -Declaration $content.computer.firewall.connectionSecurityRules[0]

            Returns the declared rule.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ConnectionSecurityRule')]
    param (
        # The declared rule.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $named = if ($Declaration -is [System.Collections.IDictionary] -and $Declaration['name'] -is [string]) {
            "Connection security rule '$($Declaration['name'])'"
        } else {
            'A connection security rule'
        }
        $reject = {
            param ([string]$Problem)
            & $script:IpsecRefuse -Text "$named $Problem" -Category 'Schema' -Code 'ipsec.declared-rule'
        }
        $shapeArgs = @{
            Value      = $Declaration
            Required   = @('name', 'enabled', 'requirements')
            Optional   = @($script:ConnectionSecurityRuleKeyOrder | Where-Object -FilterScript {
                    $_ -cnotin 'name', 'enabled', 'requirements'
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
        $description = ''

        if ($Declaration.Contains('description')) {
            $descriptionArgs = @{ Value = $Declaration['description']; TextWhere = "$named description" }
            $description = & $script:FirewallRuleText @descriptionArgs
            $rule.description = $description
        }

        if ($Declaration['enabled'] -isnot [bool]) {
            & $reject 'has enabled other than true or false'
        }

        $rule.enabled = $Declaration['enabled']
        $requirementArgs = @{
            Row       = @($script:ConnectionSecurityRuleData.requirements)
            Word      = $Declaration['requirements']
            WordWhere = "$named requirements"
        }
        $requirement = & $script:IpsecWord @requirementArgs
        $rule.requirements = $requirement.word
        $exempt = $requirement.word -ceq 'doNotAuthenticate'
        & $add -Name 'Action' -Value $requirement.stored
        & $add -Name 'Name' -Value $rule.name
        & $add -Name 'Desc' -Value $description
        & $add -Name 'Active' -Value $(if ($rule.enabled) { 'TRUE' } else { 'FALSE' })
        $authentication = $null

        if ($exempt -and $Declaration.Contains('authentication')) {
            & $reject 'has authentication under doNotAuthenticate, which exempts the traffic from it'
        }

        if (-not $exempt) {
            if (-not $Declaration.Contains('authentication')) {
                & $reject 'has no authentication'
            }

            $authenticationArgs = @{
                Declaration         = $Declaration['authentication']
                AuthenticationWhere = "$named authentication"
            }
            $authentication = & $script:ConnectionSecurityRuleAuthentication @authenticationArgs
            $rule.authentication = $authentication.Word
        }

        $dataProtection = $null
        $dataProtectionMeaning = 'default'

        if ($exempt -and $Declaration.Contains('dataProtection')) {
            & $reject 'has dataProtection under doNotAuthenticate, which exempts the traffic from it'
        }

        if ($Declaration.Contains('dataProtection')) {
            $given = $Declaration['dataProtection']

            if ($given -is [string] -and $given -ceq 'default') {
                $rule.dataProtection = 'default'
            } elseif ($given -is [System.Collections.IDictionary]) {
                $dataArgs = @{ Declaration = $given; SetWhere = "$named dataProtection"; RuleSet = $true }
                $dataProtection = & $script:IpsecDataProtection @dataArgs
                $rule.dataProtection = $dataProtection.Word
                $dataProtectionMeaning = "$($dataProtection.Meaning)|pfs:$($dataProtection.PerfectForwardSecrecy)"
            } else {
                & $reject 'dataProtection is not default or a mapping'
            }
        }

        $number = $null

        if ($Declaration.Contains('protocol')) {
            $given = $Declaration['protocol']
            $row = @($script:FirewallRuleData.protocols | Where-Object -FilterScript {
                    ($given -is [string] -and $_.word -ceq $given) -or
                    (($given -is [int] -or $given -is [long]) -and $_.number -eq $given)
                })

            if ($row.Count -eq 1 -and $given -isnot [string]) {
                & $reject "has protocol $given, which is '$($row[0].word)'; declare that"
            }

            if ($row.Count -eq 1) {
                $number = [int]$row[0].number
            } elseif (($given -is [int] -or $given -is [long]) -and $given -ge 0 -and $given -le 255) {
                $number = [int]$given
            } else {
                $words = @($script:FirewallRuleData.protocols.word) -join ', '
                & $reject "has protocol '$given', not $words or a number 0-255"
            }

            $rule.protocol = $given
            & $add -Name 'Protocol' -Value ([string]$number)
        }

        foreach ($side in '1', '2') {
            $key = "endpoint${side}Port"

            if (-not $Declaration.Contains($key)) {
                continue
            }

            if ($script:FirewallRuleData.portProtocols -notcontains $number) {
                & $reject "has $key without protocol tcp or udp"
            }

            $port = $Declaration[$key]

            if (-not ($port -is [int] -or $port -is [long]) -or $port -lt 0 -or $port -gt 65535) {
                & $reject "has $key other than one port 0-65535; GPMC takes one port per endpoint"
            }

            $rule[$key] = [int]$port
            & $add -Name "EP${side}Port" -Value ([string]$port)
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

        foreach ($pairing in @(@('profiles', 'Profile', $script:FirewallRuleData.profiles),
                @('interfaceTypes', 'IFType', $script:FirewallRuleData.interfaceTypes))) {
            if (-not $Declaration.Contains($pairing[0])) {
                continue
            }

            $given = @($Declaration[$pairing[0]])
            $known = @($pairing[2].word)
            $unique = @($given | Select-Object -Unique)

            if ($Declaration[$pairing[0]] -isnot [System.Collections.IList] -or $given.Count -eq 0 -or
                $unique.Count -ne $given.Count -or
                @($given | Where-Object -FilterScript { $known -cnotcontains $_ }).Count -gt 0) {
                & $reject "has $($pairing[0]) other than a list of $($known -join ', '), each once"
            }

            $givenRows = @($pairing[2] | Where-Object -FilterScript { $given -ccontains $_.word })
            $rule[$pairing[0]] = [object[]]@($givenRows | ForEach-Object -Process { $_.word })

            foreach ($row in $pairing[2]) {
                if ($given -ccontains $row.word) {
                    & $add -Name $pairing[1] -Value $row.stored
                }
            }
        }

        if ($Declaration.Contains('tunnel')) {
            $tunnelWhere = "$named tunnel"
            $tunnel = $Declaration['tunnel']

            if ($tunnel -is [System.Collections.IDictionary] -and $tunnel.Count -gt 0 -and
                -not $tunnel.Contains('type')) {
                & $reject 'has a tunnel with no type; a tunnel with both endpoints is type: custom'
            }

            $tunnelShape = @{
                Value      = $tunnel
                Required   = @('type')
                Optional   = @($script:ConnectionSecurityRuleTunnelKey | Where-Object -FilterScript {
                        $_ -cne 'type'
                    })
                ShapeWhere = $tunnelWhere
            }
            & $script:IpsecShape @tunnelShape
            $typeNames = @($script:ConnectionSecurityRuleTunnelType.Keys)
            $tunnelType = $tunnel['type']

            if ($tunnelType -isnot [string] -or $typeNames -cnotcontains $tunnelType) {
                & $reject "has tunnel.type '$tunnelType', not $($typeNames -join ', ')"
            }

            $typeRow = $script:ConnectionSecurityRuleTunnelType[$tunnelType]

            if ($exempt) {
                & $reject 'has a tunnel under doNotAuthenticate, which GPMC does not offer'
            }

            if ($tunnelType -ceq 'custom' -and
                (-not $Declaration.Contains('endpoint1') -or -not $Declaration.Contains('endpoint2'))) {
                & $reject 'has a tunnel without endpoint1 and endpoint2, the computers on each side of it'
            }

            $kept = [ordered]@{ type = $tunnelType }

            foreach ($pairing in @(@('localEndpoint', 'LTunnel'), @('remoteEndpoint', 'RTunnel'))) {
                $hasEndpoint = $tunnel.Contains($pairing[0])

                if ($typeRow.Endpoint -ccontains $pairing[0] -and -not $hasEndpoint) {
                    & $reject "has tunnel.type $tunnelType without $($pairing[0])"
                }

                if (-not $hasEndpoint) {
                    continue
                }

                if ($typeRow.Endpoint -cnotcontains $pairing[0]) {
                    $taken = $typeRow.Endpoint -join ' and '
                    & $reject "has tunnel.$($pairing[0]) with type $tunnelType, which takes $taken only"
                }

                $pairArgs = @{
                    Address     = $tunnel[$pairing[0]]
                    Prefix      = $pairing[1]
                    TunnelWhere = "$tunnelWhere.$($pairing[0])"
                    Suffix      = $typeRow.Suffix
                }
                $fields.Add((& $script:ConnectionSecurityRuleTunnelPair @pairArgs))
                $kept[$pairing[0]] = $tunnel[$pairing[0]]
            }

            if ($tunnel.Contains('keyingModule')) {
                if ($tunnel['keyingModule'] -isnot [string] -or $tunnel['keyingModule'] -cne 'ikev2') {
                    & $reject 'has tunnel.keyingModule other than ikev2; leave it out for the default'
                }

                if ($tunnelType -cne 'clientToGateway') {
                    & $reject 'has tunnel.keyingModule without type: clientToGateway'
                }

                if (-not (& $script:ConnectionSecurityRuleIkev2Allowed -Word $rule.authentication)) {
                    & $reject ('has keyingModule ikev2 with an authentication other than computer certificate ' +
                        'or computer Kerberos methods, or with a second authentication')
                }

                $kept.keyingModule = 'ikev2'

                foreach ($ikev2 in $script:ConnectionSecurityRuleIkev2Field.GetEnumerator()) {
                    & $add -Name $ikev2.Key -Value $ikev2.Value
                }
            }

            foreach ($pairing in $script:ConnectionSecurityRuleTunnelOption) {
                if ($tunnel.Contains($pairing[0])) {
                    if ($tunnel[$pairing[0]] -isnot [bool] -or -not $tunnel[$pairing[0]]) {
                        & $reject "has tunnel.$($pairing[0]) other than true; leave it out when it is not"
                    }

                    $kept[$pairing[0]] = $true
                    & $add -Name $pairing[1] -Value 'TRUE'
                }
            }

            $rule.tunnel = $kept
        }

        $ordered = [ordered]@{}

        foreach ($key in $script:ConnectionSecurityRuleKeyOrder) {
            if ($rule.Contains($key)) {
                $ordered[$key] = $rule[$key]
            }
        }

        $sorted = & $script:ConnectionSecurityRuleSorted -Field $fields.ToArray()
        $authenticationMeaning = if ($null -ne $authentication) { $authentication.Meaning } else { 'none' }

        $fieldMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field $sorted

        [pscustomobject]@{
            PSTypeName     = 'GpoHammer.ConnectionSecurityRule'
            Id             = $null
            Version        = $null
            Name           = $rule.name
            Rule           = $ordered
            Field          = $sorted
            Authentication = $authentication
            DataProtection = $dataProtection
            Meaning        = "$fieldMeaning|auth:$authenticationMeaning|crypto:$dataProtectionMeaning"
            Record         = $null
            SetRef         = @()
            Cleanup        = $null
        }
    }
}


# A held rule's authentication and data protection as declared, from the sets it names (decisions
# 272, 593): Word, the authentication, or null for none; DataProtection, default for the well-known
# quick mode ID, else the named set's words, or null for an exemption; SetRef, the held sets it names
# as { Kind, Subkey }; Cleanup, why apply writes the rule again (its data protection set holds a
# Name, decision 593 item 3), or null. An advanced side naming the well-known ID reads as default
# (decision 593 item 7). Refused, Category Precondition: a pairing of sets no GPMC dialog writes,
# no Auth1Set or Crypto2Set, a set the GPO does not hold, and a default's own subkey.
$script:ConnectionSecurityRuleHeldAuthentication = {
    [CmdletBinding()]
    param ([Dictionary[string, string]]$Value, [object]$IpsecSettings, [bool]$Exempt, [string]$ReadWhere)

    $heldWhere = $ReadWhere
    $settingsHeld = $IpsecSettings
    $refuseHeld = {
        param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
        $held = "$heldWhere $Problem"
        throw [GpoHammerException]::new($held, 'Precondition', $script:IpsecAdr, $Code, $null)
    }
    $ids = $script:ConnectionSecurityRuleData.defaultIds
    $names = $script:ConnectionSecurityRuleData.wizardSets
    $first = if ($Value.ContainsKey('Auth1Set')) { $Value['Auth1Set'] } else { $null }
    $second = if ($Value.ContainsKey('Auth2Set')) { $Value['Auth2Set'] } else { $null }
    $crypto = if ($Value.ContainsKey('Crypto2Set')) { $Value['Crypto2Set'] } else { $null }
    $refs = [List[object]]::new()

    if ($Exempt) {
        if ($null -ne $first -or $null -ne $second -or $null -ne $crypto) {
            $shown = 'is an authentication exemption naming sets, which no probe captured'
            & $refuseHeld $shown -Code 'ipsec.uncaptured'
        }

        [pscustomobject]@{ Word = $null; DataProtection = $null; SetRef = @(); Cleanup = $null }
    } else {
        if ($null -eq $first) {
            & $refuseHeld 'has no Auth1Set' -Code 'ipsec.structure'
        }

        if ($null -eq $crypto) {
            & $refuseHeld 'has no Crypto2Set' -Code 'ipsec.structure'
        }

        $setOf = {
            param ([string]$Kind, [string]$Subkey)
            $held = $null

            if ($settingsHeld.Default[$Kind] -and $settingsHeld.Default[$Kind].Subkey -ieq $Subkey) {
                $shown = "names the $Kind default's own set $Subkey, which no GPMC dialog writes"
                & $refuseHeld $shown -Code 'ipsec.uncaptured'
            }

            if (-not $settingsHeld.Set[$Kind].TryGetValue($Subkey, [ref]$held)) {
                & $refuseHeld "names $Kind set $Subkey, which the GPO does not hold" -Code 'ipsec.structure'
            }

            $refs.Add([pscustomobject]@{ Kind = $Kind; Subkey = $held.Subkey })
            $held
        }
        $word = $null
        $firstDefault = $first -ieq $ids.firstAuthentication
        $secondDefault = $second -ieq $ids.secondAuthentication

        if ($firstDefault -and $secondDefault) {
            $word = 'default'
        } elseif ($firstDefault -or $secondDefault) {
            # NetSecurity given one custom side writes the other's well-known ID (decision 593 item 7).
            $advanced = [ordered]@{ first = 'default' }

            if (-not $firstDefault) {
                $advanced.first = (& $setOf -Kind 'firstAuthentication' -Subkey $first).Word
            }

            if ($secondDefault) {
                $advanced.second = 'default'
            } elseif ($null -ne $second) {
                $advanced.second = (& $setOf -Kind 'secondAuthentication' -Subkey $second).Word
            }

            $word = [ordered]@{ advanced = $advanced }
        } elseif ($first -ieq $names.computerKerberos -and $second -ieq $names.userKerberos) {
            $null = & $setOf -Kind 'firstAuthentication' -Subkey $first
            $null = & $setOf -Kind 'secondAuthentication' -Subkey $second
            $word = 'computerAndUserKerberos'
        } elseif ($second -ieq $names.empty) {
            $firstSet = & $setOf -Kind 'firstAuthentication' -Subkey $first
            $null = & $setOf -Kind 'secondAuthentication' -Subkey $second
            $single = @($firstSet.Word)

            if ($first -ieq $names.computerKerberos) {
                $word = 'computerKerberos'
            } elseif ($single.Count -eq 1 -and $single[0] -is [System.Collections.IDictionary] -and
                $single[0].Contains('computerCertificate')) {
                $word = $single[0]
            } else {
                & $refuseHeld ("names set $first with $second, " +
                    'which GPMC''s wizard writes only for one computer certificate') -Code 'ipsec.uncaptured'
            }
        } else {
            $firstSet = & $setOf -Kind 'firstAuthentication' -Subkey $first
            $advanced = [ordered]@{ first = $firstSet.Word }

            if ($null -ne $second) {
                $advanced.second = (& $setOf -Kind 'secondAuthentication' -Subkey $second).Word
            }

            $word = [ordered]@{ advanced = $advanced }
        }

        # Decision 593 items 1 and 3: the well-known quick mode ID reads as default, held or not; a
        # named set reads as its words, its Name a cleanup.
        $dataProtection = 'default'
        $cleanup = $null

        if ($crypto -ine $ids.dataProtection) {
            $cryptoSet = & $setOf -Kind 'dataProtection' -Subkey $crypto
            $dataProtection = $cryptoSet.Word

            if ($null -ne $cryptoSet.SetName) {
                $cleanup = "names set $($script:ConnectionSecurityRuleData.keys.dataProtection)\" +
                "$($cryptoSet.Subkey), whose Name GPOHammer does not declare; apply writes the set again " +
                'without it'
            }
        }

        [pscustomobject]@{
            Word           = $word
            DataProtection = $dataProtection
            SetRef         = $refs.ToArray()
            Cleanup        = $cleanup
        }
    }
}

# A held rule's fields as the declaration they read as: Rule; SetRef and Cleanup, as
# $script:ConnectionSecurityRuleHeldAuthentication gives them. Refused, Category Precondition: a field
# no probe captured, a tunnel endpoint or IKEv2 field GPMC does not write that way (decision 610), and
# a field twice where GPMC writes one.
$script:ConnectionSecurityRuleWords = {
    [CmdletBinding()]
    param ([object[]]$Field, [object]$IpsecSettings, [string]$WordsWhere)

    $refuseHeld = {
        param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
        $held = "$WordsWhere $Problem"
        throw [GpoHammerException]::new($held, 'Precondition', $script:IpsecAdr, $Code, $null)
    }
    $value = [Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $many = [HashSet[string]]::new([string[]]@('Profile', 'IFType', 'EP1_4', 'EP1_6', 'EP2_4', 'EP2_6'),
        [StringComparer]::Ordinal)
    $list = @{}

    foreach ($one in $Field) {
        if ($many.Contains($one.Name)) {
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

    $single = {
        param ([string]$Name)
        if ($value.ContainsKey($Name)) { $value[$Name] }
    }
    $rule = [ordered]@{}

    foreach ($name in 'Name', 'Active', 'Action') {
        if ($null -eq (& $single -Name $name)) {
            & $refuseHeld "has no $name field" -Code 'ipsec.structure'
        }
    }

    $rule.name = $value['Name']

    if ($value.ContainsKey('Desc') -and $value['Desc'].Length -gt 0) {
        $rule.description = $value['Desc']
    }

    switch ($value['Active']) {
        'TRUE' { $rule.enabled = $true }
        'FALSE' { $rule.enabled = $false }
        default { & $refuseHeld "has Active=$($value['Active']), not TRUE or FALSE" -Code 'ipsec.malformed-value' }
    }

    $requirementArgs = @{
        Row         = @($script:ConnectionSecurityRuleData.requirements)
        Stored      = $value['Action']
        StoredWhere = "$WordsWhere Action"
    }
    $rule.requirements = & $script:IpsecStored @requirementArgs
    $exempt = $rule.requirements -ceq 'doNotAuthenticate'
    $authenticationArgs = @{
        Value         = $value
        IpsecSettings = $IpsecSettings
        Exempt        = $exempt
        ReadWhere     = $WordsWhere
    }
    $authentication = & $script:ConnectionSecurityRuleHeldAuthentication @authenticationArgs

    if ($null -ne $authentication.Word) {
        $rule.authentication = $authentication.Word
    }

    # Decision 595 item 3: the default data protection is the absent key, so import leaves it out.
    $heldProtection = $authentication.DataProtection

    if ($null -ne $heldProtection -and $heldProtection -isnot [string]) {
        $rule.dataProtection = $authentication.DataProtection
    }

    $protocolText = & $single -Name 'Protocol'

    if ($null -ne $protocolText) {
        if ($protocolText -notmatch '^\d{1,3}$' -or [int]$protocolText -gt 255) {
            & $refuseHeld "has Protocol=$protocolText, not a protocol number" -Code 'ipsec.malformed-value'
        }

        $protocolNumber = [int]$protocolText
        $row = @($script:FirewallRuleData.protocols | Where-Object -Property number -EQ -Value $protocolNumber)
        $rule.protocol = if ($row.Count -eq 1) { $row[0].word } else { [int]$protocolText }
    }

    foreach ($side in '1', '2') {
        $port = & $single -Name "EP${side}Port"

        if ($null -ne $port) {
            if ($port -notmatch '^\d{1,5}$' -or [int]$port -gt 65535) {
                $shown = "has EP${side}Port=$port, not one port, which no GPMC dialog writes"
                & $refuseHeld $shown -Code 'ipsec.uncaptured'
            }

            $rule["endpoint${side}Port"] = [int]$port
        }
    }

    foreach ($side in '1', '2') {
        $words = [List[object]]::new()

        foreach ($number in 4, 6) {
            foreach ($stored in @(if ($list.ContainsKey("EP${side}_$number")) { $list["EP${side}_$number"] })) {
                $endpointSets = $script:ConnectionSecurityRuleData.endpointSets
                $set = @($endpointSets | Where-Object -Property stored -CEQ -Value $stored)
                $one = & $script:FirewallRuleLiteral -Text $stored -Stored $true
                $word = if ($set.Count -eq 1) {
                    $set[0].word
                } elseif ($null -ne $one -and $one.Family -eq $number) {
                    $one.Word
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

    foreach ($pairing in @(@('profiles', 'Profile', $script:FirewallRuleData.profiles),
            @('interfaceTypes', 'IFType', $script:FirewallRuleData.interfaceTypes))) {
        if ($list.ContainsKey($pairing[1])) {
            $rule[$pairing[0]] = [object[]]@(foreach ($stored in $list[$pairing[1]]) {
                    $row = @($pairing[2] | Where-Object -Property stored -CEQ -Value $stored)

                    if ($row.Count -ne 1) {
                        $shown = "holds $($pairing[1])=$stored, which no probe captured"
                        & $refuseHeld $shown -Code 'ipsec.uncaptured'
                    }

                    $row[0].word
                })
        }
    }

    $ends = [ordered]@{}
    $plain = $false
    $suffixed = $false

    foreach ($pairing in @(@('localEndpoint', 'LTunnel'), @('remoteEndpoint', 'RTunnel'))) {
        foreach ($suffix in '', '_2') {
            foreach ($number in 4, 6) {
                $endName = "$($pairing[1])$number$suffix"
                $address = & $single -Name $endName

                if ($null -ne $address) {
                    $wrongFamily = (& $script:FirewallRuleFamily -Part $address) -ne $number

                    if ($ends.Contains($pairing[0]) -or $wrongFamily) {
                        $shown = "holds $endName=$address, which no probe captured"
                        & $refuseHeld $shown -Code 'ipsec.uncaptured'
                    }

                    $ends[$pairing[0]] = $address
                    $plain = $plain -or $suffix.Length -eq 0
                    $suffixed = $suffixed -or $suffix.Length -gt 0
                }
            }
        }
    }

    if ($suffixed -and $ends.Count -ne 1) {
        $shown = 'holds tunnel endpoints in a mix GPMC does not write, which no probe captured'
        & $refuseHeld $shown -Code 'ipsec.uncaptured'
    }

    $tunnelType = $null

    if ($plain) {
        $tunnelType = 'custom'
    } elseif ($suffixed) {
        $tunnelType = if ($ends.Contains('remoteEndpoint')) { 'clientToGateway' } else { 'gatewayToClient' }
    }

    $ikev2Held = @($script:ConnectionSecurityRuleIkev2Field.Keys |
            Where-Object -FilterScript { $null -ne (& $single -Name $_) })

    if ($ikev2Held.Count -gt 0) {
        $ikev2Fields = $script:ConnectionSecurityRuleIkev2Field
        $matching = @($ikev2Held | Where-Object -FilterScript { (& $single -Name $_) -ceq $ikev2Fields[$_] })

        if ($ikev2Held.Count -ne $ikev2Fields.Count -or $matching.Count -ne $ikev2Fields.Count -or
            $tunnelType -cne 'clientToGateway') {
            $shown = 'holds SkipVer, KeyMod or TunnelType other than all three as GPMC writes an IKEv2 ' +
            'client-to-gateway tunnel (SkipVer=2.19, KeyMod=IkeV2, TunnelType=PointToSite), which no probe ' +
            'captured'
            & $refuseHeld $shown -Code 'ipsec.uncaptured'
        }

        $limitArgs = @{ Word = $(if ($rule.Contains('authentication')) { $rule.authentication }) }

        if (-not (& $script:ConnectionSecurityRuleIkev2Allowed @limitArgs)) {
            $shown = 'holds an IKEv2 tunnel with an authentication other than computer certificate or computer ' +
            'Kerberos methods, or with a second authentication, which no probe captured'
            & $refuseHeld $shown -Code 'ipsec.uncaptured'
        }
    }

    $flagged = [ordered]@{}

    foreach ($pairing in $script:ConnectionSecurityRuleTunnelOption) {
        $flag = & $single -Name $pairing[1]

        if ($null -ne $flag) {
            if ($flag -cne 'TRUE' -or $null -eq $tunnelType) {
                $shown = "holds $($pairing[1])=$flag, which no probe captured outside a tunnel's TRUE"
                & $refuseHeld $shown -Code 'ipsec.uncaptured'
            }

            $flagged[$pairing[0]] = $true
        }
    }

    if ($null -ne $tunnelType) {
        if ($tunnelType -ceq 'custom' -and $ends.Count -ne 2) {
            $shown = 'holds a tunnel without both its endpoints, which no GPMC dialog writes'
            & $refuseHeld $shown -Code 'ipsec.uncaptured'
        }

        $tunnel = [ordered]@{ type = $tunnelType }

        foreach ($key in $ends.Keys) {
            $tunnel[$key] = $ends[$key]
        }

        if ($ikev2Held.Count -gt 0) {
            $tunnel.keyingModule = 'ikev2'
        }

        foreach ($key in $flagged.Keys) {
            $tunnel[$key] = $true
        }

        $rule.tunnel = $tunnel
    }

    [pscustomobject]@{ Rule = $rule; SetRef = $authentication.SetRef; Cleanup = $authentication.Cleanup }
}


function Get-ConnectionSecurityRule {
    <#
        .SYNOPSIS
            Reads the connection security rules a GPO's Machine Registry.pol holds, in GPMC's words.

        .DESCRIPTION
            Emits one GpoHammer.ConnectionSecurityRule (see New-ConnectionSecurityRule) per record
            under WindowsFirewall\ConSecRules, in file order, built from the words its rule string
            and the sets it names read as, with Id (the value name), Version (the rule string's
            own), Record (the held record, written back unchanged when the rule is kept), SetRef
            (the held sets it names, as { Kind, Subkey }, kept with it) and Cleanup (why apply
            writes it again: the data protection set it names holds a Name, which is not declared).
            A rule naming the well-known data protection ID reads as dataProtection default, whether
            or not the GPO holds a set under it; one naming another set reads as that set's words.
            An advanced side naming its well-known authentication ID reads as default.

            Refused, Category Precondition, naming the rule: a record that is not one REG_SZ string;
            a version above v2.33; the fields refused by name (an IKEv2 rule's, a client-to-gateway
            tunnel's); no Auth1Set or Crypto2Set; a pairing of sets no GPMC dialog writes, a set
            the GPO does not hold, or a default's own set; anything else no probe captured; and
            a rule whose fields are not exactly those its words write. What the codec refuses
            passes through, Category Codec.

        .PARAMETER Record
            The records under WindowsFirewall\ConSecRules.

        .PARAMETER IpsecSettings
            The GPO's IPsec settings, from Get-IpsecSettings, which hold the sets the rules name.

        .EXAMPLE
            $rules = Get-ConnectionSecurityRule -Record $ruleRecords -IpsecSettings $held

            Returns the GPO's connection security rules.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ConnectionSecurityRule')]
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
            $readWhere = "Connection security rule '$($item.Value)'"
            $data = [byte[]]$item.Data
            $text = if ($data.Length -ge 2 -and $data.Length % 2 -eq 0) {
                [System.Text.Encoding]::Unicode.GetString($data)
            } else {
                ''
            }

            if ($item.Type -ne 1 -or -not $text.EndsWith([char]0) -or $text.TrimEnd([char]0).Contains([char]0) -or
                $text.Length - $text.TrimEnd([char]0).Length -ne 1) {
                $shown = "$readWhere is not one REG_SZ string"
                & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            $parsed = Get-FirewallRuleString -Text $text.TrimEnd([char]0) -Kind ConnectionSecurityRule

            if ([version]$parsed.Version.Substring(1) -gt $script:IpsecNewest) {
                $newest = $script:ConnectionSecurityRuleData.ruleVersion
                $text = "$readWhere is $($parsed.Version), above $newest, " +
                'the newest a probe captured'
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.newer-version'
            }

            $named = "Connection security rule '$($item.Value)'"
            $wordsArgs = @{ Field = @($parsed.Field); IpsecSettings = $IpsecSettings; WordsWhere = $named }
            $words = & $script:ConnectionSecurityRuleWords @wordsArgs
            $built = New-ConnectionSecurityRule -Declaration $words.Rule
            $heldMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field @($parsed.Field)
            $builtMeaning = & $script:ConnectionSecurityRuleFieldMeaning -Field $built.Field

            if ($heldMeaning -cne $builtMeaning) {
                $text = "$named holds '$heldMeaning', not what its words write ('$builtMeaning'), " +
                'which no probe ' +
                'captured'
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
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


# Each held and each declared rule, paired (decision 276 item 1): a declared rule with the first
# unpaired held rule of its meaning. Emits { Held, Declared, Action, Reason } in held order, then
# declared order: Keep (written as held), Remove (held only, Reason for an identical copy of a kept
# rule), Add (declared only).
$script:ConnectionSecurityRulePairing = {
    [CmdletBinding()]
    param ([object[]]$Held, [object[]]$Declared)

    $pairOf = [Dictionary[int, object]]::new()
    $declaredPaired = [HashSet[int]]::new()

    for ($j = 0; $j -lt $Declared.Count; $j++) {
        for ($i = 0; $i -lt $Held.Count -and -not $declaredPaired.Contains($j); $i++) {
            if (-not $pairOf.ContainsKey($i) -and $Held[$i].Meaning -ceq $Declared[$j].Meaning) {
                $pairOf[$i] = $Declared[$j]
                $null = $declaredPaired.Add($j)
            }
        }
    }

    for ($i = 0; $i -lt $Held.Count; $i++) {
        if ($pairOf.ContainsKey($i)) {
            [pscustomobject]@{ Held = $Held[$i]; Declared = $pairOf[$i]; Action = 'Keep'; Reason = $null }
        } else {
            $reason = $null

            for ($k = 0; $k -lt $i -and $null -eq $reason; $k++) {
                if ($pairOf.ContainsKey($k) -and $Held[$k].Meaning -ceq $Held[$i].Meaning) {
                    $reason = "is an identical copy of rule $($Held[$k].Id); " +
                    'apply removes it'
                }
            }

            [pscustomobject]@{ Held = $Held[$i]; Declared = $null; Action = 'Remove'; Reason = $reason }
        }
    }

    for ($j = 0; $j -lt $Declared.Count; $j++) {
        if (-not $declaredPaired.Contains($j)) {
            [pscustomobject]@{ Held = $null; Declared = $Declared[$j]; Action = 'Add'; Reason = $null }
        }
    }
}

# The held authentication and crypto sets no default is that apply will not write, each as { Kind,
# Subkey, Set, Reason }: cleanups (decision 272 item 3, decision 593 item 4, decision 595 item 2).
# The rules pair as $script:IpsecKept pairs them, held connection security rules with Declared and
# held main mode rules with DeclaredMainModeRule. A set a held rule names is used, unless every held
# rule naming it is written again (a kept rule with a cleanup) and the set holds a Name: such a rule
# names a new set in its place, so the set is replaced. A set a removed rule names goes with that
# rule. GPMC's fixed sets a declared rule's form writes are left out, since apply keeps them as held,
# and so are the sets a held main mode rule names (decision 568 item 7).
$script:ConnectionSecurityRuleUnused = {
    [CmdletBinding()]
    param ([object]$IpsecSettings, [object[]]$Held, [object[]]$Declared, [object[]]$MainModeRule = @(),
        [object[]]$DeclaredMainModeRule = @())

    $named = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $replaced = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $wizard = $script:ConnectionSecurityRuleData.wizardSets
    $consecPairing = & $script:ConnectionSecurityRulePairing -Held @($Held) -Declared @($Declared)
    $mainModeArgs = @{ Held = @($MainModeRule); Declared = @($DeclaredMainModeRule) }
    $mainModePairing = & $script:ConnectionSecurityRulePairing @mainModeArgs

    foreach ($entry in @($consecPairing) + @($mainModePairing)) {
        if ($null -eq $entry.Held) {
            continue
        }

        $rewritten = $entry.Action -ceq 'Keep' -and $null -ne $entry.Held.Cleanup

        foreach ($reference in $entry.Held.SetRef) {
            $key = "$($reference.Kind)`n$($reference.Subkey)"
            $set = $null
            $found = $IpsecSettings.Set[$reference.Kind].TryGetValue($reference.Subkey, [ref]$set)

            if ($rewritten -and $found -and $null -ne $set.SetName) {
                $null = $replaced.Add($key)
            } else {
                $null = $named.Add($key)
            }
        }
    }

    foreach ($rule in $Declared) {
        $form = if ($null -ne $rule.Authentication) { $rule.Authentication.Form } else { '' }

        if ($form -in 'computerAndUserKerberos', 'computerKerberos') {
            $null = $named.Add("firstAuthentication`n$($wizard.computerKerberos)")
        }

        if ($rule.Field.Name -ccontains 'KeyMod') {
            $null = $named.Add("firstAuthentication`n$($wizard.anonymous)")
        }

        if ($form -ceq 'computerAndUserKerberos') {
            $null = $named.Add("secondAuthentication`n$($wizard.userKerberos)")
        }

        if ($form -in 'computerKerberos', 'computerCertificate') {
            $null = $named.Add("secondAuthentication`n$($wizard.empty)")
        }
    }

    foreach ($kind in 'firstAuthentication', 'secondAuthentication', 'keyExchange', 'dataProtection') {
        $reason = if ($kind -in 'keyExchange', 'dataProtection') {
            $script:ConnectionSecurityRuleUnusedCryptoReason
        } else {
            $script:ConnectionSecurityRuleUnusedReason
        }

        foreach ($set in $IpsecSettings.Set[$kind].Values) {
            $defaultSet = $IpsecSettings.Default[$kind]
            $isDefault = $null -ne $defaultSet -and $defaultSet.Subkey -ieq $set.Subkey

            $key = "$kind`n$($set.Subkey)"

            if (-not $isDefault -and -not $named.Contains($key)) {
                $shown = $reason

                if ($replaced.Contains($key)) {
                    $shown = $script:ConnectionSecurityRuleReplacedReason
                }

                [pscustomobject]@{ Kind = $kind; Subkey = $set.Subkey; Set = $set; Reason = $shown }
            }
        }
    }
}


function Compare-ConnectionSecurityRule {
    <#
        .SYNOPSIS
            Compares a GPO's connection security rules with its definition's, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.firewall.connectionSecurityRules,
            Subject the rule's name, in the GPO's order then the definition's, as the rules pair
            (decision 276 item 1): Change for a paired held rule with a Cleanup (a set Name
            GPOHammer does not declare, decision 593 item 6); Remove for a held rule no declared
            rule pairs with, its Cleanup saying so for an identical copy; Add for a declared rule
            no held rule pairs with. A held rule differing only in field order, an empty Desc, a
            set's ID or a version pairs and is not drift. Then one Remove per authentication or
            crypto set no held rule names, a cleanup with its reason (decision 272 item 3,
            decision 593 item 4), Subject the set's key; a set a held main mode rule names is used
            (decision 568 item 7). A set holding a Name that only rules apply writes again name
            (a paired rule of either kind with a Cleanup) is a Remove too, since apply writes a new
            set in its place (decision 595 item 2).

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's connection security rules, from Get-ConnectionSecurityRule.

        .PARAMETER Desired
            The definition's connection security rules, from New-ConnectionSecurityRule.

        .PARAMETER IpsecSettings
            The GPO's IPsec settings, from Get-IpsecSettings, for the sets no rule names.

        .PARAMETER MainModeRule
            The GPO's main mode rules, from Get-MainModeRule, whose sets are not unused.

        .PARAMETER DesiredMainModeRule
            The definition's main mode rules, from New-MainModeRule, which pair with MainModeRule
            to tell a rule apply writes again from one it keeps or removes.

        .EXAMPLE
            $compareArgs = @{ Current = $held; Desired = $declared; IpsecSettings = $settings }
            $drift = Compare-ConnectionSecurityRule -Gpo 'isolation' @compareArgs

            Returns one item per rule that differs, then the unused sets.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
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
        [PSTypeName('GpoHammer.ConnectionSecurityRule')]
        [object[]]$Current,

        # The definition's rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.ConnectionSecurityRule')]
        [object[]]$Desired,

        # The GPO's IPsec settings.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.IpsecSettings')]
        [pscustomobject]$IpsecSettings,

        # The GPO's main mode rules.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.MainModeRule')]
        [object[]]$MainModeRule = @(),

        # The definition's main mode rules.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.MainModeRule')]
        [object[]]$DesiredMainModeRule = @()
    )

    process {
        foreach ($entry in & $script:ConnectionSecurityRulePairing -Held $Current -Declared $Desired) {
            if ($entry.Action -ceq 'Keep' -and $null -eq $entry.Held.Cleanup) {
                continue
            }

            $shown = if ($null -ne $entry.Declared) { $entry.Declared } else { $entry.Held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:ConnectionSecurityRuleWhere
                Subject    = $shown.Name
                Current    = $entry.Held
                Desired    = $entry.Declared
            }

            switch ($entry.Action) {
                'Keep' { New-DriftItem @itemArgs -Action Change -Cleanup $entry.Held.Cleanup }
                'Add' { New-DriftItem @itemArgs -Action Add }
                'Remove' { New-DriftItem @itemArgs -Action Remove -Cleanup $entry.Reason }
            }
        }

        $unusedArgs = @{ IpsecSettings = $IpsecSettings; Held = $Current; Declared = $Desired }
        $unusedArgs.MainModeRule = $MainModeRule
        $unusedArgs.DeclaredMainModeRule = $DesiredMainModeRule

        foreach ($unused in & $script:ConnectionSecurityRuleUnused @unusedArgs) {
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:ConnectionSecurityRuleWhere
                Subject    = "$($script:ConnectionSecurityRuleData.keys.($unused.Kind))\$($unused.Subkey)"
                Current    = $unused.Set.Word
                Desired    = $null
            }
            New-DriftItem @itemArgs -Action Remove -Cleanup $unused.Reason
        }
    }
}
