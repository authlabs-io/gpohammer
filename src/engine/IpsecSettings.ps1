# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# IPsec settings - PRD-0018, decisions 272, 273, 275 and 276.
#
# The IPsec Settings tab of GPMC's firewall properties: the defaults for key exchange (main mode),
# data protection (quick mode) and the first and second authentication, Exempt ICMP, and tunnel
# authorization. Each default is a crypto set or an authentication set under its own WindowsFirewall
# key, at a subkey named by its well-known ID plus a GUID, with an index value on the key naming the
# subkey (live-probes, IPsec settings and connection security rules probe). A connection security
# rule's own authentication sets (src/engine/ConnectionSecurityRule.ps1) share the set codec here.
#
# A set's words are its declaration. The codec derives every 2_1 and 2_16 value name and each
# SkipVersion from the words (probe-ipsec-07), and a held set whose values are not exactly what its
# words write is refused, so every set read is one GPOHammer writes back the same.

$script:IpsecAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:IpsecData = $script:FirewallRuleStringData.ipsec
$script:IpsecRoot = 'SOFTWARE\Policies\Microsoft\WindowsFirewall'
$script:IpsecKind = [string[]]@('keyExchange', 'dataProtection', 'firstAuthentication', 'secondAuthentication')
$script:IpsecNewest = [version]$script:IpsecData.ruleVersion.Substring(1)
$script:IpsecWhere = 'computer.firewall.ipsecSettings'
# MS-GPFAS's name for a preshared key method; no probe captured one (decision 275).
$script:IpsecSharedKey = 'MachineSHKey'
$script:IpsecKeyOnlyReason = 'is a key-only record, which GPMC leaves when a default is set back; apply removes ' +
'it'

# Throws an IPsec refusal.
$script:IpsecRefuse = {
    [CmdletBinding()]
    param (
        [string]$Text,
        [string]$Category,
        [Parameter(Mandatory)]
        [string]$Code
    )

    throw [GpoHammerException]::new($Text, $Category, $script:IpsecAdr, $Code, $null)
}

# One stored value of a set: its name and its text (every set value is a REG_SZ, probe-ipsec-04).
$script:IpsecPair = {
    [CmdletBinding()]
    param ([string]$Name, [string]$Data)

    [pscustomobject]@{ Name = $Name; Data = $Data }
}

# A switch as a set stores it.
$script:IpsecFlag = {
    [CmdletBinding()]
    param ([bool]$On)

    if ($On) { 'TRUE' } else { 'FALSE' }
}

# Refuses a declared mapping that is empty, holds a key outside Required and Optional, or lacks a
# Required one.
$script:IpsecShape = {
    [CmdletBinding()]
    param ([object]$Value, [string[]]$Required, [string[]]$Optional, [string]$ShapeWhere)

    $all = @($Required) + @($Optional)

    if ($Value -isnot [System.Collections.IDictionary] -or $Value.Count -eq 0) {
        $shown = "$ShapeWhere is not a mapping of $($all -join ', ')"
        & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-shape'
    }

    foreach ($key in @($Value.Keys)) {
        if ($all -cnotcontains [string]$key) {
            $text = "$ShapeWhere holds '$key', which is not one of $($all -join ', ')"
            & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-shape'
        }
    }

    foreach ($key in $Required) {
        if (-not $Value.Contains($key)) {
            & $script:IpsecRefuse -Text "$ShapeWhere has no $key" -Category 'Schema' -Code 'ipsec.declared-shape'
        }
    }
}

# The table row of a declared word.
$script:IpsecWord = {
    [CmdletBinding()]
    param ([object[]]$Row, [object]$Word, [string]$WordWhere)

    $found = @(if ($Word -is [string]) { $Row | Where-Object -Property word -CEQ -Value $Word })

    if ($found.Count -ne 1) {
        $text = "$WordWhere is '$Word', not one of $(@($Row.word) -join ', ')"
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-word'
    }

    $found[0]
}

# The word of a stored value, from its table.
$script:IpsecStored = {
    [CmdletBinding()]
    param ([object[]]$Row, [object]$Stored, [string]$StoredWhere)

    $found = @($Row | Where-Object -FilterScript {
            $null -ne $_.PSObject.Properties['stored'] -and $_.stored -ceq $Stored
        })

    if ($found.Count -eq 0) {
        $text = "$StoredWhere holds '$Stored', which no probe captured"
        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
    }

    $found[0].word
}

# Whether a table row's value is written under its 2_1 name.
$script:IpsecNewer = {
    [CmdletBinding()]
    param ([object]$Row)

    $null -ne $Row.PSObject.Properties['newer'] -and $Row.newer
}

# A declared true or false.
$script:IpsecSwitch = {
    [CmdletBinding()]
    param ([object]$Value, [string]$SwitchWhere)

    if ($Value -isnot [bool]) {
        $shown = "$SwitchWhere is not true or false"
        & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-word'
    }

    $Value
}

# A declared whole number from Low up.
$script:IpsecNumber = {
    [CmdletBinding()]
    param ([object]$Value, [long]$Low, [string]$NumberWhere)

    if (-not ($Value -is [int] -or $Value -is [long]) -or $Value -lt $Low -or $Value -gt [int]::MaxValue) {
        $text = "$NumberWhere is not a whole number from $Low to $([int]::MaxValue)"
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-word'
    }

    [int]$Value
}

# A stored number, as the declared one it reads as.
$script:IpsecStoredNumber = {
    [CmdletBinding()]
    param ([object]$Text, [string]$StoredWhere)

    $number = 0

    if ($Text -isnot [string] -or -not [int]::TryParse($Text, [ref]$number) -or "$number" -cne $Text) {
        $shown = "$StoredWhere is '$Text', not a whole number"
        & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
    }

    $number
}

# The SkipVersion of a method or a set: the highest version among the candidates, $null for none
# (probe-ipsec-07).
$script:IpsecSkip = {
    [CmdletBinding()]
    param ([string[]]$Candidate)

    $highest = $null

    foreach ($one in $Candidate) {
        if ($null -eq $highest -or [version]$one -gt [version]$highest) {
            $highest = $one
        }
    }

    $highest
}

# A set as the codec gives it: Kind; Word, its declaration; Head, the values on its own key after
# Version and Name; Row, one { Value } per method subkey (0000 up); Meaning, what it is compared by.
# Subkey, Version, SetName and Record are a held set's.
$script:IpsecSet = {
    [CmdletBinding()]
    param ([string]$Kind, [object]$Word, [object[]]$Head, [object[]]$Row)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.IpsecSet'
        Kind       = $Kind
        Word       = $Word
        Head       = @($Head)
        Row        = @($Row)
        Meaning    = ConvertTo-Json -InputObject $Word -Compress -Depth 10
        Subkey     = $null
        Version    = $null
        SetName    = $null
        Record     = @()
    }
}

# One method of an authentication set (decision 272): Word, as declared; Value, its stored values in
# the order GPMC writes them (probe-ipsec-04, -06); Meaning, those values as text. Side is first or
# second.
$script:IpsecMethod = {
    [CmdletBinding()]
    param ([object]$Entry, [string]$Side, [string]$MethodWhere)

    $rows = @($script:IpsecData.authentication.$Side)
    $simple = @($rows | Where-Object -FilterScript { $null -eq $_.PSObject.Properties['certificate'] })
    $certificate = @($rows | Where-Object -FilterScript { $null -ne $_.PSObject.Properties['certificate'] })
    $named = "$MethodWhere is not one of $(@($simple.word) -join ', '), nor a mapping of one of " +
    (@($certificate.word) -join ', ')
    $value = [List[object]]::new()
    $word = $null

    if ($Entry -is [string]) {
        $row = @($simple | Where-Object -Property word -CEQ -Value $Entry)

        if ($row.Count -ne 1) {
            & $script:IpsecRefuse -Text $named -Category 'Schema' -Code 'ipsec.declared-word'
        }

        $word = $Entry
        $value.Add((& $script:IpsecPair -Name 'Method' -Data $row[0].method))
    } elseif ($Entry -is [System.Collections.IDictionary] -and $Entry.Count -eq 1) {
        $key = [string]@($Entry.Keys)[0]
        $row = @($certificate | Where-Object -Property word -CEQ -Value $key)

        if ($row.Count -ne 1) {
            & $script:IpsecRefuse -Text $named -Category 'Schema' -Code 'ipsec.declared-word'
        }

        $kind = $row[0].certificate
        $options = $Entry[$key]
        $optionsWhere = "$MethodWhere.$key"
        $required = @('ca')
        $optional = @('accountMapping')

        if ($kind -ceq 'computer') {
            $required = @('ca', 'signing', 'store')
            $optional = @('accountMapping', 'excludeCaName', 'healthCertificate')
        }

        & $script:IpsecShape -Value $options -Required $required -Optional $optional -ShapeWhere $optionsWhere
        $ca = $options['ca']

        if ($ca -isnot [string] -or $ca.Trim().Length -eq 0 -or $ca.Contains([char]0)) {
            $shown = "$optionsWhere.ca is not a CA name"
            & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-word'
        }

        $flags = @{}

        foreach ($name in $optional) {
            $flags[$name] = $options.Contains($name) -and
            (& $script:IpsecSwitch -Value $options[$name] -SwitchWhere "$optionsWhere.$name")
        }

        $kept = [ordered]@{ ca = $ca }
        $value.Add((& $script:IpsecPair -Name 'Method' -Data $row[0].method))

        if ($kind -ceq 'computer') {
            $signingArgs = @{ Row = @($script:IpsecData.authentication.signing); Word = $options['signing'] }
            $signing = & $script:IpsecWord @signingArgs -WordWhere "$optionsWhere.signing"
            $storeArgs = @{ Row = @($script:IpsecData.authentication.store); Word = $options['store'] }
            $store = & $script:IpsecWord @storeArgs -WordWhere "$optionsWhere.store"
            $kept.signing = $signing.word
            $kept.store = $store.word
            $skip = [List[string]]::new()
            $flagText = & $script:IpsecFlag -On $flags.healthCertificate
            $value.Add((& $script:IpsecPair -Name 'HealthCert' -Data $flagText))
            $value.Add((& $script:IpsecPair -Name 'CAName' -Data $ca))
            $flagText = & $script:IpsecFlag -On $flags.accountMapping
            $value.Add((& $script:IpsecPair -Name 'CertAccountMapping' -Data $flagText))

            if ($store.word -ceq 'intermediateCa') {
                $value.Add((& $script:IpsecPair -Name 'IntermediateCA' -Data 'TRUE'))
                $skip.Add('2.8')
            }

            $flagText = & $script:IpsecFlag -On $flags.excludeCaName
            $value.Add((& $script:IpsecPair -Name 'ExcludeCAName' -Data $flagText))

            if ($null -ne $signing.PSObject.Properties['stored']) {
                $value.Add((& $script:IpsecPair -Name 'OtherCertSigning' -Data $signing.stored))
                $skip.Add('2.0')
            }

            $skipVersion = & $script:IpsecSkip -Candidate $skip.ToArray()

            if ($null -ne $skipVersion) {
                $value.Add((& $script:IpsecPair -Name 'SkipVersion' -Data $skipVersion))
            }
        } else {
            if ($kind -ceq 'health') {
                $value.Add((& $script:IpsecPair -Name 'HealthCert' -Data 'TRUE'))
            }

            $value.Add((& $script:IpsecPair -Name 'CAName' -Data $ca))
            $flagText = & $script:IpsecFlag -On $flags.accountMapping
            $value.Add((& $script:IpsecPair -Name 'CertAccountMapping' -Data $flagText))
        }

        foreach ($name in $optional) {
            if ($flags[$name]) {
                $kept[$name] = $true
            }
        }

        $word = [ordered]@{ $key = $kept }
    } else {
        & $script:IpsecRefuse -Text $named -Category 'Schema' -Code 'ipsec.declared-word'
    }

    $texts = @(foreach ($one in $value) { "$($one.Name)=$($one.Data)" })
    [pscustomobject]@{ Word = $word; Value = $value.ToArray(); Meaning = $texts -join ';' }
}

# A held method's stored values as the declared method they read as. Refused, Category
# Precondition: a value repeated, missing, or not one a probe captured.
$script:IpsecMethodWord = {
    [CmdletBinding()]
    param ([object[]]$Value, [string]$Side, [string]$ReadWhere)

    $data = [Dictionary[string, string]]::new([StringComparer]::Ordinal)

    foreach ($one in $Value) {
        if ($data.ContainsKey($one.Name)) {
            $shown = "$ReadWhere holds $($one.Name) twice"
            & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.duplicate'
        }

        $data[$one.Name] = $one.Data
    }

    $method = if ($data.ContainsKey('Method')) { $data['Method'] } else { $null }
    $shared = $method -ieq $script:IpsecSharedKey -or
    @($data.Keys | Where-Object -FilterScript { $_ -ilike '*SharedKey*' }).Count -gt 0

    if ($shared) {
        $text = "$ReadWhere holds a preshared key, which GPOHammer refuses for good because Registry.pol keeps " +
        'it as readable text; use Kerberos or a certificate instead'
        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.preshared-key'
    }

    $row = @($script:IpsecData.authentication.$Side | Where-Object -Property method -CEQ -Value $method)

    if ($row.Count -ne 1) {
        $text = "$ReadWhere holds Method '$method', which no probe captured for the $Side authentication"
        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
    }

    $kind = if ($null -ne $row[0].PSObject.Properties['certificate']) { $row[0].certificate } else { '' }
    $names = switch ($kind) {
        'computer' {
            @('Method', 'HealthCert', 'CAName', 'CertAccountMapping', 'IntermediateCA', 'ExcludeCAName',
                'OtherCertSigning', 'SkipVersion')
        }
        'user' { @('Method', 'CAName', 'CertAccountMapping') }
        'health' { @('Method', 'HealthCert', 'CAName', 'CertAccountMapping') }
        default { @('Method') }
    }

    foreach ($name in $data.Keys) {
        if ($names -cnotcontains $name) {
            $text = "$ReadWhere holds $name beside Method $method, which no probe captured"
            & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
        }
    }

    $truth = {
        param ([string]$Name)
        $held = if ($data.ContainsKey($Name)) { $data[$Name] } else { $null }
        if ($held -cnotin 'TRUE', 'FALSE') {
            $text = "$ReadWhere holds $Name '$held', not TRUE or FALSE"
            & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.malformed-value'
        }
        $held -ceq 'TRUE'
    }

    if ($kind.Length -eq 0) {
        $row[0].word
    } else {
        $ca = if ($data.ContainsKey('CAName')) { $data['CAName'] } else { '' }

        if ($ca.Trim().Length -eq 0) {
            $shown = "$ReadWhere holds no CAName"
            & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.structure'
        }

        $options = [ordered]@{ ca = $ca }

        if ($kind -ceq 'computer') {
            $options.signing = 'rsa'

            if ($data.ContainsKey('OtherCertSigning')) {
                $signingArgs = @{
                    Row    = @($script:IpsecData.authentication.signing)
                    Stored = $data['OtherCertSigning']
                }
                $options.signing = & $script:IpsecStored @signingArgs -StoredWhere "$ReadWhere OtherCertSigning"
            }

            $options.store = if ($data.ContainsKey('IntermediateCA')) { 'intermediateCa' } else { 'rootCa' }

            if ($data.ContainsKey('IntermediateCA') -and $data['IntermediateCA'] -cne 'TRUE') {
                $text = "$ReadWhere holds IntermediateCA '$($data['IntermediateCA'])', which no probe captured"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            if (& $truth -Name 'CertAccountMapping') { $options.accountMapping = $true }
            if (& $truth -Name 'ExcludeCAName') { $options.excludeCaName = $true }
            if (& $truth -Name 'HealthCert') { $options.healthCertificate = $true }
        } else {
            if ($kind -ceq 'health' -and -not (& $truth -Name 'HealthCert')) {
                $text = "$ReadWhere is a second authentication MachineCert without HealthCert TRUE, " +
                'which no probe captured'
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            if (& $truth -Name 'CertAccountMapping') { $options.accountMapping = $true }
        }

        [ordered]@{ $row[0].word = $options }
    }
}

# A declared list of authentication methods as a set. Side is first or second.
$script:IpsecAuthentication = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$Side, [string]$SetWhere)

    if ($Declaration -isnot [System.Collections.IList] -or $Declaration.Count -eq 0) {
        $text = "$SetWhere is not a list of methods; GPMC will not save an empty one"
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-list'
    }

    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
    $words = [List[object]]::new()
    $rows = [List[object]]::new()

    for ($at = 0; $at -lt $Declaration.Count; $at++) {
        $method = & $script:IpsecMethod -Entry $Declaration[$at] -Side $Side -MethodWhere "$SetWhere[$at]"

        if (-not $seen.Add($method.Meaning)) {
            $shown = "$SetWhere lists one method twice, at $at"
            & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
        }

        $words.Add($method.Word)
        $rows.Add([pscustomobject]@{ Value = $method.Value })
    }

    & $script:IpsecSet -Kind "${Side}Authentication" -Word $words.ToArray() -Head @() -Row $rows.ToArray()
}

# GPMC's EmptySet: a second authentication set holding no method (probe-ipsec-05).
$script:IpsecEmptySet = {
    [CmdletBinding()]
    param ()
    $set = & $script:IpsecSet -Kind 'secondAuthentication' -Word @() -Head @() -Row @()
    $set.Meaning = '[]'
    $set
}

# GPMC's Anonymous set: a first authentication set holding the one method Anonymous, which GPMC writes
# beside an IKEv2 rule (decision 610 item 4).
$script:IpsecAnonymousSet = {
    [CmdletBinding()]
    param ()
    & $script:IpsecAuthentication -Declaration @('anonymous') -Side first -SetWhere 'the Anonymous set'
}

# A declared key exchange (main mode) default as a set (probe-ipsec-04, -07): methods in order, each
# value under its 2_1 or 2_16 name, each SkipVersion derived from the method and the first method.
$script:IpsecKeyExchange = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$SetWhere)

    $required = @('methods', 'keyLifetimeMinutes', 'keyLifetimeSessions', 'useDiffieHellmanForEnhancedSecurity')
    & $script:IpsecShape -Value $Declaration -Required $required -Optional @() -ShapeWhere $SetWhere
    $methods = $Declaration['methods']

    if ($methods -isnot [System.Collections.IList] -or $methods.Count -eq 0) {
        $text = "$SetWhere.methods is not a list of methods; GPMC will not save an empty one"
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-list'
    }

    $table = $script:IpsecData.mainMode
    $rows = [List[object]]::new()
    $words = [List[object]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
    $first = $null

    for ($at = 0; $at -lt $methods.Count; $at++) {
        $methodWhere = "$SetWhere.methods[$at]"
        $entry = $methods[$at]
        $parts = @('integrity', 'encryption', 'keyExchange')
        & $script:IpsecShape -Value $entry -Required $parts -Optional @() -ShapeWhere $methodWhere
        $integrityWordArgs = @{ Row = @($table.integrity); Word = $entry['integrity'] }
        $integrity = & $script:IpsecWord @integrityWordArgs -WordWhere "$methodWhere.integrity"
        $encryptionArgs = @{ Row = @($table.encryption); Word = $entry['encryption'] }
        $encryption = & $script:IpsecWord @encryptionArgs -WordWhere "$methodWhere.encryption"
        $exchangeArgs = @{ Row = @($table.keyExchange); Word = $entry['keyExchange'] }
        $exchange = & $script:IpsecWord @exchangeArgs -WordWhere "$methodWhere.keyExchange"

        if (-not $seen.Add("$($integrity.word)/$($encryption.word)/$($exchange.word)")) {
            $shown = "$SetWhere.methods lists one method twice, at $at"
            & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
        }

        if ($null -eq $first) {
            $first = $exchange.stored
        }

        $skip = [List[string]]::new()
        $exchangeName = 'KeyExchange'
        $hashName = 'Hash'

        if ($null -ne $exchange.PSObject.Properties['value']) {
            $exchangeName = $exchange.value
            $skip.Add('2.15')
        }

        if ($exchange.stored -cne $first) {
            $skip.Add('2.7')
        }

        if (& $script:IpsecNewer -Row $integrity) {
            $hashName = '2_1Hash'
            $skip.Add('2.0')
        }

        $value = [List[object]]::new()
        $value.Add((& $script:IpsecPair -Name $exchangeName -Data $exchange.stored))
        $value.Add((& $script:IpsecPair -Name 'Encryption' -Data $encryption.stored))
        $value.Add((& $script:IpsecPair -Name $hashName -Data $integrity.stored))
        $skipVersion = & $script:IpsecSkip -Candidate $skip.ToArray()

        if ($null -ne $skipVersion) {
            $value.Add((& $script:IpsecPair -Name 'SkipVersion' -Data $skipVersion))
        }

        $rows.Add([pscustomobject]@{ Value = $value.ToArray() })
        $methodWord = [ordered]@{
            integrity   = $integrity.word
            encryption  = $encryption.word
            keyExchange = $exchange.word
        }
        $words.Add($methodWord)
    }

    $lifetimeArgs = @{ Value = $Declaration['keyLifetimeMinutes']; Low = 1 }
    $minutes = & $script:IpsecNumber @lifetimeArgs -NumberWhere "$SetWhere.keyLifetimeMinutes"
    $sessionsWhere = "$SetWhere.keyLifetimeSessions"
    $sessions = & $script:IpsecNumber -Value $Declaration['keyLifetimeSessions'] -Low 0 -NumberWhere $sessionsWhere
    $switchArgs = @{
        Value       = $Declaration['useDiffieHellmanForEnhancedSecurity']
        SwitchWhere = "$SetWhere.useDiffieHellmanForEnhancedSecurity"
    }
    $useDh = & $script:IpsecSwitch @switchArgs
    $head = @(
        & $script:IpsecPair -Name 'DoNotSkipDH' -Data (& $script:IpsecFlag -On $useDh)
        & $script:IpsecPair -Name 'TimeOutMinutes' -Data ([string]$minutes)
        & $script:IpsecPair -Name 'TimeOutSessions' -Data ([string]$sessions)
    )
    $word = [ordered]@{
        methods                             = $words.ToArray()
        keyLifetimeMinutes                  = $minutes
        keyLifetimeSessions                 = $sessions
        useDiffieHellmanForEnhancedSecurity = $useDh
    }

    & $script:IpsecSet -Kind 'keyExchange' -Word $word -Head $head -Row $rows.ToArray()
}

# A declared data protection (quick mode) default as a set (probe-ipsec-04, -05, -08): the integrity
# rows, then the integrity and encryption rows, as GPMC's two lists; requireEncryption stands in for
# an integrity list (both store no integrity-only row).
$script:IpsecDataProtection = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$SetWhere, [switch]$RuleSet)

    $optional = @('requireEncryption', 'integrity')

    if ($RuleSet) {
        $optional += 'perfectForwardSecrecy'
    }

    $dataShapeArgs = @{ Value = $Declaration; Required = @('integrityAndEncryption'); Optional = $optional }
    & $script:IpsecShape @dataShapeArgs -ShapeWhere $SetWhere
    $table = $script:IpsecData.quickMode
    $require = $Declaration.Contains('requireEncryption')

    $encryptionRequired = $Declaration['requireEncryption']

    if ($require -and ($encryptionRequired -isnot [bool] -or -not $encryptionRequired)) {
        $text = "$SetWhere.requireEncryption is true or left out; leave it out to declare an integrity list"
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-combination'
    }

    if ($require -and $Declaration.Contains('integrity')) {
        $text = "$SetWhere holds requireEncryption: true and an integrity list; requireEncryption stands for no " +
        'integrity list'
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-combination'
    }

    if (-not $require -and -not $Declaration.Contains('integrity')) {
        $text = "$SetWhere has no integrity list; GPMC will not save an empty one, " +
        'so declare requireEncryption: ' +
        'true instead (probe-ipsec-08)'
        & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-combination'
    }

    $rows = [List[object]]::new()
    $word = [ordered]@{}

    if ($require) {
        $word.requireEncryption = $true
    }

    foreach ($listName in 'integrity', 'integrityAndEncryption') {
        if (-not $Declaration.Contains($listName)) {
            continue
        }

        $list = $Declaration[$listName]
        $listWhere = "$SetWhere.$listName"

        if ($list -isnot [System.Collections.IList] -or $list.Count -eq 0) {
            $text = "$listWhere is not a list of algorithms; GPMC will not save an empty one (probe-ipsec-08)"
            & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-list'
        }

        $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
        $words = [List[object]]::new()

        for ($at = 0; $at -lt $list.Count; $at++) {
            $entry = $list[$at]
            $entryWhere = "$listWhere[$at]"
            $encrypts = $listName -ceq 'integrityAndEncryption'
            $parts = if ($encrypts) {
                @('protocol', 'integrity', 'encryption', 'minutes', 'kilobytes')
            } else {
                @('protocol', 'integrity', 'minutes', 'kilobytes')
            }
            & $script:IpsecShape -Value $entry -Required $parts -Optional @() -ShapeWhere $entryWhere
            $protocolRow = if ($encrypts) { @($table.encryptionProtocols) } else { @($table.integrityProtocols) }
            $integrityRow = if ($encrypts) { @($table.encryptionIntegrity) } else { @($table.integrity) }
            $protocolArgs = @{ Row = $protocolRow; Word = $entry['protocol'] }
            $protocol = & $script:IpsecWord @protocolArgs -WordWhere "$entryWhere.protocol"
            $integrityEntryArgs = @{ Row = $integrityRow; Word = $entry['integrity'] }
            $integrity = & $script:IpsecWord @integrityEntryArgs -WordWhere "$entryWhere.integrity"
            $minutes = & $script:IpsecNumber -Value $entry['minutes'] -Low 1 -NumberWhere "$entryWhere.minutes"
            $kilobytesArgs = @{ Value = $entry['kilobytes']; Low = 1 }
            $kilobytes = & $script:IpsecNumber @kilobytesArgs -NumberWhere "$entryWhere.kilobytes"
            $skip = [List[string]]::new()
            $value = [List[object]]::new()
            $prefix = ''

            if (& $script:IpsecNewer -Row $integrity) {
                $prefix = '2_1'
                $skip.Add('2.0')
            }

            $one = [ordered]@{ protocol = $protocol.word; integrity = $integrity.word }

            if ($encrypts) {
                $encryptionArgs = @{ Row = @($table.encryption); Word = $entry['encryption'] }
                $encryption = & $script:IpsecWord @encryptionArgs -WordWhere "$entryWhere.encryption"
                $integrityGcm = $null -ne $integrity.PSObject.Properties['gcm']
                $gcmProperty = $encryption.PSObject.Properties['gcm']
                $encryptionGcm = if ($null -ne $gcmProperty) { $gcmProperty.Value } else { 0 }

                if ($integrityGcm -and $integrity.gcm -ne $encryptionGcm) {
                    $text = "$entryWhere pairs $($integrity.word) with $($encryption.word); " +
                    'GPMC takes an AES-GCM ' +
                    'integrity only with the AES-GCM encryption of the same size (probe-ipsec-08)'
                    & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-combination'
                }

                $encryptionName = 'Encryption'

                if (& $script:IpsecNewer -Row $encryption) {
                    $encryptionName = '2_1Encryption'
                    $skip.Add('2.0')
                }

                $value.Add((& $script:IpsecPair -Name 'Protocol' -Data $protocol.stored))

                if ($protocol.word -ceq 'espAndAh') {
                    $value.Add((& $script:IpsecPair -Name "${prefix}AhHash" -Data $integrity.stored))
                }

                $value.Add((& $script:IpsecPair -Name $encryptionName -Data $encryption.stored))
                $value.Add((& $script:IpsecPair -Name "${prefix}EspHash" -Data $integrity.stored))
                $one.encryption = $encryption.word
            } else {
                $hashName = if ($protocol.word -ceq 'ah') { 'AhHash' } else { 'EspHash' }

                if ($null -ne $protocol.PSObject.Properties['value']) {
                    $value.Add((& $script:IpsecPair -Name $protocol.value -Data $protocol.stored))
                    $skip.Add('2.8')
                } else {
                    $value.Add((& $script:IpsecPair -Name 'Protocol' -Data $protocol.stored))
                }

                $value.Add((& $script:IpsecPair -Name "$prefix$hashName" -Data $integrity.stored))
            }

            $value.Add((& $script:IpsecPair -Name 'TimeOutMinutes' -Data ([string]$minutes)))
            $value.Add((& $script:IpsecPair -Name 'TimeOutKbytes' -Data ([string]$kilobytes)))
            $skipVersion = & $script:IpsecSkip -Candidate $skip.ToArray()

            if ($null -ne $skipVersion) {
                $value.Add((& $script:IpsecPair -Name 'SkipVersion' -Data $skipVersion))
            }

            $one.minutes = $minutes
            $one.kilobytes = $kilobytes

            if (-not $seen.Add((ConvertTo-Json -InputObject $one -Compress))) {
                $shown = "$listWhere lists one algorithm twice, at $at"
                & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
            }

            $words.Add($one)
            $rows.Add([pscustomobject]@{ Value = $value.ToArray() })
        }

        $word[$listName] = $words.ToArray()
    }

    $pfs = $table.perfectForwardSecrecy | Where-Object -Property word -CEQ -Value 'none'

    if ($RuleSet -and $Declaration.Contains('perfectForwardSecrecy')) {
        $pfsArgs = @{ Row = @($table.perfectForwardSecrecy); Word = $Declaration['perfectForwardSecrecy'] }
        $pfs = & $script:IpsecWord @pfsArgs -WordWhere "$SetWhere.perfectForwardSecrecy"
    }

    $pfsName = 'PFS'
    $head = [List[object]]::new()

    if ($null -ne $pfs.PSObject.Properties['value']) {
        $pfsName = $pfs.value
    }

    $head.Add((& $script:IpsecPair -Name $pfsName -Data $pfs.stored))

    if ($null -ne $pfs.PSObject.Properties['value']) {
        $head.Add((& $script:IpsecPair -Name 'SkipVersion' -Data '2.15'))
    }

    if ($pfs.word -cne 'none') {
        $word.perfectForwardSecrecy = $pfs.word
    }

    $set = & $script:IpsecSet -Kind 'dataProtection' -Word $word -Head $head.ToArray() -Row $rows.ToArray()
    $set | Add-Member -NotePropertyName 'PerfectForwardSecrecy' -NotePropertyValue $pfs.word
    $set
}

# A set's values as text, sorted, to compare a held set with the one its words write.
$script:IpsecValueText = {
    [CmdletBinding()]
    param ([object[]]$Value)

    $texts = [List[string]]::new()

    foreach ($one in $Value) {
        $texts.Add("$($one.Name)=$($one.Data)")
    }

    $texts.Sort([StringComparer]::Ordinal)
    $texts -join ';'
}

# A held set (Kind, Subkey, Head and Row as stored, Record) as the set its words write, with Subkey,
# Version, SetName and Record kept. Refused, Category Precondition: a version above v2.33, a value
# no probe captured, and a set whose values are not exactly those its words write.
$script:IpsecSetRead = {
    [CmdletBinding()]
    param ([object]$Raw, [string]$ReadWhere)

    $head = [Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $rest = [List[object]]::new()

    foreach ($one in $Raw.Head) {
        if ($head.ContainsKey($one.Name)) {
            $shown = "$ReadWhere holds $($one.Name) twice"
            & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.duplicate'
        }

        $head[$one.Name] = $one.Data

        if ($one.Name -cnotin 'Version', 'Name') {
            $rest.Add($one)
        }
    }

    $version = if ($head.ContainsKey('Version')) { $head['Version'] } else { '' }
    $parsedVersion = $null

    if (-not [version]::TryParse($version, [ref]$parsedVersion) -or $parsedVersion -gt $script:IpsecNewest) {
        $text = "$ReadWhere holds Version '$version', not a version up to $($script:IpsecNewest), the newest a " +
        'probe captured'
        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.newer-version'
    }

    $field = {
        param ([object[]]$Value, [string[]]$Name)
        $found = @($Value | Where-Object -FilterScript { $Name -ccontains $_.Name })
        if ($found.Count -gt 0) { $found[0].Data } else { $null }
    }
    $rowWhere = { param ([int]$At) "$ReadWhere\$('{0:D4}' -f $At)" }
    $built = $null

    switch ($Raw.Kind) {
        'keyExchange' {
            $words = @(for ($at = 0; $at -lt $Raw.Row.Count; $at++) {
                    $values = @($Raw.Row[$at].Value)
                    $where = & $rowWhere -At $at
                    $table = $script:IpsecData.mainMode
                    $exchangeArgs = @{ Row = @($table.keyExchange); StoredWhere = "$where key exchange" }
                    $encryptionArgs = @{ Row = @($table.encryption); StoredWhere = "$where Encryption" }
                    $integrityArgs = @{ Row = @($table.integrity); StoredWhere = "$where Hash" }
                    [ordered]@{
                        integrity   = & $script:IpsecStored @integrityArgs -Stored (
                            & $field $values 'Hash', '2_1Hash')
                        encryption  = & $script:IpsecStored @encryptionArgs -Stored (& $field $values 'Encryption')
                        keyExchange = & $script:IpsecStored @exchangeArgs -Stored (
                            & $field $values 'KeyExchange', '2_16KeyExchange')
                    }
                })
            $dh = & $field $rest.ToArray() 'DoNotSkipDH'

            if ($dh -cnotin 'TRUE', 'FALSE') {
                $text = "$ReadWhere holds DoNotSkipDH '$dh', not TRUE or FALSE"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            $minutesArgs = @{
                Text        = & $field $rest.ToArray() 'TimeOutMinutes'
                StoredWhere = "$ReadWhere TimeOutMinutes"
            }
            $sessionsArgs = @{
                Text        = & $field $rest.ToArray() 'TimeOutSessions'
                StoredWhere = "$ReadWhere TimeOutSessions"
            }
            $declaration = [ordered]@{
                methods                             = $words
                keyLifetimeMinutes                  = & $script:IpsecStoredNumber @minutesArgs
                keyLifetimeSessions                 = & $script:IpsecStoredNumber @sessionsArgs
                useDiffieHellmanForEnhancedSecurity = $dh -ceq 'TRUE'
            }
            $built = & $script:IpsecKeyExchange -Declaration $declaration -SetWhere $ReadWhere
        }
        'dataProtection' {
            $table = $script:IpsecData.quickMode
            $pfsArgs = @{ Row = @($table.perfectForwardSecrecy); StoredWhere = "$ReadWhere PFS" }
            $pfsStored = & $field $rest.ToArray() 'PFS', '2_16PFS'
            $pfsWord = & $script:IpsecStored @pfsArgs -Stored $pfsStored
            $integrityWords = [List[object]]::new()
            $encryptionWords = [List[object]]::new()

            for ($at = 0; $at -lt $Raw.Row.Count; $at++) {
                $values = @($Raw.Row[$at].Value)
                $where = & $rowWhere -At $at
                $hash = & $field $values 'EspHash', '2_1EspHash'

                if ($null -eq $hash) {
                    $hash = & $field $values 'AhHash', '2_1AhHash'
                }

                $minutesArgs = @{ Text = & $field $values 'TimeOutMinutes'; StoredWhere = "$where TimeOutMinutes" }
                $kilobytesArgs = @{ Text = & $field $values 'TimeOutKbytes'; StoredWhere = "$where TimeOutKbytes" }
                $encryption = & $field $values 'Encryption', '2_1Encryption'

                if ($null -ne $encryption) {
                    $protocolArgs = @{ Row = @($table.encryptionProtocols); StoredWhere = "$where Protocol" }
                    $integrityArgs = @{ Row = @($table.encryptionIntegrity); StoredWhere = "$where hash" }
                    $encryptionArgs = @{ Row = @($table.encryption); StoredWhere = "$where Encryption" }
                    $encryptionWords.Add([ordered]@{
                            protocol   = & $script:IpsecStored @protocolArgs -Stored (& $field $values 'Protocol')
                            integrity  = & $script:IpsecStored @integrityArgs -Stored $hash
                            encryption = & $script:IpsecStored @encryptionArgs -Stored $encryption
                            minutes    = & $script:IpsecStoredNumber @minutesArgs
                            kilobytes  = & $script:IpsecStoredNumber @kilobytesArgs
                        })
                } else {
                    $protocolArgs = @{ Row = @($table.integrityProtocols); StoredWhere = "$where Protocol" }
                    $integrityArgs = @{ Row = @($table.integrity); StoredWhere = "$where hash" }
                    $protocolStored = & $field $values 'Protocol', '2_9Protocol'
                    $integrityWords.Add([ordered]@{
                            protocol  = & $script:IpsecStored @protocolArgs -Stored $protocolStored
                            integrity = & $script:IpsecStored @integrityArgs -Stored $hash
                            minutes   = & $script:IpsecStoredNumber @minutesArgs
                            kilobytes = & $script:IpsecStoredNumber @kilobytesArgs
                        })
                }
            }

            $declaration = [ordered]@{}

            if ($integrityWords.Count -eq 0) {
                $declaration.requireEncryption = $true
            } else {
                $declaration.integrity = $integrityWords.ToArray()
            }

            $declaration.integrityAndEncryption = $encryptionWords.ToArray()

            if ($pfsWord -cne 'none') {
                $declaration.perfectForwardSecrecy = $pfsWord
            }

            $built = & $script:IpsecDataProtection -Declaration $declaration -SetWhere $ReadWhere -RuleSet
        }
        default {
            $side = $Raw.Kind.Replace('Authentication', '')

            if ($Raw.Row.Count -eq 0) {
                $emptyName = $script:IpsecData.wizardSets.empty

                if ($Raw.Kind -cne 'secondAuthentication' -or $Raw.Subkey -ine $emptyName) {
                    $shown = "$ReadWhere holds no method"
                    & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.structure'
                }

                $built = & $script:IpsecEmptySet
            } else {
                $words = @(for ($at = 0; $at -lt $Raw.Row.Count; $at++) {
                        $wordArgs = @{
                            Value     = @($Raw.Row[$at].Value)
                            Side      = $side
                            ReadWhere = (& $rowWhere -At $at)
                        }
                        & $script:IpsecMethodWord @wordArgs
                    })
                $built = & $script:IpsecAuthentication -Declaration $words -Side $side -SetWhere $ReadWhere
            }
        }
    }

    $heldRows = [List[string]]::new()
    $builtRows = [List[string]]::new()

    foreach ($one in $Raw.Row) { $heldRows.Add((& $script:IpsecValueText -Value @($one.Value))) }
    foreach ($one in $built.Row) { $builtRows.Add((& $script:IpsecValueText -Value @($one.Value))) }

    $heldRows.Sort([StringComparer]::Ordinal)
    $builtRows.Sort([StringComparer]::Ordinal)
    $heldText = (& $script:IpsecValueText -Value $rest.ToArray()) + ' / ' + ($heldRows -join ' / ')
    $builtText = (& $script:IpsecValueText -Value $built.Head) + ' / ' + ($builtRows -join ' / ')

    if ($heldText -cne $builtText) {
        $text = "$ReadWhere holds '$heldText', not what its words write ('$builtText'), which no probe captured"
        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
    }

    $built.Subkey = $Raw.Subkey
    $built.Version = $version
    $built.SetName = if ($head.ContainsKey('Name')) { $head['Name'] } else { $null }
    $built.Record = @($Raw.Record)
    $built
}

# The SDDL alias GPMC writes for a SID: a fixed alias, a domain alias against DomainSid, else the
# SID (probe-ipsec-04).
$script:IpsecAlias = {
    [CmdletBinding()]
    param ([string]$Sid, [string]$DomainSid)

    $data = $script:SecurityDescriptorData
    $alias = $Sid

    foreach ($property in $data.aliases.PSObject.Properties) {
        if ([string]$property.Value -ieq $Sid) {
            $alias = $property.Name
        }
    }

    if ($alias -ceq $Sid -and -not [string]::IsNullOrEmpty($DomainSid) -and
        $Sid.StartsWith("$DomainSid-", [StringComparison]::OrdinalIgnoreCase)) {
        $rid = $Sid.Substring($DomainSid.Length + 1)

        foreach ($property in $data.domainAliases.PSObject.Properties) {
            if ([string]$property.Value -ceq $rid) {
                $alias = $property.Name
            }
        }
    }

    $alias
}

# A declared tunnel authorization list (ADR-0009): Word, { authorized, exceptions } as declared;
# Entry, { Type (A or D), Sid } in declared order; Meaning, the entries sorted.
$script:IpsecTunnel = {
    [CmdletBinding()]
    param ([object]$Declaration, [string]$TunnelWhere)

    $pairArgs = @{ Declaration = $Declaration; Field = 'Tunnel'; PrincipalWhere = $TunnelWhere }
    $word = (& $script:FirewallRulePrincipalPair @pairArgs).Word
    $entries = [List[object]]::new()

    foreach ($list in @(@('authorized', 'A'), @('exceptions', 'D'))) {
        foreach ($principal in @(if ($word.Contains($list[0])) { $word[$list[0]] })) {
            $entries.Add([pscustomobject]@{ Type = $list[1]; Sid = $principal.sid })
        }
    }

    $texts = [List[string]]::new()

    foreach ($one in $entries) {
        $texts.Add("$($one.Type):$($one.Sid.ToUpperInvariant())")
    }

    $texts.Sort([StringComparer]::Ordinal)
    [pscustomobject]@{ Word = $word; Entry = $entries.ToArray(); Meaning = $texts -join ';' }
}

# A tunnel authorization list as GPMC writes it: owner LS, deny entries first, then allow, each
# trustee as its alias (probe-ipsec-04).
$script:IpsecTunnelText = {
    [CmdletBinding()]
    param ([object]$Tunnel, [string]$DomainSid)

    $text = [System.Text.StringBuilder]::new('O:LSD:')

    foreach ($type in 'D', 'A') {
        foreach ($one in @($Tunnel.Entry | Where-Object -Property Type -CEQ -Value $type)) {
            $null = $text.Append("($type;;CC;;;$(& $script:IpsecAlias -Sid $one.Sid -DomainSid $DomainSid))")
        }
    }

    $text.ToString()
}

# A held tunnel authorization list as its declaration. Refused, Category Precondition: a form no
# probe captured, a domain alias read without the domain's SID, and a SID the map names no account
# for.
$script:IpsecTunnelRead = {
    [CmdletBinding()]
    param ([string]$Text, [string]$DomainSid, [Dictionary[string, object]]$Names, [string]$ReadWhere)

    $descriptorArgs = @{ Text = $Text }

    if (-not [string]::IsNullOrEmpty($DomainSid)) {
        $descriptorArgs.DomainSid = $DomainSid
    }

    $descriptor = Get-SecurityDescriptor @descriptorArgs
    $createChild = [uint32]$script:SecurityDescriptorData.rights.CC
    $wellFormed = $null -ne $descriptor.Owner -and $descriptor.Owner.Trustee -ceq 'LS' -and
    $null -eq $descriptor.Group -and
    $null -ne $descriptor.Dacl -and @($descriptor.Dacl.Flag).Count -eq 0 -and $null -eq $descriptor.Sacl

    if (-not $wellFormed) {
        $refusalText = "$ReadWhere is '$Text', not O:LSD: and a list of entries, which no probe captured"
        & $script:IpsecRefuse -Text $refusalText -Category 'Precondition' -Code 'ipsec.uncaptured'
    }

    $word = [ordered]@{}

    foreach ($entry in @($descriptor.Dacl.Entry)) {
        if ($entry.Type -cnotin 'A', 'D' -or @($entry.Flag).Count -gt 0 -or
            [uint32]$entry.Mask -ne $createChild -or
            $null -ne $entry.ObjectType -or $null -ne $entry.InheritedObjectType) {
            $refusalText = "$ReadWhere holds '$($entry.Raw)', not an allow or deny of CC alone, " +
            'which no probe captured'
            & $script:IpsecRefuse -Text $refusalText -Category 'Precondition' -Code 'ipsec.uncaptured'
        }

        if ($null -eq $entry.Sid) {
            $refusalText = "$ReadWhere holds '$($entry.Trustee)', a domain alias, read without the domain's SID"
            & $script:IpsecRefuse -Text $refusalText -Category 'Precondition' -Code 'ipsec.guard-domain-alias'
        }

        if (-not $Names.ContainsKey($entry.Sid)) {
            $shown = "No name lookup result for $($entry.Sid)"
            & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.guard-name-lookup'
        }

        $name = $Names[$entry.Sid]

        if ([string]::IsNullOrEmpty($name)) {
            $refusalText = "$ReadWhere names $($entry.Sid), which resolves to no account"
            & $script:IpsecRefuse -Text $refusalText -Category 'Precondition' -Code 'ipsec.unknown-account'
        }

        $list = if ($entry.Type -ceq 'A') { 'authorized' } else { 'exceptions' }

        if (-not $word.Contains($list)) {
            $word[$list] = [List[object]]::new()
        }

        $word[$list].Add([ordered]@{ sid = $entry.Sid; name = [string]$name })
    }

    $declaration = [ordered]@{}

    foreach ($list in 'authorized', 'exceptions') {
        if ($word.Contains($list)) {
            $declaration[$list] = $word[$list].ToArray()
        }
    }

    & $script:IpsecTunnel -Declaration $declaration -TunnelWhere $ReadWhere
}

# One part of the IPsec settings, as compare sees it.
$script:IpsecPart = {
    [CmdletBinding()]
    param ([object]$Word, [string]$Meaning, [object]$Set)

    [pscustomobject]@{ Word = $Word; Meaning = $Meaning; Set = $Set }
}

# A global setting's value as the word compare and drift show it: a number or a boolean as text, a
# list of words joined, none for an empty one.
$script:IpsecGlobalWord = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($Value -is [array]) {
        if ($Value.Count -eq 0) { 'none' } else { $Value -join ', ' }
    } elseif ($Value -is [bool]) {
        if ($Value) { 'true' } else { 'false' }
    } else {
        [string]$Value
    }
}

# A declared global setting's canonical value, or a Schema refusal: Row is its src/data/firewall.json
# globals row, Given what the declaration holds. A list comes back as a string[] in the row's order.
$script:IpsecGlobalCheck = {
    [CmdletBinding()]
    param ([object]$Row, [object]$Given, [string]$GlobalWhere)

    $named = "$GlobalWhere.$($Row.word)"

    switch ($Row.kind) {
        'number' {
            $isWhole = $Given -is [int] -or $Given -is [long]

            if (-not $isWhole -or $Given -lt $Row.min -or $Given -gt $Row.max) {
                $text = "$named is a whole number of seconds from $($Row.min) to $($Row.max), not $Given"
                & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-word'
            }

            [int]$Given
        }
        'choice' {
            $words = @($Row.choices.word)

            if ($Given -isnot [string] -or $words -cnotcontains $Given) {
                $text = "$named is one of $($words -join ', '), not '$Given'"
                & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-word'
            }

            $Given
        }
        'inverted' {
            if ($Given -isnot [bool]) {
                $shown = "$named is true or false, not '$Given'"
                & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-word'
            }

            $Given
        }
        'bits' {
            $words = @($Row.bits.word)
            $listText = "$named is a list of $($words -join ', ')"

            if ($Given -isnot [System.Collections.IList]) {
                $shown = "$listText, not '$Given'"
                & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
            }

            $seen = [List[string]]::new()

            foreach ($entry in $Given) {
                if ($entry -isnot [string] -or $words -cnotcontains $entry) {
                    $shown = "$listText, not '$entry'"
                    & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
                }

                if ($seen.Contains($entry)) {
                    $shown = "$named lists $entry twice"
                    & $script:IpsecRefuse -Text $shown -Category 'Schema' -Code 'ipsec.declared-list'
                }

                $seen.Add($entry)
            }

            , [string[]]@($words | Where-Object -FilterScript { $seen.Contains($_) })
        }
    }
}

# A global setting's stored number, from its canonical value.
$script:IpsecGlobalStore = {
    [CmdletBinding()]
    param ([object]$Row, [object]$Value)

    switch ($Row.kind) {
        'number' { [int]$Value }
        'choice' { [int]@($Row.choices | Where-Object -Property word -CEQ -Value $Value)[0].stored }
        'inverted' { if ($Value) { 0 } else { 1 } }
        'bits' {
            $sum = 0

            foreach ($bit in $Row.bits) {
                if (@($Value) -ccontains $bit.word) {
                    $sum += $bit.stored
                }
            }

            $sum
        }
    }
}

# A held global setting's canonical value, from its record, or a Precondition refusal naming the value.
$script:IpsecGlobalRead = {
    [CmdletBinding()]
    param ([object]$Row, [object]$Record, [string]$Named)

    $number = & $script:FirewallProfileNumber -Record $Record
    $label = $Row.label

    if ($null -eq $number) {
        $shown = "$Named is not one DWORD ($label)"
        & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
    }

    switch ($Row.kind) {
        'number' {
            if ($number -lt $Row.min -or $number -gt $Row.max) {
                $text = "$Named is $number, outside $($Row.min) to $($Row.max) seconds ($label)"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            [int]$number
        }
        'choice' {
            $found = @($Row.choices | Where-Object -Property stored -EQ -Value $number)

            if ($found.Count -ne 1) {
                $text = "$Named is $number, not one of $(@($Row.choices.stored) -join ', ') ($label), " +
                'the values a probe captured'
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            $found[0].word
        }
        'inverted' {
            if ($number -gt 1) {
                $shown = "$Named is $number, not 0 or 1 ($label)"
                & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            $number -eq 0
        }
        'bits' {
            $mask = 0

            foreach ($bit in $Row.bits) {
                $mask = $mask -bor $bit.stored
            }

            if (($number -band (-bnot $mask)) -ne 0) {
                $text = "$Named is $number, which sets a bit no probe captured (the bits are " +
                "$(@($Row.bits.stored) -join ', ')) ($label)"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            , [string[]]@($Row.bits | Where-Object -FilterScript { ($number -band $_.stored) -ne 0 } |
                    ForEach-Object -MemberName word)
        }
    }
}

# The IPsec settings' parts and their declaration, from their pieces: the global settings (Global,
# word to canonical value), the certificate revocation check, the tunnel lists (computers, users) and
# the default sets by kind.
$script:IpsecAssemble = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Global, [string]$CrlCheck, [System.Collections.IDictionary]$Tunnel,
        [System.Collections.IDictionary]$Default)

    $setting = [ordered]@{}
    $part = [ordered]@{}

    foreach ($row in $script:IpsecData.globals) {
        if ($Global.Contains($row.word)) {
            $value = $Global[$row.word]
            $setting[$row.word] = $value
            $text = & $script:IpsecGlobalWord -Value $value
            $part[$row.word] = & $script:IpsecPart -Word $text -Meaning $text -Set $null
        }
    }

    if ($CrlCheck.Length -gt 0) {
        $setting.crlCheck = $CrlCheck
        $part['crlCheck'] = & $script:IpsecPart -Word $CrlCheck -Meaning $CrlCheck -Set $null
    }

    $tunnelWords = [ordered]@{}

    foreach ($name in 'computers', 'users') {
        if ($null -ne $Tunnel[$name]) {
            $tunnelWords[$name] = $Tunnel[$name].Word
            $partArgs = @{ Word = $Tunnel[$name].Word; Meaning = $Tunnel[$name].Meaning; Set = $null }
            $part["tunnelAuthorization.$name"] = & $script:IpsecPart @partArgs
        }
    }

    if ($tunnelWords.Count -gt 0) {
        $setting.tunnelAuthorization = $tunnelWords
    }

    $defaults = [ordered]@{}
    $authentication = [ordered]@{}
    $names = [ordered]@{
        keyExchange          = 'defaults.keyExchange'
        dataProtection       = 'defaults.dataProtection'
        firstAuthentication  = 'defaults.authentication.first'
        secondAuthentication = 'defaults.authentication.second'
    }

    foreach ($kind in $script:IpsecKind) {
        $set = $Default[$kind]

        if ($null -eq $set) {
            continue
        }

        $part[$names[$kind]] = & $script:IpsecPart -Word $set.Word -Meaning $set.Meaning -Set $set

        switch ($kind) {
            'firstAuthentication' { $authentication.first = $set.Word }
            'secondAuthentication' { $authentication.second = $set.Word }
            default { $defaults[$kind] = $set.Word }
        }
    }

    if ($authentication.Count -gt 0) {
        $defaults.authentication = $authentication
    }

    if ($defaults.Count -gt 0) {
        $setting.defaults = $defaults
    }

    [pscustomobject]@{ Setting = $setting; Part = $part }
}

# An IPsec settings object.
$script:IpsecSettingsObject = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Global, [string]$CrlCheck, [System.Collections.IDictionary]$Tunnel,
        [System.Collections.IDictionary]$Default)

    $assembleArgs = @{ Global = $Global; CrlCheck = $CrlCheck; Tunnel = $Tunnel; Default = $Default }
    $assembled = & $script:IpsecAssemble @assembleArgs
    $sets = @{}

    foreach ($kind in $script:IpsecKind) {
        $sets[$kind] = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.IpsecSettings'
        Setting    = $assembled.Setting
        Part       = $assembled.Part
        Global     = $Global
        CrlCheck   = $CrlCheck
        Tunnel     = $Tunnel
        Default    = $Default
        Set        = $sets
        Index      = @{}
        KeyOnly    = @()
        Root       = @{}
    }
}


function New-IpsecSettings {
    <#
        .SYNOPSIS
            Builds the IPsec settings a GPO definition declares, from GPMC's dialog words.

        .DESCRIPTION
            Returns one GpoHammer.IpsecSettings (PRD-0018) from computer.firewall.ipsecSettings:
            Setting, the declaration in its canonical form (what import writes: a part at default
            is left out, as is a false certificate option); Part, each declared part by name
            (saIdleTimeSeconds, presharedKeyEncoding, ipsecThroughNat, exemptions, statefulFtp,
            statefulPptp, packetQueuing, crlCheck, tunnelAuthorization.computers and .users,
            defaults.keyExchange, .dataProtection, .authentication.first and .second) with its Word and
            Meaning; Global, each declared global setting's canonical value by name (a list is a string[]
            in the order of src/data/firewall.json, an empty one meaning none);
            CrlCheck, the certificate revocation check word or an empty string;
            Tunnel, the lists by name; Default, each default set by kind (keyExchange,
            dataProtection, firstAuthentication, secondAuthentication), or null for Windows' default.
            Set, Index, KeyOnly and Root are a held GPO's and are empty here.

            Refused, Category Schema, naming the setting: a part that is not a mapping or list, or
            is empty; an idle time that is not a whole number of seconds from 300 to 3600; a word
            outside the captured set for presharedKeyEncoding, ipsecThroughNat, exemptions or
            packetQueuing, a list word given twice; statefulFtp or statefulPptp that is
            not a boolean; crlCheck other than none, attempt or require; a
            principal without a SID or listed twice; a word
            outside the captured set (src/data/firewall.json); a list GPMC will not save empty;
            requireEncryption with an integrity list; an AES-GCM integrity with another encryption;
            a method or algorithm listed twice.

        .PARAMETER Declaration
            The value of computer.firewall.ipsecSettings.

        .EXAMPLE
            $settings = New-IpsecSettings -Declaration $content.computer.firewall.ipsecSettings

            Returns the declared IPsec settings.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    # The plural is GPMC's tab name and the CONTEXT.md term; ADR-0001 rule 2 makes nouns glossary
    # terms (the precedent is project decision 31).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '',
        Justification = 'IPsec settings is GPMC''s tab name and a glossary term'
    )]
    [CmdletBinding()]
    [OutputType('GpoHammer.IpsecSettings')]
    param (
        # The declared IPsec settings.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $settingsWhere = $script:IpsecWhere
        $optional = @($script:IpsecData.globals.word) + @('crlCheck', 'tunnelAuthorization', 'defaults')
        & $script:IpsecShape -Value $Declaration -Required @() -Optional $optional -ShapeWhere $settingsWhere
        $globalGiven = [ordered]@{}

        foreach ($row in $script:IpsecData.globals) {
            if ($Declaration.Contains($row.word)) {
                $checkArgs = @{ Row = $row; Given = $Declaration[$row.word]; GlobalWhere = $settingsWhere }
                $globalGiven[$row.word] = & $script:IpsecGlobalCheck @checkArgs
            }
        }

        $crlCheck = ''

        if ($Declaration.Contains('crlCheck')) {
            $crlWords = @($script:IpsecData.crlChecks.word)
            $crlGiven = $Declaration['crlCheck']

            if ($crlGiven -isnot [string] -or $crlWords -cnotcontains $crlGiven) {
                $text = "$settingsWhere.crlCheck is one of $($crlWords -join ', '), not '$crlGiven'"
                & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-word'
            }

            $crlCheck = $crlGiven
        }

        $tunnel = @{ computers = $null; users = $null }

        if ($Declaration.Contains('tunnelAuthorization')) {
            $tunnelWhere = "$settingsWhere.tunnelAuthorization"
            $declaredTunnel = $Declaration['tunnelAuthorization']
            $shapeArgs = @{ Required = @(); Optional = @('computers', 'users'); ShapeWhere = $tunnelWhere }
            & $script:IpsecShape -Value $declaredTunnel @shapeArgs

            foreach ($name in 'computers', 'users') {
                if ($declaredTunnel.Contains($name)) {
                    $tunnelArgs = @{ Declaration = $declaredTunnel[$name]; TunnelWhere = "$tunnelWhere.$name" }
                    $tunnel[$name] = & $script:IpsecTunnel @tunnelArgs
                }
            }
        }

        $default = @{
            keyExchange          = $null
            dataProtection       = $null
            firstAuthentication  = $null
            secondAuthentication = $null
        }

        if ($Declaration.Contains('defaults')) {
            $defaultsWhere = "$settingsWhere.defaults"
            $defaults = $Declaration['defaults']
            $shapeArgs = @{ Required = @(); Optional = @('keyExchange', 'dataProtection', 'authentication') }
            & $script:IpsecShape -Value $defaults @shapeArgs -ShapeWhere $defaultsWhere

            foreach ($kind in 'keyExchange', 'dataProtection') {
                $declaredSet = $defaults.Contains($kind) -and $defaults[$kind] -cne 'default'

                if ($declaredSet -and $kind -ceq 'dataProtection' -and
                    $defaults[$kind] -is [System.Collections.IDictionary] -and
                    $defaults[$kind].Contains('perfectForwardSecrecy')) {
                    $text = "$defaultsWhere.dataProtection holds 'perfectForwardSecrecy', which only a " +
                    'connection security rule''s set takes; the IPsec defaults dialog writes PFS=Disable'
                    & $script:IpsecRefuse -Text $text -Category 'Schema' -Code 'ipsec.declared-shape'
                }

                if ($declaredSet) {
                    $builder = $script:IpsecDataProtection

                    if ($kind -ceq 'keyExchange') {
                        $builder = $script:IpsecKeyExchange
                    }

                    $default[$kind] = & $builder -Declaration $defaults[$kind] -SetWhere "$defaultsWhere.$kind"
                }
            }

            $declaredAuthentication = 'default'

            if ($defaults.Contains('authentication')) {
                $declaredAuthentication = $defaults['authentication']
            }

            if ($declaredAuthentication -cne 'default') {
                $authenticationWhere = "$defaultsWhere.authentication"
                $shapeArgs = @{
                    Required   = @()
                    Optional   = @('first', 'second')
                    ShapeWhere = $authenticationWhere
                }
                & $script:IpsecShape -Value $declaredAuthentication @shapeArgs

                foreach ($side in 'first', 'second') {
                    if ($declaredAuthentication.Contains($side) -and
                        $declaredAuthentication[$side] -cne 'default') {
                        $setArgs = @{
                            Declaration = $declaredAuthentication[$side]
                            Side        = $side
                            SetWhere    = "$authenticationWhere.$side"
                        }
                        $default["${side}Authentication"] = & $script:IpsecAuthentication @setArgs
                    }
                }
            }
        }

        $objectArgs = @{ Global = $globalGiven; CrlCheck = $crlCheck; Tunnel = $tunnel; Default = $default }
        & $script:IpsecSettingsObject @objectArgs
    }
}


function Get-IpsecSettings {
    <#
        .SYNOPSIS
            Reads the IPsec settings a GPO's Machine Registry.pol holds, in GPMC's dialog words.

        .DESCRIPTION
            Returns one GpoHammer.IpsecSettings (see New-IpsecSettings) from the records under
            WindowsFirewall that hold IPsec settings: the root values of the global settings
            (SAIdlTime, PresharedKeyEncoding, IPsecThroughNAT, IPSecExempt, DisableStatefulFTP,
            DisableStatefulPPTP, EnablePacketQueue), StrongCRLCheck and the two tunnel
            authorization lists, and the four set keys (Phase1AuthenticationSets,
            Phase2AuthenticationSets, Phase1CryptoSet, Phase2CryptoSets). Beside the declaration it
            keeps what apply and the cleanups need: Set, every held set by kind and subkey (each a
            GpoHammer.IpsecSet with Subkey, Version, SetName and its Record); Index, each default's
            index record by kind; KeyOnly, the key-only records GPMC leaves when a default is set
            back; Root, the root records by value name.

            Refused, Category Precondition, naming the key and value: a global setting that is not one
            DWORD, or stored outside what a probe captured (SAIdlTime outside 300 to 3600, a choice
            outside its stored numbers, a stateful value above 1, a bit field above its bits);
            StrongCRLCheck other than DWORD 0, 1 or 2; a tunnel list in a form no probe captured,
            with a domain alias and no -DomainSid, or
            naming a dead SID; a value that is not one REG_SZ string; a key deeper than a set's
            method subkeys; an index value that is not a default's well-known ID, or that names a
            subkey the GPO does not hold; the default data protection set holding perfect forward
            secrecy, which no GPMC dialog sets; GPMC's ComputerKerberos, UserKerberos or EmptySet
            holding other methods; and anything the set codec refuses. A crypto set other than the
            default is read, whether or not a rule names it (decision 593 items 3 and 4).

        .PARAMETER Record
            The IPsec records, as the firewall's reader sorts them.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for the tunnel lists.

        .PARAMETER DomainSid
            The domain's SID, for the domain aliases GPMC writes in the tunnel lists.

        .EXAMPLE
            $held = Get-IpsecSettings -Record $records -NtAccountName $names -DomainSid $domainSid

            Returns the GPO's IPsec settings.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    # The plural is GPMC's tab name and the CONTEXT.md term; ADR-0001 rule 2 makes nouns glossary
    # terms (the precedent is project decision 31).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '',
        Justification = 'IPsec settings is GPMC''s tab name and a glossary term'
    )]
    [CmdletBinding()]
    [OutputType('GpoHammer.IpsecSettings')]
    param (
        # The IPsec records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName,

        # The domain's SID.
        [Parameter()]
        [AllowEmptyString()]
        [string]$DomainSid
    )

    process {
        $names = & $script:SettingNameMap -Names $NtAccountName
        $keyKind = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($kind in $script:IpsecKind) {
            $keyKind[$script:IpsecData.keys.$kind] = $kind
        }

        $globalHeld = [ordered]@{}
        $crlCheck = ''
        $tunnel = @{ computers = $null; users = $null }
        $root = @{}
        $index = @{}
        $keyOnly = [List[object]]::new()
        $raw = @{}

        foreach ($kind in $script:IpsecKind) {
            $raw[$kind] = [ordered]@{}
        }

        foreach ($item in $Record) {
            $rest = $item.Key.Substring([Math]::Min($script:IpsecRoot.Length, $item.Key.Length)).TrimStart('\')
            $parts = @(if ($rest.Length -gt 0) { $rest.Split('\') })
            $named = "IPsec setting '$($item.Key)\$($item.Value)'"
            $text = $null
            $data = [byte[]]$item.Data

            if ($item.Type -eq 1 -and $data.Length -ge 2 -and $data.Length % 2 -eq 0) {
                $decoded = [System.Text.Encoding]::Unicode.GetString($data)

                if ($decoded.EndsWith([char]0) -and $decoded.IndexOf([char]0) -eq $decoded.Length - 1) {
                    $text = $decoded.Substring(0, $decoded.Length - 1)
                }
            }

            if ($parts.Count -eq 0) {
                $root[$item.Value] = $item

                $globalRow = @($script:IpsecData.globals | Where-Object -Property value -EQ -Value $item.Value)

                if ($globalRow.Count -eq 1) {
                    $globalArgs = @{ Row = $globalRow[0]; Record = $item; Named = $named }
                    $globalHeld[$globalRow[0].word] = & $script:IpsecGlobalRead @globalArgs
                } elseif ($item.Value -ieq $script:IpsecData.crlValue) {
                    $number = & $script:FirewallProfileNumber -Record $item
                    $crlRow = @($script:IpsecData.crlChecks | Where-Object -Property stored -EQ -Value $number)

                    if ($null -eq $number -or $crlRow.Count -ne 1) {
                        $crlStored = @($script:IpsecData.crlChecks.stored) -join ', '
                        $text = if ($null -eq $number) {
                            "$named is not one DWORD (Certificate revocation check)"
                        } else {
                            "$named is $number, not one of $crlStored (Certificate revocation check), " +
                            'the values a probe captured'
                        }
                        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
                    }

                    $crlCheck = $crlRow[0].word
                } else {
                    $list = @($script:IpsecData.tunnelLists | Where-Object -Property value -EQ -Value $item.Value)

                    if ($list.Count -ne 1 -or $null -eq $text) {
                        $text = "$named is not a tunnel authorization list"
                        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
                    }

                    $readArgs = @{ Text = $text; DomainSid = $DomainSid; Names = $names; ReadWhere = $named }
                    $tunnel[$list[0].word] = & $script:IpsecTunnelRead @readArgs
                }

                continue
            }

            $kind = $null

            if (-not $keyKind.TryGetValue($parts[0], [ref]$kind) -or $parts.Count -gt 3) {
                $text = "$named is not an IPsec setting a probe captured"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
            }

            if ($parts.Count -eq 1 -and $item.Value.Length -eq 0 -and $item.Type -eq 0 -and $data.Length -eq 0) {
                $keyOnly.Add($item)
                continue
            }

            if ($null -eq $text) {
                $shown = "$named is not one REG_SZ string"
                & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.malformed-value'
            }

            if ($parts.Count -eq 1) {
                if ($item.Value -ine $script:IpsecData.defaultIds.$kind -or $index.ContainsKey($kind) -or
                    -not $text.StartsWith($item.Value, [StringComparison]::OrdinalIgnoreCase)) {
                    $text = "$named is not the index value of the $kind default, " +
                    'which names a subkey that starts ' +
                    'with its well-known ID'
                    & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.structure'
                }

                $index[$kind] = [pscustomobject]@{ Record = $item; Subkey = $text }
                continue
            }

            $subkey = $parts[1].ToUpperInvariant()

            if (-not $raw[$kind].Contains($subkey)) {
                $raw[$kind][$subkey] = [pscustomobject]@{
                    Kind   = $kind
                    Subkey = $parts[1]
                    Head   = [List[object]]::new()
                    Rows   = [SortedDictionary[string, List[object]]]::new([StringComparer]::Ordinal)
                    Record = [List[object]]::new()
                }
            }

            $group = $raw[$kind][$subkey]
            $group.Record.Add($item)
            $pair = & $script:IpsecPair -Name $item.Value -Data $text

            if ($parts.Count -eq 2) {
                $group.Head.Add($pair)
            } else {
                if ($parts[2] -notmatch '^\d{4}$') {
                    $text = "$named is not under a method subkey 0000 up"
                    & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.structure'
                }

                if (-not $group.Rows.ContainsKey($parts[2])) {
                    $group.Rows[$parts[2]] = [List[object]]::new()
                }

                $group.Rows[$parts[2]].Add($pair)
            }
        }

        $default = @{
            keyExchange          = $null
            dataProtection       = $null
            firstAuthentication  = $null
            secondAuthentication = $null
        }
        $sets = @{}
        $wizard = @{
            firstAuthentication  = @{
                $script:IpsecData.wizardSets.computerKerberos = @('computerKerberos')
                $script:IpsecData.wizardSets.anonymous        = @('anonymous')
            }
            secondAuthentication = @{
                $script:IpsecData.wizardSets.userKerberos = @('userKerberos')
                $script:IpsecData.wizardSets.empty        = @()
            }
        }

        foreach ($kind in $script:IpsecKind) {
            $sets[$kind] = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
            $indexed = if ($index.ContainsKey($kind)) { $index[$kind].Subkey } else { $null }

            foreach ($group in $raw[$kind].Values) {
                $keyName = $script:IpsecData.keys.$kind
                $setWhere = "IPsec set '$keyName\$($group.Subkey)'"
                $rowKeys = @($group.Rows.Keys)

                for ($at = 0; $at -lt $rowKeys.Count; $at++) {
                    if ($rowKeys[$at] -cne ('{0:D4}' -f $at)) {
                        $text = "$setWhere numbers its methods $($rowKeys -join ', '), " +
                        'not 0000 up with none missing'
                        & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.structure'
                    }
                }

                $isDefault = $null -ne $indexed -and $group.Subkey -ieq $indexed
                $rawRows = @(foreach ($rowKey in $rowKeys) {
                        [pscustomobject]@{ Value = $group.Rows[$rowKey].ToArray() }
                    })
                $rawSet = [pscustomobject]@{
                    Kind   = $kind
                    Subkey = $group.Subkey
                    Head   = $group.Head.ToArray()
                    Row    = $rawRows
                    Record = $group.Record.ToArray()
                }
                $set = & $script:IpsecSetRead -Raw $rawSet -ReadWhere $setWhere

                if ($isDefault -and $kind -ceq 'dataProtection' -and $set.PerfectForwardSecrecy -cne 'none') {
                    $held = @($script:IpsecData.quickMode.perfectForwardSecrecy |
                            Where-Object -Property word -CEQ -Value $set.PerfectForwardSecrecy).stored
                    $text = "$setWhere holds perfect forward secrecy '$held', which no GPMC dialog sets; " +
                    "GPMC writes PFS=$($script:IpsecData.quickMode.pfs)"
                    & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
                }

                if ($wizard.ContainsKey($kind)) {
                    foreach ($wizardName in @($wizard[$kind].Keys)) {
                        if ($group.Subkey -ieq $wizardName) {
                            $wizardMethods = @($wizard[$kind][$wizardName])
                            $expected = ConvertTo-Json -InputObject $wizardMethods -Compress -Depth 10

                            if ($set.Meaning -cne $expected) {
                                $text = "$setWhere is GPMC's $wizardName set holding $($set.Meaning), " +
                                "not $expected"
                                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.uncaptured'
                            }
                        }
                    }
                }

                if ($set.Row.Count -eq 0 -and $group.Subkey -ine $script:IpsecData.wizardSets.empty) {
                    $shown = "$setWhere holds no method"
                    & $script:IpsecRefuse -Text $shown -Category 'Precondition' -Code 'ipsec.structure'
                }

                $sets[$kind][$group.Subkey] = $set

                if ($isDefault) {
                    $default[$kind] = $set
                }
            }

            if ($null -ne $indexed -and $null -eq $default[$kind]) {
                $text = "IPsec setting '$($index[$kind].Record.Key)\$($index[$kind].Record.Value)' names subkey " +
                "$indexed, which the GPO does not hold"
                & $script:IpsecRefuse -Text $text -Category 'Precondition' -Code 'ipsec.structure'
            }
        }

        $objectArgs = @{ Global = $globalHeld; CrlCheck = $crlCheck; Tunnel = $tunnel; Default = $default }
        $settings = & $script:IpsecSettingsObject @objectArgs
        $settings.Set = $sets
        $settings.Index = $index
        $settings.KeyOnly = $keyOnly.ToArray()
        $settings.Root = $root
        $settings
    }
}


function Compare-IpsecSettings {
    <#
        .SYNOPSIS
            Compares a GPO's IPsec settings with its definition's, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.firewall.ipsecSettings, one per part
            that differs (saIdleTimeSeconds, presharedKeyEncoding, ipsecThroughNat, exemptions,
            statefulFtp, statefulPptp, packetQueuing, crlCheck, tunnelAuthorization.computers and
            .users, defaults.keyExchange, .dataProtection, .authentication.first and .second), in the
            definition's order then the
            GPO's: Add for a part only declared, Remove for one only held (a default set back to
            Windows' default), Change for one whose meaning differs. Current and Desired are the
            part's words. A set's Version and Name are not compared (decision 276 item 8). Then one
            Remove per key-only record, a cleanup (decision 276 item 5).

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's IPsec settings, from Get-IpsecSettings.

        .PARAMETER Desired
            The definition's IPsec settings, from New-IpsecSettings, or null when none is declared.

        .EXAMPLE
            $drift = Compare-IpsecSettings -Gpo 'isolation' -Current $held -Desired $declared

            Returns one item per part that differs.

        .LINK
            docs/prd/0018-ipsec-settings-and-connection-security-rules.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    # The plural is GPMC's tab name and the CONTEXT.md term; ADR-0001 rule 2 makes nouns glossary
    # terms (the precedent is project decision 31).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '',
        Justification = 'IPsec settings is GPMC''s tab name and a glossary term'
    )]
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's IPsec settings.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.IpsecSettings')]
        [pscustomobject]$Current,

        # The definition's IPsec settings.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Desired
    )

    process {
        $wantedParts = if ($null -ne $Desired) { $Desired.Part } else { [ordered]@{} }
        $heldParts = $Current.Part
        $order = [List[string]]::new()

        foreach ($name in @($wantedParts.Keys) + @($heldParts.Keys)) {
            if (-not $order.Contains($name)) {
                $order.Add($name)
            }
        }

        foreach ($name in $order) {
            $wanted = if ($wantedParts.Contains($name)) { $wantedParts[$name] } else { $null }
            $held = if ($heldParts.Contains($name)) { $heldParts[$name] } else { $null }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:IpsecWhere
                Subject    = $name
                Current    = if ($null -ne $held) { $held.Word } else { $null }
                Desired    = if ($null -ne $wanted) { $wanted.Word } else { $null }
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action Add
            } elseif ($null -eq $wanted) {
                New-DriftItem @itemArgs -Action Remove
            } elseif ($held.Meaning -cne $wanted.Meaning) {
                New-DriftItem @itemArgs -Action Change
            }
        }

        foreach ($item in $Current.KeyOnly) {
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:IpsecWhere
                Subject    = $item.Key.Substring($script:IpsecRoot.Length).TrimStart('\') + ' key'
                Current    = $item.Key
                Desired    = $null
            }
            New-DriftItem @itemArgs -Action Remove -Cleanup $script:IpsecKeyOnlyReason
        }
    }
}


# One record of the firewall block from the IPsec writer: Rest, the key below WindowsFirewall ('' for
# the key itself); Fresh, whether it is newly built (written in built order, not the GPO's).
$script:IpsecRecord = {
    [CmdletBinding()]
    param ([string]$Rest, [string]$Value, [int]$Type, [object]$Data, [bool]$Fresh)

    [pscustomobject]@{ Rest = $Rest; Value = $Value; Type = $Type; Data = $Data; Fresh = $Fresh }
}

# A held record, unchanged.
$script:IpsecHeldRecord = {
    [CmdletBinding()]
    param ([object]$Item)

    $rest = $Item.Key.Substring($script:IpsecRoot.Length).TrimStart('\')
    & $script:IpsecRecord -Rest $rest -Value $Item.Value -Type $Item.Type -Data ([byte[]]$Item.Data) -Fresh $false
}

# A set's records at a subkey: Version, Name when it has one, its own values, then each method
# subkey's values (probe-ipsec-04).
$script:IpsecSetRecord = {
    [CmdletBinding()]
    param ([object]$Set, [string]$Subkey, [string]$Version, [object]$SetName)

    $base = "$($script:IpsecData.keys.($Set.Kind))\$Subkey"
    & $script:IpsecRecord -Rest $base -Value 'Version' -Type 1 -Data $Version -Fresh $true

    if ($null -ne $SetName) {
        & $script:IpsecRecord -Rest $base -Value 'Name' -Type 1 -Data ([string]$SetName) -Fresh $true
    }

    foreach ($one in $Set.Head) {
        & $script:IpsecRecord -Rest $base -Value $one.Name -Type 1 -Data $one.Data -Fresh $true
    }

    for ($at = 0; $at -lt $Set.Row.Count; $at++) {
        foreach ($one in $Set.Row[$at].Value) {
            $rowRest = $base + ('\{0:D4}' -f $at)
            & $script:IpsecRecord -Rest $rowRest -Value $one.Name -Type 1 -Data $one.Data -Fresh $true
        }
    }
}

# The version GPMC writes a new set with (decision 276 item 8).
$script:IpsecNewVersion = {
    [CmdletBinding()]
    param ([string]$Kind)

    if ($Kind -in 'keyExchange', 'dataProtection') {
        $script:IpsecData.cryptoVersion
    } else {
        $script:IpsecData.authenticationVersion
    }
}

# The IPsec settings' and connection security rules' records of the firewall block (decision 276):
# the root values; each default kept as held when its meaning is the same, rewritten at the held
# subkey (Version and Name kept) when not, or written under its well-known ID plus a fresh GUID with
# its index value; each rule paired as stage 1's are, a kept rule written as held with the sets it
# names, one with a cleanup written again under its ID (decision 593), a new one under a fresh ID
# with its sets derived (GPMC's ComputerKerberos, UserKerberos and EmptySet kept as held when the
# GPO holds them); then the main mode rules likewise (decision 568). A default declared as default,
# a set no rule names and a key-only record are left out, so apply removes them.
$script:IpsecKept = {
    [CmdletBinding()]
    param ([object]$HeldSettings, [object]$Settings, [object[]]$HeldRule, [object[]]$Rule, [string]$DomainSid,
        [scriptblock]$NewId, [object[]]$HeldMainModeRule = @(), [object[]]$MainModeRule = @())

    $out = [List[object]]::new()
    $root = $HeldSettings.Root

    if ($null -ne $Settings -and $Settings.CrlCheck.Length -gt 0) {
        $crlName = $script:IpsecData.crlValue
        $heldCrl = @($root.Keys | Where-Object -FilterScript { $_ -ieq $crlName })
        $crlRow = @($script:IpsecData.crlChecks | Where-Object -Property word -CEQ -Value $Settings.CrlCheck)

        if ($HeldSettings.CrlCheck -ceq $Settings.CrlCheck -and $heldCrl.Count -gt 0) {
            $out.Add((& $script:IpsecHeldRecord -Item $root[$heldCrl[0]]))
        } else {
            $crlArgs = @{ Rest = ''; Value = $crlName; Type = 4; Data = $crlRow[0].stored }
            $out.Add((& $script:IpsecRecord @crlArgs -Fresh ($heldCrl.Count -eq 0)))
        }
    }

    foreach ($row in $script:IpsecData.globals) {
        if ($null -eq $Settings -or -not $Settings.Global.Contains($row.word)) {
            continue
        }

        $globalName = $row.value
        $heldGlobal = @($root.Keys | Where-Object -FilterScript { $_ -ieq $globalName })
        $wantedWord = & $script:IpsecGlobalWord -Value $Settings.Global[$row.word]
        $heldWord = if ($HeldSettings.Global.Contains($row.word)) {
            & $script:IpsecGlobalWord -Value $HeldSettings.Global[$row.word]
        }

        if ($heldWord -ceq $wantedWord -and $heldGlobal.Count -gt 0) {
            $out.Add((& $script:IpsecHeldRecord -Item $root[$heldGlobal[0]]))
        } else {
            $stored = & $script:IpsecGlobalStore -Row $row -Value $Settings.Global[$row.word]
            $globalArgs = @{ Rest = ''; Value = $globalName; Type = 4; Data = $stored }
            $out.Add((& $script:IpsecRecord @globalArgs -Fresh ($heldGlobal.Count -eq 0)))
        }
    }

    foreach ($list in $script:IpsecData.tunnelLists) {
        $wanted = if ($null -ne $Settings) { $Settings.Tunnel[$list.word] } else { $null }

        if ($null -eq $wanted) {
            continue
        }

        $held = $HeldSettings.Tunnel[$list.word]
        $heldName = @($root.Keys | Where-Object -FilterScript { $_ -ieq $list.value })

        if ($null -ne $held -and $held.Meaning -ceq $wanted.Meaning -and $heldName.Count -gt 0) {
            $out.Add((& $script:IpsecHeldRecord -Item $root[$heldName[0]]))
        } else {
            $text = & $script:IpsecTunnelText -Tunnel $wanted -DomainSid $DomainSid
            $out.Add((& $script:IpsecRecord -Rest '' -Value $list.value -Type 1 -Data $text -Fresh $true))
        }
    }

    $written = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $writeHeld = {
        param ([object]$Set)
        if ($written.Add("$($Set.Kind)`n$($Set.Subkey)")) {
            foreach ($item in $Set.Record) { $out.Add((& $script:IpsecHeldRecord -Item $item)) }
        }
    }

    foreach ($kind in $script:IpsecKind) {
        $wanted = if ($null -ne $Settings) { $Settings.Default[$kind] } else { $null }
        $held = $HeldSettings.Default[$kind]

        if ($null -eq $wanted) {
            continue
        }

        if ($null -ne $held -and $held.Meaning -ceq $wanted.Meaning) {
            & $writeHeld -Set $held
            $out.Add((& $script:IpsecHeldRecord -Item $HeldSettings.Index[$kind].Record))
        } elseif ($null -ne $held) {
            $null = $written.Add("$kind`n$($held.Subkey)")
            $setArgs = @{ Set = $wanted; Subkey = $held.Subkey; Version = $held.Version; SetName = $held.SetName }
            $out.AddRange([object[]]@(& $script:IpsecSetRecord @setArgs))
            $out.Add((& $script:IpsecHeldRecord -Item $HeldSettings.Index[$kind].Record))
        } else {
            $id = $script:IpsecData.defaultIds.$kind
            $subkey = $id + (& $NewId)
            $newVersion = & $script:IpsecNewVersion -Kind $kind
            $setArgs = @{ Set = $wanted; Subkey = $subkey; Version = $newVersion; SetName = $null }
            $out.AddRange([object[]]@(& $script:IpsecSetRecord @setArgs))
            $keyName = $script:IpsecData.keys.$kind
            $out.Add((& $script:IpsecRecord -Rest $keyName -Value $id -Type 1 -Data $subkey -Fresh $true))
        }
    }

    $wizardSet = {
        param ([string]$Kind, [string]$Subkey, [object]$Set)
        $held = $null
        if ($HeldSettings.Set[$Kind].TryGetValue($Subkey, [ref]$held)) {
            & $writeHeld -Set $held
        } elseif ($written.Add("$Kind`n$Subkey")) {
            $setArgs = @{
                Set     = $Set
                Subkey  = $Subkey
                Version = $script:IpsecData.authenticationVersion
                SetName = $null
            }
            $out.AddRange([object[]]@(& $script:IpsecSetRecord @setArgs))
        }
    }
    # NetSecurity writes a main mode crypto set at this version too (probe-f2-mainmode).
    $freshSet = {
        param ([object]$Set)
        $subkey = & $NewId
        $setArgs = @{
            Set     = $Set
            Subkey  = $subkey
            Version = $script:IpsecData.authenticationVersion
            SetName = $null
        }
        $out.AddRange([object[]]@(& $script:IpsecSetRecord @setArgs))
        $subkey
    }
    $names = $script:IpsecData.wizardSets
    $ids = $script:IpsecData.defaultIds
    $ruleKey = $script:IpsecData.keys.rules
    $emptySet = & $script:IpsecEmptySet

    # Decision 610 item 4: GPMC's Anonymous set, kept as held or written, beside a declared IKEv2 rule.
    if (@($Rule | Where-Object -FilterScript { $_.Field.Name -ccontains 'KeyMod' }).Count -gt 0) {
        $anonymousArgs = @{ Kind = 'firstAuthentication'; Subkey = $names.anonymous }
        & $wizardSet @anonymousArgs -Set (& $script:IpsecAnonymousSet)
    }

    # Decision 593: a kept rule with no cleanup is written as held with the sets it names. One with a
    # cleanup (its data protection set holds a Name) is written again under its ID and version,
    # keeping each set it names that holds no Name. A new rule gets a new ID. A set not kept is
    # written under a new GUID with no Name, one per rule (no sharing); a default side or default
    # data protection is its well-known ID.
    foreach ($entry in & $script:ConnectionSecurityRulePairing -Held @($HeldRule) -Declared @($Rule)) {
        if ($entry.Action -ceq 'Remove') {
            continue
        }

        $heldConsec = $entry.Held

        if ($null -ne $heldConsec -and $null -eq $heldConsec.Cleanup) {
            $out.Add((& $script:IpsecHeldRecord -Item $heldConsec.Record))

            foreach ($reference in $heldConsec.SetRef) {
                $held = $null

                if ($HeldSettings.Set[$reference.Kind].TryGetValue($reference.Subkey, [ref]$held)) {
                    & $writeHeld -Set $held
                }
            }

            continue
        }

        $keptSet = @{}

        foreach ($reference in @(if ($null -ne $heldConsec) { $heldConsec.SetRef })) {
            $named = $null
            $found = $HeldSettings.Set[$reference.Kind].TryGetValue($reference.Subkey, [ref]$named)

            if ($found -and $null -eq $named.SetName) {
                $keptSet[$reference.Kind] = $named
            }
        }

        $setFor = {
            param ([string]$Kind, [object]$Set)
            if ($keptSet.ContainsKey($Kind)) {
                & $writeHeld -Set $keptSet[$Kind]
                $keptSet[$Kind].Subkey
            } else {
                & $freshSet -Set $Set
            }
        }
        $declared = $entry.Declared
        $fields = [List[object]]::new([object[]]@($declared.Field))
        $authentication = $declared.Authentication

        if ($null -ne $authentication) {
            $first = $null
            $second = $null

            switch ($authentication.Form) {
                'default' {
                    $first = $ids.firstAuthentication
                    $second = $ids.secondAuthentication
                }
                'computerAndUserKerberos' {
                    $first = $names.computerKerberos
                    $second = $names.userKerberos
                    & $wizardSet -Kind 'firstAuthentication' -Subkey $first -Set $authentication.First
                    & $wizardSet -Kind 'secondAuthentication' -Subkey $second -Set $authentication.Second
                }
                'computerKerberos' {
                    $first = $names.computerKerberos
                    $second = $names.empty
                    & $wizardSet -Kind 'firstAuthentication' -Subkey $first -Set $authentication.First
                    & $wizardSet -Kind 'secondAuthentication' -Subkey $second -Set $emptySet
                }
                'computerCertificate' {
                    $first = & $setFor -Kind 'firstAuthentication' -Set $authentication.First
                    $second = $names.empty
                    & $wizardSet -Kind 'secondAuthentication' -Subkey $second -Set $emptySet
                }
                'advanced' {
                    $first = if ($authentication.FirstDefault) {
                        $ids.firstAuthentication
                    } else {
                        & $setFor -Kind 'firstAuthentication' -Set $authentication.First
                    }

                    if ($authentication.SecondDefault) {
                        $second = $ids.secondAuthentication
                    } elseif ($null -ne $authentication.Second) {
                        $second = & $setFor -Kind 'secondAuthentication' -Set $authentication.Second
                    }
                }
            }

            $fields.Add((& $script:FirewallRulePair -Name 'Auth1Set' -Value $first))

            if ($null -ne $second) {
                $fields.Add((& $script:FirewallRulePair -Name 'Auth2Set' -Value $second))
            }

            $crypto = if ($null -eq $declared.DataProtection) {
                $ids.dataProtection
            } else {
                & $setFor -Kind 'dataProtection' -Set $declared.DataProtection
            }
            $fields.Add((& $script:FirewallRulePair -Name 'Crypto2Set' -Value $crypto))
        }

        $string = [pscustomobject]@{
            PSTypeName = 'GpoHammer.FirewallRuleString'
            Version    = $script:IpsecData.ruleVersion
            Field      = @(& $script:ConnectionSecurityRuleSorted -Field $fields.ToArray())
        }
        $ruleId = $null

        if ($null -ne $heldConsec) {
            $string.Version = $heldConsec.Version
            $ruleId = $heldConsec.Id
        } else {
            $ruleId = & $NewId
        }

        $text = Set-FirewallRuleString -FirewallRuleString $string -Kind ConnectionSecurityRule
        $out.Add((& $script:IpsecRecord -Rest $ruleKey -Value $ruleId -Type 1 -Data $text -Fresh $false))
    }

    # Decision 568: main mode rules, paired as connection security rules are. A kept rule with no
    # cleanup is written as held with the sets it names. One with a cleanup is written again under its
    # ID and version, without its Platform, keeping each set it names that holds no Name. A new rule
    # gets a new ID. A set not kept is written under a new GUID with no Name, a default as its
    # well-known ID.
    if (@($HeldMainModeRule).Count + @($MainModeRule).Count -gt 0) {
        $mainModeKey = $script:IpsecData.keys.mainModeRules
        $mainModeSet = @(@('firstAuthentication', 'Authentication', 'Auth1Set'),
            @('keyExchange', 'KeyExchange', 'Crypto1Set'))

        $pairingArgs = @{ Held = @($HeldMainModeRule); Declared = @($MainModeRule) }

        foreach ($entry in & $script:ConnectionSecurityRulePairing @pairingArgs) {
            if ($entry.Action -ceq 'Remove') {
                continue
            }

            $heldMainMode = $entry.Held

            if ($null -ne $heldMainMode -and $null -eq $heldMainMode.Cleanup) {
                $out.Add((& $script:IpsecHeldRecord -Item $heldMainMode.Record))

                foreach ($reference in $heldMainMode.SetRef) {
                    & $writeHeld -Set $HeldSettings.Set[$reference.Kind][$reference.Subkey]
                }

                continue
            }

            $setId = @{}

            foreach ($pairing in $mainModeSet) {
                $kind = $pairing[0]
                $kept = $null

                foreach ($reference in @(if ($null -ne $heldMainMode) { $heldMainMode.SetRef })) {
                    $named = if ($reference.Kind -ceq $kind) { $HeldSettings.Set[$kind][$reference.Subkey] }

                    if ($null -ne $named -and $null -eq $named.SetName) {
                        $kept = $named
                    }
                }

                if ($null -ne $kept) {
                    & $writeHeld -Set $kept
                    $setId[$kind] = $kept.Subkey
                } elseif ($null -ne $entry.Declared.($pairing[2])) {
                    $setId[$kind] = $entry.Declared.($pairing[2])
                } else {
                    $setId[$kind] = & $freshSet -Set $entry.Declared.($pairing[1])
                }
            }

            $stringArgs = @{
                Field      = $entry.Declared.Field
                Auth1Set   = $setId['firstAuthentication']
                Crypto1Set = $setId['keyExchange']
                Version    = $script:IpsecData.ruleVersion
            }
            $recordArgs = @{ Rest = $mainModeKey; Type = 1; Fresh = $false }

            if ($null -ne $heldMainMode) {
                $stringArgs.Version = $heldMainMode.Version
                $recordArgs.Value = $heldMainMode.Id
            } else {
                $recordArgs.Value = & $NewId
            }

            $out.Add((& $script:IpsecRecord @recordArgs -Data (& $script:MainModeRuleString @stringArgs)))
        }
    }

    $out.ToArray()
}

# Every SID the IPsec settings' tunnel lists hold, for plan's and import's lookup.
$script:IpsecRecordSid = {
    [CmdletBinding()]
    param ([object[]]$Record, [string]$DomainSid)

    foreach ($item in $Record) {
        $rest = $item.Key.Substring([Math]::Min($script:IpsecRoot.Length, $item.Key.Length)).TrimStart('\')
        $isList = $rest.Length -eq 0 -and $item.Type -eq 1 -and
        @($script:IpsecData.tunnelLists | Where-Object -Property value -EQ -Value $item.Value).Count -gt 0

        if ($isList) {
            $text = [System.Text.Encoding]::Unicode.GetString([byte[]]$item.Data).TrimEnd([char]0)
            $descriptorArgs = @{ Text = $text }

            if (-not [string]::IsNullOrEmpty($DomainSid)) {
                $descriptorArgs.DomainSid = $DomainSid
            }

            $descriptor = Get-SecurityDescriptor @descriptorArgs

            foreach ($entry in @(if ($null -ne $descriptor.Dacl) { $descriptor.Dacl.Entry })) {
                if ($null -ne $entry.Sid) {
                    $entry.Sid.ToUpperInvariant()
                }
            }
        }
    }
}
