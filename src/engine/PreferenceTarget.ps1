# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference targets - ADR-0011 rule 9, project decisions 128, 129 and 134-145.
#
# The targeting layer over the preference file codec, shared by every preference type. An item's
# Filters element and its declaration both become one GpoHammer.PreferenceItemTarget: a list of
# terms joined by and or or, each a target or a collection (a list in parentheses), either negated,
# plus apply once and the hidden targets set aside for the item's preference type (decision 143).
#
# A declared target is named once in its item's preferenceTargets, in GPMC's words (decisions 140,
# 486), and the item's targets: combines those names with -and, -or, -not and
# parentheses, parsed here and never run (decision 138). GPMC stores no name, so import derives one
# (decision 136). Only the security group target is built (decision 137); every other kind is
# refused by its own name. A held list reads as a client does: its first join is ignored, and AND
# runs before OR (decision 598). A declared expression reads as PowerShell does, left to right,
# and is written with collections where the readings differ (decision 600).
# Apply once's FilterRunOnce is read from any position at the top level and
# written last (decision 141).

$script:PreferenceTargetAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceTargetPrincipalAdr = 'docs/adr/0009-security-template-settings.md'
$script:PreferenceTargetNamePattern = '^[A-Za-z_][A-Za-z0-9_]*$'
$script:PreferenceTargetSidPattern = '^S-1-\d+(-\d+)+$'
$script:PreferenceTargetGuidPattern = '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
# The kinds built, each by the element GPMC writes (decisions 137, 221); any other element or key a
# named target holds is refused by its own name.
$script:PreferenceTargetElement = [ordered]@{
    FilterGroup    = 'securityGroup'
    FilterOrgUnit  = 'organizationalUnit'
    FilterOs       = 'operatingSystem'
    FilterComputer = 'computerName'
    FilterDate     = 'dateMatch'
    FilterUser     = 'user'
    FilterSite     = 'site'
    FilterIpRange  = 'ipAddressRange'
    FilterWmi      = 'wmiQuery'
    FilterLdap     = 'ldapQuery'
    FilterRegistry = 'registryMatch'
    FilterTime     = 'timeRange'
    FilterFile     = 'fileMatch'
    FilterTerminal = 'terminalSession'
    FilterDomain   = 'domain'
    FilterLanguage = 'language'
    FilterVariable = 'variable'
    FilterMacRange = 'macAddressRange'
    FilterRam      = 'ram'
    FilterCpu      = 'cpu'
    FilterDisk     = 'disk'
    FilterBattery  = 'battery'
    FilterPortable = 'portable'
    FilterProcMode = 'processingMode'
    FilterMsi      = 'msiQuery'
}
$script:PreferenceTargetKind = @($script:PreferenceTargetElement.Values)
$script:PreferenceTargetGroupField = @('group', 'groupMemberObjectType', 'mustBeObjectsPrimaryGroup')
# FilterGroup's attributes, in the order GPMC writes them (security group targeting probe).
$script:PreferenceTargetGroupAttribute = @(
    'bool', 'not', 'name', 'sid', 'userContext', 'primaryGroup', 'localGroup'
)
$script:PreferenceTargetRunOnceAttribute = @('hidden', 'not', 'bool', 'id')
# What every refusal of a dead target group ends with (decision 145).
$script:PreferenceTargetDead = 'a target is never removed, since that widens who gets the item; an account of' +
' another domain also resolves to none while the trust to it is down'

# An attribute's value as written, or $null when the node has none.
$script:PreferenceTargetValue = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $value = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $value = $attribute.Value
        }
    }

    $value
}

# A refusal of a held target, naming the file and item it is in.
$script:PreferenceTargetHeldRefusal = {
    [CmdletBinding()]
    param ([string]$Where, [string]$Text, [Parameter(Mandatory)] [string]$Code)

    throw [GpoHammerException]::new(
        "$Where $Text", 'Codec', $script:PreferenceTargetAdr, $Code, $null)
}

# A refusal of a declared target or expression, naming its place in the definition.
$script:PreferenceTargetDeclaredRefusal = {
    [CmdletBinding()]
    param ([string]$Where, [string]$Text, [string]$Code)

    $null = $Code
    throw [GpoHammerException]::new(
        "$Where $Text", 'Schema', $script:PreferenceTargetAdr, 'pref.target-declared', $null)
}

# One named condition, as both reads give it; Name is null when read from a file.
$script:PreferenceTargetNew = {
    [CmdletBinding()]
    param ([object]$Name, [object]$Sid, [string]$Account, [string]$MemberType, [bool]$Primary)

    [pscustomobject]@{
        PSTypeName                = 'GpoHammer.PreferenceTarget'
        Name                      = $Name
        Kind                      = 'securityGroup'
        Group                     = [pscustomobject]@{ Sid = $Sid; Name = $Account }
        GroupMemberObjectType     = $MemberType
        MustBeObjectsPrimaryGroup = $Primary
    }
}

# One term of a list: a target (Join null, no items), or a collection (Target null). Inferred marks a
# collection read from a held list mixing AND and OR, where a client joins the runs of AND by OR
# (decision 598); it is no collection GPMC wrote.
$script:PreferenceTargetTerm = {
    [CmdletBinding()]
    param ([bool]$Not, [object]$Target, [object]$Join, [object[]]$Item, [bool]$Inferred)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceTargetTerm'
        Not        = $Not
        Target     = $Target
        Join       = $Join
        Item       = @($Item)
        Inferred   = $Inferred
    }
}

# Whether a term is an inferred group; a hand-made term with no Inferred property is not.
$script:PreferenceTargetIsInferred = {
    [CmdletBinding()]
    param ([object]$Term)

    $property = $Term.PSObject.Properties['Inferred']
    $null -ne $property -and $property.Value -eq $true
}

# An item's targets: its top-level list, apply once and the hidden targets set aside.
$script:PreferenceTargetItem = {
    [CmdletBinding()]
    param ([string]$Join, [object[]]$Item, [bool]$ApplyOnce, [object[]]$Hidden)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItemTarget'
        Join       = $Join
        Item       = @($Item)
        ApplyOnce  = $ApplyOnce
        Hidden     = @($Hidden)
    }
}

# What a target's condition means: its kind and fields, its group by SID, or by name with none.
$script:PreferenceTargetCondition = {
    [CmdletBinding()]
    param ([object]$Target)

    if ($Target.Kind -ceq 'securityGroup') {
        $group = if ([string]::IsNullOrEmpty($Target.Group.Sid)) {
            "name:$($Target.Group.Name)"
        } else {
            $Target.Group.Sid
        }

        "$($Target.Kind)($group,$($Target.GroupMemberObjectType),$($Target.MustBeObjectsPrimaryGroup))"
    } elseif ($Target.Kind -ceq 'user') {
        # A user is its SID, or its name where it has none, as a group is (decisions 140, 225).
        $principal = "name:$($Target.Field['name'])"

        if ($Target.Field.Contains('sid')) {
            $principal = $Target.Field['sid']
        }

        "user($principal)"
    } else {
        "$($Target.Kind)$(ConvertTo-Json -InputObject $Target.Field -Compress -Depth 3)"
    }
}

# A list as text, each target given by Leaf: the meaning, import's expression and the table's. A
# collection is in parentheses; an inferred group is in Open and Close (decision 598): braces in the
# meaning, parentheses in import's expression, none in the table.
$script:PreferenceTargetText = {
    [CmdletBinding()]
    param ([string]$Join, [object[]]$Item, [scriptblock]$Leaf, [string]$Open = '(', [string]$Close = ')')

    $parts = foreach ($term in $Item) {
        $not = if ($term.Not) { '-not ' } else { '' }

        if ($null -ne $term.Target) {
            $not + (& $Leaf $term.Target)
        } else {
            $textArgs = @{ Join = $term.Join; Item = $term.Item; Leaf = $Leaf; Open = $Open; Close = $Close }
            $inner = & $script:PreferenceTargetText @textArgs

            if (& $script:PreferenceTargetIsInferred -Term $term) {
                $not + $Open + $inner + $Close
            } else {
                $not + '(' + $inner + ')'
            }
        }
    }

    @($parts) -join " -$Join "
}

# A list as the shortest PowerShell text that compiles back to it (decision 600), each target given by
# Leaf. In an AND list a first term that is a collection of OR (a one-item list is AND) goes unbracketed,
# since an -and after an -or list wraps all before it in a collection. In an OR list a first inferred
# group goes unbracketed, being the run of AND that PowerShell reads first; a later one is bracketed,
# so it reads back as a collection with the value the held group has.
$script:PreferenceTargetImportText = {
    [CmdletBinding()]
    param ([string]$Join, [object[]]$Item, [scriptblock]$Leaf)

    $parts = for ($index = 0; $index -lt $Item.Count; $index++) {
        $term = $Item[$index]
        $not = if ($term.Not) { '-not ' } else { '' }

        if ($null -ne $term.Target) {
            $not + (& $Leaf $term.Target)
        } else {
            $textArgs = @{ Join = $term.Join; Item = $term.Item; Leaf = $Leaf }
            $inner = & $script:PreferenceTargetImportText @textArgs
            $inferred = & $script:PreferenceTargetIsInferred -Term $term
            $bare = $false

            if ($index -eq 0 -and $Item.Count -ge 2) {
                if ($Join -ceq 'or') {
                    $bare = $inferred
                } else {
                    $bare = (-not $inferred) -and (-not $term.Not) -and $term.Join -ceq 'or'
                }
            }

            if ($bare) {
                $inner
            } else {
                $not + '(' + $inner + ')'
            }
        }
    }

    @($parts) -join " -$Join "
}

# What an item's targets mean, apply once and hidden targets aside: two items' targets are equal
# exactly when these are.
$script:PreferenceTargetMeaning = {
    [CmdletBinding()]
    param ([object]$ItemTarget)

    $leaf = { param ($Target) & $script:PreferenceTargetCondition -Target $Target }
    & $script:PreferenceTargetText -Join $ItemTarget.Join -Item $ItemTarget.Item -Leaf $leaf -Open '{' -Close '}'
}

# Every target an item's list names, in order, collections walked.
$script:PreferenceTargetLeaf = {
    [CmdletBinding()]
    param ([object[]]$Item)

    foreach ($term in $Item) {
        if ($null -ne $term.Target) {
            $term.Target
        } else {
            & $script:PreferenceTargetLeaf -Item $term.Item
        }
    }
}

# The targets as the result table shows them: each group by name, then what is not the default.
$script:PreferenceTargetShown = {
    [CmdletBinding()]
    param ([object]$ItemTarget)

    $leaf = {
        param ($Target)

        if ($Target.Kind -cne 'securityGroup') {
            $text = & $script:PreferenceTargetRule[$Target.Kind].Shown -Field $Target.Field
        } else {
            $text = $Target.Group.Name

            if ([string]::IsNullOrEmpty($text)) {
                $text = $Target.Group.Sid
            }

            if ($Target.GroupMemberObjectType -ceq 'computer') {
                $text += ' (computer)'
            }

            if ($Target.MustBeObjectsPrimaryGroup) {
                $text += ' (primary group)'
            }
        }

        $text
    }

    & $script:PreferenceTargetText -Join $ItemTarget.Join -Item $ItemTarget.Item -Leaf $leaf -Open '' -Close ''
}

# A target of a kind other than a security group: its kind and Field, the value its kind's key
# holds in a definition, in the schema's shape (PRD-0015); Name is null when read from a file.
$script:PreferenceTargetKindNew = {
    [CmdletBinding()]
    param ([object]$Name, [string]$Kind, [object]$Field)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceTarget'
        Name       = $Name
        Kind       = $Kind
        Field      = $Field
    }
}

# A word's code in a table of the dialog's words, or $null; words match exactly (decision 206).
$script:PreferenceTargetCodeOf = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Table, [object]$Word)

    $found = $null

    foreach ($key in $Table.Keys) {
        if ($Word -is [string] -and $key -ceq $Word) {
            $found = $Table[$key]
        }
    }

    $found
}

# A code's word in such a table, or $null; codes match exactly.
$script:PreferenceTargetWordOf = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Table, [object]$Code)

    $found = $null

    foreach ($key in $Table.Keys) {
        if ($Code -is [string] -and $Table[$key] -ceq $Code) {
            $found = $key
        }
    }

    $found
}

$script:PreferenceTargetFlag = {
    [CmdletBinding()]
    param ([bool]$On)
    if ($On) { '1' } else { '0' }
}

# A held target's attributes past bool and not, as a map; refused unless they are exactly those
# named, and it holds no element.
$script:PreferenceTargetHeldShape = {
    [CmdletBinding()]
    param ([object]$Node, [string[]]$Name, [string]$Label, [string]$Where, [Parameter(Mandatory)] [string]$Code)

    $held = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -cnotin 'bool', 'not') {
            if ($attribute.Name -cnotin $Name) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
                    "has $Label with attribute '$($attribute.Name)', which none captured has")
            }

            $held[$attribute.Name] = [string]$attribute.Value
        }
    }

    foreach ($one in $Name) {
        if (-not $held.ContainsKey($one)) {
            & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
                "has $Label without '$one'; GPMC writes it"
            )
        }
    }

    if (@($Node.Child).Count -gt 0) {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
            "has $Label holding an element, which none captured has")
    }

    $held
}

# A held 0 or 1 as true or false.
$script:PreferenceTargetHeldFlag = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Held, [string]$Name, [string]$Label, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    if ($Held[$Name] -cnotin '0', '1') {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
            "has $Label with $Name '$($Held[$Name])', which is not 0 or 1")
    }

    $Held[$Name] -ceq '1'
}

# A held attribute that must not be empty.
$script:PreferenceTargetHeldText = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Held, [string]$Name, [string]$Label, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    if ($Held[$Name].Length -eq 0) {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text "has $Label with an empty $Name"
    }

    $Held[$Name]
}

# A held code's word in its table; a code with none is refused, naming it.
$script:PreferenceTargetHeldWord = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Table, [string]$Value, [string]$Name, [string]$Label, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    $word = & $script:PreferenceTargetWordOf -Table $Table -Code $Value

    if ($null -eq $word) {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
            "has $Label with $Name '$Value', which is not one of $(@($Table.Values) -join ', ')")
    }

    $word
}

# A declared target's fields; refused unless a map holding exactly those named.
$script:PreferenceTargetDeclaredShape = {
    [CmdletBinding()]
    param ([object]$Value, [string[]]$Name, [string]$Kind, [string]$Where)

    if ($Value -isnot [System.Collections.IDictionary]) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text "has a $Kind that is not a map"
    }

    foreach ($key in $Value.Keys) {
        if ([string]$key -cnotin $Name) {
            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                "has $Kind field '$key', which is not one of $($Name -join ', ')")
        }
    }

    foreach ($one in $Name) {
        if (-not $Value.Contains($one)) {
            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                "has no $Kind field $one; it takes $($Name -join ', ')")
        }
    }
}

# A declared field that is text; empty only where allowed.
$script:PreferenceTargetDeclaredText = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Value, [string]$Name, [string]$Kind, [string]$Where, [bool]$Empty)

    $text = $Value[$Name]

    if ($text -isnot [string] -or (-not $Empty -and $text.Length -eq 0)) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
            "has $Kind $Name '$text', which is not text that is not empty")
    }

    $text
}

# A declared field that is true or false.
$script:PreferenceTargetDeclaredFlag = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Value, [string]$Name, [string]$Kind, [string]$Where)

    if ($Value[$Name] -isnot [bool]) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
            "has $Kind $Name '$($Value[$Name])', which is not true or false")
    }

    $Value[$Name]
}

# A declared field's word, refused unless one in its table; its code.
$script:PreferenceTargetDeclaredWord = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Value, [string]$Name, [System.Collections.IDictionary]$Table,
        [string]$Kind, [string]$Where
    )

    $code = & $script:PreferenceTargetCodeOf -Table $Table -Word $Value[$Name]

    if ($null -eq $code) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
            "has $Kind $Name '$($Value[$Name])', which is not one of $(@($Table.Keys) -join ', ')")
    }

    $code
}

# An IPv4 address of four dotted numbers in its canonical form, or $null. A leading zero is refused,
# since .NET reads it as octal (decision 227).
$script:PreferenceTargetIpv4 = {
    [CmdletBinding()]
    param ([object]$Text)

    $parsed = $null
    $address = $null
    $part = '(0|[1-9][0-9]{0,2})'

    if ($Text -is [string] -and $Text -cmatch "^$part(\.$part){3}$" -and
        [System.Net.IPAddress]::TryParse($Text, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $address = $parsed.ToString()
    }

    $address
}

# An IPv4 address as a number, for order.
$script:PreferenceTargetIpv4Number = {
    [CmdletBinding()]
    param ([string]$Address)

    $bytes = [System.Net.IPAddress]::Parse($Address).GetAddressBytes()
    ([long]$bytes[0] -shl 24) + ([long]$bytes[1] -shl 16) + ([long]$bytes[2] -shl 8) + [long]$bytes[3]
}

# An IPv6 address, shortened or not, as GPMC writes it: eight upper-case groups without leading
# zeros (target kinds probe 01); $null when it is not one.
$script:PreferenceTargetIpv6 = {
    [CmdletBinding()]
    param ([object]$Text)

    $parsed = $null
    $address = $null

    if ($Text -is [string] -and $Text.Contains(':') -and $Text -cnotmatch '[%/\s]' -and
        [System.Net.IPAddress]::TryParse($Text, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $bytes = $parsed.GetAddressBytes()
        $groups = for ($index = 0; $index -lt 16; $index += 2) {
            (([int]$bytes[$index] -shl 8) -bor [int]$bytes[$index + 1]).ToString('X')
        }
        $address = $groups -join ':'
    }

    $address
}

# A version as GPMC writes one, four dotted numbers, as a [version]; $null when it is not one.
$script:PreferenceTargetVersion = {
    [CmdletBinding()]
    param ([object]$Text)

    $version = $null

    if ($Text -is [string] -and $Text -cmatch '^[0-9]{1,5}(\.[0-9]{1,5}){3}$') {
        $version = [version]$Text
    }

    $version
}

# The operating system target's words and codes (decision 223, MS-GPPREF 2.2.1.22). Only Windows 10,
# Windows Server 2025 Family, Datacenter, Member Server and No service packs installed are measured;
# the rest are paired by meaning with MS-GPPREF's codes.
$script:PreferenceTargetOsProduct = [ordered]@{
    windowsVista              = 'VISTA'
    windowsServer2008         = '2K8'
    windows7                  = 'WIN7'
    windowsServer2008R2       = '2K8R2'
    windows8                  = 'WIN8'
    windowsServer2012Family   = 'WIN8S'
    windows81                 = 'WINBLUE'
    windowsServer2012R2Family = 'WINBLUESRV'
    windows10                 = 'WINTHRESHOLD'
    windowsServer2025Family   = 'WINTHRESHOLDSRV'
}
# Refused for good (decision 223): what GPMC lists that no supported Windows is, then the schema's
# older values, which only a hand-edited file holds.
$script:PreferenceTargetOsRetired = [ordered]@{
    windowsXp           = 'XP'
    windowsServer2003   = '2K3'
    windowsServer2003R2 = '2K3R2'
}
$script:PreferenceTargetOsAncient = @('95', '98', 'ME', 'NT', '2K')
$script:PreferenceTargetOsEdition = [ordered]@{
    any                     = 'NE'
    enterprise              = 'EP'
    professional            = 'PRO'
    '64BitEnterprise'       = '64EP'
    '64BitProfessional'     = '64PRO'
    datacenter              = 'DTC'
    standard                = 'STD'
    storageServerStandard   = '64STGSTD'
    storageServerWorkgroup  = '64STGWKGRP'
    multiPointServerPremium = '64MPPREM'
    essentials              = '64ESSSOL'
}
$script:PreferenceTargetOsRelease = [ordered]@{
    any                     = 'NE'
    noServicePacksInstalled = 'Gold'
    servicePack1            = 'Service Pack 1'
    servicePack2            = 'Service Pack 2'
    servicePack3            = 'Service Pack 3'
    servicePack4            = 'Service Pack 4'
    servicePack5            = 'Service Pack 5'
    servicePack6            = 'Service Pack 6'
}
$script:PreferenceTargetOsRole = [ordered]@{
    any              = 'NE'
    memberServer     = 'SV'
    domainController = 'DC'
}
$script:PreferenceTargetNameType = [ordered]@{ netbios = 'NETBIOS'; dns = 'DNS' }
$script:PreferenceTargetHive = @(
    'HKEY_LOCAL_MACHINE', 'HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_CURRENT_CONFIG', 'HKEY_USERS'
)
$script:PreferenceTargetValueType = @('REG_SZ', 'REG_EXPAND_SZ', 'REG_MULTI_SZ', 'REG_DWORD', 'REG_BINARY')
$script:PreferenceTargetRegistryMatch = [ordered]@{
    keyExists   = 'KEYEXISTS'
    valueExists = 'VALUEEXISTS'
    valueData   = 'MATCHVALUE'
    getValue    = 'GETVALUE'
}
# The comparison of a value data match; any writes no subtype (decision 229).
$script:PreferenceTargetComparison = [ordered]@{ any = ''; substring = 'SUBSTRING'; version = 'VERSION' }
# What a registry match writes in the range attributes when it does not compare versions (target kinds
# probe 02); a version match writes its range there (decision 230's four fields).
$script:PreferenceTargetRegistryFixed = [ordered]@{ min = '0.0.0.0'; max = '0.0.0.0'; gte = '1'; lte = '0' }
$script:PreferenceTargetFileMatch = [ordered]@{
    fileExists   = 'EXISTS'
    folderExists = 'EXISTS'
    fileVersion  = 'VERSION'
}
# An MSI query target (decision 603): what its code names, the check it makes, and for each check the
# fields it takes and the attribute each is held in (GPMC's item, value, min and max). An attribute a
# check does not take is written as its default, with gte 1 and lte 0 always (probe-g3-msi).
$script:PreferenceTargetMsiType = [ordered]@{ product = 'PRODUCT'; patch = 'PATCH'; component = 'FILECOMPONENT' }
$script:PreferenceTargetMsiCheck = [ordered]@{
    exists           = 'EXISTS'
    version          = 'VERSION'
    getProperty      = 'GET_PROPERTY'
    matchProperty    = 'MATCH_PROPERTY'
    getInformation   = 'GET_INFORMATION'
    matchInformation = 'MATCH_INFORMATION'
}
$script:PreferenceTargetMsiField = [ordered]@{
    exists           = [ordered]@{}
    version          = [ordered]@{ minimum = 'min'; maximum = 'max' }
    getProperty      = [ordered]@{ property = 'item'; environmentVariable = 'value' }
    matchProperty    = [ordered]@{ property = 'item'; value = 'value' }
    getInformation   = [ordered]@{ information = 'item'; environmentVariable = 'value' }
    matchInformation = [ordered]@{ information = 'item'; value = 'value' }
}
$script:PreferenceTargetMsiDefault = [ordered]@{
    item = ''; value = ''; min = '0.0.0.0'; max = '0.0.0.0'; gte = '1'; lte = '0'
}
# The names GPMC's information list offers, in its order.
$script:PreferenceTargetMsiInformation = @(
    'PackageName', 'Transforms', 'Language', 'ProductName', 'AssignmentType', 'InstanceType', 'PackageCode',
    'Version', 'ProductIcon', 'InstalledProductName', 'VersionString', 'HelpLink', 'HelpTelephone',
    'InstallLocation', 'InstallSource', 'InstallDate', 'Publisher', 'LocalPackage', 'URLInfoAbout',
    'URLUpdateInfo', 'VersionMinor', 'VersionMajor'
)
$script:PreferenceTargetSessionType = [ordered]@{ remoteDesktopServices = 'TS'; all = 'NE' }
$script:PreferenceTargetSessionMatch = [ordered]@{
    any                = 'NE'
    applicationName    = 'APPLICATION'
    clientName         = 'CLIENT'
    initialProgram     = 'PROGRAM'
    sessionName        = 'SESSION'
    workingDirectory   = 'DIRECTORY'
    clientTcpIpAddress = 'IP'
}

# A held or declared user principal, { sid, name } or { name }, in the schema's shape.
$script:PreferenceTargetUserField = {
    [CmdletBinding()]
    param ([object]$Sid, [string]$Account)

    if ([string]::IsNullOrEmpty($Sid)) {
        [ordered]@{ name = $Account }
    } else {
        [ordered]@{ sid = $Sid.ToUpperInvariant(); name = $Account }
    }
}

# A held or declared IPv4 range, refused when its start is after its end.
$script:PreferenceTargetRange = {
    [CmdletBinding()]
    param (
        [object]$Start, [object]$End, [string]$Label, [bool]$Held, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    $refusal = if ($Held) { $script:PreferenceTargetHeldRefusal } else { $script:PreferenceTargetDeclaredRefusal }
    $from = & $script:PreferenceTargetIpv4 -Text $Start
    $to = & $script:PreferenceTargetIpv4 -Text $End

    foreach ($pair in @(@($Start, $from), @($End, $to))) {
        if ($null -eq $pair[1]) {
            & $refusal -Where $Where -Code $Code -Text (
                "has $Label with address '$($pair[0])', which is not an IPv4 address of four numbers")
        }
    }

    $number = $script:PreferenceTargetIpv4Number

    if ((& $number -Address $from) -gt (& $number -Address $to)) {
        & $refusal -Where $Where -Code $Code -Text "has $Label whose start $from is after its end $to"
    }

    [ordered]@{ startAddress = $from; endAddress = $to }
}

# The language target's tick boxes, User, System and Native, each by the flag GPMC writes for it, in
# GPMC's order (decision 559).
$script:PreferenceTargetLanguageOf = [ordered]@{ user = 'default'; system = 'system'; native = 'native' }

# A declared languageOf: a list of the boxes, each once, in GPMC's order whatever order it was
# declared in; empty when none is ticked.
$script:PreferenceTargetLanguageList = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Where)

    $table = $script:PreferenceTargetLanguageOf

    if ($Value -is [string] -or $Value -isnot [System.Collections.IEnumerable]) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
            "has language languageOf '$Value', which is not a list of $(@($table.Keys) -join ', ')")
    }

    $seen = [System.Collections.Generic.List[string]]::new()

    foreach ($word in $Value) {
        if ($word -isnot [string] -or $word -cnotin $table.Keys) {
            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                "has language languageOf '$word', which is not one of $(@($table.Keys) -join ', ')")
        }

        if ($seen.Contains($word)) {
            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                "has language languageOf '$word' more than once")
        }

        $seen.Add($word)
    }

    [string[]]$ordered = @(foreach ($word in $table.Keys) {
            if ($seen.Contains($word)) {
                $word
            }
        })
    , $ordered
}

# A MAC address as GPMC writes it: six upper-case hex pairs joined by dashes (decision 559).
$script:PreferenceTargetMacPattern = '^[0-9A-F]{2}(-[0-9A-F]{2}){5}$'

# A held or declared MAC address range, each address in GPMC's form. A start after the end is kept:
# GPMC writes it.
$script:PreferenceTargetMacRange = {
    [CmdletBinding()]
    param (
        [object]$Start, [object]$End, [string]$Label, [bool]$Held, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    $refusal = if ($Held) { $script:PreferenceTargetHeldRefusal } else { $script:PreferenceTargetDeclaredRefusal }

    foreach ($address in @($Start, $End)) {
        if ($address -isnot [string] -or $address -cnotmatch $script:PreferenceTargetMacPattern) {
            & $refusal -Where $Where -Code $Code -Text (
                "has $Label with address '$address', which is not six upper-case hex pairs joined by" +
                ' dashes, as GPMC writes it (AC-13-AB-DE-34-16)')
        }
    }

    [ordered]@{ startAddress = $Start; endAddress = $End }
}

# The portable computer target's choices, each word by the attribute MS-GPPREF 2.2.1.22 gives it
# (decision 548), and the processing mode target's tick boxes, each named after GPMC's label, in the
# order GPMC writes their attributes (decision 559).
$script:PreferenceTargetDockingOf = [ordered]@{ unknown = 'unknown'; docked = 'docked'; undocked = 'undocked' }
# A date match target's weekday words and the three letters GPMC writes (decision 603).
$script:PreferenceTargetWeekday = [ordered]@{
    monday    = 'MON'
    tuesday   = 'TUE'
    wednesday = 'WED'
    thursday  = 'THU'
    friday    = 'FRI'
    saturday  = 'SAT'
    sunday    = 'SUN'
}
# True when the year, month and day make a real date (year 2000 stands for every year).
$script:PreferenceTargetRealDate = {
    [CmdletBinding()]
    param ([int]$Year, [int]$Month, [int]$Day)

    $parsed = [datetime]::MinValue
    $text = '{0:D4}-{1:D2}-{2:D2}' -f $Year, $Month, $Day
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $style = [System.Globalization.DateTimeStyles]::None
    [datetime]::TryParseExact($text, 'yyyy-MM-dd', $culture, $style, [ref]$parsed)
}
$script:PreferenceTargetModeOf = [ordered]@{
    synchronous    = 'synchFore'
    asynchronous   = 'asynchFore'
    background     = 'backRefr'
    forcedRefresh  = 'forceRefr'
    linkTransition = 'linkTrns'
    noChanges      = 'noChg'
    rsopTransition = 'rsopTrns'
    safeBoot       = 'safeBoot'
    slowLink       = 'slowLink'
    verboseLogging = 'verbLog'
}

# The flag GPMC writes after the boxes, always 0: no box sets it.
$script:PreferenceTargetModeFixed = 'rsopEnbl'

# The hardware targets' numbers: whole, from 0 to a DWORD's largest, as GPMC's dialogs take them
# (decision 559).
$script:PreferenceTargetNumberMax = [long][uint32]::MaxValue

# A held attribute that must be such a number.
$script:PreferenceTargetHeldNumber = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Held, [string]$Name, [string]$Label, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    $text = $Held[$Name]
    $max = $script:PreferenceTargetNumberMax

    if ($text -cnotmatch '^[0-9]{1,10}$' -or [long]$text -gt $max) {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code $Code -Text (
            "has $Label with $Name '$text', which is not a whole number from 0 to $max")
    }

    [long]$text
}

# A declared field that must be such a number.
$script:PreferenceTargetDeclaredNumber = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Value, [string]$Name, [string]$Kind, [string]$Where)

    $number = $Value[$Name]
    $whole = $number -is [int] -or $number -is [long]
    $max = $script:PreferenceTargetNumberMax

    if (-not $whole -or $number -lt 0 -or $number -gt $max) {
        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
            "has $Kind $Name '$number', which is not a whole number from 0 to $max")
    }

    [long]$number
}
# Each built kind but the security group (PRD-0015): Read turns a held element's attributes into the
# kind's Field, Declare a definition's value into it, Write it into the attributes after bool and
# not in GPMC's order, Shown it into the result table's text, and Base it into the name import
# derives (decision 136). A user has no Base: import names it for its account, as it does a group.
$script:PreferenceTargetRule = @{
    organizationalUnit = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $flagOf = $script:PreferenceTargetHeldFlag
            $textOf = $script:PreferenceTargetHeldText
            $label = 'an organizational unit target'
            $at = @{ Label = $label; Where = $Where }
            $names = 'name', 'userContext', 'directMember'
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name $names
            $user = & $flagOf -Code 'pref.target-attribute' @at -Held $held -Name 'userContext'
            $direct = & $flagOf -Code 'pref.target-attribute' @at -Held $held -Name 'directMember'
            [ordered]@{
                distinguishedName  = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'name'
                ouMemberObjectType = if ($user) { 'user' } else { 'computer' }
                mustBeDirectMember = $direct
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'organizationalUnit'
            $names = @('distinguishedName', 'ouMemberObjectType', 'mustBeDirectMember')
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $dn = & $script:PreferenceTargetDeclaredText @at -Name $names[0]
            $memberType = $Value['ouMemberObjectType']

            if ($memberType -isnot [string] -or $memberType -cnotin 'user', 'computer') {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has ouMemberObjectType '$memberType', which is not user or computer")
            }

            [ordered]@{
                distinguishedName  = $dn
                ouMemberObjectType = $memberType
                mustBeDirectMember = & $script:PreferenceTargetDeclaredFlag @at -Name $names[2]
            }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{
                name         = $Field['distinguishedName']
                userContext  = & $script:PreferenceTargetFlag -On ($Field['ouMemberObjectType'] -ceq 'user')
                directMember = & $script:PreferenceTargetFlag -On $Field['mustBeDirectMember']
            }
        }
        Shown   = {
            param ([object]$Field)

            $text = "OU $($Field['distinguishedName'])"

            if ($Field['ouMemberObjectType'] -ceq 'computer') {
                $text += ' (computer)'
            }

            if ($Field['mustBeDirectMember']) {
                $text += ' (direct member)'
            }

            $text
        }
        Base    = {
            param ([object]$Field)

            $dn = [string]$Field['distinguishedName']
            $first = ($dn -split '(?<!\\),')[0]
            $first.Substring($first.IndexOf('=') + 1)
        }
    }
    domain             = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $flagOf = $script:PreferenceTargetHeldFlag
            $textOf = $script:PreferenceTargetHeldText
            $label = 'a domain target'
            $at = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name 'name', 'userContext'
            $user = & $flagOf -Code 'pref.target-attribute' @at -Held $held -Name 'userContext'
            [ordered]@{
                name                   = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'name'
                domainMemberObjectType = if ($user) { 'user' } else { 'computer' }
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'domain'
            $names = @('name', 'domainMemberObjectType')
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $name = & $script:PreferenceTargetDeclaredText @at -Name $names[0]
            $memberType = $Value['domainMemberObjectType']

            if ($memberType -isnot [string] -or $memberType -cnotin 'user', 'computer') {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has domainMemberObjectType '$memberType', which is not user or computer")
            }

            [ordered]@{ name = $name; domainMemberObjectType = $memberType }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{
                name        = $Field['name']
                userContext = & $script:PreferenceTargetFlag -On ($Field['domainMemberObjectType'] -ceq 'user')
            }
        }
        Shown   = {
            param ([object]$Field)

            $text = "domain $($Field['name'])"

            if ($Field['domainMemberObjectType'] -ceq 'user') {
                $text += ' (user)'
            }

            $text
        }
        Base    = { param ([object]$Field) [string]$Field['name'] }
    }
    language           = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $textOf = $script:PreferenceTargetHeldText
            $label = 'a language target'
            $at = @{ Label = $label; Where = $Where }
            $names = @('language', 'locale')

            foreach ($optional in 'default', 'system', 'native', 'displayName') {
                if ($null -ne (& $script:PreferenceTargetValue -Node $Node -Name $optional)) {
                    $names += $optional
                }
            }

            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name $names
            $table = $script:PreferenceTargetLanguageOf
            $flagOf = $script:PreferenceTargetHeldFlag

            # GPMC's tick boxes, each on its own: any of them, or none (decision 559).
            [string[]]$chosen = @(foreach ($word in $table.Keys) {
                    $flag = $table[$word]

                    $flagArgs = @{ Held = $held; Name = $flag }
                    if ($held.ContainsKey($flag) -and (& $flagOf -Code 'pref.target-attribute' @at @flagArgs)) {
                        $word
                    }
                })

            $language = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'language'

            if ($language -cnotmatch '^[0-9]+$') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-language' -Text (
                    "has $label with language '$language', which is not a number")
            }

            $field = [ordered]@{
                languageOf = $chosen
                language   = $language
                locale     = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'locale'
            }

            if ($held.ContainsKey('displayName')) {
                $field['displayName'] = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'displayName'
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'language'
            $names = @('languageOf', 'language', 'locale')

            if ($Value -is [System.Collections.IDictionary] -and $Value.Contains('displayName')) {
                $names += 'displayName'
            }

            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $chosen = & $script:PreferenceTargetLanguageList -Value $Value['languageOf'] -Where $Where
            $language = & $script:PreferenceTargetDeclaredText @at -Name 'language'

            if ($language -cnotmatch '^[0-9]+$') {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has language language '$language', which is not a number")
            }

            $field = [ordered]@{
                languageOf = $chosen
                language   = $language
                locale     = & $script:PreferenceTargetDeclaredText @at -Name 'locale'
            }

            if ($names.Count -gt 3) {
                $field['displayName'] = & $script:PreferenceTargetDeclaredText @at -Name 'displayName'
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $table = $script:PreferenceTargetLanguageOf
            $written = [ordered]@{}

            foreach ($word in $table.Keys) {
                $written[$table[$word]] = & $script:PreferenceTargetFlag -On ($word -cin $Field['languageOf'])
            }

            if ($Field.Contains('displayName')) {
                $written['displayName'] = $Field['displayName']
            }

            $written['language'] = $Field['language']
            $written['locale'] = $Field['locale']
            $written
        }
        Shown   = {
            param ([object]$Field)

            $boxes = @($Field['languageOf'])

            if ($boxes.Count -gt 0) {
                "language $($Field['language']) ($($boxes -join ', '))"
            } else {
                "language $($Field['language'])"
            }
        }
        Base    = { 'language' }
    }
    variable           = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $textOf = $script:PreferenceTargetHeldText
            $label = 'an environment variable target'
            $at = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name 'variableName', 'value'
            [ordered]@{
                variableName = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'variableName'
                value        = $held['value']
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'variable'
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'variableName', 'value'
            [ordered]@{
                variableName = & $script:PreferenceTargetDeclaredText @at -Name 'variableName'
                value        = & $script:PreferenceTargetDeclaredText @at -Name 'value' -Empty $true
            }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ variableName = $Field['variableName']; value = $Field['value'] }
        }
        Shown   = {
            param ([object]$Field)

            "variable $($Field['variableName'])=$($Field['value'])"
        }
        Base    = { 'variable' }
    }
    macAddressRange    = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $macOf = $script:PreferenceTargetMacRange
            $label = 'a MAC address range target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name 'min', 'max' @shapeAt
            $at = @{
                Start = $held['min']
                End   = $held['max']
                Held  = $true
                Label = $label
                Where = $Where
            }
            & $macOf -Code 'pref.target-mac-range' @at
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $macOf = $script:PreferenceTargetMacRange
            $kind = 'macAddressRange'
            $names = @('startAddress', 'endAddress')
            & $script:PreferenceTargetDeclaredShape -Value $Value -Name $names -Kind $kind -Where $Where
            $rangeArgs = @{
                Start = $Value['startAddress']
                End   = $Value['endAddress']
                Held  = $false
            }
            & $macOf -Code 'pref.target-declared' @rangeArgs -Label 'a macAddressRange' -Where $Where
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ min = $Field['startAddress']; max = $Field['endAddress'] }
        }
        Shown   = {
            param ([object]$Field)

            "MAC $($Field['startAddress'])-$($Field['endAddress'])"
        }
        Base    = { 'macAddressRange' }
    }
    ram                = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $numberOf = $script:PreferenceTargetHeldNumber
            $label = 'a RAM target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name 'totalMB' @shapeAt
            $at = @{
                Held  = $held
                Name  = 'totalMB'
                Label = $label
                Where = $Where
            }
            [ordered]@{ totalMB = & $numberOf -Code 'pref.target-attribute' @at }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $at = @{ Value = $Value; Kind = 'ram'; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'totalMB'
            [ordered]@{ totalMB = & $script:PreferenceTargetDeclaredNumber @at -Name 'totalMB' }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ totalMB = [string]$Field['totalMB'] }
        }
        Shown   = {
            param ([object]$Field)

            "RAM at least $($Field['totalMB']) MB"
        }
        Base    = { 'ram' }
    }
    cpu                = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $numberOf = $script:PreferenceTargetHeldNumber
            $label = 'a CPU speed target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name 'speedMHz' @shapeAt
            $at = @{
                Held  = $held
                Name  = 'speedMHz'
                Label = $label
                Where = $Where
            }
            [ordered]@{ speedMHz = & $numberOf -Code 'pref.target-attribute' @at }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $at = @{ Value = $Value; Kind = 'cpu'; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'speedMHz'
            [ordered]@{ speedMHz = & $script:PreferenceTargetDeclaredNumber @at -Name 'speedMHz' }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ speedMHz = [string]$Field['speedMHz'] }
        }
        Shown   = {
            param ([object]$Field)

            "CPU at least $($Field['speedMHz']) MHz"
        }
        Base    = { 'cpu' }
    }
    disk               = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $numberOf = $script:PreferenceTargetHeldNumber
            $textOf = $script:PreferenceTargetHeldText
            $label = 'a disk space target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $names = 'freeSpace', 'drive'
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name $names @shapeAt
            $at = @{ Held = $held; Label = $label; Where = $Where }
            [ordered]@{
                freeSpace = & $numberOf -Code 'pref.target-attribute' @at -Name 'freeSpace'
                drive     = & $textOf -Code 'pref.target-attribute' @at -Name 'drive'
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $at = @{ Value = $Value; Kind = 'disk'; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'freeSpace', 'drive'
            [ordered]@{
                freeSpace = & $script:PreferenceTargetDeclaredNumber @at -Name 'freeSpace'
                drive     = & $script:PreferenceTargetDeclaredText @at -Name 'drive'
            }
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ freeSpace = [string]$Field['freeSpace']; drive = $Field['drive'] }
        }
        Shown   = {
            param ([object]$Field)

            "disk $($Field['drive']) with $($Field['freeSpace']) GB free"
        }
        Base    = { 'disk' }
    }
    battery            = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $label = 'a battery target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $null = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name @() @shapeAt
            [ordered]@{}
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            & $script:PreferenceTargetDeclaredShape -Value $Value -Name @() -Kind 'battery' -Where $Where
            [ordered]@{}
        }
        Write   = {
            param ([object]$Field)

            $null = $Field
            [ordered]@{}
        }
        Shown   = {
            param ([object]$Field)

            $null = $Field
            'battery present'
        }
        Base    = { 'battery' }
    }
    portable           = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $label = 'a portable computer target'
            $at = @{ Label = $label; Where = $Where }
            $table = $script:PreferenceTargetDockingOf
            $names = @($Node.Attribute | ForEach-Object -Process { $_.Name } |
                    Where-Object -FilterScript { $_ -cnotin 'bool', 'not' })
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name @(
                $names | Where-Object -FilterScript { $_ -cin $table.Values })
            $chosen = @()

            foreach ($flag in $table.Values) {
                $flagOf = $script:PreferenceTargetHeldFlag

                $flagArgs = @{ Held = $held; Name = $flag }
                if ($held.ContainsKey($flag) -and (& $flagOf -Code 'pref.target-attribute' @at @flagArgs)) {
                    $chosen += $flag
                }
            }

            if ($chosen.Count -ne 1) {
                $how = if ($chosen.Count -eq 0) { 'none' } else { 'more than one' }
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-portable' -Text (
                    "has $label with $how of unknown, docked and undocked set")
            }

            [ordered]@{ dockingState = & $script:PreferenceTargetWordOf -Table $table -Code $chosen[0] }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $at = @{ Value = $Value; Kind = 'portable'; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'dockingState'
            $table = $script:PreferenceTargetDockingOf
            $null = & $script:PreferenceTargetDeclaredWord @at -Name 'dockingState' -Table $table
            [ordered]@{ dockingState = $Value['dockingState'] }
        }
        Write   = {
            param ([object]$Field)

            $table = $script:PreferenceTargetDockingOf
            $chosen = & $script:PreferenceTargetCodeOf -Table $table -Word $Field['dockingState']
            $written = [ordered]@{}

            foreach ($flag in $table.Values) {
                $written[$flag] = & $script:PreferenceTargetFlag -On ($flag -ceq $chosen)
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            "docking state $($Field['dockingState'])"
        }
        Base    = { 'portable' }
    }
    processingMode     = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $flagOf = $script:PreferenceTargetHeldFlag
            $label = 'a processing mode target'
            $at = @{ Label = $label; Where = $Where }
            $table = $script:PreferenceTargetModeOf
            $names = @($Node.Attribute | ForEach-Object -Process { $_.Name } |
                    Where-Object -FilterScript { $_ -cnotin 'bool', 'not' })
            $fixed = $script:PreferenceTargetModeFixed
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name @(
                $names | Where-Object -FilterScript { $_ -cin @($table.Values) + $fixed })

            $flagArgs = @{ Held = $held; Name = $fixed }
            if ($held.ContainsKey($fixed) -and (& $flagOf -Code 'pref.target-attribute' @at @flagArgs)) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-mode' -Text (
                    "has $label with $fixed '1', which GPMC does not write: no box in its dialog sets it")
            }

            $field = [ordered]@{}

            foreach ($word in $table.Keys) {
                $flag = $table[$word]


                $flagArgs = @{ Held = $held; Name = $flag }
                if ($held.ContainsKey($flag) -and (& $flagOf -Code 'pref.target-attribute' @at @flagArgs)) {
                    $field[$word] = $true
                }
            }

            if ($field.Count -eq 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-mode' -Text (
                    "has $label with no mode set"
                )
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'processingMode'
            $table = $script:PreferenceTargetModeOf
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            if ($Value -isnot [System.Collections.IDictionary]) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text "has a $kind that is not a map"
            }

            foreach ($key in $Value.Keys) {
                if ([string]$key -cnotin $table.Keys) {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has $kind field '$key', which is not one of $($table.Keys -join ', ')")
                }
            }

            $field = [ordered]@{}

            foreach ($word in $table.Keys) {
                if ($Value.Contains($word) -and (& $script:PreferenceTargetDeclaredFlag @at -Name $word)) {
                    $field[$word] = $true
                }
            }

            if ($field.Count -eq 0) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has processingMode with no mode true; it takes at least one of $($table.Keys -join ', ')")
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $table = $script:PreferenceTargetModeOf
            $written = [ordered]@{}

            foreach ($word in $table.Keys) {
                $written[$table[$word]] = & $script:PreferenceTargetFlag -On ($Field.Contains($word))
            }

            $written[$script:PreferenceTargetModeFixed] = '0'
            $written
        }
        Shown   = {
            param ([object]$Field)

            "processing mode $(@($Field.Keys) -join ', ')"
        }
        Base    = { 'processingMode' }
    }
    dateMatch          = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $label = 'a date match target'
            $period = @($Node.Attribute | Where-Object -FilterScript { $_.Name -ceq 'period' })

            if ($period.Count -eq 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-date' -Text (
                    "has $label without 'period'; GPMC writes it")
            }

            $names = switch ([string]$period[0].Value) {
                'WEEKLY' { @('period', 'dow') }
                'MONTHLY' { @('period', 'day') }
                'YEARLY' {
                    $hasYear = @($Node.Attribute | Where-Object -FilterScript { $_.Name -ceq 'year' }).Count -gt 0
                    if ($hasYear) { @('period', 'day', 'month', 'year') } else { @('period', 'day', 'month') }
                }
                default {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-date' -Text (
                        "has $label with period '$($period[0].Value)', which none captured has")
                }
            }

            $shape = @{ Node = $Node; Name = $names; Label = $label; Where = $Where }
            $held = & $script:PreferenceTargetHeldShape @shape -Code 'pref.target-date'
            $number = {
                param ([string]$Name, [int]$Low, [int]$High)

                $text = $held[$Name]
                if ($text -cnotmatch '^\d{1,4}$' -or [int]$text -lt $Low -or [int]$text -gt $High) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-date' -Text (
                        "has $label with $Name '$text', which is not $Low to $High")
                }

                [int]$text
            }

            switch ($held['period']) {
                'WEEKLY' {
                    $table = $script:PreferenceTargetWeekday
                    $word = & $script:PreferenceTargetWordOf -Table $table -Code $held['dow']
                    if ($null -eq $word) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-date' -Text (
                            "has $label with dow '$($held['dow'])', which is not one of " +
                            "$(@($script:PreferenceTargetWeekday.Keys) -join ', ')")
                    }

                    [ordered]@{ weekly = $word }
                }
                'MONTHLY' {
                    [ordered]@{ monthly = & $number -Name 'day' -Low 1 -High 31 }
                }
                default {
                    $day = & $number -Name 'day' -Low 1 -High 31
                    $month = & $number -Name 'month' -Low 1 -High 12
                    $year = 2000
                    if ($held.ContainsKey('year')) {
                        $year = & $number -Name 'year' -Low 1 -High 9999
                    }
                    $real = & $script:PreferenceTargetRealDate -Year $year -Month $month -Day $day

                    if (-not $real) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-date' -Text (
                            "has $label with day '$($held['day'])' and month '$($held['month'])'" +
                            ', which is not a date')
                    }

                    $text = '{0:D2}-{1:D2}' -f $month, $day
                    if ($held.ContainsKey('year')) {
                        [ordered]@{ on = '{0:D4}-{1}' -f $year, $text }
                    } else {
                        [ordered]@{ yearly = $text }
                    }
                }
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'dateMatch'
            $reject = $script:PreferenceTargetDeclaredRefusal
            $keys = 'weekly', 'monthly', 'yearly', 'on'

            if ($Value -isnot [System.Collections.IDictionary]) {
                & $reject -Where $Where -Text "has a $kind that is not a map"
            }

            foreach ($key in $Value.Keys) {
                if ([string]$key -cnotin $keys) {
                    & $reject -Where $Where -Text "has $kind field '$key', which is not one of $($keys -join ', ')"
                }
            }

            if ($Value.Count -ne 1) {
                $which = if ($Value.Count -eq 0) { 'none' } else { 'more than one' }
                & $reject -Where $Where -Text "has $kind with $which of $($keys -join ', ')"
            }

            $key = [string]@($Value.Keys)[0]
            $given = $Value[$key]
            $bad = { & $reject -Where $Where -Text "has $kind $key '$given', which is not a $($args[0])" }

            switch ($key) {
                'weekly' {
                    if ($given -isnot [string] -or $given -cnotin @($script:PreferenceTargetWeekday.Keys)) {
                        & $reject -Where $Where -Text (
                            "has $kind weekly '$given', which is not one of " +
                            "$(@($script:PreferenceTargetWeekday.Keys) -join ', ')")
                    }
                }
                'monthly' {
                    $whole = $given -is [int] -or $given -is [long]
                    if (-not $whole -or $given -lt 1 -or $given -gt 31) {
                        & $bad 'whole number from 1 to 31'
                    }

                    $given = [int]$given
                }
                'yearly' {
                    $part = if ($given -is [string]) { [regex]::Match($given, '^(\d\d)-(\d\d)$') }
                    $real = $false
                    if ($part -and $part.Success) {
                        $date = @{
                            Year  = 2000
                            Month = [int]$part.Groups[1].Value
                            Day   = [int]$part.Groups[2].Value
                        }
                        $real = & $script:PreferenceTargetRealDate @date
                    }

                    if (-not $real) {
                        & $bad "real date written 'MM-DD'"
                    }
                }
                default {
                    $part = if ($given -is [string]) { [regex]::Match($given, '^(\d{4})-(\d\d)-(\d\d)$') }
                    $real = $false
                    if ($part -and $part.Success) {
                        $date = @{
                            Year  = [int]$part.Groups[1].Value
                            Month = [int]$part.Groups[2].Value
                            Day   = [int]$part.Groups[3].Value
                        }
                        $real = & $script:PreferenceTargetRealDate @date
                    }

                    if (-not $real) {
                        & $bad "real date written 'YYYY-MM-DD'"
                    }
                }
            }

            [ordered]@{ $key = $given }
        }
        Write   = {
            param ([object]$Field)

            $key = [string]@($Field.Keys)[0]
            $value = $Field[$key]

            switch ($key) {
                'weekly' {
                    [ordered]@{ period = 'WEEKLY'; dow = [string]$script:PreferenceTargetWeekday[$value] }
                }
                'monthly' {
                    [ordered]@{ period = 'MONTHLY'; day = [string]$value }
                }
                'yearly' {
                    [ordered]@{
                        period = 'YEARLY'
                        day    = [string][int]$value.Substring(3, 2)
                        month  = [string][int]$value.Substring(0, 2)
                    }
                }
                default {
                    [ordered]@{
                        period = 'YEARLY'
                        day    = [string][int]$value.Substring(8, 2)
                        month  = [string][int]$value.Substring(5, 2)
                        year   = [string][int]$value.Substring(0, 4)
                    }
                }
            }
        }
        Shown   = {
            param ([object]$Field)

            $key = [string]@($Field.Keys)[0]
            "date $key $($Field[$key])"
        }
        Base    = {
            param ([object]$Field)

            $key = [string]@($Field.Keys)[0]
            $value = [string]$Field[$key]
            if ($key -ceq 'weekly' -or $key -ceq 'monthly') {
                "date_$value"
            } else {
                'date_' + ($value -replace '-', '_')
            }
        }
    }
    operatingSystem    = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $label = 'an operating system target'
            $at = @{ Label = $label; Where = $Where }
            $names = @('class', 'version', 'type', 'edition', 'sp')
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name $names
            $version = $held['version']
            $retired = & $script:PreferenceTargetWordOf -Table $script:PreferenceTargetOsRetired -Code $version

            $ancient = $version -cin $script:PreferenceTargetOsAncient

            if ($null -ne $retired -or $ancient -or $held['class'] -ceq '9X') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-os-version' -Text (
                    "has $label for version '$version' (class $($held['class'])), which is refused for good: no" +
                    ' supported Windows is it')
            }

            if ($held['class'] -cne 'NT') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-os-class' -Text (
                    "has $label with class '$($held['class'])'; GPMC writes NT")
            }

            $word = $script:PreferenceTargetHeldWord
            $at = @{ Label = $label; Where = $Where }
            $product = @{ Table = $script:PreferenceTargetOsProduct; Value = $version; Name = 'version' }
            $edition = $held['edition']
            $editionArgs = @{ Table = $script:PreferenceTargetOsEdition; Value = $edition; Name = 'edition' }
            $release = @{ Table = $script:PreferenceTargetOsRelease; Value = $held['sp']; Name = 'sp' }
            $role = @{ Table = $script:PreferenceTargetOsRole; Value = $held['type']; Name = 'type' }
            [ordered]@{
                product      = & $word -Code 'pref.target-code' @at @product
                edition      = & $word -Code 'pref.target-code' @at @editionArgs
                release      = & $word -Code 'pref.target-code' @at @release
                computerRole = & $word -Code 'pref.target-code' @at @role
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'operatingSystem'
            $names = @('product', 'edition', 'release', 'computerRole')
            & $script:PreferenceTargetDeclaredShape -Value $Value -Name $names -Kind $kind -Where $Where

            $product = $Value['product']
            $retired = & $script:PreferenceTargetCodeOf -Table $script:PreferenceTargetOsRetired -Word $product

            if ($null -ne $retired) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has operatingSystem product '$($Value['product'])', which is refused for good: no supported" +
                    ' Windows is it')
            }

            $wordArgs = @{ Value = $Value; Kind = $kind; Where = $Where }
            $word = $script:PreferenceTargetDeclaredWord
            $null = & $word @wordArgs -Name 'product' -Table $script:PreferenceTargetOsProduct
            $null = & $word @wordArgs -Name 'edition' -Table $script:PreferenceTargetOsEdition
            $null = & $word @wordArgs -Name 'release' -Table $script:PreferenceTargetOsRelease
            $null = & $word @wordArgs -Name 'computerRole' -Table $script:PreferenceTargetOsRole
            [ordered]@{
                product      = $Value['product']
                edition      = $Value['edition']
                release      = $Value['release']
                computerRole = $Value['computerRole']
            }
        }
        Write   = {
            param ([object]$Field)

            $code = $script:PreferenceTargetCodeOf
            [ordered]@{
                class   = 'NT'
                version = & $code -Table $script:PreferenceTargetOsProduct -Word $Field['product']
                type    = & $code -Table $script:PreferenceTargetOsRole -Word $Field['computerRole']
                edition = & $code -Table $script:PreferenceTargetOsEdition -Word $Field['edition']
                sp      = & $code -Table $script:PreferenceTargetOsRelease -Word $Field['release']
            }
        }
        Shown   = {
            param ([object]$Field)

            $set = @(foreach ($name in 'edition', 'release', 'computerRole') {
                    if ($Field[$name] -cne 'any') { $Field[$name] }
                })
            $text = [string]$Field['product']

            if ($set.Count -gt 0) {
                $text += " ($($set -join ', '))"
            }

            $text
        }
        Base    = { param ([object]$Field) [string]$Field['product'] }
    }
    computerName       = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $textOf = $script:PreferenceTargetHeldText
            $wordOf = $script:PreferenceTargetHeldWord
            $label = 'a computer name target'
            $at = @{ Label = $label; Where = $Where }
            $held = & $shapeOf -Code 'pref.target-attribute' @at -Node $Node -Name 'type', 'name'
            $wordArgs = @{
                Table = $script:PreferenceTargetNameType
                Value = $held['type']
                Name  = 'type'
            }
            [ordered]@{
                name     = & $textOf -Code 'pref.target-attribute' @at -Held $held -Name 'name'
                nameType = & $wordOf -Code 'pref.target-code' @wordArgs -Label $label -Where $Where
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'computerName'
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'name', 'nameType'
            $nameTypeArgs = @{ Name = 'nameType'; Table = $script:PreferenceTargetNameType }
            $null = & $script:PreferenceTargetDeclaredWord @at @nameTypeArgs
            [ordered]@{
                name     = & $script:PreferenceTargetDeclaredText @at -Name 'name'
                nameType = $Value['nameType']
            }
        }
        Write   = {
            param ([object]$Field)

            $code = $script:PreferenceTargetCodeOf
            [ordered]@{
                type = & $code -Table $script:PreferenceTargetNameType -Word $Field['nameType']
                name = $Field['name']
            }
        }
        Shown   = {
            param ([object]$Field)

            "computer $($Field['name'])"
        }
        Base    = { param ([object]$Field) [string]$Field['name'] }
    }
    user               = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $textOf = $script:PreferenceTargetHeldText
            $label = 'a user target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $typed = $null -eq (& $script:PreferenceTargetValue -Node $Node -Name 'sid')
            $names = @(if ($typed) { 'name' } else { 'name', 'sid' })
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name $names @shapeAt
            $sid = if ($held.ContainsKey('sid')) { $held['sid'] } else { $null }

            if ($null -ne $sid -and $sid -notmatch $script:PreferenceTargetSidPattern) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-sid' -Text (
                    "has $label with sid '$sid', which is not a SID; GPMC writes none for a typed name")
            }

            $account = & $textOf -Code 'pref.target-attribute' -Held $held -Name 'name' @shapeAt
            & $script:PreferenceTargetUserField -Sid $sid -Account $account
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $keys = @(if ($Value -is [System.Collections.IDictionary]) { $Value.Keys })
            $shaped = $Value -is [System.Collections.IDictionary] -and $Value.Contains('name') -and
            @($keys | Where-Object -FilterScript { [string]$_ -cnotin 'sid', 'name' }).Count -eq 0

            if (-not $shaped) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    'has a user that is not { sid, name } or { name }')
            }

            $account = & $script:PreferenceTargetDeclaredText -Value $Value -Name 'name' -Kind 'user' -Where $Where
            $sid = $null

            if ($Value.Contains('sid')) {
                $sid = $Value['sid']

                if ($sid -isnot [string] -or $sid -notmatch $script:PreferenceTargetSidPattern) {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has user SID '$sid', which is not a SID")
                }
            }

            & $script:PreferenceTargetUserField -Sid $sid -Account $account
        }
        Write   = {
            param ([object]$Field)

            $written = [ordered]@{ name = $Field['name'] }

            # A user held by name writes no sid attribute (target kinds probe 01).
            if ($Field.Contains('sid')) {
                $written['sid'] = $Field['sid']
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            "user $($Field['name'])"
        }
    }
    site               = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $at = @{ Label = 'a site target'; Where = $Where }
            $held = & $script:PreferenceTargetHeldShape -Code 'pref.target-attribute' @at -Node $Node -Name 'name'
            & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at -Held $held -Name 'name'
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            if ($Value -isnot [string] -or $Value.Length -eq 0) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has site '$Value', which is not a site's name; a site target holds it on the key")
            }

            $Value
        }
        Write   = { param ([object]$Field) [ordered]@{ name = $Field } }
        Shown   = { param ([object]$Field) "site $Field" }
        Base    = { param ([object]$Field) [string]$Field }
    }
    ipAddressRange     = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $flagOf = $script:PreferenceTargetHeldFlag
            $rangeOf = $script:PreferenceTargetRange
            $label = 'an IP address range target'
            $at = @{ Label = $label; Where = $Where }
            # A client ignores filterName and filterInfo, which GPMC does not write; the engine lists them as
            # a cleanup and apply writes the target without it (decision 554).
            $bare = $Node.PSObject.Copy()
            $bare.Attribute = @($Node.Attribute | Where-Object -FilterScript {
                    $_.Name -cne 'filterName' -and $_.Name -cne 'filterInfo'
                })
            $held = & $shapeOf -Code 'pref.target-ip-address' @at -Node $bare -Name 'useIPv6', 'min', 'max'

            if (& $flagOf -Code 'pref.target-ip-address' @at -Held $held -Name 'useIPv6') {
                $address = & $script:PreferenceTargetIpv6 -Text $held['min']

                if ($null -eq $address) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-ip-address' -Text (
                        "has $label with IPv6 address '$($held['min'])', which is not one")
                }

                if ($held['max'] -cnotmatch '^(0|[1-9][0-9]{0,2})$' -or [int]$held['max'] -gt 128) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-ip-address' -Text (
                        "has $label with prefix length '$($held['max'])', which is not 0 to 128")
                }

                [ordered]@{ ipv6Address = $address; prefixLength = [int]$held['max'] }
            } else {
                & $rangeOf -Code 'pref.target-ip-address' @at -Start $held['min'] -End $held['max'] -Held $true
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $rangeOf = $script:PreferenceTargetRange
            $kind = 'ipAddressRange'
            $ipv6 = $Value -is [System.Collections.IDictionary] -and
            ($Value.Contains('ipv6Address') -or $Value.Contains('prefixLength'))
            $names = if ($ipv6) { @('ipv6Address', 'prefixLength') } else { @('startAddress', 'endAddress') }
            & $script:PreferenceTargetDeclaredShape -Value $Value -Name $names -Kind $kind -Where $Where

            if ($ipv6) {
                $address = & $script:PreferenceTargetIpv6 -Text $Value['ipv6Address']
                $length = $Value['prefixLength']

                if ($null -eq $address) {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has ipAddressRange ipv6Address '$($Value['ipv6Address'])', which is not an IPv6 address")
                }

                if (($length -isnot [int] -and $length -isnot [long]) -or $length -lt 0 -or $length -gt 128) {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has ipAddressRange prefixLength '$length', which is not a number from 0 to 128")
                }

                [ordered]@{ ipv6Address = $address; prefixLength = [int]$length }
            } else {
                $rangeArgs = @{
                    Start = $Value['startAddress']
                    End   = $Value['endAddress']
                    Held  = $false
                }
                & $rangeOf -Code 'pref.target-declared' @rangeArgs -Label 'an ipAddressRange' -Where $Where
            }
        }
        Write   = {
            param ([object]$Field)

            if ($Field.Contains('ipv6Address')) {
                [ordered]@{ useIPv6 = '1'; min = $Field['ipv6Address']; max = [string]$Field['prefixLength'] }
            } else {
                [ordered]@{ useIPv6 = '0'; min = $Field['startAddress']; max = $Field['endAddress'] }
            }
        }
        Shown   = {
            param ([object]$Field)

            if ($Field.Contains('ipv6Address')) {
                "IP $($Field['ipv6Address'])/$($Field['prefixLength'])"
            } else {
                "IP $($Field['startAddress'])-$($Field['endAddress'])"
            }
        }
        Base    = { 'ipAddressRange' }
    }
    wmiQuery           = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $label = 'a WMI query target'
            $shapeArgs = @{
                Node  = $Node
                Name  = 'query', 'nameSpace', 'property', 'variableName'
                Label = $label
            }
            $held = & $script:PreferenceTargetHeldShape -Code 'pref.target-attribute' @shapeArgs -Where $Where

            if (($held['property'].Length -eq 0) -ne ($held['variableName'].Length -eq 0)) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-wmi' -Text (
                    "has $label with a property or an environment variable but not both")
            }

            $at = @{ Held = $held; Label = $label; Where = $Where }
            $field = [ordered]@{
                query     = & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at -Name 'query'
                namespace = & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at -Name 'nameSpace'
            }

            if ($held['property'].Length -gt 0) {
                $field['property'] = $held['property']
                $field['environmentVariable'] = $held['variableName']
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'wmiQuery'
            $both = $Value -is [System.Collections.IDictionary] -and
            ($Value.Contains('property') -or $Value.Contains('environmentVariable'))
            $names = @('query', 'namespace') + @(if ($both) { 'property', 'environmentVariable' })
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $field = [ordered]@{}

            foreach ($name in $names) {
                $field[$name] = & $script:PreferenceTargetDeclaredText @at -Name $name
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $both = $Field.Contains('property')
            [ordered]@{
                query        = $Field['query']
                nameSpace    = $Field['namespace']
                property     = if ($both) { $Field['property'] } else { '' }
                variableName = if ($both) { $Field['environmentVariable'] } else { '' }
            }
        }
        Shown   = { param ([object]$Field) "WMI $($Field['query'])" }
        Base    = { 'wmiQuery' }
    }
    ldapQuery          = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $label = 'an LDAP query target'
            $shapeArgs = @{
                Node  = $Node
                Name  = 'searchFilter', 'binding', 'variableName', 'attribute'
                Label = $label
            }
            $held = & $script:PreferenceTargetHeldShape -Code 'pref.target-attribute' @shapeArgs -Where $Where

            if (($held['attribute'].Length -eq 0) -ne ($held['variableName'].Length -eq 0)) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-ldap' -Text (
                    "has $label with an attribute or an environment variable but not both")
            }

            $at = @{ Held = $held; Label = $label; Where = $Where }
            $field = [ordered]@{
                filter = & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at -Name 'searchFilter'
            }
            $binding = & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at -Name 'binding'

            # GPMC's empty box is written LDAP: and read as no binding (decision 603).
            if ($binding -cne 'LDAP:') {
                $field['binding'] = $binding
            }

            if ($held['attribute'].Length -gt 0) {
                $field['attribute'] = $held['attribute']
                $field['environmentVariable'] = $held['variableName']
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'ldapQuery'
            $map = $Value -is [System.Collections.IDictionary]
            $names = @('filter')

            if ($map -and $Value.Contains('binding')) {
                $names += 'binding'
            }

            if ($map -and ($Value.Contains('attribute') -or $Value.Contains('environmentVariable'))) {
                $names += 'attribute', 'environmentVariable'
            }

            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $field = [ordered]@{}

            foreach ($name in $names) {
                $text = & $script:PreferenceTargetDeclaredText @at -Name $name

                if ($name -cne 'binding' -or $text -cne 'LDAP:') {
                    $field[$name] = $text
                }
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $both = $Field.Contains('attribute')
            [ordered]@{
                searchFilter = $Field['filter']
                binding      = if ($Field.Contains('binding')) { $Field['binding'] } else { 'LDAP:' }
                variableName = if ($both) { $Field['environmentVariable'] } else { '' }
                attribute    = if ($both) { $Field['attribute'] } else { '' }
            }
        }
        Shown   = { param ([object]$Field) "LDAP $($Field['filter'])" }
        Base    = { 'ldapQuery' }
    }
    registryMatch      = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $versionOf = $script:PreferenceTargetVersionRange
            $textOf = $script:PreferenceTargetHeldText
            $flagOf = $script:PreferenceTargetHeldFlag
            $label = 'a registry match target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $type = & $script:PreferenceTargetValue -Node $Node -Name 'type'
            $match = & $script:PreferenceTargetWordOf -Table $script:PreferenceTargetRegistryMatch -Code $type

            if ($null -eq $match) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-reg-type' -Text (
                    "has $label with type '$type', which is not one of" +
                    " $(@($script:PreferenceTargetRegistryMatch.Values) -join ', ')")
            }

            $subtype = & $script:PreferenceTargetValue -Node $Node -Name 'subtype'
            $data = if ($match -ceq 'getValue') { 'variableName' } else { 'valueData' }
            $names = @('type') + @(if ($null -ne $subtype) { 'subtype' }) +
            @('hive', 'key', 'valueName', 'valueType', $data) + @($script:PreferenceTargetRegistryFixed.Keys)
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name $names @shapeAt
            $comparison = $null

            if ($match -ceq 'valueData') {
                $comparisonArgs = @{ Table = $script:PreferenceTargetComparison; Code = [string]$subtype }
                $comparison = & $script:PreferenceTargetWordOf @comparisonArgs

                if ($null -eq $comparison) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-subtype' -Text (
                        "has $label of type $type with subtype '$subtype', which is not one of SUBSTRING, VERSION")
                }
            } elseif ($null -ne $subtype) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-subtype' -Text (
                    "has $label of type $type with subtype '$subtype'; only MATCHVALUE takes one")
            }

            $versioned = $comparison -ceq 'version'

            if ($versioned) {
                if ($held['valueData'].Length -gt 0) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-fixed' -Text (
                        "has $label comparing versions with valueData '$($held['valueData'])'; GPMC writes it" +
                        ' empty')
                }

                $versionArgs = @{
                    Minimum = $held['min']
                    Maximum = $held['max']
                    Label   = $label
                    Held    = $true
                }
                $null = & $versionOf -Code 'pref.target-version-range' @versionArgs -Where $Where
            } else {
                foreach ($name in $script:PreferenceTargetRegistryFixed.Keys) {
                    if ($held[$name] -cne $script:PreferenceTargetRegistryFixed[$name]) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-fixed' -Text (
                            "has $label with $name '$($held[$name])'; GPMC writes" +
                            " $($script:PreferenceTargetRegistryFixed[$name]) unless comparing versions")
                    }
                }
            }

            if ($held['hive'] -cnotin $script:PreferenceTargetHive) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-reg-value' -Text (
                    "has $label with hive '$($held['hive'])'"
                )
            }

            $field = [ordered]@{ match = $match }

            if ($match -ceq 'valueData') {
                $field['comparison'] = if ($null -eq $subtype) { 'any' } else { $comparison }
            }

            $field['hive'] = $held['hive']
            $field['key'] = & $textOf -Code 'pref.target-attribute' -Held $held -Name 'key' @shapeAt

            if ($match -ceq 'keyExists') {
                foreach ($name in 'valueName', 'valueType', 'valueData') {
                    if ($held[$name].Length -gt 0) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-fixed' -Text (
                            "has $label of type KEYEXISTS with $name '$($held[$name])'; GPMC writes it empty")
                    }
                }
            } else {
                if ($held['valueType'] -cnotin $script:PreferenceTargetValueType) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-reg-value' -Text (
                        "has $label with valueType '$($held['valueType'])', which is not one of" +
                        " $($script:PreferenceTargetValueType -join ', ')")
                }

                $field['valueName'] = $held['valueName']
                $field['valueType'] = $held['valueType']

                if ($match -ceq 'valueExists' -and $held['valueData'].Length -gt 0) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-fixed' -Text (
                        "has $label of type VALUEEXISTS with valueData '$($held['valueData'])'; GPMC writes it" +
                        ' empty')
                }

                if ($versioned) {
                    $field['minimumVersion'] = $held['min']
                    $field['maximumVersion'] = $held['max']
                    $at = @{ Held = $held; Label = $label; Where = $Where }
                    $field['includeMinimum'] = & $flagOf -Code 'pref.target-attribute' @at -Name 'gte'
                    $field['includeMaximum'] = & $flagOf -Code 'pref.target-attribute' @at -Name 'lte'
                } elseif ($match -ceq 'valueData') {
                    $field['valueData'] = $held['valueData']
                }

                if ($match -ceq 'getValue') {
                    $variableArgs = @{
                        Held  = $held
                        Name  = 'variableName'
                        Label = $label
                        Where = $Where
                    }
                    $field['environmentVariable'] = & $textOf -Code 'pref.target-attribute' @variableArgs
                }
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'registryMatch'
            $match = if ($Value -is [System.Collections.IDictionary]) { $Value['match'] } else { $null }
            $range = @('minimumVersion', 'maximumVersion', 'includeMinimum', 'includeMaximum')
            $versioned = $match -ceq 'valueData' -and $Value['comparison'] -ceq 'version'
            $names = switch -CaseSensitive ($match) {
                'keyExists' { @('match', 'hive', 'key') }
                'valueExists' { @('match', 'hive', 'key', 'valueName', 'valueType') }
                'valueData' {
                    @('match', 'comparison', 'hive', 'key', 'valueName', 'valueType') +
                    @(if ($versioned) { $range } else { 'valueData' })
                }
                'getValue' { @('match', 'hive', 'key', 'valueName', 'valueType', 'environmentVariable') }
                default {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has registryMatch match '$match', which is not one of" +
                        " $(@($script:PreferenceTargetRegistryMatch.Keys) -join ', ')")
                }
            }
            & $script:PreferenceTargetDeclaredShape -Value $Value -Name $names -Kind $kind -Where $Where

            if ($versioned) {
                $versionArgs = @{
                    Minimum = $Value['minimumVersion']
                    Maximum = $Value['maximumVersion']
                    Label   = 'a registryMatch'
                    Held    = $false
                    Where   = $Where
                }
                $null = & $script:PreferenceTargetVersionRange -Code 'pref.target-declared' @versionArgs
            }

            $field = [ordered]@{}

            foreach ($name in $names) {
                $field[$name] = switch -CaseSensitive ($name) {
                    'match' { $match }
                    'comparison' {
                        $comparisonArgs = @{ Value = $Value; Kind = $kind; Where = $Where; Name = 'comparison' }
                        $comparisonArgs['Table'] = $script:PreferenceTargetComparison
                        $null = & $script:PreferenceTargetDeclaredWord @comparisonArgs
                        $Value['comparison']
                    }
                    'hive' {
                        $hive = $Value['hive']

                        if ($hive -isnot [string] -or $hive -cnotin $script:PreferenceTargetHive) {
                            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                                "has registryMatch hive '$($Value['hive'])', which is not one of" +
                                " $($script:PreferenceTargetHive -join ', ')")
                        }

                        $Value['hive']
                    }
                    'valueType' {
                        $valueType = $Value['valueType']

                        if ($valueType -isnot [string] -or $valueType -cnotin $script:PreferenceTargetValueType) {
                            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                                "has registryMatch valueType '$($Value['valueType'])', which is not one of" +
                                " $($script:PreferenceTargetValueType -join ', ')")
                        }

                        $Value['valueType']
                    }
                    { $_ -cin 'minimumVersion', 'maximumVersion' } { $Value[$name] }
                    { $_ -cin 'includeMinimum', 'includeMaximum' } {
                        & $script:PreferenceTargetDeclaredFlag -Value $Value -Kind $kind -Where $Where -Name $name
                    }
                    default {
                        $empty = $name -cin 'valueName', 'valueData'
                        $textArgs = @{ Value = $Value; Name = $name; Kind = $kind; Where = $Where }
                        & $script:PreferenceTargetDeclaredText @textArgs -Empty $empty
                    }
                }
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $match = $Field['match']
            $written = [ordered]@{
                type = & $script:PreferenceTargetCodeOf -Table $script:PreferenceTargetRegistryMatch -Word $match
            }

            if ($match -ceq 'valueData' -and $Field['comparison'] -cne 'any') {
                $comparisonArgs = @{ Table = $script:PreferenceTargetComparison; Word = $Field['comparison'] }
                $written['subtype'] = & $script:PreferenceTargetCodeOf @comparisonArgs
            }

            $written['hive'] = $Field['hive']
            $written['key'] = $Field['key']
            $written['valueName'] = if ($Field.Contains('valueName')) { $Field['valueName'] } else { '' }
            $written['valueType'] = if ($Field.Contains('valueType')) { $Field['valueType'] } else { '' }

            if ($match -ceq 'getValue') {
                $written['variableName'] = $Field['environmentVariable']
            } else {
                $written['valueData'] = if ($Field.Contains('valueData')) { $Field['valueData'] } else { '' }
            }

            if ($Field.Contains('minimumVersion')) {
                $written['min'] = $Field['minimumVersion']
                $written['max'] = $Field['maximumVersion']
                $written['gte'] = & $script:PreferenceTargetFlag -On $Field['includeMinimum']
                $written['lte'] = & $script:PreferenceTargetFlag -On $Field['includeMaximum']
            } else {
                foreach ($name in $script:PreferenceTargetRegistryFixed.Keys) {
                    $written[$name] = $script:PreferenceTargetRegistryFixed[$name]
                }
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            $text = "registry $($Field['match']) $($Field['hive'])\$($Field['key'])"

            if ($Field.Contains('valueName')) {
                $text += " $($Field['valueName'])"
            }

            if ($Field.Contains('valueData')) {
                $text += " ($($Field['comparison']) $($Field['valueData']))"
            }

            if ($Field.Contains('minimumVersion')) {
                $low = if ($Field['includeMinimum']) { '[' } else { '(' }
                $high = if ($Field['includeMaximum']) { ']' } else { ')' }
                $text += " (version $low$($Field['minimumVersion']), $($Field['maximumVersion'])$high)"
            }

            $text
        }
        Base    = {
            param ([object]$Field)

            $key = [string]$Field['key']
            $key.Substring($key.LastIndexOf('\') + 1)
        }
    }
    fileMatch          = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $flagOf = $script:PreferenceTargetHeldFlag
            $textOf = $script:PreferenceTargetHeldText
            $versionOf = $script:PreferenceTargetVersionRange
            $label = 'a file match target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $type = & $script:PreferenceTargetValue -Node $Node -Name 'type'
            $names = @('path', 'type', 'folder') + @(if ($type -ceq 'VERSION') { 'min', 'max', 'gte', 'lte' })
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name $names @shapeAt
            $folder = & $flagOf -Code 'pref.target-attribute' -Held $held -Name 'folder' @shapeAt
            $path = & $textOf -Code 'pref.target-attribute' -Held $held -Name 'path' @shapeAt

            if ($type -ceq 'EXISTS') {
                [ordered]@{ match = if ($folder) { 'folderExists' } else { 'fileExists' }; path = $path }
            } elseif ($type -ceq 'VERSION' -and -not $folder) {
                $field = [ordered]@{ match = 'fileVersion'; path = $path }
                $versionArgs = @{
                    Minimum = $held['min']
                    Maximum = $held['max']
                    Label   = $label
                    Held    = $true
                    Where   = $Where
                }
                $null = & $versionOf -Code 'pref.target-version-range' @versionArgs
                $field['minimumVersion'] = $held['min']
                $field['maximumVersion'] = $held['max']
                $at = @{ Held = $held; Label = $label; Where = $Where }
                $field['includeMinimum'] = & $flagOf -Code 'pref.target-attribute' @at -Name 'gte'
                $field['includeMaximum'] = & $flagOf -Code 'pref.target-attribute' @at -Name 'lte'
                $field
            } else {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-file-match' -Text (
                    "has $label of type '$type' with folder '$($held['folder'])', which none captured has")
            }
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'fileMatch'
            $match = if ($Value -is [System.Collections.IDictionary]) { $Value['match'] } else { $null }

            $code = & $script:PreferenceTargetCodeOf -Table $script:PreferenceTargetFileMatch -Word $match

            if ($null -eq $code) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has fileMatch match '$match', which is not one of" +
                    " $(@($script:PreferenceTargetFileMatch.Keys) -join ', ')")
            }

            $versioned = $match -ceq 'fileVersion'
            $names = @('match', 'path') +
            @(if ($versioned) { 'minimumVersion', 'maximumVersion', 'includeMinimum', 'includeMaximum' })
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $field = [ordered]@{
                match = $match
                path  = & $script:PreferenceTargetDeclaredText @at -Name 'path'
            }

            if ($versioned) {
                $versionArgs = @{
                    Minimum = $Value['minimumVersion']
                    Maximum = $Value['maximumVersion']
                    Label   = 'a fileMatch'
                    Held    = $false
                    Where   = $Where
                }
                $null = & $script:PreferenceTargetVersionRange -Code 'pref.target-declared' @versionArgs
                $field['minimumVersion'] = $Value['minimumVersion']
                $field['maximumVersion'] = $Value['maximumVersion']

                foreach ($name in 'includeMinimum', 'includeMaximum') {
                    $field[$name] = & $script:PreferenceTargetDeclaredFlag @at -Name $name
                }
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $match = $Field['match']
            $written = [ordered]@{
                path   = $Field['path']
                type   = & $script:PreferenceTargetCodeOf -Table $script:PreferenceTargetFileMatch -Word $match
                folder = & $script:PreferenceTargetFlag -On ($match -ceq 'folderExists')
            }

            if ($match -ceq 'fileVersion') {
                $written['min'] = $Field['minimumVersion']
                $written['max'] = $Field['maximumVersion']
                $written['gte'] = & $script:PreferenceTargetFlag -On $Field['includeMinimum']
                $written['lte'] = & $script:PreferenceTargetFlag -On $Field['includeMaximum']
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            $text = "$($Field['match']) $($Field['path'])"

            if ($Field['match'] -ceq 'fileVersion') {
                $low = if ($Field['includeMinimum']) { '[' } else { '(' }
                $high = if ($Field['includeMaximum']) { ']' } else { ')' }
                $text += " $low$($Field['minimumVersion']), $($Field['maximumVersion'])$high"
            }

            $text
        }
        Base    = {
            param ([object]$Field)

            $path = [string]$Field['path']
            $path.Substring($path.LastIndexOf('\') + 1)
        }
    }
    msiQuery           = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $label = 'an MSI query target'
            $at = @{ Label = $label; Where = $Where }
            $refusal = @{ Where = $Where }
            $names = 'type', 'subtype', 'code' + @($script:PreferenceTargetMsiDefault.Keys)
            $held = & $script:PreferenceTargetHeldShape -Code 'pref.target-attribute' @at -Node $Node -Name $names
            $typeTable = $script:PreferenceTargetMsiType
            $checkTable = $script:PreferenceTargetMsiCheck
            $kind = & $script:PreferenceTargetWordOf -Table $typeTable -Code $held['type']
            $check = & $script:PreferenceTargetWordOf -Table $checkTable -Code $held['subtype']

            if ($null -eq $kind) {
                & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                    "has $label with type '$($held['type'])', which is not one of" +
                    " $(@($typeTable.Values) -join ', ')")
            }

            if ($null -eq $check) {
                & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                    "has $label with subtype '$($held['subtype'])', which is not one of" +
                    " $(@($checkTable.Values) -join ', ')")
            }

            if ($kind -cne 'product' -and $check -cne 'exists') {
                & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                    "has $label of type $($held['type']) with subtype '$($held['subtype'])'; only EXISTS was" +
                    ' captured for it')
            }

            if ($held['code'] -cnotmatch $script:PreferenceTargetGuidPattern) {
                & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                    "has $label with code '$($held['code'])', which is not a GUID in braces")
            }

            $taken = $script:PreferenceTargetMsiField[$check]

            foreach ($name in $script:PreferenceTargetMsiDefault.Keys) {
                $default = $script:PreferenceTargetMsiDefault[$name]

                if ($name -cnotin $taken.Values -and $held[$name] -cne $default) {
                    & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                        "has $label with $name '$($held[$name])', where GPMC writes '$default'")
                }
            }

            if ($check -ceq 'version') {
                $versionArgs = @{
                    Minimum = $held['min']
                    Maximum = $held['max']
                    Label   = $label
                    Held    = $true
                    Where   = $Where
                }
                $null = & $script:PreferenceTargetVersionRange -Code 'pref.target-version-range' @versionArgs
            }

            $field = [ordered]@{ $kind = $held['code']; check = $check }

            foreach ($name in $taken.Keys) {
                $textArgs = @{ Held = $held; Name = $taken[$name] }
                $field[$name] = & $script:PreferenceTargetHeldText -Code 'pref.target-attribute' @at @textArgs
            }

            if ($check -cin 'getInformation', 'matchInformation' -and
                $field['information'] -cnotin $script:PreferenceTargetMsiInformation) {
                & $script:PreferenceTargetHeldRefusal @refusal -Code 'pref.target-msi' -Text (
                    "has $label with information '$($field['information'])', which is not one of" +
                    " $($script:PreferenceTargetMsiInformation -join ', ')")
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'msiQuery'
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            $types = @($script:PreferenceTargetMsiType.Keys)

            if ($Value -isnot [System.Collections.IDictionary]) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text 'has an msiQuery that is not a map'
            }

            $given = @($types | Where-Object -FilterScript { $Value.Contains($_) })

            if ($given.Count -ne 1) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has msiQuery with $($given.Count) of $($types -join ', '); it takes exactly one")
            }

            $check = $Value['check']
            $checkArgs = @{ Table = $script:PreferenceTargetMsiCheck; Word = $check }

            if ($null -eq (& $script:PreferenceTargetCodeOf @checkArgs)) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has msiQuery check '$check', which is not one of" +
                    " $(@($script:PreferenceTargetMsiCheck.Keys) -join ', ')")
            }

            if ($given[0] -cne 'product' -and $check -cne 'exists') {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has msiQuery $($given[0]) with check '$check'; only exists is built for it")
            }

            $names = @($given[0], 'check') + @($script:PreferenceTargetMsiField[$check].Keys)
            & $script:PreferenceTargetDeclaredShape @at -Name $names
            $field = [ordered]@{}

            foreach ($name in $names) {
                $field[$name] = & $script:PreferenceTargetDeclaredText @at -Name $name
            }

            if ($field[$given[0]] -cnotmatch $script:PreferenceTargetGuidPattern) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has msiQuery $($given[0]) '$($field[$given[0]])', which is not a GUID in braces")
            }

            if ($check -ceq 'version') {
                $versionArgs = @{
                    Minimum = $field['minimum']
                    Maximum = $field['maximum']
                    Label   = 'an msiQuery'
                    Held    = $false
                    Where   = $Where
                }
                $null = & $script:PreferenceTargetVersionRange -Code 'pref.target-declared' @versionArgs
            }

            if ($check -cin 'getInformation', 'matchInformation' -and
                $field['information'] -cnotin $script:PreferenceTargetMsiInformation) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has msiQuery information '$($field['information'])', which is not one of" +
                    " $($script:PreferenceTargetMsiInformation -join ', ')")
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $kind = @($script:PreferenceTargetMsiType.Keys | Where-Object -FilterScript {
                    $Field.Contains($_)
                })[0]
            $taken = $script:PreferenceTargetMsiField[$Field['check']]
            $written = [ordered]@{
                type    = $script:PreferenceTargetMsiType[$kind]
                subtype = $script:PreferenceTargetMsiCheck[$Field['check']]
                code    = $Field[$kind]
            }

            foreach ($name in $script:PreferenceTargetMsiDefault.Keys) {
                $written[$name] = $script:PreferenceTargetMsiDefault[$name]
            }

            foreach ($name in $taken.Keys) {
                $written[$taken[$name]] = $Field[$name]
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            $kind = @($script:PreferenceTargetMsiType.Keys | Where-Object -FilterScript {
                    $Field.Contains($_)
                })[0]
            "MSI $kind $($Field[$kind]) $($Field['check'])"
        }
        Base    = { 'msiQuery' }
    }
    terminalSession    = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $shapeOf = $script:PreferenceTargetHeldShape
            $rangeOf = $script:PreferenceTargetRange
            $label = 'a terminal session target'
            $shapeAt = @{ Label = $label; Where = $Where }
            $option = & $script:PreferenceTargetValue -Node $Node -Name 'option'
            # By client IP, GPMC writes min and max and no value (probe-targets-04, decision 296).
            $names = @('type', 'option') + @(if ($option -ceq 'IP') { 'min', 'max' } else { 'value' })
            $held = & $shapeOf -Code 'pref.target-attribute' -Node $Node -Name $names @shapeAt

            if ($held['type'] -ceq 'CONSOLE') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-session' -Text (
                    "has $label of type CONSOLE, which GPMC's dialog does not offer")
            }

            $at = @{ Label = $label; Where = $Where }
            $word = $script:PreferenceTargetHeldWord
            $typeArgs = @{ Table = $script:PreferenceTargetSessionType; Value = $held['type']; Name = 'type' }
            $option = $held['option']
            $optionArgs = @{ Table = $script:PreferenceTargetSessionMatch; Value = $option; Name = 'option' }
            $sessionType = & $word -Code 'pref.target-session' @at @typeArgs
            $match = & $word -Code 'pref.target-session' @at @optionArgs
            $field = [ordered]@{ sessionType = $sessionType }

            if ($match -ceq 'any' -and $held['value'].Length -gt 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-session' -Text (
                    "has $label of option NE with value '$($held['value'])', which GPMC greys out")
            }

            # Type any matches on an option too (decision 296); with option any it reads as no match.
            if ($sessionType -ceq 'remoteDesktopServices' -or $match -cne 'any') {
                $field['match'] = $match

                if ($match -ceq 'clientTcpIpAddress') {
                    $rangeAt = @{ Start = $held['min']; End = $held['max']; Held = $true }
                    $range = & $rangeOf -Code 'pref.target-session' @at @rangeAt
                    $field['startAddress'] = $range['startAddress']
                    $field['endAddress'] = $range['endAddress']
                } elseif ($match -cne 'any') {
                    $field['value'] = $held['value']
                }
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $rangeOf = $script:PreferenceTargetRange
            $kind = 'terminalSession'
            $map = $Value -is [System.Collections.IDictionary]
            $sessionType = if ($map) { $Value['sessionType'] } else { $null }
            $match = if ($map) { $Value['match'] } else { $null }
            $names = if ($sessionType -ceq 'all' -and $null -eq $match) {
                @('sessionType')
            } elseif ($match -ceq 'any') {
                @('sessionType', 'match')
            } elseif ($match -ceq 'clientTcpIpAddress') {
                @('sessionType', 'match', 'startAddress', 'endAddress')
            } else {
                @('sessionType', 'match', 'value')
            }
            & $script:PreferenceTargetDeclaredShape -Value $Value -Name $names -Kind $kind -Where $Where

            if ($sessionType -ceq 'console') {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has terminalSession sessionType 'console', which GPMC's dialog does not offer")
            }

            $wordArgs = @{ Value = $Value; Kind = $kind; Where = $Where }
            $word = $script:PreferenceTargetDeclaredWord
            $null = & $word @wordArgs -Name 'sessionType' -Table $script:PreferenceTargetSessionType
            $field = [ordered]@{ sessionType = $sessionType }

            # Type all may match on an option too, and leaves match out for any (decision 296).
            if ($sessionType -ceq 'remoteDesktopServices' -or $null -ne $match) {
                $null = & $word @wordArgs -Name 'match' -Table $script:PreferenceTargetSessionMatch

                if ($sessionType -ceq 'all' -and $match -ceq 'any') {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has terminalSession sessionType 'all' with match 'any'; leave match out")
                }

                $field['match'] = $match

                if ($match -ceq 'clientTcpIpAddress') {
                    $rangeArgs = @{
                        Start = $Value['startAddress']
                        End   = $Value['endAddress']
                        Held  = $false
                        Label = 'a terminalSession'
                        Where = $Where
                    }
                    $range = & $rangeOf -Code 'pref.target-declared' @rangeArgs
                    $field['startAddress'] = $range['startAddress']
                    $field['endAddress'] = $range['endAddress']
                } elseif ($match -cne 'any') {
                    $field['value'] = & $script:PreferenceTargetDeclaredText @wordArgs -Name 'value' -Empty $true
                }
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            $match = if ($Field.Contains('match')) { $Field['match'] } else { 'any' }
            $code = $script:PreferenceTargetCodeOf
            $written = [ordered]@{
                type   = & $code -Table $script:PreferenceTargetSessionType -Word $Field['sessionType']
                option = & $code -Table $script:PreferenceTargetSessionMatch -Word $match
            }

            # By client IP, min and max and no value (probe-targets-04, decision 296).
            if ($match -ceq 'clientTcpIpAddress') {
                $written['min'] = $Field['startAddress']
                $written['max'] = $Field['endAddress']
            } else {
                $written['value'] = if ($Field.Contains('value')) { $Field['value'] } else { '' }
            }

            $written
        }
        Shown   = {
            param ([object]$Field)

            $text = "session $($Field['sessionType'])"

            if ($Field.Contains('match') -and $Field['match'] -cne 'any') {
                $what = if ($Field.Contains('value')) {
                    $Field['value']
                } else {
                    "$($Field['startAddress'])-$($Field['endAddress'])"
                }
                $text += " $($Field['match']) $what"
            }

            $text
        }
        Base    = { 'terminalSession' }
    }
    timeRange          = @{
        Read    = {
            param ([object]$Node, [string]$Where)

            $label = 'a time range target'
            $shapeArgs = @{ Node = $Node; Name = 'begin', 'end'; Label = $label }
            $held = & $script:PreferenceTargetHeldShape -Code 'pref.target-attribute' @shapeArgs -Where $Where
            $field = [ordered]@{}

            # GPMC writes HH:mm:ss; only 00 seconds are captured (decision 603).
            foreach ($name in 'begin', 'end') {
                if ($held[$name] -cnotmatch '^([01][0-9]|2[0-3]):[0-5][0-9]:00$') {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-time' -Text (
                        "has $label with $name '$($held[$name])', which is not HH:mm:00")
                }

                $field[$name] = $held[$name].Substring(0, 5)
            }

            $field
        }
        Declare = {
            param ([object]$Value, [string]$Where)

            $kind = 'timeRange'
            $at = @{ Value = $Value; Kind = $kind; Where = $Where }
            & $script:PreferenceTargetDeclaredShape @at -Name 'begin', 'end'
            $field = [ordered]@{}

            foreach ($name in 'begin', 'end') {
                $text = & $script:PreferenceTargetDeclaredText @at -Name $name

                if ($text -cnotmatch '^([01][0-9]|2[0-3]):[0-5][0-9]$') {
                    & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                        "has $kind $name '$text', which is not a time of day as HH:mm")
                }

                $field[$name] = $text
            }

            $field
        }
        Write   = {
            param ([object]$Field)

            [ordered]@{ begin = "$($Field['begin']):00"; end = "$($Field['end']):00" }
        }
        Shown   = { param ([object]$Field) "time $($Field['begin'])-$($Field['end'])" }
        Base    = {
            param ([object]$Field)

            "time_$($Field['begin'].Replace(':', ''))_$($Field['end'].Replace(':', ''))"
        }
    }
}

# A held or declared version range, refused unless two versions with the minimum not above the
# maximum (decision 230).
$script:PreferenceTargetVersionRange = {
    [CmdletBinding()]
    param (
        [object]$Minimum, [object]$Maximum, [string]$Label, [bool]$Held, [string]$Where,
        [Parameter(Mandatory)] [string]$Code
    )

    $refusal = if ($Held) { $script:PreferenceTargetHeldRefusal } else { $script:PreferenceTargetDeclaredRefusal }
    $low = & $script:PreferenceTargetVersion -Text $Minimum
    $high = & $script:PreferenceTargetVersion -Text $Maximum

    foreach ($pair in @(@($Minimum, $low), @($Maximum, $high))) {
        if ($null -eq $pair[1]) {
            & $refusal -Where $Where -Code $Code -Text (
                "has $Label with version '$($pair[0])', which is not four dotted numbers")
        }
    }

    if ($low -gt $high) {
        & $refusal -Where $Where -Code $Code -Text (
            "has $Label whose minimum version $Minimum is above its maximum $Maximum"
        )
    }
}

# A held list: its first join read as none (decisions 144, 598). Where the others join all by AND, or
# all by OR, that is the list's join; where they mix, a client reads each run of AND as one group
# and joins the runs by OR, so each run of two or more items is an inferred group.
$script:PreferenceTargetHeldList = {
    [CmdletBinding()]
    param ([object[]]$Node, [string]$Where)

    $joins = foreach ($child in $Node) {
        $bool = & $script:PreferenceTargetValue -Node $child -Name 'bool'

        if ($bool -cnotin 'AND', 'OR') {
            & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-join' -Text (
                "has a preference target joined by '$bool', which is not AND or OR")
        }

        $bool
    }

    $joins = @($joins)
    $rest = @($joins | Select-Object -Skip 1 | Sort-Object -Unique -CaseSensitive)
    $join = if ($rest.Count -eq 1) { $rest[0].ToLowerInvariant() } else { 'and' }
    $terms = @(foreach ($child in $Node) {
            & $script:PreferenceTargetHeldTerm -Node $child -Where $Where
        })

    if ($rest.Count -gt 1) {
        $join = 'or'
        $runs = [System.Collections.Generic.List[object]]::new()
        $run = [System.Collections.Generic.List[object]]::new()

        for ($index = 0; $index -lt $terms.Count; $index++) {
            if ($index -gt 0 -and $joins[$index] -ceq 'OR') {
                $runs.Add($run)
                $run = [System.Collections.Generic.List[object]]::new()
            }

            $run.Add($terms[$index])
        }

        $runs.Add($run)
        $terms = @(foreach ($one in $runs) {
                if ($one.Count -eq 1) {
                    $one[0]
                } else {
                    $groupArgs = @{
                        Not = $false; Target = $null; Join = 'and'; Item = $one.ToArray(); Inferred = $true
                    }
                    & $script:PreferenceTargetTerm @groupArgs
                }
            })
    }

    [pscustomobject]@{ Join = $join; Item = $terms }
}

# One held target or collection.
$script:PreferenceTargetHeldTerm = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Where)

    $not = & $script:PreferenceTargetValue -Node $Node -Name 'not'

    if ($not -cnotin '0', '1') {
        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-not' -Text (
            "has a preference target with not '$not', which is not 0 or 1")
    }

    switch -CaseSensitive ($Node.Name) {
        'FilterGroup' {
            foreach ($attribute in $Node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceTargetGroupAttribute) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-shape' -Text (
                        "has a security group target with attribute '$($attribute.Name)', which none captured has")
                }
            }

            foreach ($name in $script:PreferenceTargetGroupAttribute) {
                if ($null -eq (& $script:PreferenceTargetValue -Node $Node -Name $name)) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-shape' -Text (
                        "has a security group target without '$name'; every one captured has it")
                }
            }

            if (@($Node.Child).Count -gt 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-shape' -Text (
                    'has a security group target holding an element, which none captured has')
            }

            $value = { param ([string]$Name) & $script:PreferenceTargetValue -Node $Node -Name $Name }
            $local = & $value -Name 'localGroup'

            if ($local -cne '0') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-local' -Text (
                    "has a security group target with localGroup '$local'; only 0 is captured, and GPMC's" +
                    ' picker offers only the domain')
            }

            foreach ($name in 'userContext', 'primaryGroup') {
                if ((& $value -Name $name) -cnotin '0', '1') {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-shape' -Text (
                        "has a security group target with $name '$(& $value -Name $name)', which is not 0 or 1")
                }
            }

            $sid = & $value -Name 'sid'
            $account = & $value -Name 'name'

            if ($sid.Length -gt 0 -and $sid -notmatch $script:PreferenceTargetSidPattern) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-sid' -Text (
                    "has a security group target with sid '$sid', which is not a SID")
            }

            if ($account.Length -eq 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-group-shape' -Text (
                    'has a security group target with no group, which GPMC saves but cannot mean anything')
            }

            $sidValue = if ($sid.Length -gt 0) { $sid.ToUpperInvariant() } else { $null }
            $memberType = if ((& $value -Name 'userContext') -ceq '1') { 'user' } else { 'computer' }
            $primary = (& $value -Name 'primaryGroup') -ceq '1'
            $targetArgs = @{
                Name       = $null
                Sid        = $sidValue
                Account    = $account
                MemberType = $memberType
                Primary    = $primary
            }
            $target = & $script:PreferenceTargetNew @targetArgs
            & $script:PreferenceTargetTerm -Not ($not -ceq '1') -Target $target -Join $null -Item @()
        }
        'FilterCollection' {
            foreach ($attribute in $Node.Attribute) {
                if ($attribute.Name -cnotin 'bool', 'not') {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-collection' -Text (
                        "has a collection with attribute '$($attribute.Name)'; GPMC writes only bool and not")
                }
            }

            $children = @($Node.Child)

            if ($children.Count -eq 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-collection' -Text (
                    'has an empty collection, which is not captured')
            }

            foreach ($child in $children) {
                if ($child.Name -ceq 'FilterRunOnce' -or
                    $null -ne (& $script:PreferenceTargetValue -Node $child -Name 'hidden')) {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-hidden' -Text (
                        "has a hidden target '$($child.Name)' inside a collection, which is not captured")
                }
            }

            $list = & $script:PreferenceTargetHeldList -Node $children -Where $Where
            & $script:PreferenceTargetTerm -Not ($not -ceq '1') -Target $null -Join $list.Join -Item $list.Item
        }
        default {
            $kind = $null

            foreach ($element in $script:PreferenceTargetElement.Keys) {
                if ($element -ceq $Node.Name) {
                    $kind = $script:PreferenceTargetElement[$element]
                }
            }

            if ($Node.Name -ceq 'FilterPcmcia') {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-pcmcia' -Text (
                    "has preference target 'FilterPcmcia', which is refused for good: PC Card slots are" +
                    ' obsolete')
            }

            if ($null -eq $kind) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-kind' -Text (
                    "has preference target '$($Node.Name)', which is not built yet: only" +
                    " $(@($script:PreferenceTargetElement.Keys) -join ', ') are")
            }

            $field = & $script:PreferenceTargetRule[$kind].Read -Node $Node -Where $Where
            $target = & $script:PreferenceTargetKindNew -Name $null -Kind $kind -Field $field
            & $script:PreferenceTargetTerm -Not ($not -ceq '1') -Target $target -Join $null -Item @()
        }
    }
}

# A declared list's runs of AND as one list (decision 600): one run is an AND list; more are an OR
# list, each run of one its own term and each run of two or more an inferred group.
$script:PreferenceTargetFinishRun = {
    [CmdletBinding()]
    param ([object]$RunList)

    if ($RunList.Count -eq 1) {
        [pscustomobject]@{ Join = 'and'; Item = $RunList[0].ToArray() }
    } else {
        $terms = foreach ($one in $RunList) {
            if ($one.Count -eq 1) {
                $one[0]
            } else {
                $groupArgs = @{
                    Not = $false; Target = $null; Join = 'and'; Item = $one.ToArray(); Inferred = $true
                }
                & $script:PreferenceTargetTerm @groupArgs
            }
        }
        [pscustomobject]@{ Join = 'or'; Item = @($terms) }
    }
}

# A declared list: terms joined by -and and -or, read left to right as PowerShell does, until a ')' or
# the end (decisions 134, 600). An -and after an -or takes everything before it as one collection.
$script:PreferenceTargetParseList = {
    [CmdletBinding()]
    param ([object]$State)

    $runs = [System.Collections.Generic.List[object]]::new()
    $first = [System.Collections.Generic.List[object]]::new()
    $first.Add((& $script:PreferenceTargetParseTerm -State $State))
    $runs.Add($first)

    while ($State.Index -lt $State.Token.Count -and $State.Token[$State.Index] -cin '-and', '-or') {
        $operator = $State.Token[$State.Index].ToLowerInvariant()
        $State.Index++
        $parsed = & $script:PreferenceTargetParseTerm -State $State

        if ($operator -ceq '-or') {
            $fresh = [System.Collections.Generic.List[object]]::new()
            $fresh.Add($parsed)
            $runs.Add($fresh)
        } elseif ($runs.Count -eq 1) {
            $runs[0].Add($parsed)
        } else {
            $before = & $script:PreferenceTargetFinishRun -RunList $runs
            $collectionArgs = @{
                Not = $false; Target = $null; Join = $before.Join; Item = $before.Item; Inferred = $false
            }
            $wrapped = [System.Collections.Generic.List[object]]::new()
            $wrapped.Add((& $script:PreferenceTargetTerm @collectionArgs))
            $wrapped.Add($parsed)
            $runs.Clear()
            $runs.Add($wrapped)
        }
    }

    & $script:PreferenceTargetFinishRun -RunList $runs
}

# One declared term: a name or a list in parentheses, either after one -not.
$script:PreferenceTargetParseTerm = {
    [CmdletBinding()]
    param ([object]$State)

    $next = {
        if ($State.Index -lt $State.Token.Count) { $State.Token[$State.Index] } else { $null }
    }
    $declaredRefuse = {
        param ([string]$Text)

        & $script:PreferenceTargetDeclaredRefusal -Where $State.Where -Text "has targets '$($State.Text)' $Text"
    }

    $not = $false

    if ((& $next) -eq '-not') {
        $State.Index++
        $not = $true

        if ((& $next) -eq '-not') {
            & $declaredRefuse -Text 'with -not twice in a row; GPMC holds one NOT per target'
        }
    }

    $token = & $next

    if ($null -eq $token) {
        & $declaredRefuse -Text 'ending where a target name or ( belongs'
    }

    if ($token -ceq '(') {
        $State.Index++
        $list = & $script:PreferenceTargetParseList -State $State

        if ((& $next) -cne ')') {
            & $declaredRefuse -Text 'with a ( that is never closed'
        }

        $State.Index++
        & $script:PreferenceTargetTerm -Not $not -Target $null -Join $list.Join -Item $list.Item
    } elseif ($token -cmatch $script:PreferenceTargetNamePattern) {
        $State.Index++

        if (-not $State.Named.ContainsKey($token)) {
            & $declaredRefuse -Text "naming '$token', which $($State.Part) does not declare"
        }

        & $script:PreferenceTargetTerm -Not $not -Target $State.Named[$token] -Join $null -Item @()
    } else {
        & $declaredRefuse -Text "with '$token' where a target name or ( belongs"
    }
}

# A Filters element for an item's targets, apply once last with the id given; null for none.
$script:PreferenceTargetFilters = {
    [CmdletBinding()]
    param ([object]$ItemTarget, [object]$RunOnceId)

    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $node = {
        param ([string]$Name, [object[]]$Pair, [object[]]$Child)

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = $Name
            Attribute  = @($Pair)
            Text       = $null
            Child      = @($Child)
        }
    }
    $flag = { param ([bool]$On) if ($On) { '1' } else { '0' } }
    $list = $null
    $list = {
        param ([string]$Join, [object[]]$Item, [string]$FirstBool = 'AND')

        $first = $true

        foreach ($term in $Item) {
            $bool = if ($first) { $FirstBool } else { $Join.ToUpperInvariant() }
            $first = $false

            if ($null -eq $term.Target -and (& $script:PreferenceTargetIsInferred -Term $term)) {
                # An inferred group is no collection: its items are written inline, the first one
                # taking the join the group would have, the rest AND (decision 600).
                & $list -Join 'and' -Item $term.Item -FirstBool $bool
            } elseif ($null -ne $term.Target -and $term.Target.Kind -cne 'securityGroup') {
                $target = $term.Target
                $element = @($script:PreferenceTargetElement.Keys | Where-Object -FilterScript {
                        $script:PreferenceTargetElement[$_] -ceq $target.Kind
                    })[0]
                $pairs = @(
                    & $attribute -Name 'bool' -Value $bool
                    & $attribute -Name 'not' -Value (& $flag -On $term.Not)
                )
                $written = & $script:PreferenceTargetRule[$target.Kind].Write -Field $target.Field

                foreach ($name in $written.Keys) {
                    $pairs += & $attribute -Name $name -Value ([string]$written[$name])
                }

                & $node -Name $element -Child @() -Pair $pairs
            } elseif ($null -ne $term.Target) {
                $target = $term.Target
                $sid = if ([string]::IsNullOrEmpty($target.Group.Sid)) { '' } else { $target.Group.Sid }
                $user = $target.GroupMemberObjectType -ceq 'user'
                & $node -Name 'FilterGroup' -Child @() -Pair @(
                    & $attribute -Name 'bool' -Value $bool
                    & $attribute -Name 'not' -Value (& $flag -On $term.Not)
                    & $attribute -Name 'name' -Value $target.Group.Name
                    & $attribute -Name 'sid' -Value $sid
                    & $attribute -Name 'userContext' -Value (& $flag -On $user)
                    & $attribute -Name 'primaryGroup' -Value (& $flag -On $target.MustBeObjectsPrimaryGroup)
                    & $attribute -Name 'localGroup' -Value '0'
                )
            } else {
                $children = @(& $list -Join $term.Join -Item $term.Item)
                & $node -Name 'FilterCollection' -Child $children -Pair @(
                    & $attribute -Name 'bool' -Value $bool
                    & $attribute -Name 'not' -Value (& $flag -On $term.Not)
                )
            }
        }
    }

    $children = @(& $list -Join $ItemTarget.Join -Item $ItemTarget.Item)

    if ($ItemTarget.ApplyOnce) {
        $children += & $node -Name 'FilterRunOnce' -Child @() -Pair @(
            & $attribute -Name 'hidden' -Value '1'
            & $attribute -Name 'not' -Value '0'
            & $attribute -Name 'bool' -Value 'AND'
            & $attribute -Name 'id' -Value $RunOnceId
        )
    }

    if ($children.Count -gt 0) {
        & $node -Name 'Filters' -Pair @() -Child $children
    }
}

# Every SID a preference file's targets name, for the snapshot's lookup: read leniently, since a
# GPO no definition manages is never refused for what its targets hold.
$script:PreferenceTargetSid = {
    [CmdletBinding()]
    param ([object]$Node)

    foreach ($child in @($Node.Child)) {
        if ($child.Name -cin 'FilterGroup', 'FilterUser') {
            $sid = & $script:PreferenceTargetValue -Node $child -Name 'sid'

            if ($sid -is [string] -and $sid -match $script:PreferenceTargetSidPattern) {
                $sid.ToUpperInvariant()
            }
        }

        & $script:PreferenceTargetSid -Node $child
    }
}

# Every target a GPO definition's content declares, each item's preferenceTargets on either side in
# turn (decision 486): read leniently, since load refuses what is malformed.
$script:PreferenceTargetDeclaredEntry = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]

    foreach ($side in 'computer', 'user') {
        $block = $Content[$side]
        $preferences = if ($block -is $map) { $block['preferences'] } else { $null }

        foreach ($items in @(if ($preferences -is $map) { $preferences.Values })) {
            foreach ($item in @(if ($items -is [System.Collections.IList]) { $items })) {
                if ($item -is $map -and $item['preferenceTargets'] -is $map) {
                    foreach ($target in $item['preferenceTargets'].Values) {
                        $target
                    }
                }
            }
        }
    }
}

# Every SID a GPO definition's content declares in preference targets, for plan's lookup: read
# leniently, since load refuses what is malformed.
$script:PreferenceTargetDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($target in @(& $script:PreferenceTargetDeclaredEntry -Content $Content)) {
        $principal = $null

        if ($target -is [System.Collections.IDictionary] -and
            $target['securityGroup'] -is [System.Collections.IDictionary]) {
            $principal = $target['securityGroup']['group']
        } elseif ($target -is [System.Collections.IDictionary]) {
            # A user target's principal (project decision 225).
            $principal = $target['user']
        }

        if ($principal -is [System.Collections.IDictionary]) {
            $sid = $principal['sid']

            if ($sid -is [string] -and $sid -match $script:PreferenceTargetSidPattern) {
                $sid.ToUpperInvariant()
            }
        }
    }
}

# Every preference file a Group Policy template holds whose items carry targets: the Common-tab
# types, then each preference setting's file per side (decision 205).
$script:PreferenceTargetFile = {
    [CmdletBinding()]
    param ([object]$Template)

    $names = @(
        'UserDrives', 'MachineRegistryXml', 'UserRegistryXml', 'MachineFilesXml', 'UserFilesXml',
        'MachineFoldersXml', 'UserFoldersXml', 'MachineShortcutsXml', 'UserShortcutsXml',
        'MachineScheduledTasksXml', 'UserScheduledTasksXml', 'MachineGroupsXml', 'UserGroupsXml'
    ) + @(foreach ($row in $script:PreferenceSettingData.types) {
            foreach ($side in $row.sides) { "$side$($row.type)Xml" }
        })

    foreach ($name in @(if ($null -ne $Template) { $names })) {
        $held = $Template.PSObject.Properties[$name]

        if ($null -ne $held -and $null -ne $held.Value) {
            $held.Value
        }
    }
}

# An OU or site a target names, as { Kind, Name, Label }: Kind distinguishedName or site, the
# snapshot's ScopePresence key (decision 295).
$script:PreferenceTargetPlace = {
    [CmdletBinding()]
    param ([string]$Kind, [string]$Name)

    $label = if ($Kind -ceq 'site') { 'site' } else { 'organizational unit' }
    [pscustomobject]@{ Kind = $Kind; Name = $Name; Label = $label }
}

# Every OU and site a preference item's targets name, as places, for the snapshot's read and
# import's check (decision 295): read leniently, as the SIDs are.
$script:PreferenceTargetScope = {
    [CmdletBinding()]
    param ([object]$Node)

    foreach ($child in @($Node.Child)) {
        if ($child.Name -cin 'FilterOrgUnit', 'FilterSite') {
            $name = & $script:PreferenceTargetValue -Node $child -Name 'name'

            if ($name -is [string] -and $name.Length -gt 0) {
                $kind = if ($child.Name -ceq 'FilterSite') { 'site' } else { 'distinguishedName' }
                & $script:PreferenceTargetPlace -Kind $kind -Name $name
            }
        }

        & $script:PreferenceTargetScope -Node $child
    }
}

# Every OU and site a GPO definition's content declares in preference targets, as places, for
# plan's read: read leniently, since load refuses what is malformed.
$script:PreferenceTargetDeclaredScope = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]

    foreach ($target in @(& $script:PreferenceTargetDeclaredEntry -Content $Content)) {
        if ($target -is $map -and $target['organizationalUnit'] -is $map -and
            $target['organizationalUnit']['distinguishedName'] -is [string]) {
            $dn = $target['organizationalUnit']['distinguishedName']
            & $script:PreferenceTargetPlace -Kind 'distinguishedName' -Name $dn
        } elseif ($target -is $map -and $target['site'] -is [string]) {
            & $script:PreferenceTargetPlace -Kind 'site' -Name $target['site']
        }
    }
}

# Why a target naming an OU or site the domain does not hold is refused (decision 295).
$script:PreferenceTargetMissing = 'a target matching nothing sends the item to no one'

# Decision 295: a place the domain does not hold is refused, naming Where; Presence is the
# snapshot's ScopePresence, by kind then name.
$script:PreferenceTargetPresent = {
    [CmdletBinding()]
    param ([object]$Place, [System.Collections.IDictionary]$Presence, [string]$Where)

    $known = if ($null -ne $Presence) { $Presence[$Place.Kind] } else { $null }

    if ($null -eq $known -or -not $known.ContainsKey($Place.Name)) {
        $text = "No scope lookup result for $($Place.Label) '$($Place.Name)'"
        throw [GpoHammerException]::new(
            $text, 'Precondition', $script:PreferenceTargetAdr, 'pref.guard-lookup', $null)
    }

    if (-not $known[$Place.Name]) {
        $text = "$Where targets $($Place.Label) '$($Place.Name)', which the domain does not hold;" +
        " $($script:PreferenceTargetMissing)"
        throw [GpoHammerException]::new(
            $text, 'Precondition', $script:PreferenceTargetAdr, 'pref.scope-missing', $null)
    }
}

# Decision 295 on import: every OU and site a template's preference items target, held by the
# domain, as decision 145 refuses a dead group.
$script:PreferenceTargetHeld = {
    [CmdletBinding()]
    param ([object]$Template, [System.Collections.IDictionary]$Presence)

    foreach ($file in @(& $script:PreferenceTargetFile -Template $Template)) {
        foreach ($item in @($file.Item)) {
            foreach ($place in @(& $script:PreferenceTargetScope -Node $item.Node)) {
                $where = "Preference file '$($file.Path)' item $($item.Position)"
                & $script:PreferenceTargetPresent -Place $place -Presence $Presence -Where $where
            }
        }
    }
}

# A target's principal, the group or user it names, as { Sid, Name, Label }; $null for a kind that
# names none (decisions 140, 225).
$script:PreferenceTargetPrincipal = {
    [CmdletBinding()]
    param ([object]$Target)

    if ($Target.Kind -ceq 'securityGroup') {
        [pscustomobject]@{ Sid = $Target.Group.Sid; Name = $Target.Group.Name; Label = 'group' }
    } elseif ($Target.Kind -ceq 'user') {
        $sid = if ($Target.Field.Contains('sid')) { $Target.Field['sid'] } else { $null }
        [pscustomobject]@{ Sid = $sid; Name = $Target.Field['name']; Label = 'user' }
    }
}

# ADR-0009 rule 4 on an item's declared targets (decision 145): each group or user with a SID is
# named as the directory names it, and a dead one is refused, never stripped. Decision 295: an OU
# or site the domain does not hold is refused too.
$script:PreferenceTargetCheck = {
    [CmdletBinding()]
    param (
        [object[]]$Target,
        [System.Collections.IDictionary]$NtAccountName,
        [System.Collections.IDictionary]$ScopePresence,
        [string]$Part
    )

    foreach ($one in $Target) {
        $place = if ($one.Kind -ceq 'organizationalUnit') {
            & $script:PreferenceTargetPlace -Kind 'distinguishedName' -Name $one.Field['distinguishedName']
        } elseif ($one.Kind -ceq 'site') {
            & $script:PreferenceTargetPlace -Kind 'site' -Name $one.Field
        }

        if ($null -ne $place) {
            & $script:PreferenceTargetPresent -Place $place -Presence $ScopePresence -Where "$Part.$($one.Name)"
        }

        $principal = & $script:PreferenceTargetPrincipal -Target $one
        $sid = if ($null -ne $principal) { $principal.Sid } else { $null }

        if (-not [string]::IsNullOrEmpty($sid)) {
            if (-not $NtAccountName.Contains($sid)) {
                $text = "No name lookup result for $sid"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:PreferenceTargetPrincipalAdr, 'pref.guard-lookup', $null)
            }

            $known = $NtAccountName[$sid]
            $label = $principal.Label

            if ([string]::IsNullOrEmpty($known)) {
                $text = "$Part.$($one.Name): $label $sid resolves to no account; $($script:PreferenceTargetDead)"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:PreferenceTargetPrincipalAdr, 'pref.sid-unresolved', $null)
            }

            if (-not [string]::Equals($known, $principal.Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                $text = "$Part.$($one.Name): $label $sid is named '$known', the declaration says" +
                " '$($principal.Name)'"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:PreferenceTargetPrincipalAdr, 'pref.guard-sid-name', $null)
            }
        }
    }
}

# A list's terms with each group and user named as the directory names it; a dead one is refused.
$script:PreferenceTargetRename = {
    [CmdletBinding()]
    param ([object[]]$Item, [System.Collections.IDictionary]$Names, [string]$Where)

    $adr = $script:PreferenceTargetPrincipalAdr

    foreach ($term in $Item) {
        if ($null -ne $term.Target) {
            $target = $term.Target
            $principal = & $script:PreferenceTargetPrincipal -Target $target
            $renamed = $target

            if ($null -ne $principal) {
                $account = $principal.Name

                if (-not [string]::IsNullOrEmpty($principal.Sid)) {
                    $sid = $principal.Sid

                    if (-not $Names.Contains($sid)) {
                        throw [GpoHammerException]::new(
                            "No name lookup result for $sid", 'Precondition', $adr, 'pref.guard-lookup', $null)
                    }

                    $account = $Names[$sid]

                    if ([string]::IsNullOrEmpty($account)) {
                        $text = "$Where targets $($principal.Label) $sid ('$($principal.Name)'), which" +
                        " resolves to no account; $($script:PreferenceTargetDead)"
                        throw [GpoHammerException]::new($text, 'Precondition', $adr, 'pref.sid-unresolved', $null)
                    }
                }

                if ($target.Kind -ceq 'securityGroup') {
                    $targetArgs = @{
                        Name       = $null
                        Sid        = $target.Group.Sid
                        Account    = $account
                        MemberType = $target.GroupMemberObjectType
                        Primary    = $target.MustBeObjectsPrimaryGroup
                    }
                    $renamed = & $script:PreferenceTargetNew @targetArgs
                } else {
                    $field = & $script:PreferenceTargetUserField -Sid $principal.Sid -Account $account
                    $renamed = & $script:PreferenceTargetKindNew -Name $null -Kind 'user' -Field $field
                }
            }

            & $script:PreferenceTargetTerm -Not $term.Not -Target $renamed -Join $null -Item @()
        } else {
            $inner = @(& $script:PreferenceTargetRename -Item $term.Item -Names $Names -Where $Where)
            $groupArgs = @{
                Not      = $term.Not
                Target   = $null
                Join     = $term.Join
                Item     = $inner
                Inferred = (& $script:PreferenceTargetIsInferred -Term $term)
            }
            & $script:PreferenceTargetTerm @groupArgs
        }
    }
}

# A held item's targets with each group named as the directory names it, for import (decision 145):
# a dead group is refused, never stripped.
$script:PreferenceTargetNamed = {
    [CmdletBinding()]
    param ([object]$ItemTarget, [System.Collections.IDictionary]$NtAccountName, [string]$Where)

    $items = @(& $script:PreferenceTargetRename -Item $ItemTarget.Item -Names $NtAccountName -Where $Where)
    $itemArgs = @{
        Join      = $ItemTarget.Join
        Item      = $items
        ApplyOnce = $ItemTarget.ApplyOnce
        Hidden    = $ItemTarget.Hidden
    }
    & $script:PreferenceTargetItem @itemArgs
}


function Get-PreferenceTarget {
    <#
        .SYNOPSIS
            Reads the preference targets a preference item holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceItemTarget for the item's Filters element: Join (and or
            or) and Item, its top-level list of GpoHammer.PreferenceTargetTerm (Not, and Target, a
            GpoHammer.PreferenceTarget with Name null, or Join and Item for a collection); ApplyOnce,
            true when a FilterRunOnce stands anywhere at the top level (project decision 141); and
            Hidden, every other top-level target with hidden="1", left for the item's preference
            type (decision 143). An item with no Filters element has an empty list.

            Refused, Category Codec, naming the item: a second Filters element or one with
            attributes or comments; a FilterRunOnce not as GPMC writes it or twice; a target kind
            other than a security group or a collection (decision 137); a join neither AND nor OR
            (a first join is ignored and a mixed list read as its AND runs, decision 598); a
            hidden target in a collection; an
            empty collection; and a security group target with an attribute or child not captured,
            localGroup other than 0, no group, or a sid that is not a SID (decision 140).

        .PARAMETER Node
            The preference item's node, a GpoHammer.PreferenceNode.

        .PARAMETER Where
            How a refusal names the item, for example "Preference file '<path>' drive map 3".

        .EXAMPLE
            $targets = Get-PreferenceTarget -Node $item.Node -Where "drive map $($item.Position)"

            Reads one drive map's targets.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceItemTarget')]
    param (
        # The preference item's node.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceNode')]
        [object]$Node,

        # How a refusal names the item.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Where
    )

    process {
        $filters = @($Node.Child | Where-Object -FilterScript { $_.Name -ceq 'Filters' })

        if ($filters.Count -gt 1) {
            & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-filters' -Text (
                'has two Filters elements; GPMC writes one'
            )
        }

        $visible = [System.Collections.Generic.List[object]]::new()
        $hidden = [System.Collections.Generic.List[object]]::new()
        $applyOnce = $false

        if ($filters.Count -eq 1) {
            if (@($filters[0].Attribute).Count -gt 0) {
                & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-filters' -Text (
                    'has a Filters element with attributes, which none captured has')
            }

            foreach ($child in $filters[0].Child) {
                $hiddenValue = & $script:PreferenceTargetValue -Node $child -Name 'hidden'

                if ($child.Name -ceq 'FilterRunOnce') {
                    $written = @($child.Attribute | ForEach-Object -Process { $_.Name }) | Sort-Object
                    $expected = @($script:PreferenceTargetRunOnceAttribute) | Sort-Object
                    $id = & $script:PreferenceTargetValue -Node $child -Name 'id'
                    $shaped = ($written -join ',') -ceq ($expected -join ',') -and $hiddenValue -ceq '1' -and
                    (& $script:PreferenceTargetValue -Node $child -Name 'not') -ceq '0' -and
                    (& $script:PreferenceTargetValue -Node $child -Name 'bool') -ceq 'AND' -and
                    $id -cmatch $script:PreferenceTargetGuidPattern -and @($child.Child).Count -eq 0

                    if (-not $shaped) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-run-once' -Text (
                            'has apply once (FilterRunOnce) not as GPMC writes it: hidden 1, not 0, bool AND' +
                            ' and a braced GUID id')
                    }

                    if ($applyOnce) {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-run-once' -Text (
                            'has apply once twice'
                        )
                    }

                    $applyOnce = $true
                } elseif ($child.Name -ceq '#comment') {
                    & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-filters' -Text (
                        'has a comment among its preference targets, which none captured has')
                } elseif ($null -ne $hiddenValue) {
                    if ($hiddenValue -cne '1') {
                        & $script:PreferenceTargetHeldRefusal -Where $Where -Code 'pref.target-hidden' -Text (
                            "has preference target '$($child.Name)' with hidden '$hiddenValue', which is not 1")
                    }

                    $hidden.Add($child)
                } else {
                    $visible.Add($child)
                }
            }
        }

        $list = & $script:PreferenceTargetHeldList -Node $visible.ToArray() -Where $Where
        $itemArgs = @{ Join = $list.Join; Item = $list.Item; ApplyOnce = $applyOnce; Hidden = $hidden.ToArray() }
        & $script:PreferenceTargetItem @itemArgs
    }
}


function New-PreferenceTarget {
    <#
        .SYNOPSIS
            Builds a preference item's named preference targets from its preferenceTargets.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceTarget per entry, in order: Name, Kind (securityGroup),
            Group (Sid, or null for a group GPMC holds by name alone, and Name),
            GroupMemberObjectType (user or computer) and MustBeObjectsPrimaryGroup (project decisions
            136, 140 and 486).

            Refused, Category Schema, naming the target by its path: a name that is not
            [A-Za-z_][A-Za-z0-9_]*, or that differs from another only in case; an entry that is
            not a map holding one kind; a kind not built (decision 137); a field missing or not
            listed; a group that is not { sid, name } or { name }; a SID that is not one; a
            groupMemberObjectType other than user or computer; and a mustBeObjectsPrimaryGroup
            that is not true or false.

        .PARAMETER Content
            The item's preferenceTargets map.

        .PARAMETER Part
            Its path, for example user.preferences.driveMaps[3].preferenceTargets.

        .EXAMPLE
            $named = @(New-PreferenceTarget -Content $driveMap['preferenceTargets'] -Part $part)

            Builds the targets the drive map's targets: may name.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceTarget')]
    param (
        # The item's preferenceTargets map.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its path in the definition.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Part
    )

    process {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($key in $Content.Keys) {
            $name = [string]$key
            $where = "$Part.$name"
            $declaredRefuse = {
                param ([string]$Text)

                & $script:PreferenceTargetDeclaredRefusal -Where $where -Text $Text
            }

            if ($name -cnotmatch $script:PreferenceTargetNamePattern) {
                & $declaredRefuse -Text (
                    'is not a target name: a letter or _, then letters, digits or _')
            }

            if (-not $seen.Add($name)) {
                & $declaredRefuse -Text 'differs from another target name only in case'
            }

            $entry = $Content[$key]

            if ($entry -isnot [System.Collections.IDictionary] -or $entry.Count -ne 1) {
                & $declaredRefuse -Text 'is not a map holding its kind, one key, such as securityGroup'
            }

            $kind = [string]@($entry.Keys)[0]

            if ($kind -cnotin $script:PreferenceTargetKind) {
                & $declaredRefuse -Text (
                    "is a '$kind' target, which is not built yet: only" +
                    " $($script:PreferenceTargetKind -join ', ') are")
            }

            if ($kind -cne 'securityGroup') {
                $field = & $script:PreferenceTargetRule[$kind].Declare -Value $entry[$kind] -Where $where
                & $script:PreferenceTargetKindNew -Name $name -Kind $kind -Field $field
                continue
            }

            $fields = $entry[$kind]

            if ($fields -isnot [System.Collections.IDictionary]) {
                & $declaredRefuse -Text "has a $kind that is not a map"
            }

            foreach ($field in $fields.Keys) {
                if ([string]$field -cnotin $script:PreferenceTargetGroupField) {
                    & $declaredRefuse -Text "has field '$field', which a security group target does not have"
                }
            }

            foreach ($field in $script:PreferenceTargetGroupField) {
                if (-not $fields.Contains($field)) {
                    & $declaredRefuse -Text "has no $field; every field of a security group target is stated"
                }
            }

            $group = $fields['group']
            $groupKeys = @(if ($group -is [System.Collections.IDictionary]) { $group.Keys })
            $shaped = $group -is [System.Collections.IDictionary] -and $group.Contains('name') -and
            @($groupKeys | Where-Object -FilterScript { [string]$_ -cnotin 'sid', 'name' }).Count -eq 0

            if (-not $shaped) {
                & $declaredRefuse -Text 'has a group that is not { sid, name } or { name }'
            }

            $account = $group['name']

            if ($account -isnot [string] -or $account.Length -eq 0) {
                & $declaredRefuse -Text "has a group named '$account', which is not a name"
            }

            $sid = $null

            if ($group.Contains('sid')) {
                $sid = $group['sid']

                if ($sid -isnot [string] -or $sid -notmatch $script:PreferenceTargetSidPattern) {
                    & $declaredRefuse -Text "has group SID '$sid', which is not a SID"
                }

                $sid = $sid.ToUpperInvariant()
            }

            $memberType = $fields['groupMemberObjectType']

            if ($memberType -isnot [string] -or $memberType -cnotin 'user', 'computer') {
                & $declaredRefuse -Text "has groupMemberObjectType '$memberType', which is not user or computer"
            }

            $primary = $fields['mustBeObjectsPrimaryGroup']

            if ($primary -isnot [bool]) {
                & $declaredRefuse -Text "has mustBeObjectsPrimaryGroup '$primary', which is not true or false"
            }

            $targetArgs = @{
                Name       = $name
                Sid        = $sid
                Account    = $account
                MemberType = $memberType
                Primary    = $primary
            }
            & $script:PreferenceTargetNew @targetArgs
        }
    }
}


function ConvertFrom-PreferenceTarget {
    <#
        .SYNOPSIS
            Reads a preference item's targets: expression over its own named preference targets.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceItemTarget, in the shape Get-PreferenceTarget reads, each
            target the named GpoHammer.PreferenceTarget it names, Hidden empty. The expression joins
            names with -and and -or, negates one with -not, and groups with parentheses, which are a
            collection, (hrStaff) a collection of one (project decisions 134, 138 and 144).
            Operators match ignoring case, as PowerShell's do; names match ignoring case, as they
            are unique. An empty expression is no targets. The text is parsed here, never run.

            Refused, Category Schema, naming the item: an expression that is not text, is blank but
            not empty, or does not parse; -and and -or mixed in one list without parentheses
            (decision 134); -not twice in a row; an operator other than -and, -or and -not; a name
            the item does not declare.

        .PARAMETER Expression
            The item's targets: text.

        .PARAMETER PreferenceTarget
            The item's named targets, from New-PreferenceTarget.

        .PARAMETER ApplyOnce
            The item's applyOnce option (decision 129).

        .PARAMETER Where
            How a refusal names the item, for example user.preferences.driveMaps[3].

        .PARAMETER Part
            The item's preferenceTargets path, as a refusal names it.

        .EXAMPLE
            $targets = ConvertFrom-PreferenceTarget -Expression 'hr -and -not (temps -or interns)' @named

            Reads one item's targets.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceItemTarget')]
    param (
        # The item's targets: text.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Expression,

        # The item's named targets.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceTarget')]
        [object[]]$PreferenceTarget,

        # The item's applyOnce option.
        [Parameter(Mandatory)]
        [bool]$ApplyOnce,

        # How a refusal names the item.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Where,

        # The item's preferenceTargets path.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Part
    )

    process {
        if ($Expression -isnot [string]) {
            & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                "has targets that are not text; no targets is written targets: ''")
        }

        $items = @()
        $join = 'and'

        if ($Expression.Length -gt 0) {
            $tokens = [System.Collections.Generic.List[string]]::new()

            foreach ($match in [regex]::Matches($Expression, '[()]|[^\s()]+')) {
                $text = $match.Value

                if ($text.StartsWith('-')) {
                    if ($text -notin '-and', '-or', '-not') {
                        & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                            "has targets '$Expression' with operator '$text'; only -and, -or and -not are")
                    }

                    $text = $text.ToLowerInvariant()
                }

                $tokens.Add($text)
            }

            if ($tokens.Count -eq 0) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has blank targets; no targets is written targets: ''")
            }

            $named = [System.Collections.Generic.Dictionary[string, object]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)

            foreach ($target in $PreferenceTarget) {
                $named[$target.Name] = $target
            }

            $state = [pscustomobject]@{
                Token = $tokens.ToArray()
                Index = 0
                Named = $named
                Where = $Where
                Text  = $Expression
                Part  = $Part
            }
            $list = & $script:PreferenceTargetParseList -State $state

            if ($state.Index -lt $state.Token.Count) {
                & $script:PreferenceTargetDeclaredRefusal -Where $Where -Text (
                    "has targets '$Expression' with '$($state.Token[$state.Index])' where -and, -or or the end" +
                    ' belongs')
            }

            $items = $list.Item
            $join = $list.Join
        }

        & $script:PreferenceTargetItem -Join $join -Item $items -ApplyOnce $ApplyOnce -Hidden @()
    }
}


function ConvertTo-PreferenceTarget {
    <#
        .SYNOPSIS
            Turns held preference targets into named preferenceTargets and each item's targets:
            expression, as import writes them; import calls it once per item (decision 486).

        .DESCRIPTION
            Emits one GpoHammer.PreferenceTargetContent: Content, an ordered map of the named targets
            in the order first met, each in the schema's shape, and Expression, each item's
            targets: text in the order given ('' for none).

            A target is one condition: the same group, member object type and primary group is one
            name however many items use it. Its name is derived as project decision 136 says: the
            group's account name with its domain dropped, each character not a letter, digit or _
            turned into _, and _ put first before a digit. Where conditions of different groups
            derive one name, ignoring case, each takes its domain as a prefix; a name still taken
            gets _2, _3 and so on, as the same group with other fields does.

        .PARAMETER ItemTarget
            Each item's targets, in order, from Get-PreferenceTarget, each group named as the
            directory names it.

        .EXAMPLE
            $converted = ConvertTo-PreferenceTarget -ItemTarget @($maps | ForEach-Object -MemberName Target)

            Returns the targets named across the drive maps given; import passes one item at a time.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceTargetContent')]
    param (
        # Each item's targets, in order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceItemTarget')]
        [object[]]$ItemTarget
    )

    process {
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $ordinal = [System.StringComparer]::Ordinal
        $conditions = [System.Collections.Generic.List[object]]::new()
        $byCondition = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
        $clean = { param ([string]$Text) [regex]::Replace($Text, '[^A-Za-z0-9_]', '_') }

        foreach ($one in $ItemTarget) {
            foreach ($target in @(& $script:PreferenceTargetLeaf -Item $one.Item)) {
                $key = & $script:PreferenceTargetCondition -Target $target

                if (-not $byCondition.ContainsKey($key)) {
                    $principal = & $script:PreferenceTargetPrincipal -Target $target
                    $domain = ''
                    $identity = $key

                    if ($null -ne $principal) {
                        # A group or user is named for its account, its domain dropped (decision 136).
                        $account = $principal.Name
                        $slash = $account.LastIndexOf('\')
                        $domain = if ($slash -ge 0) { & $clean -Text $account.Substring(0, $slash) } else { '' }
                        $base = & $clean -Text $account.Substring($slash + 1)
                        $identity = $principal.Sid

                        if ([string]::IsNullOrEmpty($identity)) {
                            $identity = "name:$account"
                        }
                    } else {
                        # Any other kind is named for what it matches (PRD-0015).
                        $rule = $script:PreferenceTargetRule[$target.Kind]
                        $base = & $clean -Text (& $rule.Base -Field $target.Field)

                        if ($base.Length -eq 0) {
                            $base = $target.Kind
                        }
                    }

                    $entry = [pscustomobject]@{
                        Key      = $key
                        Target   = $target
                        Domain   = $domain
                        Base     = $base
                        Identity = $identity
                        Name     = $null
                    }
                    $byCondition[$key] = $entry
                    $conditions.Add($entry)
                }
            }
        }

        $groups = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

        foreach ($entry in $conditions) {
            if (-not $groups.ContainsKey($entry.Base)) {
                $groups[$entry.Base] = [System.Collections.Generic.List[object]]::new()
            }

            $groups[$entry.Base].Add($entry)
        }

        $taken = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

        foreach ($entry in $conditions) {
            $clash = $groups[$entry.Base]
            $principals = @($clash | ForEach-Object -Process { $_.Identity } | Sort-Object -Unique)
            $candidate = $entry.Base

            if ($principals.Count -gt 1 -and $entry.Domain.Length -gt 0) {
                $candidate = "$($entry.Domain)_$($entry.Base)"
            }

            if ($candidate -cmatch '^[0-9]') {
                $candidate = "_$candidate"
            }

            $name = $candidate
            $number = 1

            while (-not $taken.Add($name)) {
                $number++
                $name = "${candidate}_$number"
            }

            $entry.Name = $name
        }

        $content = [ordered]@{}

        foreach ($entry in $conditions) {
            $target = $entry.Target

            if ($target.Kind -cne 'securityGroup') {
                $content[$entry.Name] = [ordered]@{ $target.Kind = $target.Field }
                continue
            }

            $group = if ([string]::IsNullOrEmpty($target.Group.Sid)) {
                [ordered]@{ name = $target.Group.Name }
            } else {
                [ordered]@{ sid = $target.Group.Sid; name = $target.Group.Name }
            }
            $content[$entry.Name] = [ordered]@{
                securityGroup = [ordered]@{
                    group                     = $group
                    groupMemberObjectType     = $target.GroupMemberObjectType
                    mustBeObjectsPrimaryGroup = $target.MustBeObjectsPrimaryGroup
                }
            }
        }

        $leaf = {
            param ($Held)

            $byCondition[(& $script:PreferenceTargetCondition -Target $Held)].Name
        }
        $expressions = foreach ($one in $ItemTarget) {
            [string](& $script:PreferenceTargetImportText -Join $one.Join -Item $one.Item -Leaf $leaf)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceTargetContent'
            Content    = $content
            Expression = [string[]]@($expressions)
        }
    }
}
