# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference registry items - PRD-0010, ADR-0011, project decisions 147-151.
#
# The Registry preference type's layer over the preference file codec. A registry item held in a
# Registry file (a Registry item's attributes and its Properties element) and one declared in
# <side>.preferences.registry, in GPMC's words, both become one GpoHammer.PreferenceRegistryItem,
# so the two compare directly. Only what the two Registry probes and a test domain's files captured is
# accepted; anything else is refused by name (docs/reference/live-probes.md, Registry probe and
# Registry probe 02). An item sits at the top of the file or in one registry collection (decision 529;
# PreferenceRegistryCollection.ps1). Targets, apply once and the rest of the Common tab are shared
# with every type (the engine's PreferenceFile.ps1).
#
# A value is declared in its type's natural form (decision 148): a number in decimal or in 0x hex,
# the form being the base GPMC shows it in (displayDecimal); binary as hex, compared by its bytes;
# REG_MULTI_SZ as a list. The default value is valueName (Default), and a key on its own has no
# value fields; a Delete has no valueType or valueData, and a held Delete's type and data, which
# GPMC keeps from before the Delete, are read and ignored (decision 149).

$script:PreferenceRegistryItemAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceRegistryItemType = 'Registry'
$script:PreferenceRegistryItemPart = @{
    Machine = 'computer.preferences.registry'
    User    = 'user.preferences.registry'
}
# Each action: the declared word, Properties' action, and what it adds to the image (the probes).
$script:PreferenceRegistryItemAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = 0 }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = 1 }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = 2 }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = 3 }
)
# Each value type GPMC offers, with its image family: the image is the family plus the action's
# (a key on its own is family 0). Measured in the Registry probes; binary Delete, 18, is inferred.
$script:PreferenceRegistryItemValueType = [ordered]@{
    REG_SZ        = 5
    REG_EXPAND_SZ = 5
    REG_MULTI_SZ  = 5
    REG_DWORD     = 10
    REG_QWORD     = 10
    REG_BINARY    = 15
}
# The hives GPMC offers on the Computer side (Registry probe 02), accepted on both sides (decision 152).
$script:PreferenceRegistryItemHive = @(
    'HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG'
)
# A number's width in hex digits, as GPMC writes it, and its largest value.
$script:PreferenceRegistryItemNumber = @{
    REG_DWORD = [pscustomobject]@{ Digits = 8; Max = [uint64][uint32]::MaxValue }
    REG_QWORD = [pscustomobject]@{ Digits = 16; Max = [uint64]::MaxValue }
}
# What YAML reads an unquoted whole number as, and what import hands on.
$script:PreferenceRegistryItemInteger = @(
    [byte], [sbyte], [int16], [uint16], [int32], [uint32], [int64], [uint64], [System.Numerics.BigInteger]
)
$script:PreferenceRegistryItemDefault = '(Default)'
# The Registry element's attributes captured; GPMC writes them in this order (Registry probe 02).
$script:PreferenceRegistryItemAttribute = @(
    'clsid', 'name', 'status', 'descr', 'image', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'changed', 'uid', 'disabled'
)
# Properties' attributes: every captured item has all of them, in this order.
$script:PreferenceRegistryItemProperty = @(
    'action', 'displayDecimal', 'default', 'hive', 'key', 'name', 'type', 'value'
)
$script:PreferenceRegistryItemField = @(
    'collection', 'action', 'hive', 'keyPath', 'valueName', 'valueType', 'valueData', 'disabled', 'description',
    'options', 'preferenceTargets', 'targets'
)
$script:PreferenceRegistryItemHexPattern = '^0x[0-9A-Fa-f]+$'
$script:PreferenceRegistryItemBinaryPattern = '^([0-9A-Fa-f]{2})*$'
# Hex digits and commas: the text a client reads as bytes whatever the commas (decision 565).
$script:PreferenceRegistryItemBinaryCommaPattern = '^[0-9A-Fa-f,]*$'

# The bytes a client writes for REG_BINARY text with commas, as lower-case hex: each comma reads as a 0,
# an odd length gets a 0 before it, and the text is read two characters at a time (probe X1).
$script:PreferenceRegistryItemBinaryDecoded = {
    [CmdletBinding()]
    param ([string]$Text)

    $digits = $Text.Replace(',', '0')

    if ($digits.Length % 2 -eq 1) {
        $digits = '0' + $digits
    }

    $digits.ToLowerInvariant()
}

# An attribute's value as written, or $null when the node has none.
$script:PreferenceRegistryItemValue = {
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

# A hex number's value, without its 0x, or $null when it does not fit in 64 bits.
$script:PreferenceRegistryItemHex = {
    [CmdletBinding()]
    param ([string]$Text)

    $digits = $Text.Substring(2).TrimStart('0')

    if ($digits.Length -gt 16) {
        $null
    } elseif ($digits.Length -eq 0) {
        [uint64]0
    } else {
        [uint64]::Parse($digits, [System.Globalization.NumberStyles]::AllowHexSpecifier)
    }
}

# The last part of a key's path: the name GPMC gives an item for a key or its default value.
$script:PreferenceRegistryItemLeaf = {
    [CmdletBinding()]
    param ([string]$KeyPath)

    @($KeyPath -split '\\')[-1]
}

# One registry item, in the shape both reads give. Image is the one GPMC writes for its action and
# type (decision 167): the held read gives the held type's, whatever the item holds; for a declared
# one it is the writer's, REG_SZ for a delete.
$script:PreferenceRegistryItemNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = $Field['Image']

    if ($null -eq $image) {
        $family = 0

        if ($null -ne $Field['ValueType']) {
            $family = $script:PreferenceRegistryItemValueType[$Field['ValueType']]
        } elseif ($null -ne $Field['ValueName']) {
            $family = 5
        }

        $action = @($script:PreferenceRegistryItemAction | Where-Object -FilterScript {
                $_.Name -ceq $Field['Action']
            })[0]
        $image = [string]($family + $action.Image)
    }

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.PreferenceRegistryItem'
        Position             = $Position
        Action               = $Field['Action']
        Image                = $image
        Hive                 = $Field['Hive']
        KeyPath              = $Field['KeyPath']
        ValueName            = $Field['ValueName']
        ValueType            = $Field['ValueType']
        ValueData            = $Field['ValueData']
        Disabled             = [bool]$Field['Disabled']
        Description          = $Field['Description']
        StopOnError          = $Field['StopOnError']
        RunAsUser            = $Field['RunAsUser']
        RemoveWhenNotApplied = $Field['RemoveWhenNotApplied']
        ApplyOnce            = $Field['ApplyOnce']
        Target               = $Field['Target']
        Collection           = [string[]]@(if ($null -ne $Field['Collection']) { $Field['Collection'] })
        Rewrite              = $Field['Rewrite']
        Item                 = $Item
    }
}

# A held item with the item attributes Label names set to its values, everything else kept: the
# labels GPMC writes, which apply writes (decision 546). The held item's Rewrite says why.
$script:PreferenceRegistryItemRelabelled = {
    [CmdletBinding()]
    param ([object]$Item, [System.Collections.IDictionary]$Label)

    $node = $Item.Node.PSObject.Copy()
    $node.Attribute = @(foreach ($attribute in $Item.Node.Attribute) {
            if ($Label.Contains($attribute.Name)) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceAttribute'
                    Name       = $attribute.Name
                    Value      = $Label[$attribute.Name]
                }
            } else {
                $attribute
            }
        })
    $kept = $Item.PSObject.Copy()
    $kept.Node = $node

    # The held item mirrors its node's name.
    if ($Label.Contains('name')) {
        $kept.Name = $Label['name']
    }

    $kept
}

# A held item with its Properties element's value attribute set to Data: the plain hex apply writes
# for a REG_BINARY value held with commas (decision 565), or its hive attribute (AttributeName 'hive')
# for a hive held empty (decision 570).
$script:PreferenceRegistryItemWithValue = {
    [CmdletBinding()]
    param ([object]$Item, [string]$Data, [string]$AttributeName = 'value')

    $node = $Item.Node.PSObject.Copy()
    $node.Child = @(foreach ($child in $Item.Node.Child) {
            if ($child.Name -ceq 'Properties') {
                $properties = $child.PSObject.Copy()
                $properties.Attribute = @(foreach ($attribute in $child.Attribute) {
                        if ($attribute.Name -ceq $AttributeName) {
                            [pscustomobject]@{
                                PSTypeName = 'GpoHammer.PreferenceAttribute'
                                Name       = $AttributeName
                                Value      = $Data
                            }
                        } else {
                            $attribute
                        }
                    })
                $properties
            } else {
                $child
            }
        })
    $kept = $Item.PSObject.Copy()
    $kept.Node = $node
    $kept
}

# What a value means (decision 148): a number by its value and the base it is shown in, binary by
# its bytes, any other as it is.
$script:PreferenceRegistryItemDataMeaning = {
    [CmdletBinding()]
    param ([object]$Type, [object]$Data)

    if ($null -eq $Data) {
        $null
    } elseif ($Type -cin 'REG_DWORD', 'REG_QWORD') {
        if ($Data -is [string]) {
            'hex ' + (& $script:PreferenceRegistryItemHex -Text $Data)
        } else {
            'decimal ' + $Data
        }
    } elseif ($Type -ceq 'REG_BINARY') {
        $Data.ToUpperInvariant()
    } else {
        Write-Output -InputObject $Data -NoEnumerate
    }
}

# What a registry item means: every declared field, its value and targets by what they mean, so
# two are equal exactly when they mean the same.
$script:PreferenceRegistryItemMeaning = {
    [CmdletBinding()]
    param ([object]$RegistryItem)

    $fields = [ordered]@{}

    foreach ($name in 'Action', 'Hive', 'KeyPath', 'ValueName', 'ValueType', 'Description', 'StopOnError',
        'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $RegistryItem.$name
    }

    $fields['Collection'] = [string[]]@($RegistryItem.Collection)

    $dataArgs = @{ Type = $RegistryItem.ValueType; Data = $RegistryItem.ValueData }
    $fields['ValueData'] = & $script:PreferenceRegistryItemDataMeaning @dataArgs
    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $RegistryItem.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a registry item: its hive and key, its value name, and its position.
$script:PreferenceRegistryItemSubject = {
    [CmdletBinding()]
    param ([object]$RegistryItem)

    $text = "$($RegistryItem.Hive)\$($RegistryItem.KeyPath)"

    if ($null -ne $RegistryItem.ValueName) {
        $text += " : $($RegistryItem.ValueName)"
    }

    $text += " at $($RegistryItem.Position)"

    if (@($RegistryItem.Collection).Count -gt 0) {
        $text = "$(@($RegistryItem.Collection) -join ' / '): $text"
    }

    $text
}

# A number as GPMC writes it: its digits in upper-case hex, as wide as its type.
$script:PreferenceRegistryItemNumberText = {
    [CmdletBinding()]
    param ([string]$Type, [object]$Data)

    $value = if ($Data -is [string]) { & $script:PreferenceRegistryItemHex -Text $Data } else { [uint64]$Data }
    $value.ToString('X' + $script:PreferenceRegistryItemNumber[$Type].Digits, [cultureinfo]::InvariantCulture)
}

# A new Registry item for a declared registry item, stamped as GPMC stamps an item it saves.
$script:PreferenceRegistryItemNode = {
    [CmdletBinding()]
    param ([object]$RegistryItem, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceRegistryItemType
            })[0].items)[0]
    $action = @($script:PreferenceRegistryItemAction | Where-Object -FilterScript {
            $_.Name -ceq $RegistryItem.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }

    $leaf = & $script:PreferenceRegistryItemLeaf -KeyPath $RegistryItem.KeyPath
    $isDefault = $RegistryItem.ValueName -ceq $script:PreferenceRegistryItemDefault
    $name = $leaf
    $status = $leaf
    $valueName = ''

    if ($isDefault) {
        $status = $script:PreferenceRegistryItemDefault
    } elseif ($null -ne $RegistryItem.ValueName) {
        $name = $RegistryItem.ValueName
        $status = $RegistryItem.ValueName
        $valueName = $RegistryItem.ValueName
    }

    # A key on its own and a Delete are written as GPMC writes them with REG_SZ left picked.
    $type = 'REG_SZ'
    $family = 0
    $data = ''
    $display = '0'
    $values = $null

    if ($null -ne $RegistryItem.ValueName) {
        $family = 5
    }

    if ($null -ne $RegistryItem.ValueType) {
        $type = $RegistryItem.ValueType
        $family = $script:PreferenceRegistryItemValueType[$type]

        if ($type -cin 'REG_DWORD', 'REG_QWORD') {
            $data = & $script:PreferenceRegistryItemNumberText -Type $type -Data $RegistryItem.ValueData
            $display = if ($RegistryItem.ValueData -is [string]) { '0' } else { '1' }
        } elseif ($type -ceq 'REG_MULTI_SZ') {
            $data = @($RegistryItem.ValueData) -join ' '
            $values = [pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceNode'
                Name       = 'Values'
                Attribute  = @()
                Text       = $null
                Child      = @(foreach ($line in @($RegistryItem.ValueData)) {
                        [pscustomobject]@{
                            PSTypeName = 'GpoHammer.PreferenceNode'
                            Name       = 'Value'
                            Attribute  = @()
                            Text       = $line
                            Child      = @()
                        }
                    })
            }
        } else {
            $data = $RegistryItem.ValueData
        }
    }

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'status' -Value $status))
    $itemAttributes.Add((& $attribute -Name 'image' -Value ([string]($family + $action.Image))))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $RegistryItem)) {
        $itemAttributes.Add($common)
    }

    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    $properties = @(
        & $attribute -Name 'action' -Value $action.Code
        & $attribute -Name 'displayDecimal' -Value $display
        & $attribute -Name 'default' -Value $(if ($isDefault) { '1' } else { '0' })
        & $attribute -Name 'hive' -Value $RegistryItem.Hive
        & $attribute -Name 'key' -Value $RegistryItem.KeyPath
        & $attribute -Name 'name' -Value $valueName
        & $attribute -Name 'type' -Value $type
        & $attribute -Name 'value' -Value $data
    )

    $children = [System.Collections.Generic.List[object]]::new()
    $children.Add([pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = 'Properties'
            Attribute  = $properties
            Text       = $null
            Child      = @(if ($null -ne $values) { $values })
        })

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $RegistryItem.Target -RunOnceId $runOnceId

    if ($null -ne $filters) {
        $children.Add($filters)
    }

    $node = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $kind.element
        Attribute  = $itemAttributes.ToArray()
        Text       = $null
        Child      = $children.ToArray()
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $RegistryItem.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Collection = [string[]]@($RegistryItem.Collection)
        Node       = $node
    }
}

# A held value's data in its declared form, or a refusal: a number in decimal, or in lower-case hex
# with no leading zeros when GPMC shows it in hex; binary as written; REG_MULTI_SZ as its Values.
$script:PreferenceRegistryItemHeldData = {
    [CmdletBinding()]
    param ([string]$Type, [string]$Value, [string]$Display, [object]$Values, [scriptblock]$Refuse)

    if ($Type -cne 'REG_MULTI_SZ' -and $null -ne $Values) {
        & $Refuse -Code 'regitem.values' -Text (
            "holds Values with type $Type; GPMC writes them for REG_MULTI_SZ alone")
    }

    if ($Type -cin 'REG_DWORD', 'REG_QWORD') {
        $digits = $script:PreferenceRegistryItemNumber[$Type].Digits

        if ($Value -cnotmatch "^[0-9A-F]{$digits}$") {
            & $Refuse -Code 'regitem.number' -Text (
                "has $Type value '$Value'; GPMC writes $digits upper-case hex digits")
        }

        $number = [uint64]::Parse($Value, [System.Globalization.NumberStyles]::AllowHexSpecifier)

        if ($Display -ceq '1') {
            $number
        } else {
            '0x' + $number.ToString('x', [cultureinfo]::InvariantCulture)
        }
    } elseif ($Type -ceq 'REG_BINARY') {
        if ($Value -cmatch $script:PreferenceRegistryItemBinaryCommaPattern -and $Value.Contains(',')) {
            & $script:PreferenceRegistryItemBinaryDecoded -Text $Value
        } else {
            if ($Value -cnotmatch $script:PreferenceRegistryItemBinaryPattern) {
                & $Refuse -Code 'regitem.binary' -Text "has REG_BINARY value '$Value', which is not hex bytes"
            }

            $Value
        }
    } elseif ($Type -ceq 'REG_MULTI_SZ') {
        $lines = [System.Collections.Generic.List[string]]::new()

        foreach ($child in @(if ($null -ne $Values) { $Values.Child })) {
            if ($child.Name -cne 'Value' -or @($child.Attribute).Count -gt 0 -or @($child.Child).Count -gt 0) {
                & $Refuse -Code 'regitem.values' -Text (
                    "holds a Values element GPMC does not write (a '$($child.Name)')")
            }

            $lines.Add([string]$child.Text)
        }

        if (($lines -join ' ') -cne $Value) {
            & $Refuse -Code 'regitem.values' -Text (
                "has REG_MULTI_SZ value '$Value', which is not its Values joined by spaces")
        }

        Write-Output -InputObject ([string[]]$lines.ToArray()) -NoEnumerate
    } else {
        $Value
    }
}

# A declared value's data, checked against its type (decision 148), or a refusal.
$script:PreferenceRegistryItemDeclaredData = {
    [CmdletBinding()]
    param ([string]$Type, [object]$Data, [scriptblock]$DeclaredRefuse)

    if ($Type -cin 'REG_DWORD', 'REG_QWORD') {
        $max = $script:PreferenceRegistryItemNumber[$Type].Max

        if ($Data -is [string]) {
            if ($Data -cnotmatch $script:PreferenceRegistryItemHexPattern) {
                & $DeclaredRefuse -Text (
                    "has valueData '$Data', which is not a number: write it unquoted in decimal," +
                    ' or in hex with 0x')
            }

            $number = & $script:PreferenceRegistryItemHex -Text $Data

            if ($null -eq $number -or $number -gt $max) {
                & $DeclaredRefuse -Text "has valueData '$Data', which is too large for $Type"
            }

            $Data
        } elseif ($null -ne $Data -and $Data.GetType() -in $script:PreferenceRegistryItemInteger) {
            $big = [System.Numerics.BigInteger]$Data

            if ($big -lt 0) {
                & $DeclaredRefuse -Text "has valueData '$Data', which is negative; $Type is unsigned"
            }

            if ($big -gt $max) {
                & $DeclaredRefuse -Text "has valueData '$Data', which is too large for $Type"
            }

            [uint64]$big
        } else {
            & $DeclaredRefuse -Text (
                "has valueData '$Data', which is not a number: write it unquoted in decimal," +
                ' or in hex with 0x')
        }
    } elseif ($Type -ceq 'REG_BINARY') {
        if ($Data -isnot [string] -or $Data -cnotmatch $script:PreferenceRegistryItemBinaryPattern) {
            & $DeclaredRefuse -Text "has valueData '$Data', which is not hex bytes in quotes, two digits each"
        }

        $Data
    } elseif ($Type -ceq 'REG_MULTI_SZ') {
        $isList = $Data -is [System.Collections.IList] -and @($Data | Where-Object -FilterScript {
                $_ -isnot [string]
            }).Count -eq 0

        if (-not $isList) {
            & $DeclaredRefuse -Text 'has valueData that is not a list of text, which REG_MULTI_SZ is'
        }

        Write-Output -InputObject ([string[]]@($Data)) -NoEnumerate
    } else {
        if ($Data -isnot [string]) {
            & $DeclaredRefuse -Text "has valueData '$Data', which is not text: quote it"
        }

        $Data
    }
}


function Get-PreferenceRegistryItem {
    <#
        .SYNOPSIS
            Reads the preference registry items a Registry preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceRegistryItem per Registry item, in file order: Position,
            Action (create, replace, update, delete), Image (the one GPMC writes for the action and
            the held type, whatever the item holds; decision 167), Hive, KeyPath, ValueName ((Default) for the
            key's default value, null for a key on its own), ValueType and ValueData (null for a key
            on its own and for a Delete), Description (decision 151), StopOnError, RunAsUser,
            RemoveWhenNotApplied, ApplyOnce, Disabled, Target (from Get-PreferenceTarget), Rewrite and Item,
            the GpoHammer.PreferenceItem it was read from. An item whose name or status is not the
            one GPMC writes, a label no client reads, reads as GPMC writes it: Rewrite gives the
            cleanup reason and Item holds GPMC's labels; Rewrite is null otherwise. A number is its
            value when GPMC shows it in decimal, or text in lower-case hex with 0x and no leading
            zeros when in hex; binary is its hex as written, or, written with commas, the bytes a
            client writes for it, with Rewrite saying so (decision 565); REG_MULTI_SZ a list
            (decision 148).

            Only what the Registry probes and a test domain's files captured is read. Refused,
            Category Codec, naming the file and item: an attribute or child not captured; what
            Get-PreferenceTarget refuses; a hidden target (decision 143); a
            Properties attribute missing or not captured; no image; an action, hive, type, default
            or displayDecimal value not captured; a key path that is empty or starts or ends with a
            backslash; a value named (Default) (decision 149); a key on its own with a type or data
            GPMC does not write; data not in GPMC's form for its type; Values on a type but
            REG_MULTI_SZ, or not matching the value; Remove this item when it is no longer applied
            without Replace or with apply once; and userContext, removePolicy, bypassErrors or
            disabled written other than as captured.

        .PARAMETER PreferenceFile
            A Registry preference file, from Get-PreferenceFile.

        .PARAMETER Side
            The side the file is on, Machine or User: it decides the hives GPMC offers.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .EXAMPLE
            $items = @(Get-PreferenceRegistryItem -PreferenceFile $gpt.MachineRegistryXml -Side Machine)

            Reads the registry items a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceRegistryItem')]
    param (
        # The Registry preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # The side the file is on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # SID to name, from the adapter, for import.
        [Parameter()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $file = if ([string]::IsNullOrEmpty($PreferenceFile.Path)) {
            'Preference file'
        } else {
            "Preference file '$($PreferenceFile.Path)'"
        }

        if ($PreferenceFile.Type -cne $script:PreferenceRegistryItemType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Registry file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceRegistryItemAdr,
                'regitem.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            $where = "$file registry item $($item.Position)"
            $node = $item.Node
            $refuseItem = {
                param (
                    [Parameter(Mandatory)]
                    [string]$Code,

                    [string]$Text
                )

                throw [GpoHammerException]::new("$where $Text", 'Codec', $script:PreferenceRegistryItemAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceRegistryItemValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceRegistryItemAttribute) {
                    & $refuseItem -Code 'regitem.attribute' -Text (
                        "has attribute '$($attribute.Name)', which no registry item captured has")
                }
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuseItem -Code 'regitem.element' -Text (
                        "holds a '$($child.Name)', which no registry item captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuseItem -Code 'regitem.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every registry item captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceRegistryItemProperty) {
                    & $refuseItem -Code 'regitem.attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no registry item captured has")
                }
            }

            foreach ($name in $script:PreferenceRegistryItemProperty) {
                # The Registry Wizard leaves default and displayDecimal out (they read as 0).
                if ($name -cin 'displayDecimal', 'default') {
                    continue
                }

                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $refuseItem -Code 'regitem.properties-missing' -Text (
                        "has no Properties attribute '$name'; every registry item captured has it")
                }
            }

            $values = $null

            foreach ($child in $held.Child) {
                if ($child.Name -cne 'Values' -or $null -ne $values) {
                    & $refuseItem -Code 'regitem.element' -Text (
                        "holds a Properties child '$($child.Name)' GPMC does not write")
                }

                $values = $child
            }

            $code = & $value -Of $held -Name 'action'
            $action = @($script:PreferenceRegistryItemAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuseItem -Code 'regitem.action' -Text "has action '$code', which is not C, R, U or D"
            }

            $action = $action[0]
            $isDelete = $action.Name -ceq 'delete'
            $hive = & $value -Of $held -Name 'hive'
            $emptyHive = $hive -ceq '' -and $Side -ceq 'Machine'

            # Decision 570: a client reads an empty hive on the Computer side as HKEY_CURRENT_USER.
            if ($emptyHive) {
                $hive = 'HKEY_CURRENT_USER'
            }

            if ($hive -cnotin $script:PreferenceRegistryItemHive) {
                $offered = $script:PreferenceRegistryItemHive -join ', '
                & $refuseItem -Code 'regitem.hive' -Text (
                    "has hive '$hive', which GPMC does not offer on the $Side side ($offered)")
            }

            $keyPath = & $value -Of $held -Name 'key'

            if ($keyPath.Length -eq 0 -or $keyPath.StartsWith('\') -or $keyPath.EndsWith('\')) {
                & $refuseItem -Code 'regitem.key' -Text "has key '$keyPath', which is not a key path"
            }

            $type = & $value -Of $held -Name 'type'
            $wizardName = & $value -Of $held -Name 'name'
            $wizardData = & $value -Of $held -Name 'value'
            $wizardKey = $type.Length -eq 0 -and $wizardName.Length -eq 0 -and $wizardData.Length -eq 0

            # The Registry Wizard writes a key on its own with an empty type: read it as GPMC's own.
            if ($wizardKey) {
                $type = 'REG_SZ'
            }

            if ($type -cnotin @($script:PreferenceRegistryItemValueType.Keys)) {
                $types = @($script:PreferenceRegistryItemValueType.Keys) -join ', '
                & $refuseItem -Code 'regitem.type' -Text "has type '$type', which is not one GPMC offers ($types)"
            }

            $display = & $value -Of $held -Name 'displayDecimal'
            $default = & $value -Of $held -Name 'default'

            if ($null -eq $display) {
                $display = '0'
            }

            if ($null -eq $default) {
                $default = '0'
            }

            foreach ($pair in @(@('displayDecimal', $display), @('default', $default))) {
                if ($pair[1] -cnotin '0', '1') {
                    & $refuseItem -Code 'regitem.flag' -Text "has $($pair[0]) '$($pair[1])', which is not 0 or 1"
                }
            }

            $heldName = & $value -Of $held -Name 'name'
            $data = & $value -Of $held -Name 'value'
            $leaf = & $script:PreferenceRegistryItemLeaf -KeyPath $keyPath
            $isKey = $default -ceq '0' -and $heldName.Length -eq 0

            if ($default -ceq '1' -and $heldName.Length -gt 0) {
                & $refuseItem -Code 'regitem.default-name' -Text (
                    "is the default value with name '$heldName'; GPMC writes it with no name")
            }

            if ($heldName -ceq $script:PreferenceRegistryItemDefault) {
                & $refuseItem -Code 'regitem.value-default' -Text (
                    "is a value named '$heldName', which is not supported: it reads as the default value")
            }

            $valueName = $null
            $name = $leaf
            $status = $leaf

            if ($default -ceq '1') {
                $valueName = $script:PreferenceRegistryItemDefault
                $status = $script:PreferenceRegistryItemDefault
            } elseif (-not $isKey) {
                $valueName = $heldName
                $name = $heldName
                $status = $heldName
            }

            # Decision 546: a name or status GPMC would not write is a label no client reads. The item
            # reads as GPMC writes it, and the cleanup says apply rewrites the label.
            $relabel = [ordered]@{}
            $relabelReason = [System.Collections.Generic.List[string]]::new()

            foreach ($pair in @(@('name', $name), @('status', $status))) {
                $written = & $value -Of $node -Name $pair[0]

                # The Registry Wizard writes no status on most items; GPMC's own always has one.
                if ($pair[0] -ceq 'status' -and $null -eq $written) {
                    continue
                }

                if ($written -cne $pair[1]) {
                    $relabel[$pair[0]] = $pair[1]
                    $relabelReason.Add("has $($pair[0]) '$written', where GPMC writes '$($pair[1])'")
                }
            }

            $keyHeld = $type -cne 'REG_SZ' -or $data.Length -gt 0 -or $null -ne $values

            if ($isKey -and -not $isDelete -and $keyHeld) {
                & $refuseItem -Code 'regitem.key-only' -Text (
                    "is a key on its own with type $type and value '$data'; GPMC writes REG_SZ, empty")
            }

            $dataArgs = @{
                Type = $type; Value = $data; Display = $display; Values = $values; Refuse = $refuseItem
            }
            $read = & $script:PreferenceRegistryItemHeldData @dataArgs
            $family = if ($isKey) { 0 } else { $script:PreferenceRegistryItemValueType[$type] }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuseItem -Code 'regitem.no-image' -Text 'has no image; every registry item captured has one'
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $where
                Type   = 'Registry'
                Refuse = $refuseItem
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name
            $field['Image'] = [string]($family + $action.Image)
            $heldCollection = $item.PSObject.Properties['Collection']?.Value
            $field['Collection'] = [string[]]@(if ($null -ne $heldCollection) { $heldCollection })
            $field['Hive'] = $hive
            $field['KeyPath'] = $keyPath
            $field['ValueName'] = $valueName

            # Decision 149: a key on its own has no value, and a Delete's type and data are ignored.
            if (-not $isKey -and -not $isDelete) {
                $field['ValueType'] = $type
                $field['ValueData'] = $read
            }

            $kept = $item

            if ($relabel.Count -gt 0) {
                $field['Rewrite'] = ($relabelReason -join ' and ') + '; apply rewrites it'
                $kept = & $script:PreferenceRegistryItemRelabelled -Item $item -Label $relabel
            }

            if ($emptyHive) {
                $hiveReason = 'has an empty hive, which a client reads as HKEY_CURRENT_USER; ' +
                'apply writes HKEY_CURRENT_USER'
                $field['Rewrite'] = if ($null -ne $field['Rewrite']) {
                    $field['Rewrite'] + '; ' + $hiveReason
                } else {
                    $hiveReason
                }
                $kept = & $script:PreferenceRegistryItemWithValue -Item $kept -Data $hive -AttributeName 'hive'
            }

            if ($type -ceq 'REG_BINARY' -and -not $isKey -and -not $isDelete -and $read -cne $data) {
                $commaReason = "REG_BINARY value '$data' is written with commas; a client writes the bytes " +
                "$read, likely not the bytes meant; apply writes them as plain hex"
                $field['Rewrite'] = if ($null -ne $field['Rewrite']) {
                    $field['Rewrite'] + '; ' + $commaReason
                } else {
                    $commaReason
                }
                $kept = & $script:PreferenceRegistryItemWithValue -Item $kept -Data $read
            }

            & $script:PreferenceRegistryItemNew -Position $item.Position -Field $field -Item $kept
        }
    }
}


function New-PreferenceRegistryItem {
    <#
        .SYNOPSIS
            Builds one preference registry item from its declaration in <side>.preferences.registry.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceRegistryItem, in the shape Get-PreferenceRegistryItem
            reads, Item null. The declaration is in GPMC's words (project decision 150): action,
            hive, keyPath, options and targets; valueName, except for a key on its own; valueType and
            valueData, for a value that is not deleted (decision 149); disabled, true or false,
            when stated (left out, the item is enabled); and description if it has one (decision
            151). valueData is in its type's natural form (decision 148): text, a list
            of text for REG_MULTI_SZ, a number unquoted in decimal or in hex with 0x, binary as hex
            in quotes. collection, the path of a registry collection's names, outermost first, puts
            the item in that collection (decisions 529, 531); whether the side declares it is
            checked with the definition.

            Refused, Category Schema, naming its place: a collection that is not a list of names,
            or that holds an empty name; a field not listed; a field missing, or one
            a key on its own or a Delete does not have; an action, hive or value type not listed; a
            key path that is empty or starts or ends with a backslash; a value name that is empty;
            data not in its type's form, negative, or too large for its type; and what the Common
            tab refuses (disabled that is not true or false, options, removeWhenNotApplied without
            replace or with applyOnce, targets ConvertFrom-PreferenceTarget refuses).

        .PARAMETER Content
            One registry item's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $item = New-PreferenceRegistryItem -Content $items[0] -Position 1 -Side Machine

            Builds the first registry item declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceRegistryItem')]
    param (
        # One registry item's declaration.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its place in the list, from 1.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # The side it is declared on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side
    )

    process {
        $part = $script:PreferenceRegistryItemPart[$Side]
        $declaredRefuse = {
            param ([string]$Text)

            $at = "$part[$Position]"
            throw [GpoHammerException]::new("$at $Text", 'Schema', $script:PreferenceRegistryItemAdr,
                'regitem.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceRegistryItemField) {
                & $declaredRefuse -Text "has field '$key', which a registry item does not have"
            }
        }

        foreach ($name in 'action', 'hive', 'keyPath', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $declaredRefuse -Text "has no $name; every registry item states it"
            }
        }

        $action = $Content['action']

        if ($action -isnot [string] -or $action -cnotin @($script:PreferenceRegistryItemAction.Name)) {
            & $declaredRefuse -Text "has action '$action', which is not create, replace, update or delete"
        }

        $hive = $Content['hive']

        if ($hive -isnot [string] -or $hive -cnotin $script:PreferenceRegistryItemHive) {
            $offered = $script:PreferenceRegistryItemHive -join ', '
            & $declaredRefuse -Text "has hive '$hive', which GPMC does not offer on the $Side side ($offered)"
        }

        $keyPath = $Content['keyPath']

        if ($keyPath -isnot [string] -or $keyPath.Length -eq 0 -or $keyPath.StartsWith('\') -or
            $keyPath.EndsWith('\')) {
            & $declaredRefuse -Text "has keyPath '$keyPath', which is not a key path"
        }

        $field = [ordered]@{ Action = $action; Hive = $hive; KeyPath = $keyPath; ValueName = $null }
        $isDelete = $action -ceq 'delete'

        if ($Content.Contains('valueName')) {
            $valueName = $Content['valueName']

            if ($valueName -isnot [string] -or $valueName.Length -eq 0) {
                & $declaredRefuse -Text (
                    "has valueName '$valueName', which is not a name; leave it out for a key on its own")
            }

            $field['ValueName'] = $valueName
        }

        $greyed = if ($null -eq $field['ValueName']) {
            'is a key on its own with {0}, which a key has not'
        } elseif ($isDelete) {
            'is a delete with {0}, which GPMC greys out for Delete'
        }

        if ($null -ne $greyed) {
            foreach ($name in 'valueType', 'valueData') {
                if ($Content.Contains($name)) {
                    & $declaredRefuse -Text ($greyed -f $name)
                }
            }
        } else {
            foreach ($name in 'valueType', 'valueData') {
                if (-not $Content.Contains($name)) {
                    & $declaredRefuse -Text "has no $name; a value that is not deleted states it"
                }
            }

            $type = $Content['valueType']

            if ($type -isnot [string] -or $type -cnotin @($script:PreferenceRegistryItemValueType.Keys)) {
                $types = @($script:PreferenceRegistryItemValueType.Keys) -join ', '
                & $declaredRefuse -Text "has valueType '$type', which is not one GPMC offers ($types)"
            }

            $field['ValueType'] = $type
            $dataArgs = @{ Type = $type; Data = $Content['valueData']; DeclaredRefuse = $declaredRefuse }
            $field['ValueData'] = & $script:PreferenceRegistryItemDeclaredData @dataArgs
        }

        # Decisions 529 and 531: the collection an item sits in, as the path of its names, outermost first.
        if ($Content.Contains('collection')) {
            $named = $Content['collection']
            $shown = "'" + (@($named) -join "', '") + "'"
            $isPath = $named -is [System.Collections.IList] -and $named.Count -gt 0

            foreach ($pathName in @(if ($isPath) { $named })) {
                if ($pathName -isnot [string] -or $pathName.Length -eq 0) {
                    $isPath = $false
                }
            }

            if (-not $isPath) {
                & $declaredRefuse -Text "has collection $shown, which is not a list of collection names"
            }

            $field['Collection'] = [string[]]@($named)
        }

        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = "$part[$Position]"
            Refuse  = $declaredRefuse
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceRegistryItemNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceRegistryItem {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference registry items with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.registry or user.preferences.registry,
            for each registry item not paired, in the order of the merged list: Remove for a held
            one, Current the item, and Add for a declared one, Desired the item. Subject is its hive
            and key path, its value name after ' : ', and its position in its own list. No item
            carries a note (decision 133). An item changed in one field is one Remove and one Add;
            one disabled on one side only is one Change, its note saying which side.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's registry items on that side, from Get-PreferenceRegistryItem.

        .PARAMETER Desired
            The definition's registry items on that side, from New-PreferenceRegistryItem.

        .EXAMPLE
            Compare-PreferenceRegistryItem -Gpo 'tier0-dc' -Side Machine -Current $held -Desired $declared

            Emits the registry items apply adds and removes on the Computer side.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side compared.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The GPO's registry items on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryItem')]
        [object[]]$Current,

        # The definition's registry items on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryItem')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceRegistryItemMeaning -RegistryItem $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceRegistryItemSubject -RegistryItem $one
            }
        }
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $script:PreferenceRegistryItemPart[$Side] }
            Current        = $Current
            Desired        = $Desired
            CurrentMeaning = [string[]]@(& $meaning -Of $Current)
            DesiredMeaning = [string[]]@(& $meaning -Of $Desired)
            CurrentSubject = [string[]]@(& $subject -Of $Current)
            DesiredSubject = [string[]]@(& $subject -Of $Desired)
        }
        & $script:PreferenceFileEngineDrift @driftArgs
    }
}
