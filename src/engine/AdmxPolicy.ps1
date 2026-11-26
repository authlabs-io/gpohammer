# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ADMX resolver - PRD-0004, ADR-0008.
#
# Both directions between ADMX policies and Registry.pol records, against one central store
# (src/engine/CentralStore.ps1). Pure: typed objects in, typed objects out. Needs
# src/codecs/RegistryPol.ps1 for its record validator.
#
# Every encoding rule here is one that the "Mapping rules" section of docs/reference/admx-probes.md
# proves from a GPMC capture (ADR-0008 rule 4). The probe that shows each rule is named next to it.
#
#   Apply:  New-AdmxPolicy (validate a declared policy) -> Get-AdmxRecord (records, canonical order)
#           New-RegistryPolFile (a side's whole file: ADMX records and raw registry settings)
#   Import: Get-AdmxPolicy (records -> policies, refusing partial matches)
#           Get-RawRegistrySetting (the records no policy claims)

$script:AdmxPolicyAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:AdmxCompare = [StringComparer]::OrdinalIgnoreCase
$script:AdmxDeletePrefix = '**del.'
$script:AdmxClearValue = '**delvals.'

# A deletion record and a clear record carry REG_SZ ' ' - a space and its null (probes 03, 13).
$script:AdmxMarkerType = [uint32]1
$script:AdmxMarkerData = [byte[]]@(0x20, 0x00, 0x00, 0x00)
$script:AdmxTypeString = [uint32]1
$script:AdmxTypeExpandString = [uint32]2
$script:AdmxTypeDword = [uint32]4
$script:AdmxTypeMultiString = [uint32]7

# Registry.pol text: UTF-16LE with its terminating null.
$script:AdmxStringData = {
    param ([string]$Text)

    [System.Text.Encoding]::Unicode.GetBytes($Text + [char]0)
}

# The text of REG_SZ / REG_EXPAND_SZ data, or $null unless it is exactly one null-terminated string.
$script:AdmxDataString = {
    param ([byte[]]$Data)

    $text = $null

    if ($Data.Length -ge 2 -and $Data.Length % 2 -eq 0) {
        $decoded = [System.Text.Encoding]::Unicode.GetString($Data)

        if ($decoded.EndsWith([char]0) -and $decoded.IndexOf([char]0) -eq $decoded.Length - 1) {
            $text = $decoded.Substring(0, $decoded.Length - 1)
        }
    }

    $text
}

# Whether a Registry.pol record holds exactly what an ADMX value writes.
$script:AdmxValueMatch = {
    param ([object]$Record, [object]$AdmxValue)

    switch ($AdmxValue.Kind) {
        'Decimal' {
            $Record.Type -eq $script:AdmxTypeDword -and $Record.Data.Length -eq 4 -and
            [System.BitConverter]::ToUInt32([byte[]]$Record.Data, 0) -eq $AdmxValue.Decimal
        }
        'String' {
            $Record.Type -eq $script:AdmxTypeString -and
            (& $script:AdmxDataString -Data $Record.Data) -ceq $AdmxValue.String
        }
        default { $false }
    }
}

# A record placed for the canonical write order (ADR-0008 rule 10): its key as a registry tree
# (segments upper-cased, joined by a null, so they compare one segment at a time), its group within
# the key (0 raw key-only, 1 ADMX, 2 raw value) and its place among the ADMX records.
$script:AdmxWriteItem = {
    param ([object]$Record, [int]$Group, [int]$Sequence)

    [pscustomobject]@{
        Tree     = $Record.Key.ToUpperInvariant().Split('\') -join [char]0
        Group    = $Group
        Sequence = $Sequence
        Record   = $Record
    }
}

# The canonical write order: tree, group, ADMX order, then raw values by name ignoring case.
$script:AdmxWriteOrder = [Comparison[object]] {
    param ($Left, $Right)

    $order = [string]::CompareOrdinal($Left.Tree, $Right.Tree)

    if ($order -eq 0) {
        $order = $Left.Group.CompareTo($Right.Group)
    }

    if ($order -eq 0) {
        $order = $Left.Sequence.CompareTo($Right.Sequence)
    }

    if ($order -eq 0) {
        $order = [StringComparer]::OrdinalIgnoreCase.Compare($Left.Record.Value, $Right.Record.Value)
    }

    $order
}


function New-AdmxPolicy {
    <#
        .SYNOPSIS
            Validates a declared ADMX policy against the central store.

        .DESCRIPTION
            Returns one GpoHammer.AdmxPolicy: the store's spelling of the name, the display text,
            the state, the element values in ADMX element order (normalised), and the definition.
            Every check is a declaration error (Category Schema):
              - the name is not in the store (ADR-0008 rule 2);
              - the policy's shape has no GPMC capture (rule 8), naming why;
              - the display text differs from the store's en-US text (rule 11);
              - a Disabled policy is given element values;
              - an Enabled policy is missing an element, or names one the policy does not have.
                GPMC's output for an omitted element is not captured, so every element is
                required (PRD-0004 decision 2);
              - a value does not fit its element: see New-AdmxElementValue.

        .PARAMETER CentralStore
            The run's central store, from Get-CentralStore.

        .PARAMETER Name
            '<ADMX file>:<policy name>', matched ignoring case.

        .PARAMETER Display
            The policy's GPMC path and display name, '<category> > ... > <name>'.

        .PARAMETER State
            Enabled or Disabled.

        .PARAMETER Element
            Element values keyed by element id. Empty for a Disabled policy.

        .EXAMPLE
            $policyArgs = @{
                CentralStore = $store
                Name         = 'NCSI:NCSI_PassivePolling'
                Display      = 'Network > Network Connectivity Status Indicator > Specify passive polling'
                State        = 'Enabled'
                Element      = @{ NCSI_DisablePassivePolling_Checkbox = $false }
            }
            $policy = New-AdmxPolicy @policyArgs

            Returns the validated policy.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxPolicy')]
    param (
        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # '<ADMX file>:<policy name>'.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The policy's GPMC path and display name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Display,

        # Enabled or Disabled.
        [Parameter(Mandatory)]
        [ValidateSet('Enabled', 'Disabled')]
        [string]$State,

        # Element values keyed by element id.
        [Parameter()]
        [System.Collections.IDictionary]$Element = @{}
    )

    process {
        $definition = $null

        if (-not $CentralStore.Policy.TryGetValue($Name, [ref]$definition)) {
            $text = "ADMX policy '$Name' is not in the central store '$($CentralStore.Path)'"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
        }

        if ($definition.Unsupported.Count -gt 0) {
            $why = $definition.Unsupported -join '; '
            $text = "ADMX policy '$($definition.Name)' has a shape no GPMC capture covers: $why"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
        }

        if ($Display -cne $definition.Display) {
            $text = "ADMX policy '$($definition.Name)' is declared as '$Display'; the central store calls it " +
            "'$($definition.Display)'"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
        }

        $given = [Dictionary[string, object]]::new($script:AdmxCompare)

        foreach ($key in $Element.Keys) {
            if ($given.ContainsKey([string]$key)) {
                $text = "ADMX policy '$($definition.Name)' gives element '$key' twice"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }

            $given[[string]$key] = $Element[$key]
        }

        if ($State -eq 'Disabled' -and $given.Count -gt 0) {
            $text = "ADMX policy '$($definition.Name)' is Disabled and takes no element values"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
        }

        $values = [ordered]@{}

        if ($State -eq 'Enabled') {
            $ids = @($definition.Element | ForEach-Object -MemberName Id)

            foreach ($key in $given.Keys) {
                if (-not ($ids | Where-Object -FilterScript { $script:AdmxCompare.Equals($_, $key) })) {
                    $known = if ($ids.Count -gt 0) { $ids -join ', ' } else { 'none' }
                    $text = "ADMX policy '$($definition.Name)' has no element '$key' (its elements: $known)"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
                }
            }

            foreach ($item in $definition.Element) {
                if (-not $given.ContainsKey($item.Id)) {
                    $text = "Enabled ADMX policy '$($definition.Name)' needs a value for element '$($item.Id)'"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
                }

                $valueArgs = @{
                    Definition = $definition
                    Element    = $item
                    Value      = $given[$item.Id]
                }
                $values[$item.Id] = New-AdmxElementValue @valueArgs
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdmxPolicy'
            Name       = $definition.Name
            Display    = $definition.Display
            State      = $State
            Element    = $values
            Definition = $definition
        }
    }
}


function New-AdmxElementValue {
    <#
        .SYNOPSIS
            Checks one declared ADMX element value and returns it normalised.

        .DESCRIPTION
            By element kind:
              - text: a string, at most maxLength characters when the ADMX states one, and not
                empty when the element is required;
              - multiText: one or more non-empty strings;
              - decimal: a whole number from 0 to 4294967295, within minValue and maxValue when
                stated; returned as [uint32];
              - boolean: $true or $false;
              - enum: the en-US display text of exactly one item (ADR-0008 rule 12);
              - list: one or more non-empty strings, or for an explicit-value list an ordered
                dictionary of name to data. Names (given, or derived from the data) must be unique
                ignoring case.
            Anything else is a declaration error (Category Schema).

        .PARAMETER Definition
            The policy's definition, for messages.

        .PARAMETER Element
            The element's definition.

        .PARAMETER Value
            The declared value.

        .EXAMPLE
            $value = New-AdmxElementValue -Definition $definition -Element $element -Value 600

            Returns [uint32]600 for a decimal element.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param (
        # The policy's definition.
        [Parameter(Mandatory)]
        [pscustomobject]$Definition,

        # The element's definition.
        [Parameter(Mandatory)]
        [pscustomobject]$Element,

        # The declared value.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$Value
    )

    process {
        $where = "Element '$($Element.Id)' of ADMX policy '$($Definition.Name)'"
        $problem = $null
        $result = $null
        $integer = $Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64] -or
        $Value -is [int16] -or $Value -is [uint16] -or $Value -is [byte] -or $Value -is [sbyte]
        $isList = $Value -is [System.Collections.IList]
        $blank = @($Value | Where-Object -FilterScript { $_ -isnot [string] -or $_ -eq '' })
        $strings = $isList -and $blank.Count -eq 0

        switch ($Element.Kind) {
            'text' {
                # Empty text is a captured shape: GPMC writes REG_SZ 00 00 for a blank, optional
                # text box ({F8CFD64F}, WinRM IPv6 filter). A required element refuses it.
                if ($Value -isnot [string]) {
                    $problem = 'needs text'
                } elseif ($Value -eq '' -and $Element.Required) {
                    $problem = 'is required and needs non-empty text'
                } elseif ($null -ne $Element.MaxLength -and $Value.Length -gt $Element.MaxLength) {
                    $problem = "is longer than its maximum of $($Element.MaxLength) characters"
                } else {
                    $result = $Value
                }
            }
            'multiText' {
                if (-not $strings -or $Value.Count -eq 0) {
                    $problem = 'needs one or more non-empty lines'
                } else {
                    $result = [string[]]@($Value)
                }
            }
            'decimal' {
                if (-not $integer -or $Value -lt 0 -or $Value -gt [uint32]::MaxValue) {
                    $problem = 'needs a whole number from 0 to 4294967295'
                } elseif ($null -ne $Element.MinValue -and $Value -lt $Element.MinValue) {
                    $problem = "is below its minimum of $($Element.MinValue)"
                } elseif ($null -ne $Element.MaxValue -and $Value -gt $Element.MaxValue) {
                    $problem = "is above its maximum of $($Element.MaxValue)"
                } else {
                    $result = [uint32]$Value
                }
            }
            'boolean' {
                if ($Value -isnot [bool]) {
                    $problem = 'needs true or false'
                } else {
                    $result = $Value
                }
            }
            'enum' {
                $texts = @($Element.Item | ForEach-Object -MemberName Text)
                $found = @($texts | Where-Object -FilterScript { $_ -ceq $Value })

                if ($Value -isnot [string] -or $found.Count -eq 0) {
                    $problem = "needs one of: '$($texts -join "', '")'"
                } elseif ($found.Count -gt 1) {
                    $problem = "names '$Value', which more than one item of this enum uses"
                } else {
                    $result = $Value
                }
            }
            'list' {
                $names = [List[string]]::new()

                if ($Element.ExplicitValue) {
                    $entries = [ordered]@{}

                    if ($Value -is [System.Collections.IDictionary]) {
                        foreach ($key in $Value.Keys) {
                            $data = $Value[$key]

                            if ($key -isnot [string] -or $key -eq '' -or $data -isnot [string] -or $data -eq '') {
                                $problem = 'needs every entry to have a non-empty name and non-empty text'
                            } else {
                                $entries[$key] = $data
                                $names.Add($key)
                            }
                        }
                    }

                    if ($Value -isnot [System.Collections.IDictionary] -or $entries.Count -eq 0) {
                        $problem = 'needs one or more named entries'
                    }

                    $result = $entries
                } elseif (-not $strings -or $Value.Count -eq 0) {
                    $problem = 'needs one or more non-empty entries'
                } else {
                    $result = [string[]]@($Value)

                    if (-not $Element.NumberedName) {
                        $names.AddRange($result)
                    }
                }

                if ($null -eq $problem -and
                    @($names | Sort-Object -Property { $_.ToUpperInvariant() } -Unique).Count -ne $names.Count) {
                    $problem = 'has two entries with the same name'
                }
            }
        }

        if ($null -ne $problem) {
            throw [GpoHammerException]::new("$where $problem", 'Schema', $script:AdmxPolicyAdr)
        }

        Write-Output -InputObject $result -NoEnumerate
    }
}


function Get-AdmxRecord {
    <#
        .SYNOPSIS
            Resolves one side's ADMX policies to their Registry.pol records, in canonical order.

        .DESCRIPTION
            Returns GpoHammer.AdmxRecord objects: each Registry.pol record with the policy that
            writes it, the client extension that owns it (the element's, falling back to the
            policy's), and its position. The records feed Set-RegistryPol and New-ExtensionName.

            Encoding (docs/reference/admx-probes.md, "Mapping rules"):
              - Policy value: the enabled or disabled value; with neither stated, enabled writes
                REG_DWORD 1 and disabled a deletion record (02, 03).
              - Enabled elements: text REG_SZ, expandable text REG_EXPAND_SZ (09); multiText
                REG_MULTI_SZ (10); decimal REG_DWORD, or REG_SZ digits when stored as text (12);
                boolean its true or false value, or REG_DWORD 1 and a deletion record when it
                has none (05, 06, 08); enum the item's value, then its value list; list a clear
                record unless additive (13, 15), then each entry as REG_SZ.
              - Disabled elements: a boolean writes its false value or a deletion record, a list
                a clear record, everything else a deletion record (04, 07, 14, 21). An enum's
                value list is not written (19).
              - Then the enabled or disabled list (17, 18, 19).

            Order (ADR-0008 rule 10): grouped by key in registry-tree order (each key segment
            compared ordinally, ignoring case), then by store order of the policy, then by each
            policy's own ADMX order. The same declaration and store give the same records every
            time (rule 3).

            Declaration errors (Category Schema): a policy whose class does not include this
            side; the same policy twice; two policies that write the same value, or one that
            clears a key another writes in, because their order would then change the result.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Policy
            Validated policies, from New-AdmxPolicy or Get-AdmxPolicy.

        .EXAMPLE
            $records = Get-AdmxRecord -Side Machine -Policy $policies
            $bytes = Set-RegistryPol -Record @($records.Record)

            Builds the side's Registry.pol content.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxRecord')]
    param (
        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # Validated policies.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Policy
    )

    process {
        $all = [List[object]]::new()
        $names = [HashSet[string]]::new($script:AdmxCompare)
        $dwordOne = [System.BitConverter]::GetBytes([uint32]1)

        foreach ($item in $Policy) {
            $definition = $item.Definition

            if ($definition.Class -ne 'Both' -and $definition.Class -ne $Side) {
                $text = "ADMX policy '$($definition.Name)' is a $($definition.Class) policy, not a $Side policy"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }

            if (-not $names.Add($definition.Name)) {
                $text = "ADMX policy '$($definition.Name)' is declared twice on the $Side side"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }

            $enabled = $item.State -eq 'Enabled'
            $own = [List[object]]::new()
            $base = @{ Definition = $definition; ClientExtension = $definition.ClientExtension }

            if ($definition.ValueName -ne '') {
                $at = $base + @{ Key = $definition.Key; ValueName = $definition.ValueName }
                $stated = if ($enabled) { $definition.EnabledValue } else { $definition.DisabledValue }

                if ($null -ne $stated) {
                    $own.Add((New-AdmxRecord @at -AdmxValue $stated))
                } elseif ($enabled) {
                    $own.Add((New-AdmxRecord @at -Type $script:AdmxTypeDword -Data $dwordOne))
                } else {
                    $own.Add((New-AdmxRecord @at -Deletion))
                }
            }

            foreach ($element in $definition.Element) {
                $owner = $definition.ClientExtension

                if ($element.ClientExtension -ne '') {
                    $owner = $element.ClientExtension
                }

                $at = @{
                    Definition      = $definition
                    ClientExtension = $owner
                    Key             = $element.Key
                    ValueName       = $element.ValueName
                }

                if (-not $enabled) {
                    if ($element.Kind -eq 'list') {
                        $own.Add((New-AdmxRecord @at -Clear))
                    } elseif ($element.Kind -eq 'boolean' -and $null -ne $element.FalseValue) {
                        $own.Add((New-AdmxRecord @at -AdmxValue $element.FalseValue))
                    } else {
                        $own.Add((New-AdmxRecord @at -Deletion))
                    }

                    continue
                }

                $value = $item.Element[$element.Id]

                switch ($element.Kind) {
                    'text' {
                        $type = $script:AdmxTypeString

                        if ($element.Expandable) {
                            $type = $script:AdmxTypeExpandString
                        }

                        $own.Add((New-AdmxRecord @at -Type $type -Data (& $script:AdmxStringData -Text $value)))
                    }
                    'multiText' {
                        $joined = (@($value) -join [char]0) + [char]0
                        $data = & $script:AdmxStringData -Text $joined
                        $own.Add((New-AdmxRecord @at -Type $script:AdmxTypeMultiString -Data $data))
                    }
                    'decimal' {
                        if ($element.StoreAsText) {
                            $invariant = [System.Globalization.CultureInfo]::InvariantCulture
                            $digits = ([uint32]$value).ToString($invariant)
                            $data = & $script:AdmxStringData -Text $digits
                            $own.Add((New-AdmxRecord @at -Type $script:AdmxTypeString -Data $data))
                        } else {
                            $data = [System.BitConverter]::GetBytes([uint32]$value)
                            $own.Add((New-AdmxRecord @at -Type $script:AdmxTypeDword -Data $data))
                        }
                    }
                    'boolean' {
                        $stated = if ($value) { $element.TrueValue } else { $element.FalseValue }

                        if ($null -ne $stated) {
                            $own.Add((New-AdmxRecord @at -AdmxValue $stated))
                        } elseif ($value) {
                            $own.Add((New-AdmxRecord @at -Type $script:AdmxTypeDword -Data $dwordOne))
                        } else {
                            $own.Add((New-AdmxRecord @at -Deletion))
                        }
                    }
                    'enum' {
                        $choice = @($element.Item | Where-Object -FilterScript { $_.Text -ceq $value })[0]
                        $own.Add((New-AdmxRecord @at -AdmxValue $choice.Value))

                        foreach ($entry in $choice.ValueList) {
                            $entryArgs = @{
                                Definition      = $definition
                                ClientExtension = $owner
                                Key             = $entry.Key
                                ValueName       = $entry.ValueName
                                AdmxValue       = $entry.Value
                            }
                            $own.Add((New-AdmxRecord @entryArgs))
                        }
                    }
                    'list' {
                        if (-not $element.Additive) {
                            $own.Add((New-AdmxRecord @at -Clear))
                        }

                        # A typed list, not pipeline output: one emitted pair would be unrolled.
                        $pairs = [List[string[]]]::new()

                        if ($element.ExplicitValue) {
                            foreach ($key in $value.Keys) {
                                $pairs.Add([string[]]@($key, $value[$key]))
                            }
                        } else {
                            for ($index = 0; $index -lt $value.Count; $index++) {
                                $entryName = $value[$index]

                                if ($element.NumberedName) {
                                    $entryName = [string]($index + 1)
                                }

                                $pairs.Add([string[]]@($entryName, $value[$index]))
                            }
                        }

                        foreach ($pair in $pairs) {
                            $entryArgs = @{
                                Definition      = $definition
                                ClientExtension = $owner
                                Key             = $element.Key
                                ValueName       = $pair[0]
                                Type            = $script:AdmxTypeString
                                Data            = & $script:AdmxStringData -Text $pair[1]
                            }
                            $own.Add((New-AdmxRecord @entryArgs))
                        }
                    }
                }
            }

            $listItems = if ($enabled) { $definition.EnabledList } else { $definition.DisabledList }

            foreach ($entry in $listItems) {
                $entryArgs = $base + @{ Key = $entry.Key; ValueName = $entry.ValueName; AdmxValue = $entry.Value }
                $own.Add((New-AdmxRecord @entryArgs))
            }

            for ($index = 0; $index -lt $own.Count; $index++) {
                $own[$index].Index = $index + 1
            }

            $all.AddRange($own)
        }

        # Rule 10's guard: within a key, records from different policies are compared as a set,
        # which is only sound when no two policies touch the same value or one clears the key.
        $writers = [Dictionary[string, string]]::new($script:AdmxCompare)
        $clearers = [Dictionary[string, string]]::new($script:AdmxCompare)

        foreach ($entry in $all) {
            $valueName = $entry.Record.Value

            if ($valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
            }

            $identity = $entry.Record.Key + '\' + $valueName

            if ($writers.ContainsKey($identity)) {
                $text = "ADMX policies '$($writers[$identity])' and '$($entry.Policy)' both write " +
                "'$($entry.Record.Key)\$valueName'"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }

            $writers[$identity] = $entry.Policy

            if ($entry.Record.Value -eq $script:AdmxClearValue) {
                $clearers[$entry.Record.Key] = $entry.Policy
            }
        }

        foreach ($entry in $all) {
            $clearer = $null

            if ($clearers.TryGetValue($entry.Record.Key, [ref]$clearer) -and $clearer -ne $entry.Policy) {
                $text = "ADMX policy '$clearer' clears key '$($entry.Record.Key)', which " +
                "'$($entry.Policy)' writes in"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }
        }

        $ordered = [List[object]]::new()

        foreach ($entry in $all) {
            $ordered.Add([pscustomobject]@{
                    Tree  = ($entry.Record.Key.ToUpperInvariant().Split('\') -join [char]0)
                    Entry = $entry
                })
        }

        $ordered.Sort([Comparison[object]] {
                param ($left, $right)

                $order = [string]::CompareOrdinal($left.Tree, $right.Tree)

                if ($order -eq 0) {
                    $order = $left.Entry.Rank.CompareTo($right.Entry.Rank)
                }

                if ($order -eq 0) {
                    $order = $left.Entry.Index.CompareTo($right.Entry.Index)
                }

                $order
            })

        $position = 0

        foreach ($item in $ordered) {
            $position++
            $record = $item.Entry.Record
            $recordArgs = @{
                Position = $position
                Key      = $record.Key
                Value    = $record.Value
                Type     = $record.Type
                Data     = $record.Data
            }
            $item.Entry.Record = Get-RegistryPolRecord @recordArgs
            $item.Entry
        }
    }
}


function New-AdmxRecord {
    <#
        .SYNOPSIS
            Builds one ADMX record.

        .DESCRIPTION
            Wraps one validated Registry.pol record (Get-RegistryPolRecord) with the policy that
            writes it, its client extension and the policy's store rank. Index is set by the
            caller once the policy's records are complete.

            Value set: the type and data an ADMX value writes (Decimal: REG_DWORD; String: REG_SZ;
            Delete: a deletion record). Data set: an explicit type and data. Deletion set:
            '**del.<value name>'. Clear set: '**delvals.' on the key. Deletion and clear records
            are REG_SZ with data 20 00 00 00 (probes 03, 13).

        .PARAMETER Definition
            The writing policy's definition.

        .PARAMETER ClientExtension
            The client extension that owns the record, or empty.

        .PARAMETER Key
            The registry key.

        .PARAMETER ValueName
            The value name. Ignored by the Clear set.

        .PARAMETER AdmxValue
            Value set: what the ADMX states.

        .PARAMETER Type
            Data set: the registry type.

        .PARAMETER Data
            Data set: the exact data bytes.

        .PARAMETER Deletion
            Deletion set: write a deletion record for ValueName.

        .PARAMETER Clear
            Clear set: write a clear record for Key.

        .EXAMPLE
            $record = New-AdmxRecord -Definition $definition -ClientExtension '' -Key $key -ValueName 'X' -Deletion

            Returns a '**del.X' record.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Value')]
    [OutputType('GpoHammer.AdmxRecord')]
    param (
        # The writing policy's definition.
        [Parameter(Mandatory)]
        [pscustomobject]$Definition,

        # The owning client extension.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$ClientExtension,

        # The registry key.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Key,

        # The value name.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$ValueName,

        # What the ADMX states.
        [Parameter(Mandatory, ParameterSetName = 'Value')]
        [pscustomobject]$AdmxValue,

        # The registry type.
        [Parameter(Mandatory, ParameterSetName = 'Data')]
        [uint32]$Type,

        # The exact data bytes.
        [Parameter(Mandatory, ParameterSetName = 'Data')]
        [AllowEmptyCollection()]
        [byte[]]$Data,

        # Write a deletion record.
        [Parameter(Mandatory, ParameterSetName = 'Deletion')]
        [switch]$Deletion,

        # Write a clear record.
        [Parameter(Mandatory, ParameterSetName = 'Clear')]
        [switch]$Clear
    )

    process {
        $name = $ValueName
        $recordType = $script:AdmxMarkerType
        $recordData = $script:AdmxMarkerData
        $set = $PSCmdlet.ParameterSetName

        if ($set -eq 'Value') {
            switch ($AdmxValue.Kind) {
                'Decimal' {
                    $recordType = $script:AdmxTypeDword
                    $recordData = [System.BitConverter]::GetBytes([uint32]$AdmxValue.Decimal)
                }
                'String' {
                    $recordType = $script:AdmxTypeString
                    $recordData = & $script:AdmxStringData -Text $AdmxValue.String
                }
                'Delete' { $set = 'Deletion' }
                default {
                    $text = "ADMX policy '$($Definition.Name)' has a value of kind '$($AdmxValue.Kind)'"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
                }
            }
        } elseif ($set -eq 'Data') {
            $recordType = $Type
            $recordData = $Data
        }

        if ($Deletion.IsPresent -or $set -eq 'Deletion') {
            $name = $script:AdmxDeletePrefix + $ValueName
        } elseif ($Clear.IsPresent) {
            $name = $script:AdmxClearValue
        }

        $recordArgs = @{
            Position = 1
            Key      = $Key
            Value    = $name
            Type     = $recordType
            Data     = $recordData
        }

        [pscustomobject]@{
            PSTypeName      = 'GpoHammer.AdmxRecord'
            Policy          = $Definition.Name
            ClientExtension = $ClientExtension
            Rank            = $Definition.Rank
            Index           = 0
            Record          = Get-RegistryPolRecord @recordArgs
        }
    }
}


function Get-AdmxClaim {
    <#
        .SYNOPSIS
            Finds the ADMX policies that can write each Registry.pol record on one side.

        .DESCRIPTION
            Returns one GpoHammer.AdmxClaim per record, in input order: the record and the
            definitions (in store order) whose class includes the side and that name the record's
            key and value, or own a list at its key. A deletion record is looked up by the value
            it deletes; a clear record by its key's lists. Matching ignores case. A record with no
            definitions is a raw registry setting.

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            Decoded Registry.pol records.

        .EXAMPLE
            $claims = Get-AdmxClaim -CentralStore $store -Side Machine -Record $file.Record

            Lists the policies that can write each record.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxClaim')]
    param (
        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # Decoded Registry.pol records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record
    )

    process {
        foreach ($item in $Record) {
            $found = [List[object]]::new()
            $sources = [List[object]]::new()
            $valueName = $item.Value
            $hit = $null

            if ($valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
            }

            if ($item.Value -ne $script:AdmxClearValue -and
                $CentralStore.Claim.TryGetValue($item.Key + '\' + $valueName, [ref]$hit)) {
                $sources.Add($hit)
            }

            if ($CentralStore.ListClaim.TryGetValue($item.Key, [ref]$hit)) {
                $sources.Add($hit)
            }

            foreach ($source in $sources) {
                foreach ($definition in $source) {
                    $applies = $definition.Class -eq 'Both' -or $definition.Class -eq $Side

                    if ($applies -and -not $found.Contains($definition)) {
                        $found.Add($definition)
                    }
                }
            }

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.AdmxClaim'
                Record     = $item
                Definition = @($found | Sort-Object -Property Rank)
            }
        }
    }
}


function Get-RawRegistrySetting {
    <#
        .SYNOPSIS
            Returns the Registry.pol records no ADMX policy claims on one side.

        .DESCRIPTION
            These are the raw registry settings of ADR-0008: firewall, AppLocker and other
            editor-owned keys. Records are returned unchanged, in input order. The records the
            side's certificates own (src/engine/Certificate.ps1, project decision 118 build choice
            2) are not raw settings, and are left out; what that reader refuses passes through.

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            Decoded Registry.pol records.

        .EXAMPLE
            $raw = Get-RawRegistrySetting -CentralStore $store -Side Machine -Record $file.Record

            Returns the records to declare as raw registry settings.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.RegistryPolRecord')]
    param (
        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # Decoded Registry.pol records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record
    )

    process {
        $owned = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($item in (& $script:CertificateClaim -Side $Side -Record $Record).Claimed) {
            $null = $owned.Add((& $script:CertificateRecordName -Record $item))
        }

        foreach ($claim in Get-AdmxClaim -CentralStore $CentralStore -Side $Side -Record $Record) {
            $name = & $script:CertificateRecordName -Record $claim.Record

            if ($claim.Definition.Count -eq 0 -and -not $owned.Contains($name)) {
                $claim.Record
            }
        }
    }
}


function New-RegistryPolFile {
    <#
        .SYNOPSIS
            Builds one side's Registry.pol file from its ADMX policies and raw registry settings.

        .DESCRIPTION
            Returns one GpoHammer.RegistryPolFile, version 1, whose records are in the canonical
            write order (ADR-0008 rule 10): keys in registry-tree order (each segment compared
            ordinally, ignoring case); within a key, raw key-only records, then the ADMX records in
            Get-AdmxRecord's order, then raw values by name, ordinal ignoring case (decided with the
            user, 2026-10-18). Positions run from 1. The same policies and settings give the same
            file in any input order (rule 3).

            Declaration errors (Category Schema): what Get-AdmxRecord refuses; a raw registry
            setting whose value name starts with '**', a Registry.pol instruction (MS-GPREG), which
            no capture shows as a raw setting (rule 14); the same raw key and value twice, names
            ignoring case; and a raw registry setting an ADMX policy claims (rule 1), naming the
            policies.

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER AdmxPolicy
            The side's validated ADMX policies, from New-AdmxPolicy or Get-AdmxPolicy.

        .PARAMETER RawRegistrySetting
            The side's raw registry settings, as Registry.pol records.

        .EXAMPLE
            $file = New-RegistryPolFile -CentralStore $store -Side Machine -AdmxPolicy $p -RawRegistrySetting $r
            $bytes = Set-RegistryPol -Record @($file.Record)

            Builds the side's Registry.pol content.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.RegistryPolFile')]
    param (
        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's validated ADMX policies.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AdmxPolicy,

        # The side's raw registry settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RegistryPolRecord')]
        [object[]]$RawRegistrySetting
    )

    process {
        $seen = [HashSet[string]]::new($script:AdmxCompare)

        foreach ($item in $RawRegistrySetting) {
            $where = "Raw registry setting '$($item.Key)\$($item.Value)'"

            if ($item.Value.StartsWith('**')) {
                $text = "$where is a Registry.pol instruction, which no capture shows as a raw registry setting"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }

            # A newline cannot be in a key path, so it separates the two names unambiguously.
            if (-not $seen.Add($item.Key + "`n" + $item.Value)) {
                $text = "$where is declared twice on the $Side side"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }
        }

        foreach ($claim in Get-AdmxClaim -CentralStore $CentralStore -Side $Side -Record $RawRegistrySetting) {
            if ($claim.Definition.Count -gt 0) {
                $named = @($claim.Definition | ForEach-Object -Process { "'$($_.Name)'" }) -join ', '
                $text = "Raw registry setting '$($claim.Record.Key)\$($claim.Record.Value)' is written by ADMX " +
                "policy $named; declare the policy instead"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr)
            }
        }

        $items = [List[object]]::new()

        foreach ($entry in Get-AdmxRecord -Side $Side -Policy $AdmxPolicy) {
            $items.Add((& $script:AdmxWriteItem -Record $entry.Record -Group 1 -Sequence $items.Count))
        }

        foreach ($item in $RawRegistrySetting) {
            $group = if ($item.Value -eq '') { 0 } else { 2 }
            $items.Add((& $script:AdmxWriteItem -Record $item -Group $group -Sequence 0))
        }

        $items.Sort($script:AdmxWriteOrder)
        $position = 0

        $records = foreach ($item in $items) {
            $position++
            $recordArgs = @{
                Position = $position
                Key      = $item.Record.Key
                Value    = $item.Record.Value
                Type     = $item.Record.Type
                Data     = $item.Record.Data
            }
            Get-RegistryPolRecord @recordArgs
        }

        Get-RegistryPolFile -Version $script:RegistryPolFileVersion -Record @($records) -Path ''
    }
}


function Get-AdmxPolicy {
    <#
        .SYNOPSIS
            Explains one side's Registry.pol records as ADMX policies.

        .DESCRIPTION
            Import's direction (PRD-0004 decision 4: decode, then prove). For every policy that
            claims a record, the state and element values are read from the records, the reading
            is resolved with Get-AdmxRecord, and it is kept only if every resolved record is in
            the file with the same type and data (names compared ignoring case). Kept readings are
            chosen largest first, then in store order, never overlapping: the Internet Zone
            Template wins over the single-zone policies whose values it also writes. Where two
            readings of one policy give the same records, the first in ADMX order wins (Enabled
            before Disabled; enum items in file order), because either resolves to the same bytes.
            Where two different policies explain exactly the same records, the one whose elements
            are all fixed choices (enums and booleans, or none) wins (ADR-0008 rule 13): the
            power plan's 'Select an active power plan' over 'Specify a custom active power plan'.

            Returns the policies in the order of their first record. Records no policy claims
            are left for Get-RawRegistrySetting.

            Refusals (Category Precondition, exit 4; nothing is imported):
              - a claimed record that no kept reading explains (ADR-0008 rule 9), naming the
                records and the policies that claim them, with any unsupported shape (rule 8);
              - two different policies that explain exactly the same records, where not exactly
                one of them has only fixed choices;
              - a claimed value written twice in the file.

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            One side's decoded Registry.pol records, with their file positions.

        .EXAMPLE
            $file = Get-RegistryPol -Path $polPath
            $policies = Get-AdmxPolicy -CentralStore $store -Side Machine -Record $file.Record

            Returns the side's ADMX policies.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxPolicy')]
    param (
        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # One side's decoded Registry.pol records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record
    )

    process {
        $claims = @(Get-AdmxClaim -CentralStore $CentralStore -Side $Side -Record $Record)
        $byName = [Dictionary[string, List[object]]]::new($script:AdmxCompare)
        $byKey = [Dictionary[string, List[object]]]::new($script:AdmxCompare)
        $written = [Dictionary[string, object]]::new($script:AdmxCompare)

        foreach ($item in $Record) {
            foreach ($pair in @(@($byName, ($item.Key + '\' + $item.Value)), @($byKey, $item.Key))) {
                if (-not $pair[0].ContainsKey($pair[1])) {
                    $pair[0][$pair[1]] = [List[object]]::new()
                }

                $pair[0][$pair[1]].Add($item)
            }
        }

        $claimed = @($claims | Where-Object -FilterScript { $_.Definition.Count -gt 0 })

        foreach ($claim in $claimed) {
            $valueName = $claim.Record.Value

            if ($valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
            }

            $identity = $claim.Record.Key + '\' + $valueName

            if ($written.ContainsKey($identity)) {
                $first = $written[$identity].Position
                $text = "Registry.pol records $first and $($claim.Record.Position) both write '$identity'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxPolicyAdr)
            }

            $written[$identity] = $claim.Record
        }

        $candidates = @($claimed | ForEach-Object -Process { $_.Definition } |
                Sort-Object -Property Rank -Unique)
        $readings = [List[object]]::new()

        foreach ($definition in $candidates) {
            if ($definition.Unsupported.Count -gt 0) {
                continue
            }

            $best = $null

            foreach ($state in 'Enabled', 'Disabled') {
                $values = [ordered]@{}
                $complete = $true

                if ($state -eq 'Enabled') {
                    foreach ($element in $definition.Element) {
                        $decodeArgs = @{
                            Definition = $definition
                            Element    = $element
                            ByName     = $byName
                            ByKey      = $byKey
                        }
                        $decoded = @(Get-AdmxElementValue @decodeArgs)

                        if ($decoded.Count -eq 0) {
                            $complete = $false
                            break
                        }

                        $values[$element.Id] = $decoded[0].Value
                    }
                }

                if (-not $complete) {
                    continue
                }

                $policyArgs = @{
                    CentralStore = $CentralStore
                    Name         = $definition.Name
                    Display      = $definition.Display
                    State        = $state
                    Element      = $values
                }
                $policy = New-AdmxPolicy @policyArgs
                $covered = [HashSet[int]]::new()
                $proven = $true

                foreach ($resolved in Get-AdmxRecord -Side $Side -Policy @($policy)) {
                    $present = $null
                    $name = $resolved.Record.Key + '\' + $resolved.Record.Value
                    $match = $null

                    if ($byName.TryGetValue($name, [ref]$present)) {
                        $want = [byte[]]$resolved.Record.Data
                        $match = @($present | Where-Object -FilterScript {
                                $_.Type -eq $resolved.Record.Type -and
                                [System.Linq.Enumerable]::SequenceEqual([byte[]]$_.Data, $want)
                            })
                    }

                    if ($null -eq $match -or $match.Count -eq 0) {
                        $proven = $false
                        break
                    }

                    $null = $covered.Add($match[0].Position)
                }

                if ($proven -and ($null -eq $best -or $covered.Count -gt $best.Covered.Count)) {
                    $best = [pscustomobject]@{ Policy = $policy; Rank = $definition.Rank; Covered = $covered }
                }
            }

            if ($null -ne $best) {
                $readings.Add($best)
            }
        }

        # Rule 13: different policies that explain exactly the same records. The one with only
        # fixed choices (enums and booleans, or no elements) wins; any other tie is refused.
        $ties = [ordered]@{}

        foreach ($reading in $readings) {
            $signature = (@($reading.Covered) | Sort-Object) -join ','

            if (-not $ties.Contains($signature)) {
                $ties[$signature] = [List[object]]::new()
            }

            $ties[$signature].Add($reading)
        }

        $readings = [List[object]]::new()

        foreach ($group in $ties.Values) {
            $fixed = @($group | Where-Object -FilterScript {
                    $kinds = @($_.Policy.Definition.Element | ForEach-Object -MemberName Kind)
                    @($kinds | Where-Object -FilterScript { $_ -notin 'enum', 'boolean' }).Count -eq 0
                })

            if ($group.Count -eq 1) {
                $readings.Add($group[0])
            } elseif ($fixed.Count -eq 1) {
                $readings.Add($fixed[0])
            } else {
                $named = @($group | Sort-Object -Property Rank | ForEach-Object -Process { "'$($_.Policy.Name)'" })
                $text = "ADMX policies $($named -join ' and ') explain the same Registry.pol records; import " +
                'cannot choose between them'
                throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxPolicyAdr)
            }
        }

        $readings.Sort([Comparison[object]] {
                param ($left, $right)

                $order = $right.Covered.Count.CompareTo($left.Covered.Count)

                if ($order -eq 0) {
                    $order = $left.Rank.CompareTo($right.Rank)
                }

                $order
            })

        $taken = [HashSet[int]]::new()
        $kept = [List[object]]::new()

        foreach ($reading in $readings) {
            if ($taken.Overlaps($reading.Covered)) {
                continue
            }

            $taken.UnionWith($reading.Covered)
            $kept.Add($reading)
        }

        $unexplained = @($claimed | Where-Object -FilterScript { -not $taken.Contains($_.Record.Position) })

        if ($unexplained.Count -gt 0) {
            $lines = foreach ($claim in $unexplained | Select-Object -First 10) {
                $by = foreach ($definition in $claim.Definition) {
                    if ($definition.Unsupported.Count -gt 0) {
                        "$($definition.Name) (no GPMC capture for: $($definition.Unsupported -join '; '))"
                    } else {
                        $definition.Name
                    }
                }

                "record $($claim.Record.Position) '$($claim.Record.Key)\$($claim.Record.Value)', claimed by " +
                ($by -join ', ')
            }

            $more = if ($unexplained.Count -gt 10) { "; and $($unexplained.Count - 10) more" } else { '' }
            $text = "$($unexplained.Count) $Side Registry.pol record(s) match part of an ADMX policy but " +
            "no whole policy explains them: $($lines -join '; ')$more"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxPolicyAdr)
        }

        $firstRecord = { [System.Linq.Enumerable]::Min([int[]]@($_.Covered)) }

        foreach ($reading in $kept | Sort-Object -Property $firstRecord) {
            $reading.Policy
        }
    }
}


function Get-AdmxElementValue {
    <#
        .SYNOPSIS
            Reads one enabled ADMX element's value from a side's records.

        .DESCRIPTION
            Returns one GpoHammer.AdmxElementValue (Id, Value), or nothing when the records do not
            hold a value this element could have written. The reading is not trusted:
            Get-AdmxPolicy resolves it again and keeps it only if every record matches.

            text: REG_SZ (REG_EXPAND_SZ when expandable). multiText: REG_MULTI_SZ lines. decimal:
            REG_DWORD, or REG_SZ digits when stored as text. boolean: its true value (or REG_DWORD
            1) is true; its false value (or a deletion record) is false. enum: the first item, in
            file order, whose value and whole value list are present. list: every value under
            its key except clear and deletion records and the policy's own named values.

        .PARAMETER Definition
            The policy's definition.

        .PARAMETER Element
            The element's definition.

        .PARAMETER ByName
            The side's records by '<key>\<value name>', ignoring case.

        .PARAMETER ByKey
            The side's records by key, ignoring case, in file order.

        .EXAMPLE
            $value = Get-AdmxElementValue -Definition $d -Element $e -ByName $byName -ByKey $byKey

            Returns the element's value as a declaration would state it.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxElementValue')]
    param (
        # The policy's definition.
        [Parameter(Mandatory)]
        [pscustomobject]$Definition,

        # The element's definition.
        [Parameter(Mandatory)]
        [pscustomobject]$Element,

        # The side's records by '<key>\<value name>'.
        [Parameter(Mandatory)]
        [object]$ByName,

        # The side's records by key.
        [Parameter(Mandatory)]
        [object]$ByKey
    )

    process {
        # The table is passed in, not captured: a scriptblock reading $ByName from this scope hides
        # the parameter's use from the analyzer.
        $table = $ByName
        $lookup = {
            param ([object]$Table, [string]$Key, [string]$Name)

            $hit = $null
            if ($Table.TryGetValue($Key + '\' + $Name, [ref]$hit)) { $hit[0] } else { $null }
        }

        $record = & $lookup -Table $table -Key $Element.Key -Name $Element.ValueName
        $found = $false
        $value = $null

        switch ($Element.Kind) {
            'text' {
                $type = if ($Element.Expandable) { $script:AdmxTypeExpandString } else { $script:AdmxTypeString }

                if ($null -ne $record -and $record.Type -eq $type) {
                    $value = & $script:AdmxDataString -Data $record.Data
                    $found = $null -ne $value
                }
            }
            'multiText' {
                if ($null -ne $record -and $record.Type -eq $script:AdmxTypeMultiString -and
                    $record.Data.Length -ge 4 -and $record.Data.Length % 2 -eq 0) {
                    $parts = [System.Text.Encoding]::Unicode.GetString([byte[]]$record.Data).Split([char]0)

                    if ($parts.Count -ge 3) {
                        $value = [string[]]$parts[0..($parts.Count - 3)]
                        $found = $true
                    }
                }
            }
            'decimal' {
                if ($null -ne $record -and $Element.StoreAsText -and $record.Type -eq $script:AdmxTypeString) {
                    $number = [uint32]0
                    $digits = & $script:AdmxDataString -Data $record.Data
                    $style = [System.Globalization.NumberStyles]::None
                    $culture = [System.Globalization.CultureInfo]::InvariantCulture

                    if ($null -ne $digits -and [uint32]::TryParse($digits, $style, $culture, [ref]$number)) {
                        $value = $number
                        $found = $true
                    }
                } elseif ($null -ne $record -and -not $Element.StoreAsText -and
                    $record.Type -eq $script:AdmxTypeDword -and $record.Data.Length -eq 4) {
                    $value = [System.BitConverter]::ToUInt32([byte[]]$record.Data, 0)
                    $found = $true
                }
            }
            'boolean' {
                $one = [pscustomobject]@{ Kind = 'Decimal'; Decimal = [uint32]1; String = '' }
                $true1 = if ($null -ne $Element.TrueValue) { $Element.TrueValue } else { $one }
                $deletionName = $script:AdmxDeletePrefix + $Element.ValueName
                $deletion = & $lookup -Table $table -Key $Element.Key -Name $deletionName

                if ($null -ne $record -and (& $script:AdmxValueMatch -Record $record -AdmxValue $true1)) {
                    $value = $true
                    $found = $true
                } elseif ($null -ne $Element.FalseValue) {
                    $false1 = $null -ne $record -and
                    (& $script:AdmxValueMatch -Record $record -AdmxValue $Element.FalseValue)

                    if ($false1) {
                        $value = $false
                        $found = $true
                    }
                } elseif ($null -ne $deletion) {
                    $value = $false
                    $found = $true
                }
            }
            'enum' {
                if ($null -ne $record) {
                    foreach ($item in $Element.Item) {
                        $all = & $script:AdmxValueMatch -Record $record -AdmxValue $item.Value

                        foreach ($entry in $item.ValueList) {
                            $entryRecord = & $lookup -Table $table -Key $entry.Key -Name $entry.ValueName
                            $all = $all -and $null -ne $entryRecord -and
                            (& $script:AdmxValueMatch -Record $entryRecord -AdmxValue $entry.Value)
                        }

                        if ($all) {
                            $value = $item.Text
                            $found = $true
                            break
                        }
                    }
                }
            }
            'list' {
                $own = [HashSet[string]]::new($script:AdmxCompare)

                if ($script:AdmxCompare.Equals($Definition.Key, $Element.Key) -and $Definition.ValueName -ne '') {
                    $null = $own.Add($Definition.ValueName)
                }

                foreach ($other in $Definition.Element) {
                    if ($other.ValueName -ne '' -and $script:AdmxCompare.Equals($other.Key, $Element.Key)) {
                        $null = $own.Add($other.ValueName)
                    }
                }

                $present = $null
                $entries = @(
                    if ($ByKey.TryGetValue($Element.Key, [ref]$present)) {
                        foreach ($item in $present) {
                            $marker = $item.Value -eq $script:AdmxClearValue -or
                            $item.Value.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)

                            if (-not $marker -and -not $own.Contains($item.Value)) {
                                $item
                            }
                        }
                    }
                )

                $texts = @($entries | ForEach-Object -Process { & $script:AdmxDataString -Data $_.Data })

                if ($entries.Count -gt 0 -and $null -notin $texts) {
                    if ($Element.ExplicitValue) {
                        $value = [ordered]@{}

                        for ($index = 0; $index -lt $entries.Count; $index++) {
                            $value[$entries[$index].Value] = $texts[$index]
                        }
                    } else {
                        $value = [string[]]$texts
                    }

                    $found = $true
                }
            }
        }

        if ($found) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.AdmxElementValue'
                Id         = $Element.Id
                Value      = $value
            }
        }
    }
}
