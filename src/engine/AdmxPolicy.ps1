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
$script:AdmxDeleteKeysValue = '**DeleteKeys'

# A deletion record and a clear record carry REG_SZ ' ' - a space and its null (probes 03, 13).
$script:AdmxMarkerType = [uint32]1
$script:AdmxMarkerData = [byte[]]@(0x20, 0x00, 0x00, 0x00)
$script:AdmxTypeString = [uint32]1
$script:AdmxTypeExpandString = [uint32]2
$script:AdmxTypeDword = [uint32]4
$script:AdmxTypeMultiString = [uint32]7

# What differs between two policies that explain the same records, as text; nothing when they are
# equivalent (decision 541 item 1). Both readings are proven against the same records, so the names
# (ignoring case), types and data are the same: only their order and client extensions can differ.
$script:AdmxPolicyDifference = {
    [CmdletBinding()]
    param ([string]$Side, [object]$First, [object]$Second)

    $left = @(Get-AdmxRecord -Side $Side -Policy @($First))
    $right = @(Get-AdmxRecord -Side $Side -Policy @($Second))
    $owner = [Dictionary[string, string]]::new($script:AdmxCompare)
    $isOrdered = $true

    foreach ($entry in $right) {
        $owner[$entry.Record.Key + '\' + $entry.Record.Value] = [string]$entry.ClientExtension
    }

    for ($index = 0; $index -lt $left.Count -and $isOrdered; $index++) {
        $leftName = $left[$index].Record.Key + '\' + $left[$index].Record.Value
        $rightName = $right[$index].Record.Key + '\' + $right[$index].Record.Value
        $isOrdered = $script:AdmxCompare.Equals($leftName, $rightName)

        if (-not $isOrdered) {
            "in order, '$($First.Name)' writes '$leftName' where '$($Second.Name)' writes '$rightName'"
        }
    }

    foreach ($entry in $left) {
        $entryName = $entry.Record.Key + '\' + $entry.Record.Value
        $leftOwner = [string]$entry.ClientExtension
        $rightOwner = $owner[$entryName]

        if (-not $script:AdmxCompare.Equals($leftOwner, $rightOwner)) {
            $leftText = if ($leftOwner -eq '') { 'no client extension' } else { "client extension $leftOwner" }
            $rightText = if ($rightOwner -eq '') { 'no client extension' } else { "client extension $rightOwner" }
            "for '$entryName', '$($First.Name)' uses $leftText and '$($Second.Name)' uses $rightText"
            break
        }
    }
}

# Orders policy names ('<ADMX file>:<policy name>') by file, then policy, ordinally ignoring case, so
# neither the PC's language nor the files' dates matter (decision 541 item 4). A file name cannot
# hold a colon.
$script:AdmxPolicyNameOrder = {
    [CmdletBinding()]
    param ([string]$Left, [string]$Right)

    $leftPart = $Left.Split(':', 2)
    $rightPart = $Right.Split(':', 2)
    $order = $script:AdmxCompare.Compare($leftPart[0], $rightPart[0])

    if ($order -eq 0) {
        $order = $script:AdmxCompare.Compare($leftPart[1], $rightPart[1])
    }

    $order
}

# Registry.pol text: UTF-16LE with its terminating null.
$script:AdmxStringData = {
    [CmdletBinding()]
    param ([string]$Text)

    [System.Text.Encoding]::Unicode.GetBytes($Text + [char]0)
}

# The text of REG_SZ / REG_EXPAND_SZ data, or $null unless it is exactly one null-terminated string.
$script:AdmxDataString = {
    [CmdletBinding()]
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
    [CmdletBinding()]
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
# the key (see AdmxRawGroup; 3 is the ADMX records) and its place among the ADMX records.
$script:AdmxWriteItem = {
    [CmdletBinding()]
    param ([object]$Record, [int]$Group, [int]$Sequence)

    [pscustomobject]@{
        Tree     = $Record.Key.ToUpperInvariant().Split('\') -join [char]0
        Group    = $Group
        Sequence = $Sequence
        Record   = $Record
    }
}

# Whether a raw record's value name is an instruction GPOHammer writes (decision 543 item 5): a value
# delete ('**del.' and a name), a clear ('**delvals.') or a subkey delete ('**DeleteKeys').
$script:AdmxRawInstruction = {
    [CmdletBinding()]
    param ([string]$Value)

    $ignoreCase = [StringComparison]::OrdinalIgnoreCase
    $isDelete = $Value.StartsWith($script:AdmxDeletePrefix, $ignoreCase) -and
    $Value.Length -gt $script:AdmxDeletePrefix.Length

    $isDelete -or $Value.Equals($script:AdmxClearValue, $ignoreCase) -or
    $Value.Equals($script:AdmxDeleteKeysValue, $ignoreCase)
}

# A raw record's group within its key (decision 543 item 5): 0 key-only, 1 the clear, 2 the deletes,
# 4 the values. The ADMX records sit between, as group 3.
$script:AdmxRawGroup = {
    [CmdletBinding()]
    param ([string]$Value)

    $group = 4

    if ($Value -eq '') {
        $group = 0
    } elseif ($Value.Equals($script:AdmxClearValue, [StringComparison]::OrdinalIgnoreCase)) {
        $group = 1
    } elseif (& $script:AdmxRawInstruction -Value $Value) {
        $group = 2
    }

    $group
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

# Import's candidate readings of one side's records, shared by Get-AdmxPolicy and Get-AdmxReading.
# Returns Claimed (the claims some policy makes, in input order) and Reading: for every supported
# policy that claims a record, its largest reading whose resolved records are all in the file (same
# type and data, names ignoring case), with Rank, Covered (the file positions it explains), Order
# (those positions in Get-AdmxRecord's order) and Owner (each position's client extension). A
# claimed value written twice is refused (Precondition).
$script:AdmxPolicyReading = {
    [CmdletBinding()]
    param ([pscustomobject]$CentralStore, [string]$Side, [object[]]$Record)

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
            throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxPolicyAdr,
                'admx.guard-record-twice', $null)
        }

        $written[$identity] = $claim.Record
    }

    $candidates = @($claimed | ForEach-Object -Process { $_.Definition } |
            Sort-Object -Property Rank -Unique)
    $readings = [List[object]]::new()

    foreach ($definition in $candidates) {
        # Only a state no uncaptured shape rules out is read (ADR-0008 rule 8, per state).
        $readable = @(
            if ($definition.UnsupportedEnabled.Count -eq 0) { 'Enabled' }
            if ($definition.UnsupportedDisabled.Count -eq 0) { 'Disabled' }
        )
        $best = $null

        foreach ($state in $readable) {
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
            $order = [List[int]]::new()
            $owner = [Dictionary[int, string]]::new()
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
                $order.Add($match[0].Position)
                $owner[$match[0].Position] = [string]$resolved.ClientExtension
            }

            if ($proven -and ($null -eq $best -or $covered.Count -gt $best.Covered.Count)) {
                $best = [pscustomobject]@{
                    Policy  = $policy
                    Rank    = $definition.Rank
                    Covered = $covered
                    Order   = $order
                    Owner   = $owner
                }
            }
        }

        if ($null -ne $best) {
            $readings.Add($best)
        }
    }

    [pscustomobject]@{
        Claimed = $claimed
        Reading = $readings
    }
}

# Whether a reading's policy has only fixed choices: enums and booleans, or no elements (decision 20).
$script:AdmxReadingFixed = {
    [CmdletBinding()]
    param ([object]$Reading)

    $kinds = @($Reading.Policy.Definition.Element | ForEach-Object -MemberName Kind)
    @($kinds | Where-Object -FilterScript { $_ -notin 'enum', 'boolean' }).Count -eq 0
}

# Why a candidate of a tie that cannot be settled was not used: the first other candidate whose
# client extension differs for a record, and that record (decision 543 items 7 and 9).
$script:AdmxReadingTieReason = {
    [CmdletBinding()]
    param ([object]$Candidate, [object]$Group, [object]$Named, [bool]$Listed)

    $tieText = ''

    foreach ($rival in $Group) {
        foreach ($at in $Candidate.Order) {
            $mine = $Candidate.Owner[$at]
            $theirs = $rival.Owner[$at]

            if ($tieText -eq '' -and -not $script:AdmxCompare.Equals($mine, $theirs)) {
                $mineText = if ($mine -eq '') { 'no client extension' } else { "client extension $mine" }
                $theirsText = if ($theirs -eq '') { 'no client extension' } else { "client extension $theirs" }
                $tieName = $Named[$at].Key + '\' + $Named[$at].Value
                $tieText = "ADMX policy '$($Candidate.Policy.Name)' was not used, because " +
                "'$($rival.Policy.Name)' explains the same Registry.pol records and GPOHammer cannot " +
                "choose between them: for '$tieName', '$($Candidate.Policy.Name)' uses $mineText and " +
                "'$($rival.Policy.Name)' uses $theirsText"
            }
        }
    }

    if ($Listed) {
        $tieText += "; the GPO's client extensions do not settle it"
    }

    $tieText
}

# Which states of a policy a GPMC capture covers, and the text naming the shapes that rule out the
# others (ADR-0008 rule 8 is per state). Open lists the supported states. Text is '' when both are
# open; '<State> has no GPMC capture: ...' when one is; otherwise the reasons, by state when the
# two states' reasons differ.
$script:AdmxStateShape = {
    [CmdletBinding()]
    param ([object]$Definition)

    $enabledReasons = @($Definition.UnsupportedEnabled)
    $disabledReasons = @($Definition.UnsupportedDisabled)
    $open = @(
        if ($enabledReasons.Count -eq 0) { 'Enabled' }
        if ($disabledReasons.Count -eq 0) { 'Disabled' }
    )
    $shapeText = ''

    if ($open.Count -eq 1) {
        $closed = if ($open[0] -eq 'Enabled') { 'Disabled' } else { 'Enabled' }
        $closedReasons = if ($closed -eq 'Enabled') { $enabledReasons } else { $disabledReasons }
        $shapeText = "$closed has no GPMC capture: $($closedReasons -join '; ')"
    } elseif ($open.Count -eq 0) {
        $enabledText = $enabledReasons -join '; '
        $disabledText = $disabledReasons -join '; '
        $shapeText = if ([string]::Equals($enabledText, $disabledText, 'Ordinal')) {
            $enabledText
        } else {
            "Enabled: $enabledText. Disabled: $disabledText"
        }
    }

    [pscustomobject]@{
        Open = $open
        Text = $shapeText
    }
}

# The text a part match's reason ends with: the values the policy always writes when Enabled (its
# own value, each enabledList value, each element's value but a list's) that the GPO holds no
# record of, a value or a delete. '' when it holds them all (decision 558, tracker A4).
$script:AdmxMissingText = {
    [CmdletBinding()]
    param ([object]$Definition, [object[]]$Record)

    $held = [HashSet[string]]::new($script:AdmxCompare)

    foreach ($one in $Record) {
        $heldValue = [string]$one.Value

        if ($heldValue.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
            $heldValue = $heldValue.Substring($script:AdmxDeletePrefix.Length)
        }

        $null = $held.Add($one.Key + '\' + $heldValue)
    }

    $wanted = [List[string]]::new()

    if ($Definition.ValueName -ne '') {
        $wanted.Add($Definition.Key + '\' + $Definition.ValueName)
    }

    foreach ($item in @($Definition.EnabledList)) {
        if ($null -ne $item) {
            $wanted.Add($item.Key + '\' + $item.ValueName)
        }
    }

    foreach ($element in $Definition.Element) {
        if ($element.ValueName -ne '') {
            $wanted.Add($element.Key + '\' + $element.ValueName)
        }
    }

    $missing = [List[string]]::new()

    foreach ($path in $wanted) {
        if (-not $held.Contains($path) -and -not $missing.Contains("'$path'")) {
            $missing.Add("'$path'")
        }
    }

    $missingText = ''

    if ($missing.Count -gt 0) {
        $pronoun = if ($missing.Count -eq 1) { 'it' } else { 'them' }
        $missingText = "; the GPO holds no record of $($missing -join ', '), which the policy writes when " +
        "Enabled: an older template may not write $pronoun"
    }

    $missingText
}

# One policy an ADMX reading did not use.
$script:AdmxReadingUnused = {
    [CmdletBinding()]
    param ([string]$Of, [string]$Kind, [string]$Reason)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.AdmxReadingUnused'
        Name       = $Of
        Kind       = $Kind
        Reason     = $Reason
    }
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
              - the policy's shape in the declared state has no GPMC capture (rule 8, per
                state), naming why;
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

        .PARAMETER ClientExtensionOverride
            A braced GUID that replaces the template's client extension for every record the policy
            writes, or none for no client extension. Empty leaves the template's.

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
        [System.Collections.IDictionary]$Element = @{},

        # A client extension that replaces the template's: a braced GUID or none. Empty states none.
        [Parameter()]
        [string]$ClientExtensionOverride = ''
    )

    process {
        $definition = $null

        if (-not $CentralStore.Policy.TryGetValue($Name, [ref]$definition)) {
            $text = "ADMX policy '$Name' is not in the central store '$($CentralStore.Path)'"
            # Decision 541 item 5: suggested, never taken; the same name can write other values.
            $bareName = $Name.Substring($Name.IndexOf(':') + 1)
            $similar = [List[string]]::new()

            foreach ($known in $CentralStore.Policy.Keys) {
                if ($script:AdmxCompare.Equals($known.Substring($known.IndexOf(':') + 1), $bareName)) {
                    $similar.Add($known)
                }
            }

            if ($similar.Count -gt 0) {
                $similar.Sort([Comparison[string]] {
                        param ($left, $right)

                        & $script:AdmxPolicyNameOrder -Left $left -Right $right
                    })
                $text += '; possible replacements, which can write different values: ' +
                (@($similar | ForEach-Object -Process { "'$_'" }) -join ', ')
            }

            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.policy-missing', $null)
        }

        # Support is per state: only the declared state's own shapes refuse it.
        $ruledOut = @($definition.UnsupportedDisabled)

        if ($State -eq 'Enabled') {
            $ruledOut = @($definition.UnsupportedEnabled)
        }

        if ($ruledOut.Count -gt 0) {
            $why = $ruledOut -join '; '
            $text = "ADMX policy '$($definition.Name)' has a shape no GPMC capture covers when $($State): $why"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.shape', $null)
        }

        if ($Display -cne $definition.Display) {
            $text = "ADMX policy '$($definition.Name)' is declared as '$Display'; the central store calls it " +
            "'$($definition.Display)'"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.display', $null)
        }

        $given = [Dictionary[string, object]]::new($script:AdmxCompare)

        foreach ($key in $Element.Keys) {
            if ($given.ContainsKey([string]$key)) {
                $text = "ADMX policy '$($definition.Name)' gives element '$key' twice"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-duplicate', $null)
            }

            $given[[string]$key] = $Element[$key]
        }

        if ($State -eq 'Disabled' -and $given.Count -gt 0) {
            $text = "ADMX policy '$($definition.Name)' is Disabled and takes no element values"
            throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.guard-element', $null)
        }

        $overrideValue = ''

        if ($ClientExtensionOverride -ceq 'none') {
            $overrideValue = 'none'
        } elseif ($ClientExtensionOverride -ne '') {
            $parsed = [guid]::Empty

            if ($ClientExtensionOverride -notmatch '^\{[0-9A-Fa-f-]{36}\}$' -or
                -not [guid]::TryParse($ClientExtensionOverride, [ref]$parsed)) {
                $text = "ADMX policy '$($definition.Name)' gives client extension '$ClientExtensionOverride'; " +
                'it must be a GUID in braces or none'
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-element', $null)
            }

            $overrideValue = '{' + $parsed.ToString().ToUpperInvariant() + '}'
        }

        $values = [ordered]@{}

        if ($State -eq 'Enabled') {
            $ids = @($definition.Element | ForEach-Object -MemberName Id)

            foreach ($key in $given.Keys) {
                if (-not ($ids | Where-Object -FilterScript { $script:AdmxCompare.Equals($_, $key) })) {
                    $known = if ($ids.Count -gt 0) { $ids -join ', ' } else { 'none' }
                    $text = "ADMX policy '$($definition.Name)' has no element '$key' (its elements: $known)"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-element', $null)
                }
            }

            foreach ($item in $definition.Element) {
                if (-not $given.ContainsKey($item.Id)) {
                    $text = "Enabled ADMX policy '$($definition.Name)' needs a value for element '$($item.Id)'"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-element', $null)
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
            PSTypeName              = 'GpoHammer.AdmxPolicy'
            Name                    = $definition.Name
            Display                 = $definition.Display
            State                   = $State
            Element                 = $values
            Definition              = $definition
            Equivalent              = [string[]]@()
            ClientExtensionOverride = $overrideValue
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
              - multiText: a list of non-empty strings, which may be empty;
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
        $blank = @($Value | Where-Object -FilterScript { $_ -isnot [string] -or $_.Length -eq 0 })
        $strings = $isList -and $blank.Count -eq 0

        switch ($Element.Kind) {
            'text' {
                # Empty text is a captured shape: GPMC writes REG_SZ 00 00 for a blank, optional
                # text box ({F8CFD64F}, WinRM IPv6 filter). A required element refuses it.
                if ($Value -isnot [string]) {
                    $problem = 'needs text'
                } elseif ($Value.Length -eq 0 -and $Element.Required) {
                    $problem = 'is required and needs non-empty text'
                } elseif ($null -ne $Element.MaxLength -and $Value.Length -gt $Element.MaxLength) {
                    $problem = "is longer than its maximum of $($Element.MaxLength) characters"
                } else {
                    $result = $Value
                }
            }
            'multiText' {
                if (-not $strings) {
                    $problem = 'needs a list of non-empty lines, which may be an empty list'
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

                            if ($key -isnot [string] -or $key.Length -eq 0 -or $data -isnot [string]) {
                                $problem = 'needs every entry to have a non-empty name, and text ' +
                                '(which may be empty)'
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
            throw [GpoHammerException]::new("$where $problem", 'Schema', $script:AdmxPolicyAdr,
                'admx.guard-element', $null)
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
                REG_DWORD 1 and disabled a deletion record (02, 03). An element on the policy's own
                value is that value, written once by the element (23 to 26).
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

            Shared values (decision 543 item 4): two policies may write the same value (a key and
            a value name, a delete and a value of that name being one) when they write the same
            type and data. Every policy keeps its own records; each record carries Shared, true
            for the copy of a policy that comes later in store order, so a file holds the value
            once, at the first policy's place.

            Declaration errors (Category Schema): a policy whose class does not include this
            side; the same policy twice; one policy writing a value twice; two policies that write
            different data to one value (a write and a delete included), naming both; one policy
            that clears a key another writes in. Their order would then change the result.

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
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.class', $null)
            }

            if (-not $names.Add($definition.Name)) {
                $text = "ADMX policy '$($definition.Name)' is declared twice on the $Side side"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-duplicate', $null)
            }

            $enabled = $item.State -eq 'Enabled'
            $own = [List[object]]::new()
            # A stated client extension override replaces the template's for every record (decision 543
            # item 7); a policy built without the property states none.
            $statedProperty = $item.PSObject.Properties['ClientExtensionOverride']
            $overrideText = if ($null -ne $statedProperty) { [string]$statedProperty.Value } else { '' }
            $overridden = $overrideText -ne ''
            $policyExtension = $definition.ClientExtension

            if ($overridden) {
                $policyExtension = if ($overrideText -eq 'none') { '' } else { $overrideText }
            }

            $base = @{ Definition = $definition; ClientExtension = $policyExtension }
            # An element on the policy's own value writes that value alone (probes 23 to 26).
            $ownElement = @($definition.Element | Where-Object -FilterScript {
                    $definition.ValueName -ne '' -and $_.Kind -ne 'list' -and
                    $script:AdmxCompare.Equals($_.Key, $definition.Key) -and
                    $script:AdmxCompare.Equals($_.ValueName, $definition.ValueName)
                })

            if ($definition.ValueName -ne '' -and $ownElement.Count -eq 0) {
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
                $owner = $policyExtension

                if (-not $overridden -and $element.ClientExtension -ne '') {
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
                        # An empty list is one null character, as GPMC writes it.
                        $joined = if (@($value).Count -eq 0) { '' } else { (@($value) -join [char]0) + [char]0 }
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
                                    $entryName = $element.ValuePrefix + [string]($index + 1)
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
                # An element on the same value already wrote it (probe 30: the disabledList's "0" and the
                # element's deletion name one value, and GPMC writes the deletion alone).
                $elementWrote = @($definition.Element | Where-Object -FilterScript {
                        $_.Kind -ne 'list' -and $_.ValueName -ne '' -and
                        $script:AdmxCompare.Equals($_.Key, $entry.Key) -and
                        $script:AdmxCompare.Equals($_.ValueName, $entry.ValueName)
                    }).Count -gt 0

                if ($elementWrote) {
                    continue
                }

                $entryArgs = $base + @{ Key = $entry.Key; ValueName = $entry.ValueName; AdmxValue = $entry.Value }
                $own.Add((New-AdmxRecord @entryArgs))
            }

            for ($index = 0; $index -lt $own.Count; $index++) {
                $own[$index].Index = $index + 1
            }

            $all.AddRange($own)
        }

        # Rule 10's guard: within a key, records from different policies are compared as a set,
        # which is only sound when no two policies write different data to one value or one clears
        # the key. Policies that write the same value with the same type and data share it
        # (decision 543 item 4): every record stays, and the later policy's copy is marked Shared.
        $writers = [Dictionary[string, object]]::new($script:AdmxCompare)
        $clearers = [Dictionary[string, string]]::new($script:AdmxCompare)

        foreach ($entry in $all) {
            Add-Member -InputObject $entry -NotePropertyName 'Shared' -NotePropertyValue $false
            $valueName = $entry.Record.Value

            if ($valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
            }

            $identity = $entry.Record.Key + '\' + $valueName

            $first = $null

            if ($writers.TryGetValue($identity, [ref]$first)) {
                if ($script:AdmxCompare.Equals($first.Policy, $entry.Policy)) {
                    $text = "ADMX policies '$($first.Policy)' and '$($entry.Policy)' both write " +
                    "'$($entry.Record.Key)\$valueName'"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-conflict', $null)
                }

                $sameValue = $script:AdmxCompare.Equals($first.Record.Value, $entry.Record.Value)
                $sameType = $first.Record.Type -eq $entry.Record.Type
                $sameData = [System.Linq.Enumerable]::SequenceEqual([byte[]]@($first.Record.Data),
                    [byte[]]@($entry.Record.Data))

                if (-not ($sameValue -and $sameType -and $sameData)) {
                    $early, $late = if ($first.Rank -le $entry.Rank) { $first, $entry } else { $entry, $first }
                    $text = "ADMX policies '$($early.Policy)' and '$($late.Policy)' write different data to " +
                    "'$($entry.Record.Key)\$valueName'"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-conflict', $null)
                }

                if ($entry.Rank -lt $first.Rank) {
                    $first.Shared = $true
                    $writers[$identity] = $entry
                } else {
                    $entry.Shared = $true
                }
            } else {
                $writers[$identity] = $entry
            }

            if ($entry.Record.Value -eq $script:AdmxClearValue) {
                $clearers[$entry.Record.Key] = $entry.Policy
            }
        }

        foreach ($entry in $all) {
            $clearer = $null

            if ($clearers.TryGetValue($entry.Record.Key, [ref]$clearer) -and $clearer -ne $entry.Policy) {
                $text = "ADMX policy '$clearer' clears key '$($entry.Record.Key)', which " +
                "'$($entry.Policy)' writes in"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-conflict', $null)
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
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.value-kind', $null)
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
            ordinally, ignoring case); within a key, raw key-only records, the clear ('**delvals.'),
            the raw deletes by name ('**del.' and '**DeleteKeys'), then the ADMX records in
            Get-AdmxRecord's order, then raw values by name, ordinal ignoring case (decided with the
            user, 2026-10-18 and 2026-12-02). Positions run from 1. The same policies and settings
            give the same file in any input order (rule 3).

            A value that several ADMX policies write alike (a shared value) is in the file once.

            Declaration errors (Category Schema): what Get-AdmxRecord refuses; a raw registry
            setting whose value name starts with '**' and is not a value delete, a clear or a subkey
            delete, a Registry.pol instruction (MS-GPREG) which no capture shows as a raw setting
            (rule 14); the same raw key and value twice, names ignoring case, a value delete and a
            value of the same name being one; a raw registry setting that disagrees with a declared
            ADMX policy's record of the same value; a raw record in a key a declared policy clears;
            and a raw clear in a key a declared policy writes in. A raw setting equal to a declared
            policy's record is not written again; one that only a template claims is written as any
            raw setting is.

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

    # The store no longer decides what a raw setting may be (decision 543 item 1: the declared policies'
    # records do), but every caller passes it (ADR-0008).
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSReviewUnusedParameter', 'CentralStore',
        Justification = 'Kept for the callers'' signature; a raw setting is compared with records'
    )]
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

            $isInstruction = & $script:AdmxRawInstruction -Value $item.Value

            if ($item.Value.StartsWith('**') -and -not $isInstruction) {
                $text = "$where is a Registry.pol instruction, which no capture shows as a raw registry setting"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr, 'admx.instruction', $null)
            }

            # A value delete and a value of the same name are one setting (decision 543 item 2).
            $name = $item.Value
            $ignoreCase = [StringComparison]::OrdinalIgnoreCase

            if ($isInstruction -and $name.StartsWith($script:AdmxDeletePrefix, $ignoreCase)) {
                $name = $name.Substring($script:AdmxDeletePrefix.Length)
            }

            # A newline cannot be in a key path, so it separates the two names unambiguously.
            if (-not $seen.Add($item.Key + "`n" + $name)) {
                $text = "$where is declared twice on the $Side side"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-duplicate', $null)
            }
        }

        $items = [List[object]]::new()
        $entries = @(Get-AdmxRecord -Side $Side -Policy $AdmxPolicy)

        # The declared policies' records by identity (key, and value name without a '**del.'), the
        # keys they clear, and the keys they write in (decision 543 items 1 and 4).
        $writers = [Dictionary[string, object]]::new($script:AdmxCompare)
        $clearers = [Dictionary[string, string]]::new($script:AdmxCompare)
        $inKey = [Dictionary[string, string]]::new($script:AdmxCompare)

        foreach ($entry in $entries) {
            $entryName = $entry.Record.Value

            if ($entryName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $entryName = $entryName.Substring($script:AdmxDeletePrefix.Length)
            }

            $identity = $entry.Record.Key + "`n" + $entryName

            if (-not $writers.ContainsKey($identity)) {
                $writers.Add($identity, $entry)
            }

            if ($entry.Record.Value -eq $script:AdmxClearValue) {
                $clearers[$entry.Record.Key] = $entry.Policy
            } elseif (-not $inKey.ContainsKey($entry.Record.Key)) {
                $inKey.Add($entry.Record.Key, $entry.Policy)
            }
        }

        $rawToWrite = [List[object]]::new()

        foreach ($item in $RawRegistrySetting) {
            $where = "Raw registry setting '$($item.Key)\$($item.Value)'"
            $rawName = $item.Value

            if ($rawName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase) -and
                $rawName.Length -gt $script:AdmxDeletePrefix.Length) {
                $rawName = $rawName.Substring($script:AdmxDeletePrefix.Length)
            }

            $writer = $null

            if ($writers.TryGetValue($item.Key + "`n" + $rawName, [ref]$writer)) {
                $same = $script:AdmxCompare.Equals($writer.Record.Value, $item.Value) -and
                $writer.Record.Type -eq $item.Type -and
                [System.Linq.Enumerable]::SequenceEqual([byte[]]@($writer.Record.Data), [byte[]]@($item.Data))

                if (-not $same) {
                    $text = "$where disagrees with ADMX policy '$($writer.Policy)', which writes it"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-conflict', $null)
                }

                # The policy's record is the one in the file.
                continue
            }

            $other = $null

            if ($item.Value -eq $script:AdmxClearValue) {
                if ($inKey.TryGetValue($item.Key, [ref]$other)) {
                    $text = "$where clears key '$($item.Key)', which ADMX policy '$other' writes in"
                    throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                        'admx.guard-conflict', $null)
                }
            } elseif ($clearers.TryGetValue($item.Key, [ref]$other)) {
                $text = "$where is in key '$($item.Key)', which ADMX policy '$other' clears"
                throw [GpoHammerException]::new($text, 'Schema', $script:AdmxPolicyAdr,
                    'admx.guard-conflict', $null)
            }

            $rawToWrite.Add($item)
        }

        foreach ($entry in $entries) {
            # A shared value is written once, by the first policy that holds it.
            if ($entry.Shared) {
                continue
            }

            $items.Add((& $script:AdmxWriteItem -Record $entry.Record -Group 3 -Sequence $items.Count))
        }

        foreach ($item in $rawToWrite) {
            $group = & $script:AdmxRawGroup -Value $item.Value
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
            Where different policies explain exactly the same records (ADR-0008 rule 13, decision
            541), they are equivalent when they write them in the same order, each with the same
            client extension. The one -DeclaredName holds is taken; otherwise the only one whose
            elements are all fixed choices (enums and booleans, or none): the power plan's 'Select
            an active power plan' over 'Specify a custom active power plan'; otherwise the first by
            ADMX file name, then policy name. This only chooses a name: it never decides which
            records a policy explains, so a policy that explains more records wins first.

            Returns the policies in the order of their first record, each with the names of the
            equivalent policies not taken (Equivalent, by file name and policy name). Records no
            policy claims are left for Get-RawRegistrySetting.

            Refusals (Category Precondition, exit 4; nothing is imported):
              - a claimed record that no kept reading explains (ADR-0008 rule 9), naming the
                records and the policies that claim them, with any unsupported shape (rule 8);
              - policies that explain exactly the same records but are not equivalent, saying what
                differs, unless a policy that explains more records has taken any of them;
              - a claimed value written twice in the file.

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            One side's decoded Registry.pol records, with their file positions.

        .PARAMETER DeclaredName
            The policies the GPO's definition names on this side, to keep among equivalent ones.
            Left out, none.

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
        [object[]]$Record,

        # The policies the definition names on this side.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$DeclaredName = @()
    )

    process {
        $prepared = & $script:AdmxPolicyReading -CentralStore $CentralStore -Side $Side -Record $Record
        $claimed = $prepared.Claimed
        $readings = $prepared.Reading

        # Rule 13 and decision 541: different policies that explain exactly the same records.
        $declared = [HashSet[string]]::new([string[]]$DeclaredName, $script:AdmxCompare)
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
            $group.Sort([Comparison[object]] {
                    param ($left, $right)

                    & $script:AdmxPolicyNameOrder -Left $left.Policy.Name -Right $right.Policy.Name
                })
            $difference = @()

            for ($index = 1; $index -lt $group.Count -and $difference.Count -eq 0; $index++) {
                $pairArgs = @{ Side = $Side; First = $group[0].Policy; Second = $group[$index].Policy }
                $difference = @(& $script:AdmxPolicyDifference @pairArgs)
            }

            # Not thrown yet: a policy that explains more records may take these.
            $refusal = $null

            if ($difference.Count -gt 0) {
                $named = @($group | ForEach-Object -Process { "'$($_.Policy.Name)'" })
                $refusal = "ADMX policies $($named -join ' and ') explain the same Registry.pol records but are " +
                "not equivalent, so GPOHammer cannot choose between them: $($difference -join '; ')"
            }

            $fixed = @($group | Where-Object -FilterScript {
                    $kinds = @($_.Policy.Definition.Element | ForEach-Object -MemberName Kind)
                    @($kinds | Where-Object -FilterScript { $_ -notin 'enum', 'boolean' }).Count -eq 0
                })
            $usual = if ($fixed.Count -eq 1) { $fixed[0] } else { $group[0] }
            $chosen = $usual

            foreach ($reading in $group) {
                if ($declared.Contains($reading.Policy.Name)) {
                    $chosen = $reading
                    break
                }
            }

            $chosen.Policy.Equivalent = [string[]]@(
                foreach ($reading in $group) {
                    if (-not [object]::ReferenceEquals($reading, $chosen)) {
                        $reading.Policy.Name
                    }
                }
            )
            # Ranked as the usual choice, so the declared name never changes which records are explained.
            $readings.Add([pscustomobject]@{
                    Policy  = $chosen.Policy
                    Rank    = $usual.Rank
                    Covered = $chosen.Covered
                    Refusal = $refusal
                })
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
        # The records taken by policies that explain more than the current reading does.
        $takenByLarger = [HashSet[int]]::new()
        $size = 0

        foreach ($reading in $readings) {
            if ($reading.Covered.Count -ne $size) {
                $size = $reading.Covered.Count
                $takenByLarger.UnionWith($taken)
            }

            if ($null -ne $reading.Refusal -and -not $takenByLarger.Overlaps($reading.Covered)) {
                throw [GpoHammerException]::new($reading.Refusal, 'Precondition', $script:AdmxPolicyAdr,
                    'admx.reading', $null)
            }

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
                    $shape = & $script:AdmxStateShape -Definition $definition

                    switch ($shape.Open.Count) {
                        0 { "$($definition.Name) (no GPMC capture for: $($shape.Text))" }
                        1 { "$($definition.Name) ($($shape.Open[0]) only; $($shape.Text))" }
                        default { $definition.Name }
                    }
                }

                "record $($claim.Record.Position) '$($claim.Record.Key)\$($claim.Record.Value)', claimed by " +
                ($by -join ', ')
            }

            $more = if ($unexplained.Count -gt 10) { "; and $($unexplained.Count - 10) more" } else { '' }
            $text = "$($unexplained.Count) $Side Registry.pol record(s) match part of an ADMX policy but " +
            "no whole policy explains them: $($lines -join '; ')$more"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxPolicyAdr,
                'admx.unexplained', $null)
        }

        $firstRecord = { [System.Linq.Enumerable]::Min([int[]]@($_.Covered)) }

        foreach ($reading in $kept | Sort-Object -Property $firstRecord) {
            $reading.Policy
        }
    }
}


function Get-AdmxReading {
    <#
        .SYNOPSIS
            Reads one side's claimed Registry.pol records as ADMX policies and raw records.

        .DESCRIPTION
            Import's reading under project decision 543 (items 1, 7 and 9). The candidate readings
            are Get-AdmxPolicy's. Then:
              - Readings that explain the same records tie. They are equivalent when each record
                has the same client extension; their order does not count. Among equivalent ones,
                the only one whose own record order is the file's is taken; otherwise decision
                541's choice (the declared name, the only fixed-choice policy, the first by ADMX
                file name and policy name). A tie that differs in client extension is settled by
                ExtensionName when exactly one group of equivalent candidates agrees with it. Any
                other tie keeps no candidate: its records are raw and each one is unused (Tie).
              - Readings are taken largest first, then in store order, while each explains a
                record no earlier one has taken; kept readings may share records (shared values).
                A reading whose records are all taken is neither kept nor unused.
              - A cleared key is never split. When a key's clear record is raw, or a kept policy
                clears a key that holds a record it does not write, every kept policy with a
                record in that key is raw (ClearedKey). This repeats until nothing changes.
              - Claimed records no kept policy explains are raw. Each policy that claims one and
                has no whole reading is unused: PartMatch, naming the state ruled out and its shapes
                when only one state is supported, or Unsupported naming each state's shapes.

            Returns one GpoHammer.AdmxReading: Policy (the kept policies, by first record, with
            Equivalent filled as Get-AdmxPolicy does), Raw (the claimed records no kept policy
            explains, in input order) and Unused (Name, Kind, Reason: one per policy not used).
            Records no policy claims are not in Raw: Get-RawRegistrySetting returns them. The
            only refusal is a claimed value written twice (Precondition).

        .PARAMETER CentralStore
            The run's central store.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            One side's decoded Registry.pol records, with their file positions.

        .PARAMETER DeclaredName
            The policies the GPO's definition names on this side, to keep among equivalent ones.
            Left out, none.

        .PARAMETER ExtensionName
            The live GPO's client extension GUIDs on this side, to settle a tie that differs only
            in client extension. Left out, they are unknown and such a tie is not settled.

        .EXAMPLE
            $file = Get-RegistryPol -Path $polPath
            $reading = Get-AdmxReading -CentralStore $store -Side Machine -Record $file.Record

            Returns the side's ADMX policies, its raw claimed records and the policies not used.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxReading')]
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
        [object[]]$Record,

        # The policies the definition names on this side.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$DeclaredName = @(),

        # The live GPO's client extension GUIDs on this side.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$ExtensionName = @()
    )

    process {
        $prepared = & $script:AdmxPolicyReading -CentralStore $CentralStore -Side $Side -Record $Record
        $declared = [HashSet[string]]::new([string[]]$DeclaredName, $script:AdmxCompare)
        $knowsExtension = $PSBoundParameters.ContainsKey('ExtensionName')
        $listed = [HashSet[string]]::new($script:AdmxCompare)
        $atPosition = [Dictionary[int, object]]::new()
        $inKey = [Dictionary[string, List[object]]]::new($script:AdmxCompare)
        $unused = [List[object]]::new()

        foreach ($guid in $ExtensionName) {
            if ($guid -ne '') {
                $null = $listed.Add($guid)
            }
        }

        foreach ($item in $Record) {
            $atPosition[$item.Position] = $item

            if (-not $inKey.ContainsKey($item.Key)) {
                $inKey[$item.Key] = [List[object]]::new()
            }

            $inKey[$item.Key].Add($item)
        }

        # Ties: readings that explain the same records (decision 543 items 7 and 9).
        $ties = [ordered]@{}

        foreach ($reading in $prepared.Reading) {
            $signature = (@($reading.Covered) | Sort-Object) -join ','

            if (-not $ties.Contains($signature)) {
                $ties[$signature] = [List[object]]::new()
            }

            $ties[$signature].Add($reading)
        }

        $entries = [List[object]]::new()

        foreach ($group in $ties.Values) {
            $group.Sort([Comparison[object]] {
                    param ($left, $right)

                    & $script:AdmxPolicyNameOrder -Left $left.Policy.Name -Right $right.Policy.Name
                })
            $fixed = @($group | Where-Object -FilterScript { & $script:AdmxReadingFixed -Reading $_ })
            $usual = if ($fixed.Count -eq 1) { $fixed[0] } else { $group[0] }
            # Equivalent candidates: the same client extension for every record.
            $classes = [ordered]@{}

            foreach ($reading in $group) {
                $owners = foreach ($at in @($reading.Covered) | Sort-Object) {
                    "$at=$($reading.Owner[$at].ToUpperInvariant())"
                }
                $mark = @($owners) -join ','

                if (-not $classes.Contains($mark)) {
                    $classes[$mark] = [List[object]]::new()
                }

                $classes[$mark].Add($reading)
            }

            $pool = $null

            if ($classes.Count -eq 1) {
                $pool = $group
            } elseif ($knowsExtension) {
                $agreeing = [List[object]]::new()

                foreach ($class in $classes.Values) {
                    $fits = $true

                    foreach ($at in $class[0].Covered) {
                        $guid = $class[0].Owner[$at]

                        if ($guid -ne '') {
                            $fits = $fits -and $listed.Contains($guid)
                        } else {
                            foreach ($other in $group) {
                                $fits = $fits -and -not $listed.Contains($other.Owner[$at])
                            }
                        }
                    }

                    if ($fits) {
                        $agreeing.Add($class)
                    }
                }

                if ($agreeing.Count -eq 1) {
                    $pool = $agreeing[0]
                }
            }

            if ($null -eq $pool) {
                $entries.Add([pscustomobject]@{
                        Policy  = $null
                        Rank    = $usual.Rank
                        Covered = $group[0].Covered
                        Tie     = $group
                    })
                continue
            }

            # The editor writes a policy's records in its ADMX order (ADR-0008 rule 10).
            $inOrder = [List[object]]::new()

            foreach ($reading in $pool) {
                $ascending = $true

                for ($index = 1; $index -lt $reading.Order.Count; $index++) {
                    $ascending = $ascending -and $reading.Order[$index] -gt $reading.Order[$index - 1]
                }

                if ($ascending) {
                    $inOrder.Add($reading)
                }
            }

            $chosen = $null

            if ($inOrder.Count -eq 1) {
                $chosen = $inOrder[0]
            } else {
                $poolFixed = @($pool | Where-Object -FilterScript { & $script:AdmxReadingFixed -Reading $_ })
                $chosen = if ($poolFixed.Count -eq 1) { $poolFixed[0] } else { $pool[0] }

                foreach ($reading in $pool) {
                    if ($declared.Contains($reading.Policy.Name)) {
                        $chosen = $reading
                        break
                    }
                }
            }

            $chosen.Policy.Equivalent = [string[]]@(
                foreach ($reading in $pool) {
                    if (-not [object]::ReferenceEquals($reading, $chosen)) {
                        $reading.Policy.Name
                    }
                }
            )
            # Ranked as the usual choice, so neither the name nor the file's order changes what is explained.
            $entries.Add([pscustomobject]@{
                    Policy  = $chosen.Policy
                    Rank    = $usual.Rank
                    Covered = $chosen.Covered
                    Tie     = $null
                })
        }

        $entries.Sort([Comparison[object]] {
                param ($left, $right)

                $order = $right.Covered.Count.CompareTo($left.Covered.Count)

                if ($order -eq 0) {
                    $order = $left.Rank.CompareTo($right.Rank)
                }

                $order
            })

        # Selection (item 1): largest first; a reading is kept while it explains a record not yet taken.
        $taken = [HashSet[int]]::new()
        $kept = [List[object]]::new()

        foreach ($entry in $entries) {
            if ($taken.IsSupersetOf($entry.Covered)) {
                continue
            }

            $taken.UnionWith($entry.Covered)

            if ($null -eq $entry.Tie) {
                $kept.Add($entry)
                continue
            }

            foreach ($candidate in $entry.Tie) {
                $tieArgs = @{
                    Candidate = $candidate
                    Group     = $entry.Tie
                    Named     = $atPosition
                    Listed    = $knowsExtension
                }
                $reason = & $script:AdmxReadingTieReason @tieArgs
                $unused.Add((& $script:AdmxReadingUnused -Of $candidate.Policy.Name -Kind 'Tie' -Reason $reason))
            }
        }

        # Cleared keys (item 1): never split, and the cascade repeats until nothing changes.
        $clears = @($Record | Where-Object -FilterScript { $_.Value -eq $script:AdmxClearValue })
        $changed = $true

        while ($changed) {
            $changed = $false

            foreach ($clear in $clears) {
                $writers = [List[object]]::new()

                foreach ($entry in $kept) {
                    foreach ($at in $entry.Covered) {
                        if ($script:AdmxCompare.Equals($atPosition[$at].Key, $clear.Key)) {
                            $writers.Add($entry)
                            break
                        }
                    }
                }

                if ($writers.Count -eq 0) {
                    continue
                }

                $clearName = $clear.Key + '\' + $clear.Value
                $clearers = @($kept | Where-Object -FilterScript { $_.Covered.Contains($clear.Position) })
                $why = $null

                if ($clearers.Count -eq 0) {
                    $why = "which the raw record '$clearName' clears"
                }

                foreach ($clearer in $clearers) {
                    foreach ($item in $inKey[$clear.Key]) {
                        if ($null -eq $why -and -not $clearer.Covered.Contains($item.Position)) {
                            $why = "which '$($clearer.Policy.Name)' clears while '$($item.Key)\$($item.Value)' " +
                            'is not one of its records'
                        }
                    }
                }

                if ($null -eq $why) {
                    continue
                }

                foreach ($writer in $writers) {
                    $null = $kept.Remove($writer)
                    $writerName = $writer.Policy.Name
                    $reason = "ADMX policy '$writerName' was not used, because it writes in key " +
                    "'$($clear.Key)', $why"
                    $unused.Add((& $script:AdmxReadingUnused -Of $writerName -Kind 'ClearedKey' -Reason $reason))
                }

                $changed = $true
            }
        }

        # Raw records, and the policies that claim them with no whole reading.
        $explained = [HashSet[int]]::new()
        $hasReading = [HashSet[string]]::new($script:AdmxCompare)
        $raw = [List[object]]::new()
        $partOf = [ordered]@{}

        foreach ($entry in $kept) {
            $explained.UnionWith($entry.Covered)
        }

        foreach ($reading in $prepared.Reading) {
            $null = $hasReading.Add($reading.Policy.Name)
        }

        foreach ($claim in $prepared.Claimed) {
            if ($explained.Contains($claim.Record.Position)) {
                continue
            }

            $raw.Add($claim.Record)

            foreach ($definition in $claim.Definition) {
                if ($hasReading.Contains($definition.Name)) {
                    continue
                }

                if (-not $partOf.Contains($definition.Name)) {
                    $partOf[$definition.Name] = [pscustomobject]@{
                        Definition = $definition
                        Named      = [List[string]]::new()
                    }
                }

                $partOf[$definition.Name].Named.Add("'$($claim.Record.Key)\$($claim.Record.Value)'")
            }
        }

        foreach ($part in $partOf.Values) {
            $partName = $part.Definition.Name
            $named = $part.Named -join ', '

            $shape = & $script:AdmxStateShape -Definition $part.Definition
            $missingText = & $script:AdmxMissingText -Definition $part.Definition -Record $Record

            if ($shape.Open.Count -eq 0) {
                $reason = "ADMX policy '$partName' was not used for $named, because no GPMC capture covers its " +
                "shape: $($shape.Text)"
                $unused.Add((& $script:AdmxReadingUnused -Of $partName -Kind 'Unsupported' -Reason $reason))
            } elseif ($shape.Open.Count -eq 1) {
                $reason = "ADMX policy '$partName' was not used, because no $($shape.Open[0]) state explains " +
                "$named together with the rest of its records ($($shape.Text))$missingText"
                $unused.Add((& $script:AdmxReadingUnused -Of $partName -Kind 'PartMatch' -Reason $reason))
            } else {
                $reason = "ADMX policy '$partName' was not used, because no state of it explains $named " +
                'together with the rest of its records' + $missingText
                $unused.Add((& $script:AdmxReadingUnused -Of $partName -Kind 'PartMatch' -Reason $reason))
            }
        }

        $firstRecord = { [System.Linq.Enumerable]::Min([int[]]@($_.Covered)) }
        $byFirst = @($kept | Sort-Object -Property $firstRecord -Stable)

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdmxReading'
            Policy     = [object[]]@($byFirst | ForEach-Object -MemberName Policy)
            Raw        = [object[]]$raw.ToArray()
            Unused     = [object[]]$unused.ToArray()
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
                $isMulti = $null -ne $record -and $record.Type -eq $script:AdmxTypeMultiString
                $emptyList = $isMulti -and $record.Data.Length -eq 2 -and
                -not ($record.Data[0] -or $record.Data[1])

                if ($emptyList) {
                    $value = [string[]]@()
                    $found = $true
                } elseif ($isMulti -and $record.Data.Length -ge 4 -and $record.Data.Length % 2 -eq 0) {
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
