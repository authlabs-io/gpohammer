# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# AppLocker's rule collections and the SrpV2 key - PRD-0023, decision 297.
#
# AppLocker owns the whole SOFTWARE\Policies\Microsoft\Windows\SrpV2 key of a Machine Registry.pol
# (ADR-0008 rule 20). Under it each rule collection is a key, Appx, Dll, Exe, Msi or Script, holding
# its enforcement mode (EnforcementMode 1 enforce, 0 audit, none for notConfigured), on Exe and Dll
# the two Windows 10 extensions (ServiceEnforcementMode 1, AllowWindows 1), AllowWindows 0 elsewhere,
# and one subkey per AppLocker rule (src/engine/AppLockerRule.ps1). A sixth key, ManagedInstaller,
# is optional: GPMC never writes it but keeps one it finds. Anything else there is refused by name.
# Declared, the five collections are written, as GPMC writes them (decision 297 item 2), and the
# managed installer when it is declared (decision 625).

$script:RuleCollectionAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:RuleCollectionRoot = 'Software\Policies\Microsoft\Windows\SrpV2'
$script:RuleCollectionWhere = 'computer.applocker'

# Each collection's word, in declaration order, and the key it is stored under.
$script:RuleCollectionStored = [ordered]@{
    executable       = 'Exe'
    windowsInstaller = 'Msi'
    script           = 'Script'
    dll              = 'Dll'
    packagedApp      = 'Appx'
    managedInstaller = 'ManagedInstaller'
}
# The order GPMC writes them in: by stored name (every capture).
$script:RuleCollectionWriteOrder = @('packagedApp', 'dll', 'executable', 'managedInstaller',
    'windowsInstaller', 'script')
# The collections a declaration may leave out: no key, no record, no drift while it is not held.
$script:RuleCollectionOptional = @('managedInstaller')
# The collections Windows takes services and systemApps on; on any other it refuses them.
$script:RuleCollectionExtended = @('executable', 'dll')
$script:RuleCollectionEnforcement = [ordered]@{ enforce = 1; audit = 0; notConfigured = $null }
$script:RuleCollectionField = @('enforcement', 'services', 'systemApps', 'rules')
$script:RuleCollectionShapeReason = 'are not in the shape GPMC writes (a collection without AllowWindows, ' +
'or a key alone); apply rewrites them in GPMC''s form'
$script:RuleCollectionLeftoverReason = 'hold no AppLocker rule, enforcement mode or extension, the ' +
'leftovers an editor writes on removal; apply removes them'

# Throws a rule collection refusal.
$script:RuleCollectionRefuse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Category)

    throw [GpoHammerException]::new($Text, $Category, $script:RuleCollectionAdr, 'applocker.declared', $null)
}

# The records of a Machine Registry.pol AppLocker owns (ADR-0008 rule 20): Claimed, under the SrpV2
# key, keys ignoring case; Other, the rest; both in file order.
$script:RuleCollectionClaim = {
    [CmdletBinding()]
    param ([object[]]$Record)

    $claimed = [List[object]]::new()
    $other = [List[object]]::new()
    $prefix = $script:RuleCollectionRoot + '\'
    $ignoreCase = [StringComparison]::OrdinalIgnoreCase

    foreach ($item in $Record) {
        if ([string]::Equals($item.Key, $script:RuleCollectionRoot, $ignoreCase) -or
            $item.Key.StartsWith($prefix, $ignoreCase)) {
            $claimed.Add($item)
        } else {
            $other.Add($item)
        }
    }

    [pscustomobject]@{ Claimed = $claimed.ToArray(); Other = $other.ToArray() }
}

# The rest of a Registry.pol's records once AppLocker's are taken out: on the Machine side, what the
# ADMX, raw and certificate readers see. The User side has no AppLocker.
$script:RuleCollectionOther = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Record)

    if ($Side -ceq 'Machine') {
        (& $script:RuleCollectionClaim -Record $Record).Other
    } else {
        $Record
    }
}

# Refuses a declared Machine Registry.pol record under the SrpV2 key, an ADMX policy's or a raw
# setting's: computer.applocker owns the key (decision 297 item 8).
$script:RuleCollectionDeclaredOther = {
    [CmdletBinding()]
    param ([object[]]$Record)

    foreach ($item in (& $script:RuleCollectionClaim -Record $Record).Claimed) {
        $text = "Machine Registry.pol setting '$($item.Key)\$($item.Value)' is under the SrpV2 key, which " +
        'computer.applocker owns; declare the rule or collection there'
        & $script:RuleCollectionRefuse -Text $text -Category 'Schema'
    }
}

# One DWORD value's number, or $null when the data is not four bytes.
$script:RuleCollectionNumber = {
    [CmdletBinding()]
    param ([object]$Record)

    $data = [byte[]]$Record.Data

    if ($Record.Type -eq 4 -and $data.Length -eq 4) {
        [System.BitConverter]::ToUInt32($data, 0)
    }
}

# The collection word stored under a key name, ignoring case, or $null.
$script:RuleCollectionWordOf = {
    [CmdletBinding()]
    param ([string]$Stored)

    foreach ($word in $script:RuleCollectionStored.Keys) {
        if ($script:RuleCollectionStored[$word] -ieq $Stored) {
            $word
        }
    }
}

# Whether a collection holds anything beside notConfigured: a rule, a mode or an extension.
$script:RuleCollectionHasContent = {
    [CmdletBinding()]
    param ([object]$One)

    $One.Enforcement -cne 'notConfigured' -or $null -ne $One.Services -or $null -ne $One.SystemApps -or
    @($One.Rule).Count -gt 0
}

# One rule collection as an object; its Word is the declaration import writes.
$script:RuleCollectionObject = {
    [CmdletBinding()]
    param ([string]$Name, [string]$Enforcement, [object]$Services, [object]$SystemApps, [object[]]$Rule)

    $word = [ordered]@{ enforcement = $Enforcement }

    if ($null -ne $Services) {
        $word.services = $Services
    }

    if ($null -ne $SystemApps) {
        $word.systemApps = $SystemApps
    }

    $word.rules = @(foreach ($one in $Rule) { $one.Rule })

    [pscustomobject]@{
        PSTypeName  = 'GpoHammer.RuleCollection'
        Collection  = $Name
        Enforcement = $Enforcement
        Services    = $Services
        SystemApps  = $SystemApps
        Rule        = @($Rule)
        Word        = $word
    }
}


function New-RuleCollection {
    <#
        .SYNOPSIS
            Builds one AppLocker rule collection from its declaration (PRD-0023).

        .DESCRIPTION
            Returns one GpoHammer.RuleCollection: Collection (its word), Enforcement (enforce, audit
            or notConfigured), Services (enforce, or null), SystemApps (allow, or null), Rule (its
            AppLocker rules, from New-AppLockerRule, in declaration order) and Word (the declaration
            as import writes it).

            Refused, Category Schema, naming the collection (decision 297 items 1 and 5, 625): a
            declaration that is not a mapping; a field it does not have, or enforcement or rules
            missing; an enforcement mode but the three; services but enforce, or systemApps but
            allow, or either outside executable and dll; rules other than a list.

        .PARAMETER Name
            The collection's word: executable, windowsInstaller, script, dll, packagedApp or
            managedInstaller.

        .PARAMETER Declaration
            The collection's declaration, a dictionary.

        .EXAMPLE
            $executable = New-RuleCollection -Name executable -Declaration $content.computer.applocker.executable

            Returns the declared executable rule collection.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RuleCollection')]
    param (
        # The collection's word.
        [Parameter(Mandatory)]
        [ValidateSet('executable', 'windowsInstaller', 'script', 'dll', 'packagedApp', 'managedInstaller')]
        [string]$Name,

        # The collection's declaration.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $collectionWhere = "$($script:RuleCollectionWhere).$Name"
        $refuseCollection = {
            param ([string]$Problem)
            & $script:RuleCollectionRefuse -Text "$collectionWhere $Problem" -Category 'Schema'
        }

        if ($Declaration -isnot [System.Collections.IDictionary]) {
            & $refuseCollection 'is not a mapping of enforcement and rules'
        }

        foreach ($key in @($Declaration.Keys)) {
            if ($script:RuleCollectionField -cnotcontains [string]$key) {
                & $refuseCollection "has '$key', which a rule collection does not have"
            }
        }

        foreach ($field in 'enforcement', 'rules') {
            if (-not $Declaration.Contains($field)) {
                & $refuseCollection "has no $field"
            }
        }

        $modes = @($script:RuleCollectionEnforcement.Keys)
        $mode = $Declaration['enforcement']

        if ($mode -isnot [string] -or $modes -cnotcontains $mode) {
            & $refuseCollection "has enforcement '$mode', not $($modes -join ', ')"
        }

        $extension = @{ services = 'enforce'; systemApps = 'allow' }

        foreach ($field in 'services', 'systemApps') {
            if (-not $Declaration.Contains($field)) {
                continue
            }

            if ($script:RuleCollectionExtended -cnotcontains $Name) {
                & $refuseCollection "has $field, which Windows takes on executable and dll only"
            }

            # A switch compares equal to any text, so the type is checked first.
            if ($Declaration[$field] -isnot [string] -or $Declaration[$field] -cne $extension[$field]) {
                & $refuseCollection ("has $field '$($Declaration[$field])', not $($extension[$field]); leave it " +
                    'out for not configured')
            }
        }

        if ($Declaration['rules'] -isnot [System.Collections.IList]) {
            & $refuseCollection 'has rules other than a list; write [] for none'
        }

        $rules = @(foreach ($entry in $Declaration['rules']) {
                New-AppLockerRule -Collection $Name -Declaration $entry
            })
        $objectArgs = @{
            Name        = $Name
            Enforcement = $mode
            Services    = if ($Declaration.Contains('services')) { 'enforce' } else { $null }
            SystemApps  = if ($Declaration.Contains('systemApps')) { 'allow' } else { $null }
            Rule        = $rules
        }
        & $script:RuleCollectionObject @objectArgs
    }
}


function Get-RuleCollection {
    <#
        .SYNOPSIS
            Reads AppLocker's rule collections from a Machine Registry.pol's SrpV2 records.

        .DESCRIPTION
            Emits five GpoHammer.RuleCollection objects (see New-RuleCollection), in declaration
            order, each notConfigured with no rules unless the records say otherwise; each rule from
            Get-AppLockerRule, in record order. A sixth, managedInstaller, follows them only when
            the records hold a value under the ManagedInstaller key (decision 625). A key-only
            record, on SrpV2 or on a collection, reads as nothing: import lists it as a cleanup
            (decision 297 item 9).

            Refused, Category Precondition, naming the key and value (decision 297 item 8): a
            Registry.pol instruction; a value on SrpV2 itself; a collection key Windows has no
            collection for; EnforcementMode but DWORD 0 or 1; AllowWindows but DWORD 0, or 1
            outside Exe and Dll; ServiceEnforcementMode but DWORD 1 on Exe and Dll; any other
            value; a rule key without one REG_SZ Value; a key deeper than a rule's; one rule ID twice.

        .PARAMETER Record
            The SrpV2 records of a Machine Registry.pol, in file order.

        .PARAMETER NtAccountName
            Each SID's NT account name, from the run's snapshot.

        .EXAMPLE
            $collections = Get-RuleCollection -Record $claimed -NtAccountName $names

            Returns the GPO's five rule collections.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RuleCollection')]
    param (
        # The SrpV2 records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # Each SID's NT account name.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $state = [ordered]@{}

        foreach ($word in $script:RuleCollectionStored.Keys) {
            $state[$word] = @{
                Enforcement = 'notConfigured'
                Services    = $null
                SystemApps  = $null
                Rule        = [List[object]]::new()
            }
        }

        $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $heldWord = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($item in $Record) {
            $rest = $item.Key.Substring($script:RuleCollectionRoot.Length).TrimStart('\')
            $parts = @(if ($rest.Length -gt 0) { $rest.Split('\') })
            $named = "AppLocker setting '$($item.Key)\$($item.Value)'"
            $refuseHeld = {
                param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
                $held = "$named $Problem"
                throw [GpoHammerException]::new($held, 'Precondition', $script:RuleCollectionAdr, $Code, $null)
            }

            if ($item.Value.StartsWith('**')) {
                $shown = 'is a Registry.pol instruction, which no AppLocker probe captured'
                & $refuseHeld $shown -Code 'applocker.uncaptured'
            }

            if ($parts.Count -eq 0) {
                if ($item.Value.Length -gt 0) {
                    $shown = 'is a value on the SrpV2 key, which no probe captured'
                    & $refuseHeld $shown -Code 'applocker.uncaptured'
                }

                continue
            }

            $word = & $script:RuleCollectionWordOf -Stored $parts[0]

            if ($null -eq $word) {
                & $refuseHeld ("is under '$($parts[0])', a rule collection no probe captured; GPOHammer knows " +
                    "$(@($script:RuleCollectionStored.Values) -join ', ')") -Code 'applocker.uncaptured'
            }

            $one = $state[$word]

            if ($item.Value.Length -gt 0) {
                $null = $heldWord.Add($word)
            }

            if ($parts.Count -eq 1) {
                $number = & $script:RuleCollectionNumber -Record $item

                switch ($item.Value) {
                    '' { }
                    'EnforcementMode' {
                        if ($number -ne 0 -and $number -ne 1) {
                            & $refuseHeld 'is not DWORD 0 (audit) or 1 (enforce)' -Code 'applocker.malformed-value'
                        }

                        $one.Enforcement = if ($number -eq 1) { 'enforce' } else { 'audit' }
                    }
                    'AllowWindows' {
                        if ($number -eq 1 -and $script:RuleCollectionExtended -ccontains $word) {
                            $one.SystemApps = 'allow'
                        } elseif ($number -ne 0) {
                            $shown = ('is not DWORD 0, or 1 on Exe or Dll, the only collections Windows takes ' +
                                'it on')
                            & $refuseHeld $shown -Code 'applocker.uncaptured'
                        }
                    }
                    'ServiceEnforcementMode' {
                        if ($number -ne 1 -or $script:RuleCollectionExtended -cnotcontains $word) {
                            $shown = ('is not DWORD 1 on Exe or Dll, the only value and collections Windows ' +
                                'takes it on')
                            & $refuseHeld $shown -Code 'applocker.uncaptured'
                        }

                        $one.Services = 'enforce'
                    }
                    default {
                        $shown = 'is a rule collection value no probe captured'
                        & $refuseHeld $shown -Code 'applocker.uncaptured'
                    }
                }

                continue
            }

            if ($parts.Count -gt 2 -or $item.Value -ine 'Value') {
                $shown = 'is not a rule''s one value, Value, which is all a probe captured under a rule key'
                & $refuseHeld $shown -Code 'applocker.uncaptured'
            }

            $rule = Get-AppLockerRule -Collection $word -Record $item -NtAccountName $NtAccountName

            if (-not $seen.Add($rule.Id)) {
                & $refuseHeld "holds rule $($rule.Id) a second time" -Code 'applocker.duplicate'
            }

            $one.Rule.Add($rule)
        }

        foreach ($word in $script:RuleCollectionStored.Keys) {
            # An optional collection is read only when its key holds a value.
            if ($script:RuleCollectionOptional -ccontains $word -and -not $heldWord.Contains($word)) {
                continue
            }

            $one = $state[$word]
            $objectArgs = @{
                Name        = $word
                Enforcement = $one.Enforcement
                Services    = $one.Services
                SystemApps  = $one.SystemApps
                Rule        = $one.Rule.ToArray()
            }
            & $script:RuleCollectionObject @objectArgs
        }
    }
}


function Compare-RuleCollection {
    <#
        .SYNOPSIS
            Compares AppLocker's rule collections, held and declared (decision 297).

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, collection by collection in declaration order: Part
            computer.applocker.<collection>, Subject enforcement, services or systemApps, one item
            per setting that differs; then the collection's rules from Compare-AppLockerRule. With
            no collection declared, each held setting and rule is a Remove. An optional collection
            (managedInstaller) neither held nor declared has no item, and one held but not declared
            has a Remove for each setting and rule it holds (decision 625).

        .PARAMETER Gpo
            The GPO, by definition name.

        .PARAMETER Current
            The GPO's rule collections, from Get-RuleCollection.

        .PARAMETER Desired
            The definition's rule collections, from New-RuleCollection; none when the definition
            declares no computer.applocker.

        .EXAMPLE
            $drift = Compare-RuleCollection -Gpo 'tier0-dc' -Current $held -Desired $declared

            Returns one item per setting and rule that differs.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's rule collections.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RuleCollection')]
        [object[]]$Current,

        # The definition's rule collections.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RuleCollection')]
        [object[]]$Desired
    )

    process {
        $declaredBlock = @($Desired).Count -gt 0

        foreach ($word in $script:RuleCollectionStored.Keys) {
            $held = @($Current | Where-Object -Property Collection -CEQ -Value $word)
            $declared = @($Desired | Where-Object -Property Collection -CEQ -Value $word)
            $heldOne = if ($held.Count -gt 0) { $held[0] } else { $null }
            $declaredOne = if ($declared.Count -gt 0) { $declared[0] } else { $null }

            foreach ($setting in 'Enforcement', 'Services', 'SystemApps') {
                $now = if ($null -ne $heldOne) { $heldOne.$setting } else { $null }
                $next = if ($null -ne $declaredOne) { $declaredOne.$setting } else { $null }

                if ($setting -ceq 'Enforcement') {
                    if ($null -eq $now) {
                        $now = 'notConfigured'
                    }

                    $optional = $script:RuleCollectionOptional -ccontains $word

                    if ($null -eq $next -and $declaredBlock -and -not $optional) {
                        $next = 'notConfigured'
                    }

                    if ($null -eq $next -and $now -ceq 'notConfigured') {
                        continue
                    }
                }

                if ($now -ceq $next) {
                    continue
                }

                $action = if ($null -eq $next) { 'Remove' } elseif ($null -eq $now) { 'Add' } else { 'Change' }
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = "$($script:RuleCollectionWhere).$word"
                    Subject    = $setting.Substring(0, 1).ToLowerInvariant() + $setting.Substring(1)
                    Action     = $action
                    Current    = $now
                    Desired    = $next
                }
                New-DriftItem @itemArgs
            }

            $ruleArgs = @{
                Gpo        = $Gpo
                Collection = $word
                Current    = @(if ($null -ne $heldOne) { $heldOne.Rule })
                Desired    = @(if ($null -ne $declaredOne) { $declaredOne.Rule })
            }
            Compare-AppLockerRule @ruleArgs
        }
    }
}


# The SrpV2 records GPMC writes for the given collections (decision 297 items 2 and 6), in its order:
# collections by stored name; in each, EnforcementMode, ServiceEnforcementMode, AllowWindows, then
# the rules by ID. A rule the GPO holds with the same Meaning keeps its key and bytes. None for none.
$script:RuleCollectionBlock = {
    [CmdletBinding()]
    param ([object[]]$Collection, [object[]]$Held)

    $heldRule = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($item in $Held) {
        $rest = $item.Key.Substring($script:RuleCollectionRoot.Length).TrimStart('\')
        $parts = @(if ($rest.Length -gt 0) { $rest.Split('\') })

        if ($parts.Count -eq 2 -and $item.Value -ieq 'Value') {
            $heldRule["$($parts[0].ToUpperInvariant())\$($parts[1])"] = $item
        }
    }

    $recordOf = {
        param ([string]$Key, [string]$Value, [int]$Type, [byte[]]$Data)
        [pscustomobject]@{ Key = $Key; Value = $Value; Type = $Type; Data = $Data }
    }

    foreach ($word in @(if (@($Collection).Count -gt 0) { $script:RuleCollectionWriteOrder })) {
        $found = @($Collection | Where-Object -Property Collection -CEQ -Value $word)

        # An optional collection left out has no key.
        if ($found.Count -eq 0) {
            continue
        }

        $one = $found[0]
        $stored = $script:RuleCollectionStored[$word]
        $key = "$($script:RuleCollectionRoot)\$stored"
        $mode = $script:RuleCollectionEnforcement[$one.Enforcement]

        if ($null -ne $mode) {
            $modeData = [System.BitConverter]::GetBytes([uint32]$mode)
            & $recordOf -Key $key -Value 'EnforcementMode' -Type 4 -Data $modeData
        }

        if ($null -ne $one.Services) {
            $serviceData = [System.BitConverter]::GetBytes([uint32]1)
            & $recordOf -Key $key -Value 'ServiceEnforcementMode' -Type 4 -Data $serviceData
        }

        $allow = if ($null -ne $one.SystemApps) { 1 } else { 0 }
        & $recordOf -Key $key -Value 'AllowWindows' -Type 4 -Data ([System.BitConverter]::GetBytes([uint32]$allow))

        $rules = [List[object]]::new([object[]]@($one.Rule))
        $rules.Sort([Comparison[object]] {
                param ($left, $right)
                [string]::CompareOrdinal($left.Id, $right.Id)
            })

        foreach ($rule in $rules) {
            $heldOne = $null
            $kept = $heldRule.TryGetValue("$($stored.ToUpperInvariant())\$($rule.Id)", [ref]$heldOne)

            if ($kept) {
                $heldText = Get-AppLockerRule -Collection $word -Record $heldOne -NtAccountName @{}
                $kept = $heldText.Meaning -ceq $rule.Meaning
            }

            if ($kept) {
                $keptArgs = @{ Key = $heldOne.Key; Value = $heldOne.Value; Type = $heldOne.Type }
                & $recordOf @keptArgs -Data ([byte[]]$heldOne.Data)
            } else {
                $ruleData = & $script:AdmxStringData -Text $rule.Text
                & $recordOf -Key "$key\$($rule.Id)" -Value 'Value' -Type 1 -Data $ruleData
            }
        }
    }
}

# Whether two record lists are the same records in the same order, byte for byte.
$script:RuleCollectionSame = {
    [CmdletBinding()]
    param ([object[]]$Left, [object[]]$Right)

    $same = @($Left).Count -eq @($Right).Count

    for ($at = 0; $same -and $at -lt @($Left).Count; $at++) {
        $one = $Left[$at]
        $other = $Right[$at]
        $same = $one.Key -ceq $other.Key -and $one.Value -ceq $other.Value -and $one.Type -eq $other.Type -and
        [System.Linq.Enumerable]::SequenceEqual([byte[]]$one.Data, [byte[]]$other.Data)
    }

    $same
}

# A Machine Registry.pol's records with AppLocker's replaced by the declared collections' (decision
# 297 item 6): the block where the SrpV2 key sorts among the other records, as a registry tree. No
# SrpV2 record at all when nothing is declared. Positions run from 1.
$script:RuleCollectionKept = {
    [CmdletBinding()]
    param ([object[]]$Record, [object[]]$Held, [object[]]$Collection)

    $others = (& $script:RuleCollectionClaim -Record $Record).Other
    $heldClaim = (& $script:RuleCollectionClaim -Record $Held).Claimed
    $block = @(& $script:RuleCollectionBlock -Collection $Collection -Held $heldClaim)
    $rootTree = $script:RuleCollectionRoot.ToUpperInvariant().Split('\') -join [char]0
    $merged = [List[object]]::new()
    $placed = $block.Count -eq 0

    foreach ($item in $others) {
        $tree = (& $script:AdmxWriteItem -Record $item -Group 0 -Sequence 0).Tree

        if (-not $placed -and [string]::CompareOrdinal($tree, $rootTree) -gt 0) {
            $merged.AddRange([object[]]$block)
            $placed = $true
        }

        $merged.Add($item)
    }

    if (-not $placed) {
        $merged.AddRange([object[]]$block)
    }

    $position = 1

    foreach ($item in $merged) {
        $recordArgs = @{ Position = $position; Key = $item.Key; Value = $item.Value; Type = $item.Type }
        Get-RegistryPolRecord @recordArgs -Data ([byte[]]$item.Data)
        $position++
    }
}

# A GPO definition's computer.applocker (PRD-0023): Collection, the five declared collections in
# declaration order (none when it is left out); Record, the block as a GPO holding nothing gets it,
# which extension names are derived from. Refused, Category Schema: a block that is not a mapping of
# the five collections, and the managed installer if wanted (decision 297 item 2, 625); one rule ID
# twice; a block holding no rule,
# enforcement mode or extension, which writes only the leftovers import lists as a cleanup (item 9).
$script:RuleCollectionDeclared = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['computer'] -is $map -and $Content['computer'].Contains('applocker')) {
        $Content['computer']['applocker']
    } else {
        $null
    }
    $collections = [List[object]]::new()
    $words = @($script:RuleCollectionStored.Keys)
    $mandatory = @($words | Where-Object -FilterScript { $script:RuleCollectionOptional -cnotcontains $_ })

    if ($Content['computer'] -is $map -and $Content['computer'].Contains('applocker')) {
        $keys = @(if ($block -is $map) { $block.Keys })
        $unknown = @($keys | Where-Object -FilterScript { $words -cnotcontains $_ })
        $missing = @($mandatory | Where-Object -FilterScript { $keys -cnotcontains $_ })

        if ($block -isnot $map -or $missing.Count -gt 0 -or $unknown.Count -gt 0) {
            $optionalText = $script:RuleCollectionOptional -join ', '
            $text = "$($script:RuleCollectionWhere) is not a mapping of the five rule collections, " +
            "$($mandatory -join ', '), and $optionalText if wanted; declare all five"
            & $script:RuleCollectionRefuse -Text $text -Category 'Schema'
        }

        $ids = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($word in @($words | Where-Object -FilterScript { $keys -ccontains $_ })) {
            $one = New-RuleCollection -Name $word -Declaration $block[$word]

            foreach ($rule in $one.Rule) {
                if (-not $ids.Add($rule.Id)) {
                    $text = "$($script:RuleCollectionWhere) declares rule $($rule.Id) twice; a rule is matched " +
                    'by its ID'
                    & $script:RuleCollectionRefuse -Text $text -Category 'Schema'
                }
            }

            $collections.Add($one)
        }

        $filled = @($collections | Where-Object -FilterScript { & $script:RuleCollectionHasContent -One $_ })

        if ($filled.Count -eq 0) {
            $text = "$($script:RuleCollectionWhere) declares no rule, enforcement mode or extension; leave it " +
            'out'
            & $script:RuleCollectionRefuse -Text $text -Category 'Schema'
        }
    }

    [pscustomobject]@{
        Collection = $collections.ToArray()
        Record     = @(& $script:RuleCollectionKept -Record @() -Held @() -Collection $collections.ToArray())
    }
}

# What a GPO's Machine Registry.pol holds under SrpV2: Collection, the five from Get-RuleCollection;
# Record, the SrpV2 records in file order; Content, whether any collection holds anything.
$script:RuleCollectionHeld = {
    [CmdletBinding()]
    param ([object]$RegistryPol, [System.Collections.IDictionary]$NtAccountName)

    $records = @(if ($null -ne $RegistryPol) { $RegistryPol.Record })
    $claimed = (& $script:RuleCollectionClaim -Record $records).Claimed
    $collections = @(Get-RuleCollection -Record $claimed -NtAccountName $NtAccountName)

    [pscustomobject]@{
        Collection = $collections
        Record     = $claimed
        Content    = @($collections | Where-Object -FilterScript {
                & $script:RuleCollectionHasContent -One $_
            }).Count -gt 0
    }
}

# Import's computer.applocker block, or $null when the GPO holds no rule, mode or extension. Records
# apply would rewrite (a shape GPMC does not write) or remove (leftovers alone) are listed as a
# cleanup (decision 297 item 9). Refused, Category Precondition: a rule whose user the directory no
# longer resolves, which a declaration could not name (ADR-0009 rule 7).
$script:RuleCollectionContent = {
    [CmdletBinding()]
    param ([object]$Held, [List[object]]$Cleanup)

    $cleanupList = $Cleanup
    $addCleanup = {
        param ([string]$Reason)
        $cleanupList.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = $script:RuleCollectionWhere
                Subject    = 'SrpV2 records'
                Reason     = $Reason
            })
    }

    if (-not $Held.Content) {
        if (@($Held.Record).Count -gt 0) {
            & $addCleanup -Reason $script:RuleCollectionLeftoverReason
        }
    } else {
        foreach ($one in $Held.Collection) {
            foreach ($rule in $one.Rule) {
                if ($null -eq $rule.Rule.user.name) {
                    $text = "$($script:RuleCollectionWhere).$($one.Collection) rule $($rule.Id) '$($rule.Name)' " +
                    "user $($rule.Sid) resolves to no account; a SID is never removed silently"
                    $adr = 'docs/adr/0009-security-template-settings.md'
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $adr, 'applocker.unknown-account', $null)
                }
            }
        }

        $wanted = @(& $script:RuleCollectionBlock -Collection $Held.Collection -Held $Held.Record)

        if (-not (& $script:RuleCollectionSame -Left $wanted -Right @($Held.Record))) {
            & $addCleanup -Reason $script:RuleCollectionShapeReason
        }

        $block = [ordered]@{}

        foreach ($one in $Held.Collection) {
            $block[$one.Collection] = $one.Word
        }

        $block
    }
}

# Plan's AppLocker drift for one GPO (PRD-0023): each declared rule's user checked against the
# directory first (ADR-0009 rule 4), then the collections and rules; when they agree but the records
# are not what apply writes, one item for the records, a cleanup (decision 297 item 9).
$script:RuleCollectionCompare = {
    [CmdletBinding()]
    param ([string]$Gpo, [object]$Held, [object]$Declared, [System.Collections.IDictionary]$NtAccountName)

    $adr = 'docs/adr/0009-security-template-settings.md'
    $declaredCollection = @($Declared.AppLockerCollection)

    foreach ($one in $declaredCollection) {
        foreach ($rule in $one.Rule) {
            $sid = $rule.Sid
            $checkWhere = "GPO $Gpo $($script:RuleCollectionWhere).$($one.Collection) rule $($rule.Id) user ($sid)"

            if (-not $NtAccountName.Contains($sid)) {
                throw [GpoHammerException]::new(
                    "No name lookup result for $sid", 'Precondition', $adr, 'applocker.guard-name-lookup', $null)
            }

            $known = $NtAccountName[$sid]

            if ([string]::IsNullOrEmpty($known)) {
                $text = "$checkWhere resolves to no account; a declared SID is never removed silently"
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'applocker.unknown-account', $null)
            }

            if (-not [string]::Equals($known, $rule.Rule.user.name, [StringComparison]::OrdinalIgnoreCase)) {
                $text = "$checkWhere is named '$known', the declaration says '$($rule.Rule.user.name)'"
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'applocker.guard-name-differs', $null)
            }
        }
    }

    $items = @(Compare-RuleCollection -Gpo $Gpo -Current @($Held.Collection) -Desired $declaredCollection)
    $items

    if ($items.Count -eq 0) {
        $wanted = @(& $script:RuleCollectionBlock -Collection $declaredCollection -Held @($Held.Record))

        if (-not (& $script:RuleCollectionSame -Left $wanted -Right @($Held.Record))) {
            $declaredAny = $declaredCollection.Count -gt 0
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:RuleCollectionWhere
                Subject    = 'SrpV2 records'
                Action     = if ($declaredAny) { 'Change' } else { 'Remove' }
                Current    = @($Held.Record).Count
                Desired    = if ($declaredAny) { $wanted.Count } else { $null }
                Cleanup    = if ($declaredAny) {
                    $script:RuleCollectionShapeReason
                } else {
                    $script:RuleCollectionLeftoverReason
                }
            }
            New-DriftItem @itemArgs
        }
    }
}

# Every SID the AppLocker rules a Registry.pol holds name, upper case, for plan's and import's lookup.
$script:RuleCollectionRecordSid = {
    [CmdletBinding()]
    param ([object[]]$Record)

    foreach ($item in (& $script:RuleCollectionClaim -Record $Record).Claimed) {
        if ($item.Type -eq 1) {
            $text = [System.Text.Encoding]::Unicode.GetString([byte[]]$item.Data)

            foreach ($found in [regex]::Matches($text, 'UserOrGroupSid="(S-1-\d+(?:-\d+)+)"')) {
                $found.Groups[1].Value.ToUpperInvariant()
            }
        }
    }
}

# Every SID a GPO definition's content declares as an AppLocker rule's user, for plan's lookup: read
# leniently, since load refuses what is malformed.
$script:RuleCollectionDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $list = [System.Collections.IList]
    $block = if ($Content['computer'] -is $map) { $Content['computer']['applocker'] } else { $null }

    foreach ($word in $script:RuleCollectionStored.Keys) {
        $one = if ($block -is $map) { $block[$word] } else { $null }
        $rules = @(if ($one -is $map -and $one['rules'] -is $list) { $one['rules'] })

        foreach ($rule in $rules) {
            $user = if ($rule -is $map) { $rule['user'] } else { $null }
            $sid = if ($user -is $map) { $user['sid'] } else { $null }

            if ($sid -is [string] -and $sid -match '^S-1-\d+(-\d+)+$') {
                $sid.ToUpperInvariant()
            }
        }
    }
}
