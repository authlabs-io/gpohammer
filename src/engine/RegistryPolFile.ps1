# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Plan's Registry.pol compare - ADR-0008 rules 5 and 10, project decisions 49 and 54.
#
# One side's Registry.pol against its definition. Drift is judged on records, after resolution, and
# reported in ADMX terms where records map to a policy and raw terms where they do not (rule 5): one
# item per ADMX policy, Part computer.policies or user.policies, and one per raw registry value,
# Part computer.registry or user.registry. Records out of rule 10's order are one more item, for the
# file. Needs src/engine/AdmxPolicy.ps1 (the resolver) and src/engine/DriftItem.ps1.
#
# Measured in a test domain, 2026-10-18 (decision 54): 44 files with records, every one the same records
# as its canonical rewrite, keys in canonical order, no policy's records out of order.

$script:RegistryPolFileAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:RegistryPolFileOrderReason = 'Records out of canonical order; apply rewrites the file'
$script:RegistryPolFileBlock = @{ Machine = 'computer'; User = 'user' }

# A record's identity and meaning as one string: names ignoring case, type and data exactly. A newline
# cannot be in a key path, and '|' separates the hex data.
$script:RegistryPolFileMeaning = {
    param ([object]$Record)

    $Record.Key.ToUpperInvariant() + "`n" + $Record.Value.ToUpperInvariant() + '|' + $Record.Type + '|' +
    [Convert]::ToHexString([byte[]]$Record.Data)
}

# A record's key and value name, ignoring case.
$script:RegistryPolFileName = {
    param ([object]$Record)

    $Record.Key.ToUpperInvariant() + "`n" + $Record.Value.ToUpperInvariant()
}

# A policy's records as Get-AdmxRecord resolves them, in its own order, as one string.
$script:RegistryPolFilePolicyMeaning = {
    param ([string]$Side, [object]$Policy)

    @(Get-AdmxRecord -Side $Side -Policy @($Policy) | ForEach-Object -Process {
            & $script:RegistryPolFileMeaning -Record $_.Record
        }) -join "`r"
}

# Whether the file's records are in rule 10's order: keys contiguous and in registry-tree order, and
# each policy's own records in its ADMX order. Order across policies and raw values within a key is
# a set.
$script:RegistryPolFileInOrder = {
    param ([string]$Side, [object[]]$Record, [object[]]$Policy)

    $inOrder = $true
    $previous = $null

    foreach ($item in $Record) {
        $tree = (& $script:AdmxWriteItem -Record $item -Group 0 -Sequence 0).Tree

        if ($null -ne $previous -and $tree -cne $previous -and [string]::CompareOrdinal($previous, $tree) -gt 0) {
            $inOrder = $false
        }

        $previous = $tree
    }

    # A key that comes back after another key breaks the tree order above, so contiguity needs no check.
    $positionOf = [Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $index = 0

    foreach ($item in $Record) {
        $positionOf[(& $script:RegistryPolFileName -Record $item)] = $index
        $index++
    }

    foreach ($held in $Policy) {
        $last = -1

        foreach ($entry in Get-AdmxRecord -Side $Side -Policy @($held)) {
            $at = $positionOf[(& $script:RegistryPolFileName -Record $entry.Record)]

            if ($at -lt $last) {
                $inOrder = $false
            }

            $last = $at
        }
    }

    $inOrder
}


function Compare-RegistryPolFile {
    <#
        .SYNOPSIS
            Compares one side of a GPO's Registry.pol with its definition, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects (project decision 49), named by YAML path (project
            decision 54):
              - Part file, Subject the file's path in the GPT (Machine\Registry.pol or
                User\Registry.pol), Action Change, Current and Desired the two files: the file's
                records are out of ADR-0008 rule 10's order (keys not contiguous in registry-tree
                order, or a policy's own records not in its ADMX order). A cleanup, carrying the
                reason import lists; it is emitted even when the file has other drift.
              - Part computer.policies or user.policies, Subject the policy's name, one item per
                ADMX policy that differs: Add, Remove, or Change when both sides have it and its
                records differ. Current and Desired are GpoHammer.AdmxPolicy values. Policies are
                read from the file with Get-AdmxPolicy and judged by their resolved records, so two
                policies that write exactly the same records (rule 13) are no drift.
              - Part computer.registry or user.registry, Subject '<key> : <value name>' (the key
                alone for a key-only record), one item per raw registry value that differs: Add,
                Remove, or Change when the type or data differ. Current and Desired are
                GpoHammer.RegistryPolRecord values.
            Names compare ignoring case, as the registry does; a Subject is spelled as the file
            spells it when the file holds the entry. Items come in that order: the file, then
            policies by name (ordinal ignoring case), then raw values in registry-tree order and
            then by value name, as New-RegistryPolFile writes them (project decision 55).

            A missing file compares as one with no records. Refused (Category Precondition): what
            Get-AdmxPolicy refuses, records that only partly match an ADMX policy (rule 9) and a
            claimed value written twice; and a raw value twice on either side, naming the side.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER CentralStore
            The run's central store, from Get-CentralStore.

        .PARAMETER Side
            Machine or User.

        .PARAMETER Current
            The side's Registry.pol, from Get-GroupPolicyTemplate; null when the GPO has none.

        .PARAMETER Desired
            The GPO's definition, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $compareArgs = @{
                Gpo          = 'prd_comp_example'
                CentralStore = $store
                Side         = 'Machine'
                Current      = $gpt.MachineRegistryPol
                Desired      = $definition
            }
            $drift = Compare-RegistryPolFile @compareArgs

            Returns the Machine side's Registry.pol drift; nothing when it matches.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The run's central store.
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's Registry.pol. Mandatory, and null for a GPO without one.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.RegistryPolFile')]
        [object]$Current,

        # The GPO's definition.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.GpoDefinition')]
        [object]$Desired
    )

    process {
        $block = $script:RegistryPolFileBlock[$Side]
        $records = @(if ($null -ne $Current) { $Current.Record })
        # PRD-0017: the firewall's records are compared by the firewall alone.
        $records = @(& $script:FirewallOther -Side $Side -Record $records)
        # PRD-0023: AppLocker's records likewise, by AppLocker alone.
        $records = @(& $script:RuleCollectionOther -Side $Side -Record $records)
        $storeArgs = @{ CentralStore = $CentralStore; Side = $Side; Record = $records }
        $heldPolicies = @(Get-AdmxPolicy @storeArgs)
        $declaredSide = if ($Side -eq 'Machine') {
            @{
                Policy = $Desired.MachineAdmxPolicy
                Raw    = $Desired.MachineRawRegistrySetting
                File   = $Desired.MachineRegistryPol
            }
        } else {
            @{
                Policy = $Desired.UserAdmxPolicy
                Raw    = $Desired.UserRawRegistrySetting
                File   = $Desired.UserRegistryPol
            }
        }
        $declaredPolicies = @($declaredSide.Policy)
        $declaredRaw = @($declaredSide.Raw)
        # Project decision 118: a record either side's certificates own is Compare-Certificate's,
        # unless the definition declares it raw.
        $certificateNames = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($item in @((& $script:CertificateClaim -Side $Side -Record $records).Claimed) +
            @($Desired."${Side}CertificateRecord")) {
            $null = $certificateNames.Add((& $script:CertificateRecordName -Record $item))
        }

        foreach ($item in $declaredRaw) {
            $null = $certificateNames.Remove((& $script:CertificateRecordName -Record $item))
        }

        $heldRaw = @(Get-AdmxClaim @storeArgs | Where-Object -FilterScript {
                $_.Definition.Count -eq 0 -and
                -not $certificateNames.Contains((& $script:CertificateRecordName -Record $_.Record))
            } | ForEach-Object -Process { $_.Record })

        if ($records.Count -gt 0) {
            $orderArgs = @{ Side = $Side; Record = $records; Policy = $heldPolicies }

            if (-not (& $script:RegistryPolFileInOrder @orderArgs)) {
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = 'file'
                    Subject    = $Side + '\Registry.pol'
                    Action     = 'Change'
                    Current    = $Current
                    Desired    = $declaredSide.File
                    Cleanup    = $script:RegistryPolFileOrderReason
                }
                New-DriftItem @itemArgs
            }
        }

        # Policies pair by name; one left on each side pairs with one that writes the same records.
        $found = @{}

        foreach ($sideName in 'current', 'desired') {
            $found[$sideName] = [SortedDictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
            $policies = if ($sideName -eq 'current') { $heldPolicies } else { $declaredPolicies }

            foreach ($policy in $policies) {
                $found[$sideName][$policy.Name] = [pscustomobject]@{
                    Policy  = $policy
                    Meaning = & $script:RegistryPolFilePolicyMeaning -Side $Side -Policy $policy
                }
            }
        }

        $names = [SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        @($found.current.Keys) + @($found.desired.Keys) | ForEach-Object -Process { $null = $names.Add($_) }
        $alone = @{ current = [List[string]]::new(); desired = [List[string]]::new() }

        foreach ($name in $names) {
            foreach ($sideName in 'current', 'desired') {
                $other = if ($sideName -eq 'current') { 'desired' } else { 'current' }

                if ($found[$sideName].ContainsKey($name) -and -not $found[$other].ContainsKey($name)) {
                    $alone[$sideName].Add($name)
                }
            }
        }

        $same = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($name in $alone.desired) {
            foreach ($candidate in $alone.current) {
                $isSame = -not $same.Contains($candidate) -and
                $found.current[$candidate].Meaning -ceq $found.desired[$name].Meaning

                if ($isSame) {
                    $null = $same.Add($candidate)
                    $null = $same.Add($name)
                    break
                }
            }
        }

        foreach ($name in $names) {
            if ($same.Contains($name)) {
                continue
            }

            $held = $null
            $declared = $null
            $null = $found.current.TryGetValue($name, [ref]$held)
            $null = $found.desired.TryGetValue($name, [ref]$declared)
            $either = if ($null -eq $held) { $declared } else { $held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $block + '.policies'
                Subject    = $either.Policy.Name
                Current    = if ($null -eq $held) { $null } else { $held.Policy }
                Desired    = if ($null -eq $declared) { $null } else { $declared.Policy }
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action 'Add'
            } elseif ($null -eq $declared) {
                New-DriftItem @itemArgs -Action 'Remove'
            } elseif ($held.Meaning -cne $declared.Meaning) {
                New-DriftItem @itemArgs -Action 'Change'
            }
        }

        # Raw registry values pair by key and value name; the key alone names a key-only record.
        $rawFound = @{}

        foreach ($sideName in 'current', 'desired') {
            $rawFound[$sideName] = [SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
            $raw = if ($sideName -eq 'current') { $heldRaw } else { $declaredRaw }

            foreach ($record in $raw) {
                $name = & $script:RegistryPolFileName -Record $record

                if ($rawFound[$sideName].ContainsKey($name)) {
                    $text = "Raw registry setting '$($record.Key)\$($record.Value)' appears twice in the " +
                    "$sideName $Side Registry.pol"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:RegistryPolFileAdr)
                }

                $rawFound[$sideName][$name] = $record
            }
        }

        # Registry-tree order, then value name (project decision 55), as New-RegistryPolFile writes them.
        $rawItems = [List[object]]::new()
        $rawRecords = @($rawFound.current.Values) + @($rawFound.desired.Values | Where-Object -FilterScript {
                -not $rawFound.current.ContainsKey((& $script:RegistryPolFileName -Record $_))
            })

        foreach ($record in $rawRecords) {
            $rawItems.Add((& $script:AdmxWriteItem -Record $record -Group 0 -Sequence 0))
        }

        $rawItems.Sort($script:AdmxWriteOrder)
        $rawNames = @($rawItems | ForEach-Object -Process { & $script:RegistryPolFileName -Record $_.Record })

        foreach ($name in $rawNames) {
            $held = $null
            $declared = $null
            $null = $rawFound.current.TryGetValue($name, [ref]$held)
            $null = $rawFound.desired.TryGetValue($name, [ref]$declared)
            $either = if ($null -eq $held) { $declared } else { $held }
            # ' : ' separates them (project decision 57): '\' would read a value as one more key.
            $subject = if ($either.Value -eq '') { $either.Key } else { $either.Key + ' : ' + $either.Value }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $block + '.registry'
                Subject    = $subject
                Current    = $held
                Desired    = $declared
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action 'Add'
            } elseif ($null -eq $declared) {
                New-DriftItem @itemArgs -Action 'Remove'
            } elseif ((& $script:RegistryPolFileMeaning -Record $held) -cne
                (& $script:RegistryPolFileMeaning -Record $declared)) {
                New-DriftItem @itemArgs -Action 'Change'
            }
        }
    }
}
