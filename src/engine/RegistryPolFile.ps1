# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Plan's Registry.pol compare - ADR-0008 rules 5 and 10, project decisions 49 and 54.
#
# One side's Registry.pol against its definition, data first (project decision 543 item 2): the effect
# of the live file against the effect of the declared file, value by value. The definition's form only
# shapes how a difference is shown: in ADMX terms where a policy writes the value, one item per policy,
# Part computer.policies or user.policies, and in raw terms where none does, Part computer.registry or
# user.registry. Order alone is never drift (the user, 2026-12-03); entries a later entry cancels are
# one more item, for the file. Needs src/engine/RegistryPolEffect.ps1, src/engine/AdmxPolicy.ps1 (the
# resolver) and src/engine/DriftItem.ps1.

$script:RegistryPolFileAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:RegistryPolFileCancelReason = 'Entries a later entry cancels; apply rewrites the file'
$script:RegistryPolFileBlock = @{ Machine = 'computer'; User = 'user' }

# A record's meaning as one string: names ignoring case, type and data exactly. A newline cannot be in
# a key path, and '|' separates the hex data.
$script:RegistryPolFileMeaning = {
    [CmdletBinding()]
    param ([object]$Record)

    $Record.Key.ToUpperInvariant() + "`n" + $Record.Value.ToUpperInvariant() + '|' + $Record.Type + '|' +
    [Convert]::ToHexString([byte[]]$Record.Data)
}

# A record's identity (decision 543 item 2): its key and value name, ignoring case, a value delete
# ('**del.' and a name) being one setting with a value of that name. A clear ('**delvals.') is its own
# identity in its key, and a key-only record is its key's.
$script:RegistryPolFileIdentity = {
    [CmdletBinding()]
    param ([object]$Record)

    $valueName = [string]$Record.Value
    $isDelete = $valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase) -and
    $valueName.Length -gt $script:AdmxDeletePrefix.Length

    if ($isDelete) {
        $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
    }

    $Record.Key.ToUpperInvariant() + "`n" + $valueName.ToUpperInvariant()
}

# Records grouped by identity, each group in the order given.
$script:RegistryPolFileByIdentity = {
    [CmdletBinding()]
    param ([object[]]$Record)

    $grouped = [Dictionary[string, List[object]]]::new([StringComparer]::Ordinal)

    foreach ($item in $Record) {
        $identity = & $script:RegistryPolFileIdentity -Record $item

        if (-not $grouped.ContainsKey($identity)) {
            $grouped[$identity] = [List[object]]::new()
        }

        $grouped[$identity].Add($item)
    }

    $grouped
}

# The policies writing each identity, from Get-AdmxRecord: Writer (identity to policy names) and
# Wrote (policy name to its identities). Policies are resolved one at a time when Alone is set, so
# held policies that only share a value are never judged against each other.
$script:RegistryPolFileWriters = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Policy, [bool]$Alone)

    $writer = [Dictionary[string, List[string]]]::new([StringComparer]::Ordinal)
    $wrote = [Dictionary[string, HashSet[string]]]::new([StringComparer]::OrdinalIgnoreCase)
    $batches = [List[object[]]]::new()

    if ($Alone) {
        foreach ($one in $Policy) {
            $batches.Add([object[]]@($one))
        }
    } else {
        $batches.Add([object[]]@($Policy))
    }

    foreach ($batch in $batches) {
        foreach ($entry in @(Get-AdmxRecord -Side $Side -Policy $batch)) {
            $identity = & $script:RegistryPolFileIdentity -Record $entry.Record

            if (-not $writer.ContainsKey($identity)) {
                $writer[$identity] = [List[string]]::new()
            }

            if (-not $writer[$identity].Contains($entry.Policy)) {
                $writer[$identity].Add($entry.Policy)
            }

            if (-not $wrote.ContainsKey($entry.Policy)) {
                $wrote[$entry.Policy] = [HashSet[string]]::new([StringComparer]::Ordinal)
            }

            $null = $wrote[$entry.Policy].Add($identity)
        }
    }

    [pscustomobject]@{ Writer = $writer; Wrote = $wrote }
}


function Compare-RegistryPolFile {
    <#
        .SYNOPSIS
            Compares one side of a GPO's Registry.pol with its definition, as drift items.

        .DESCRIPTION
            Compares data first (project decision 543 item 2). Firewall, AppLocker and certificate
            records are left to their own compares. Each side is reduced to its effect with
            Get-RegistryPolEffect: the live file's records, and the declared file's (the
            definition's RegistryPol). The two effects compare by identity: a key and value name,
            ignoring case, a value delete ('**del.' and a name) and a value of that name being one;
            a key's clear ('**delvals.') is its own; a key-only record is its key's. An identity
            differs when its value name as written (ignoring case), type or data differ, or one side
            lacks it. Order alone is never drift.

            Emits GpoHammer.DriftItem objects (project decision 49), named by YAML path (project
            decision 54):
              - Part file, Subject the file's path in the GPT (Machine\Registry.pol or
                User\Registry.pol), Action Change, Current and Desired the two files: the live
                file holds entries a later entry cancels. A cleanup, emitted even when the file
                has other drift; a cancelled entry is not otherwise a difference.
              - Part computer.policies or user.policies, Subject the policy's name, one item per
                ADMX policy a differing identity is attributed to. An identity is attributed to
                every declared policy that writes it (a value two policies share gives an item to
                each), else to every policy Get-AdmxReading reads from the live effect that writes
                it. Add when no policy of that name is read from the live file and the live effect
                holds none of the declared policy's identities; Remove when the policy is read from
                the live file and not declared; Change otherwise. Desired is the declared
                GpoHammer.AdmxPolicy; Current the policy of that name read from the live file, or,
                when none is (a part match, a tie or a cleared key), the live
                GpoHammer.RegistryPolRecord values of the declared policy's identities.
              - Part computer.registry or user.registry, Subject '<key> : <value name>' (the key
                alone for a key-only record, the value name without '**del.'), one item per
                differing identity no policy writes: Add, Remove, or Change. Current and Desired
                are GpoHammer.RegistryPolRecord values.
            A Subject is spelled as the live file spells it when the file holds the entry. Items
            come in that order: the file, then policies by name (ordinal ignoring case), then raw
            values in registry-tree order and then by value name, as New-RegistryPolFile writes
            them (project decision 55).

            A missing file compares as one with no records. Ties, part matches and cleared keys in
            the live file are not refused: their records are compared as data. Refused (Category
            Precondition): a claimed value the live effect holds twice. A differing identity no
            item shows is a bug (InvalidOperationException).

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
        # Decision 541 item 2: among equivalent policies, the declared one is read.
        $declaredName = [string[]]@($declaredPolicies | ForEach-Object -Process { $_.Name })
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

        # The records the certificates own, unless an ADMX policy claims them, are left out.
        $outsideCertificates = {
            param ([object[]]$Among)

            foreach ($claim in @(Get-AdmxClaim -CentralStore $CentralStore -Side $Side -Record $Among)) {
                $claimName = & $script:CertificateRecordName -Record $claim.Record
                $isCertificate = $certificateNames.Contains($claimName)

                if ($claim.Definition.Count -gt 0 -or -not $isCertificate) {
                    $claim.Record
                }
            }
        }

        # Decision 543 item 2: each side's effect, compared by identity.
        $heldEffect = Get-RegistryPolEffect -Side $Side -Record $records
        $heldRecords = @(& $outsideCertificates -Among @($heldEffect.Record))
        $declaredFileRecords = @(if ($null -ne $declaredSide.File) { $declaredSide.File.Record })
        $declaredEffect = Get-RegistryPolEffect -Side $Side -Record $declaredFileRecords
        $declaredRecords = @(& $outsideCertificates -Among @($declaredEffect.Record))
        $heldBy = & $script:RegistryPolFileByIdentity -Record $heldRecords
        $declaredBy = & $script:RegistryPolFileByIdentity -Record $declaredRecords
        $identities = [SortedSet[string]]::new([StringComparer]::Ordinal)
        @($heldBy.Keys) + @($declaredBy.Keys) | ForEach-Object -Process { $null = $identities.Add($_) }
        $differing = [List[string]]::new()

        foreach ($identity in $identities) {
            $meanings = @(foreach ($grouped in $heldBy, $declaredBy) {
                    $group = $null

                    if ($grouped.TryGetValue($identity, [ref]$group)) {
                        $meaningOf = { & $script:RegistryPolFileMeaning -Record $_ }
                        @($group | ForEach-Object -Process $meaningOf) -join "`r"
                    } else {
                        ''
                    }
                })

            if (-not [string]::Equals($meanings[0], $meanings[1], [StringComparison]::Ordinal)) {
                $differing.Add($identity)
            }
        }

        $items = [List[object]]::new()

        # Entries a later entry cancels: the file is rewritten without them.
        if ($heldEffect.Cleanup.Count -gt 0) {
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = 'file'
                Subject    = $Side + '\Registry.pol'
                Action     = 'Change'
                Current    = $Current
                Desired    = $declaredSide.File
                Cleanup    = $script:RegistryPolFileCancelReason
            }
            $items.AddRange([object[]]@(New-DriftItem @itemArgs))
        }

        # Each differing identity, attributed to the declared policies writing it, else to the policies
        # read from the live effect writing it, else to raw.
        $owned = [SortedDictionary[string, List[string]]]::new([StringComparer]::OrdinalIgnoreCase)
        $rawIdentities = [List[string]]::new()
        $declaredByName = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        $heldByName = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        $declaredWrote = [Dictionary[string, HashSet[string]]]::new([StringComparer]::OrdinalIgnoreCase)

        if ($differing.Count -gt 0) {
            $declaredWriters = & $script:RegistryPolFileWriters -Side $Side -Policy $declaredPolicies -Alone $false
            $declaredWrote = $declaredWriters.Wrote
            $readArgs = @{
                CentralStore = $CentralStore
                Side         = $Side
                Record       = $heldRecords
                DeclaredName = $declaredName
            }
            $heldPolicies = @((Get-AdmxReading @readArgs).Policy)
            $heldWriters = & $script:RegistryPolFileWriters -Side $Side -Policy $heldPolicies -Alone $true

            foreach ($policy in $declaredPolicies) {
                $declaredByName[$policy.Name] = $policy
            }

            foreach ($policy in $heldPolicies) {
                $heldByName[$policy.Name] = $policy
            }

            foreach ($identity in $differing) {
                $names = $null

                if (-not $declaredWriters.Writer.TryGetValue($identity, [ref]$names)) {
                    $null = $heldWriters.Writer.TryGetValue($identity, [ref]$names)
                }

                if ($null -eq $names) {
                    $rawIdentities.Add($identity)
                    continue
                }

                foreach ($name in $names) {
                    if (-not $owned.ContainsKey($name)) {
                        $owned[$name] = [List[string]]::new()
                    }

                    $owned[$name].Add($identity)
                }
            }
        }

        # One item per policy: Add, Remove or Change.
        foreach ($name in $owned.Keys) {
            $declaredPolicy = $null
            $heldPolicy = $null
            $null = $declaredByName.TryGetValue($name, [ref]$declaredPolicy)
            $null = $heldByName.TryGetValue($name, [ref]$heldPolicy)
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $block + '.policies'
                Subject    = $name
                Action     = 'Change'
                Current    = $heldPolicy
                Desired    = $declaredPolicy
            }

            if ($null -eq $declaredPolicy) {
                $itemArgs.Action = 'Remove'
            } elseif ($null -eq $heldPolicy) {
                # No whole policy of that name is read from the live file: show its records there.
                $mine = $null
                $null = $declaredWrote.TryGetValue($name, [ref]$mine)
                $live = @($heldRecords | Where-Object -FilterScript {
                        $null -ne $mine -and $mine.Contains((& $script:RegistryPolFileIdentity -Record $_))
                    })

                if ($live.Count -eq 0) {
                    $itemArgs.Action = 'Add'
                } else {
                    $itemArgs.Current = [object[]]$live
                }
            }

            $items.AddRange([object[]]@(New-DriftItem @itemArgs))
        }

        # Raw registry values in registry-tree order, then value name (project decision 55), as
        # New-RegistryPolFile writes them.
        $single = {
            param ([object]$Group)

            if ($null -eq $Group) {
                $null
            } elseif ($Group.Count -eq 1) {
                $Group[0]
            } else {
                , ([object[]]$Group.ToArray())
            }
        }
        $rawItems = [List[object]]::new()

        foreach ($identity in $rawIdentities) {
            $heldGroup = $null
            $declaredGroup = $null
            $null = $heldBy.TryGetValue($identity, [ref]$heldGroup)
            $null = $declaredBy.TryGetValue($identity, [ref]$declaredGroup)
            $either = if ($null -ne $heldGroup) { $heldGroup } else { $declaredGroup }
            $placed = & $script:AdmxWriteItem -Record $either[$either.Count - 1] -Group 0 -Sequence 0
            $members = @{ HeldGroup = $heldGroup; DeclaredGroup = $declaredGroup }
            Add-Member -InputObject $placed -NotePropertyMembers $members
            $rawItems.Add($placed)
        }

        $rawItems.Sort($script:AdmxWriteOrder)

        foreach ($placed in $rawItems) {
            $named = $placed.Record
            $valueName = [string]$named.Value
            $isDelete = $valueName.StartsWith($script:AdmxDeletePrefix, [StringComparison]::OrdinalIgnoreCase) -and
            $valueName.Length -gt $script:AdmxDeletePrefix.Length

            if ($isDelete) {
                $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
            }

            # ' : ' separates them (project decision 57): '\' would read a value as one more key.
            $subject = if ($valueName.Length -eq 0) { $named.Key } else { $named.Key + ' : ' + $valueName }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $block + '.registry'
                Subject    = $subject
                Action     = 'Change'
                Current    = & $single -Group $placed.HeldGroup
                Desired    = & $single -Group $placed.DeclaredGroup
            }

            if ($null -eq $placed.HeldGroup) {
                $itemArgs.Action = 'Add'
            } elseif ($null -eq $placed.DeclaredGroup) {
                $itemArgs.Action = 'Remove'
            }

            $items.AddRange([object[]]@(New-DriftItem @itemArgs))
        }

        # Decision 543 item 2: every difference is shown, or plan fails.
        $covered = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($made in $items) {
            if ($made.Part -ceq $block + '.policies') {
                $list = $null

                if ($owned.TryGetValue($made.Subject, [ref]$list)) {
                    $covered.UnionWith($list)
                }
            } elseif ($made.Part -ceq $block + '.registry') {
                foreach ($shown in @($made.Current) + @($made.Desired)) {
                    if ($null -ne $shown) {
                        $null = $covered.Add((& $script:RegistryPolFileIdentity -Record $shown))
                    }
                }
            }
        }

        foreach ($identity in $differing) {
            if (-not $covered.Contains($identity)) {
                $group = $null

                if (-not $heldBy.TryGetValue($identity, [ref]$group)) {
                    $null = $declaredBy.TryGetValue($identity, [ref]$group)
                }

                $text = "Registry.pol difference at '$($group[0].Key)\$($group[0].Value)' has no drift item"
                throw [System.InvalidOperationException]::new($text)
            }
        }

        foreach ($made in $items) {
            $made
        }
    }
}
