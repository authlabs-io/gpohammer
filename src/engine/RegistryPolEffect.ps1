# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The Registry.pol effect (project decision 543 item 5; CONTEXT.md).
#
# The client applies a side's records in order and the last one wins (MS-GPREG 3.2.5.1.2; live-probes
# "What the client does with each Registry.pol instruction"). A record a later one cancels has no
# effect, so it is left out and listed as a cleanup. '**DeleteKeys', '**DeleteValues', '**SecureKey'
# and '**soft.' records cancel nothing and are never cancelled; later cards refuse or keep them. A
# '**DeleteKeys' naming a subkey by its full path deletes that key (decision 555), so one that comes
# after a record written in that key is refused: GPMC writes the delete first.

$script:RegistryPolEffectDelete = '**del.'
$script:RegistryPolEffectClear = '**delvals.'
$script:RegistryPolEffectInstruction = '**'
$script:RegistryPolEffectDeleteKeys = '**DeleteKeys'
$script:RegistryPolEffectAdr = 'docs/adr/0008-registry-setting-declarations.md'

# Whether a subkey delete's name is the full path of one subkey of its record's key, as GPMC writes
# for the Certificate Enrollment Policy ('<key>\PolicyServers'). A client deletes such a key with its
# values and subkeys; a bare name does nothing (live-probes, 2026-12-02 and 2026-12-07).
$script:RegistryPolEffectSubkeyPath = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Name)

    $prefix = "$Key\"
    $Name.Length -gt $prefix.Length -and $Name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and
    $Name.IndexOf('\', $prefix.Length) -lt 0
}

# The keys a record deletes as a subkey delete by full path (REG_SZ, one null-terminated string of
# names separated by ';'); none for any other record.
$script:RegistryPolEffectDeletedPath = {
    [CmdletBinding()]
    param ([object]$Item)

    $isDelete = [string]::Equals([string]$Item.Value, $script:RegistryPolEffectDeleteKeys,
        [StringComparison]::OrdinalIgnoreCase) -and $Item.Type -eq 1
    $text = if ($isDelete) { [System.Text.Encoding]::Unicode.GetString([byte[]]$Item.Data) } else { '' }

    if ($text.EndsWith([char]0) -and $text.IndexOf([char]0) -eq $text.Length - 1) {
        $text.Substring(0, $text.Length - 1).Split(';') | Where-Object -FilterScript {
            & $script:RegistryPolEffectSubkeyPath -Key $Item.Key -Name $_
        }
    }
}

function Get-RegistryPolEffect {
    <#
        .SYNOPSIS
            Reduces one side's Registry.pol records to their effect.

        .DESCRIPTION
            Walks the records in order, as the client applies them. A record is dropped when a later
            record in the same key writes the same value name (a value, or '**del.<name>'), or is a
            '**delvals.' clear, which cancels every earlier value and delete in the key and an earlier
            clear. A key-only record (empty value name) is never cancelled. '**DeleteKeys',
            '**DeleteValues', '**SecureKey' and '**soft.' records cancel nothing and are never
            cancelled. Keys, value names and the '**' prefixes compare ordinally, ignoring case.

            A '**DeleteKeys' that names a subkey by its full path deletes that key on a client, so
            one that comes after a record written in that key, or below it, is refused (Category
            Precondition): GPMC writes the delete first, and the effect would not be the records.

            Emits one GpoHammer.RegistryPolEffect: Record, the kept records in input order with their
            positions unchanged, and Cleanup, a List of GpoHammer.Cleanup, one per dropped record
            (Part '<Side>.registry', Subject '<key>\<value name>', no data).

        .PARAMETER Side
            Machine or User.

        .PARAMETER Record
            The side's records, from Get-RegistryPolRecord, in file order.

        .EXAMPLE
            $effect = Get-RegistryPolEffect -Side Machine -Record $file.Record

            Returns the records that take effect and a cleanup for each one left out.

        .LINK
            docs/decisions/0543-raw-registry-fallback-for-admx.md
    #>

    # No SupportsShouldProcess: the function changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RegistryPolEffect')]
    param (
        # Machine or User.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's records, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record
    )

    process {
        $ignoreCase = [StringComparison]::OrdinalIgnoreCase
        $count = @($Record).Count

        for ($at = 0; $at -lt $count; $at++) {
            foreach ($path in @(& $script:RegistryPolEffectDeletedPath -Item $Record[$at])) {
                for ($before = 0; $before -lt $at; $before++) {
                    $written = [string]$Record[$before].Key

                    if ($written.Equals($path, $ignoreCase) -or $written.StartsWith("$path\", $ignoreCase)) {
                        $delete = $Record[$at]
                        $deleteName = "$($delete.Key)\$($delete.Value)"
                        $message = "$Side Registry.pol record $($delete.Position) '$deleteName' " +
                        "deletes '$path' after record $($Record[$before].Position) writes in it, so a client " +
                        'deletes what that record wrote; GPMC writes the delete first'
                        throw [GpoHammerException]::new($message, 'Precondition', $script:RegistryPolEffectAdr,
                            'pol.delete-order', $null)
                    }
                }
            }
        }
        $cancelledBy = [Dictionary[int, int]]::new()
        # Per key, walking backwards: the nearest later clear, and the nearest later write of each name.
        $clearAfter = [Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
        $writeAfter = [Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)

        for ($at = $count - 1; $at -ge 0; $at--) {
            $item = $Record[$at]
            $name = [string]$item.Value
            $isClear = $name.Equals($script:RegistryPolEffectClear, $ignoreCase)
            $isDelete = $name.StartsWith($script:RegistryPolEffectDelete, $ignoreCase)
            $isOther = $name.StartsWith($script:RegistryPolEffectInstruction, $ignoreCase) -and
            -not $isClear -and -not $isDelete

            if ($isOther -or $name.Length -eq 0) {
                continue
            }

            $valueName = if ($isDelete) { $name.Substring($script:RegistryPolEffectDelete.Length) } else { $name }
            $nameKey = $item.Key + "`n" + $valueName
            $found = -1

            if ($clearAfter.ContainsKey($item.Key)) {
                $found = $clearAfter[$item.Key]
            }

            if ($writeAfter.ContainsKey($nameKey)) {
                $written = $writeAfter[$nameKey]
                $found = if ($found -lt 0) { $written } else { [Math]::Min($found, $written) }
            }

            if ($found -ge 0) {
                $cancelledBy[$at] = $found
            }

            if ($isClear) {
                $clearAfter[$item.Key] = $at
            } else {
                $writeAfter[$nameKey] = $at
            }
        }

        $kept = [List[object]]::new()
        $cleanup = [List[object]]::new()

        for ($at = 0; $at -lt $count; $at++) {
            $item = $Record[$at]

            if ($cancelledBy.ContainsKey($at)) {
                $later = $Record[$cancelledBy[$at]]
                $cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = "$Side.registry"
                        Subject    = "$($item.Key)\$($item.Value)"
                        Reason     = "record $($item.Position) is cancelled by record $($later.Position), " +
                        'which the client applies after it'
                    })
            } else {
                $kept.Add($item)
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.RegistryPolEffect'
            Record     = $kept
            Cleanup    = $cleanup
        }
    }
}
