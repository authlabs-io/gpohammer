# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Advanced audit policy - PRD-0020, ADR-0020, decisions 211-218.
#
# The value layer over the audit.csv codec: each subcategory row as an audit subcategory, by GPMC's
# name, and each global SACL row as its global audit entries, each a principal, the audit types and
# the rights in the dialog's words. Pure: the security descriptor codec reads each SACL, and names
# come from the SID-to-name map the adapter built (ADR-0009 rule 8).
#
# Every name, GUID and rights mask comes from src/data/advanced-audit-policy.json, captured from
# probe-audit-01 and probe-audit-02; anything else is refused by name.

$script:AuditAdr = 'docs/adr/0020-advanced-audit-policy.md'
$script:AuditPart = 'computer.advancedAuditPolicy'
$script:AuditData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\advanced-audit-policy.json'
) | ConvertFrom-Json
$script:AuditSubcategoryName = [string[]]@($script:AuditData.subcategories | ForEach-Object -MemberName name)
# The four Option: rows auditpol /backup writes (decision 613), by their name after "Option:": the
# Security Option that declares the same setting, or $null where GPMC offers none.
$script:AuditOptionInstead = @{ CrashOnAuditFail = $null; FullPrivilegeAuditing = $null; AuditBaseObjects = $null }
$script:AuditOptionInstead['AuditBaseDirectories'] = $null
foreach ($one in @((Get-Content -Raw -LiteralPath (
                Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\security-options.json'
            ) | ConvertFrom-Json).options)) {
    $leaf = $one.key.Substring($one.key.LastIndexOf('\') + 1)

    if ($script:AuditOptionInstead.ContainsKey($leaf)) {
        $script:AuditOptionInstead[$leaf] = $one.name
    }
}
# Each inclusion word: the Inclusion Setting text and Setting Value GPMC writes for it, and the SACL
# entry flags it is.
$script:AuditInclusion = [ordered]@{
    success           = @{ Text = 'Success'; Value = '1'; Flag = 'SA' }
    failure           = @{ Text = 'Failure'; Value = '2'; Flag = 'FA' }
    successAndFailure = @{ Text = 'Success and Failure'; Value = '3'; Flag = 'SAFA' }
    noAuditing        = @{ Text = 'No Auditing'; Value = '0'; Flag = $null }
}
# A machine-relative principal's word, by the alias the file writes (decision 216).
$script:AuditMachineRelative = [ordered]@{ LA = 'localAdministrator'; LG = 'localGuest' }
# Each global SACL by its list's key: the row's name, the label a drift item's subject reads, and
# the rights table with each mask as a number.
$script:AuditList = [ordered]@{}

foreach ($listName in 'fileSystem', 'registry') {
    $table = $script:AuditData.globalObjectAccess.$listName
    $parse = { param ($Text) [Convert]::ToUInt32($Text.Substring(2), 16) }
    $script:AuditList[$listName] = [pscustomobject]@{
        Row         = [string]$table.row
        Label       = if ($listName -ceq 'fileSystem') { 'File system' } else { 'Registry' }
        FullControl = & $parse $table.fullControl
        Bundle      = @(foreach ($one in $table.bundles) {
                [pscustomobject]@{ Word = $one.word; Mask = & $parse $one.mask }
            })
        Right       = @(foreach ($one in $table.rights) {
                [pscustomobject]@{ Word = $one.word; Mask = & $parse $one.mask }
            })
        Named       = @(foreach ($one in $table.named) {
                [pscustomobject]@{ Code = $one.code; Mask = & $parse $one.mask }
            })
    }
}

$script:AuditLetter = @(foreach ($one in $script:AuditData.letters) {
        [pscustomobject]@{ Code = $one.code; Mask = [Convert]::ToUInt32($one.mask.Substring(2), 16) }
    })

# A mask's one spelling (decision 215): fullControl, else every bundle wholly inside it, then each
# right no listed bundle covers, in the dialog's order.
$script:AuditRightsWord = {
    [CmdletBinding()]
    param ([string]$List, [uint32]$Mask)

    $table = $script:AuditList[$List]

    if ($Mask -eq $table.FullControl) {
        , [string[]]@('fullControl')
    } else {
        [uint32]$covered = 0
        $words = [List[string]]::new()

        foreach ($bundle in $table.Bundle) {
            if (($Mask -band $bundle.Mask) -eq $bundle.Mask) {
                $words.Add($bundle.Word)
                $covered = $covered -bor $bundle.Mask
            }
        }

        foreach ($right in $table.Right) {
            if (($Mask -band $right.Mask) -ne 0 -and ($covered -band $right.Mask) -eq 0) {
                $words.Add($right.Word)
            }
        }

        , $words.ToArray()
    }
}

# A declared rights list's mask; refused unless every word is the list's and the list is the mask's
# one spelling.
$script:AuditRightsMask = {
    [CmdletBinding()]
    param ([string]$List, [string[]]$Word, [string]$Where)

    $table = $script:AuditList[$List]
    [uint32]$mask = 0

    if ($Word.Count -eq 0) {
        $text = "$Where has no rights; a global audit entry audits at least one"
        throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
    }

    foreach ($one in $Word) {
        $found = @(@($table.Bundle) + @($table.Right) | Where-Object -FilterScript { $_.Word -ceq $one })

        if ($one -ceq 'fullControl') {
            $mask = $mask -bor $table.FullControl
        } elseif ($found.Count -eq 1) {
            $mask = $mask -bor $found[0].Mask
        } elseif ($List -ceq 'registry' -and $one -ceq 'execute') {
            $text = "$Where has right 'execute', which the registry dialog writes as Read's mask; write 'read'"
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        } else {
            $known = @('fullControl') + @($table.Bundle.Word) + @($table.Right.Word)
            $text = "$Where has right '$one', which is not one of the $($table.Label) dialog's: " +
            ($known -join ', ')
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        }
    }

    $canonical = & $script:AuditRightsWord -List $List -Mask $mask

    if (($Word -join ',') -cne ($canonical -join ',')) {
        $text = "$Where has rights [$($Word -join ', ')]; that mask is written rights: [$($canonical -join ', ')]"
        throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
    }

    $mask
}

# A mask as GPMC writes it: a registry whole-mask code when one matches, else letters in bit order.
$script:AuditRightsCode = {
    [CmdletBinding()]
    param ([string]$List, [uint32]$Mask)

    $named = @($script:AuditList[$List].Named | Where-Object -FilterScript { $_.Mask -eq $Mask })

    if ($named.Count -gt 0) {
        $named[0].Code
    } else {
        -join @($script:AuditLetter | Where-Object -FilterScript { ($Mask -band $_.Mask) -ne 0 } |
                ForEach-Object -MemberName Code)
    }
}

# What a global audit entry is compared by: its list, its principal and its audit types.
$script:AuditEntryKey = {
    [CmdletBinding()]
    param ([object]$Entry)

    "$($Entry.List)|$($Entry.Key)|$($Entry.Audit)"
}

# A global audit entry's principal as a drift item's subject and a table read it.
$script:AuditEntrySubject = {
    [CmdletBinding()]
    param ([object]$Entry)

    $who = if ($Entry.Principal -is [string]) {
        $Entry.Principal
    } elseif ([string]::IsNullOrEmpty($Entry.Principal.Name)) {
        $Entry.Principal.Sid
    } else {
        $Entry.Principal.Name
    }

    "$($script:AuditList[$Entry.List].Label): $who, $($Entry.Audit)"
}

# Every SID a GPO definition's content declares in a global audit entry, for plan's lookup: read
# leniently, since load refuses what is malformed.
$script:AuditDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['computer'] -is $map) { $Content['computer']['advancedAuditPolicy'] } else { $null }
    $access = if ($block -is $map) { $block['globalObjectAccess'] } else { $null }

    foreach ($list in $script:AuditList.Keys) {
        foreach ($entry in @(if ($access -is $map) { $access[$list] })) {
            $principal = if ($entry -is $map) { $entry['principal'] } else { $null }
            $sid = if ($principal -is $map) { $principal['sid'] } else { $null }

            if ($sid -is [string] -and $sid -match '^S-1-\d+(-\d+)+$') {
                $sid.ToUpperInvariant()
            }
        }
    }
}

# ADR-0009 rule 4 on the declared global audit entries: each principal with a SID is named as the
# directory names it, and a dead one is refused, never stripped (rule 7).
$script:AuditCheck = {
    [CmdletBinding()]
    param ([object[]]$GlobalAuditEntry, [System.Collections.IDictionary]$NtAccountName, [string]$Gpo)

    $adr = 'docs/adr/0009-security-template-settings.md'

    foreach ($entry in @($GlobalAuditEntry | Where-Object -FilterScript { $_.Principal -isnot [string] })) {
        $sid = $entry.Principal.Sid
        $where = "GPO $Gpo $script:AuditPart $(& $script:AuditEntrySubject -Entry $entry) ($sid)"

        if (-not $NtAccountName.Contains($sid)) {
            $text = "No name lookup result for $sid"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'audit.name-lookup', $null)
        }

        $known = $NtAccountName[$sid]

        if ([string]::IsNullOrEmpty($known)) {
            $text = "$where resolves to no account; a declared SID is never removed silently"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'audit.guard-declare', $null)
        }

        if (-not [string]::Equals($known, $entry.Principal.Name, [StringComparison]::OrdinalIgnoreCase)) {
            $text = "$where is named '$known', the declaration says '$($entry.Principal.Name)'"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'audit.guard-declare', $null)
        }
    }
}

# Import's computer.advancedAuditPolicy block: subcategories and each list's entries in the order
# read, or $null when there is nothing to declare. A dead entry is left out and listed as a cleanup
# (ADR-0009 rule 7).
$script:AuditContent = {
    [CmdletBinding()]
    param ([object[]]$AuditSubcategory, [object[]]$GlobalAuditEntry, [List[object]]$Cleanup)

    $block = [ordered]@{}
    $policies = [ordered]@{}

    foreach ($subcategory in $AuditSubcategory) {
        $policies[$subcategory.Name] = $subcategory.Inclusion
    }

    if ($policies.Count -gt 0) {
        $block.auditPolicies = $policies
    }

    $access = [ordered]@{}

    foreach ($list in $script:AuditList.Keys) {
        $entries = @(foreach ($entry in @($GlobalAuditEntry | Where-Object -FilterScript { $_.List -ceq $list })) {
                if ($entry.Dead) {
                    $Cleanup.Add([pscustomobject]@{
                            PSTypeName = 'GpoHammer.Cleanup'
                            Part       = $script:AuditPart
                            Subject    = & $script:AuditEntrySubject -Entry $entry
                            Reason     = & $script:SettingDeadSidReason -Sid $entry.Key
                        })
                    continue
                }

                $principal = if ($entry.Principal -is [string]) {
                    $entry.Principal
                } else {
                    [ordered]@{ sid = $entry.Principal.Sid; name = $entry.Principal.Name }
                }

                [ordered]@{ principal = $principal; audit = $entry.Audit; rights = [string[]]@($entry.Rights) }
            })

        if ($entries.Count -gt 0) {
            $access[$list] = $entries
        }
    }

    if ($access.Count -gt 0) {
        $block.globalObjectAccess = $access
    }

    if ($block.Count -gt 0) {
        $block
    }
}

# The declared audit subcategories and global audit entries of a GPO definition's content; both
# empty when computer.advancedAuditPolicy is absent. The same principal and audit twice in one list
# is refused, Category Schema.
$script:AuditDeclared = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['computer'] -is $map) { $Content['computer']['advancedAuditPolicy'] } else { $null }
    $policies = if ($block -is $map) { $block['auditPolicies'] } else { $null }
    $access = if ($block -is $map) { $block['globalObjectAccess'] } else { $null }
    $subcategories = @(if ($policies -is $map) {
            foreach ($name in $policies.Keys) {
                New-AuditSubcategory -Name $name -Inclusion $policies[$name]
            }
        })
    $entries = [List[object]]::new()

    foreach ($list in $script:AuditList.Keys) {
        $declared = @(if ($access -is $map -and $null -ne $access[$list]) { $access[$list] })
        $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

        for ($index = 0; $index -lt $declared.Count; $index++) {
            $one = $declared[$index]
            $entryArgs = @{
                List      = $list
                Principal = if ($one -is $map) { $one['principal'] } else { $null }
                Audit     = if ($one -is $map) { $one['audit'] } else { $null }
                Rights    = if ($one -is $map) { $one['rights'] } else { $null }
                Position  = $index + 1
            }
            $entry = New-GlobalAuditEntry @entryArgs

            if (-not $seen.Add((& $script:AuditEntryKey -Entry $entry))) {
                $text = "$script:AuditPart.globalObjectAccess.$list[$($index + 1)] repeats " +
                "$(& $script:AuditEntrySubject -Entry $entry); one entry per principal and audit"
                throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
            }

            $entries.Add($entry)
        }
    }

    [pscustomobject]@{ AuditSubcategory = $subcategories; GlobalAuditEntry = $entries.ToArray() }
}

# An Option: row as auditpol /backup writes it (decision 613): kind Option when it is Disabled
# with value 0, refused when it is `Enabled` or anything else.
$script:AuditOptionKind = {
    [CmdletBinding()]
    param ([object]$Row)

    $where = "Advanced audit policy row $($Row.Position)"
    $leaf = $Row.Subcategory.Substring('Option:'.Length)
    $known = $script:AuditOptionInstead.ContainsKey($leaf)

    if ($known -and $Row.InclusionSetting -ceq 'Enabled') {
        $instead = $script:AuditOptionInstead[$leaf]
        $then = if ($null -ne $instead) {
            "declare the Security Option '$instead' instead"
        } else {
            'which GPMC does not offer and is not supported'
        }
        $text = "$where is option '$($Row.Subcategory)' Enabled; $then"
        throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.option-enabled', $null)
    }

    $blank = @($Row.PolicyTarget, $Row.SubcategoryGuid, $Row.ExclusionSetting) -join ''

    if (-not $known -or $blank.Length -gt 0 -or $Row.InclusionSetting -cne 'Disabled' -or
        $Row.SettingValue -cne '0') {
        $text = "$where is option '$($Row.Subcategory)', which is not supported"
        throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.option-row', $null)
    }

    'Option'
}

# Each row checked against the shapes GPMC writes (ADR-0020 rule 2), as its kind: Subcategory, the
# global SACL's list key, or Option. A machine name is ignored: auditpol /backup writes one on every
# row (decision 613).
$script:AuditRowKind = {
    [CmdletBinding()]
    param ([object]$Row)

    if ($Row.Subcategory.StartsWith('Option:', [StringComparison]::Ordinal)) {
        & $script:AuditOptionKind -Row $Row
    } else {
        & $script:AuditShapeKind -Row $Row
    }
}

# The table's index of a subcategory row, by its GUID ignoring case, or -1 (decision 613 item 1).
$script:AuditSubcategoryIndex = {
    [CmdletBinding()]
    param ([object]$Row)

    $found = -1

    for ($index = 0; $index -lt $script:AuditData.subcategories.Count -and $found -lt 0; $index++) {
        if ([string]::Equals($script:AuditData.subcategories[$index].guid, $Row.SubcategoryGuid,
                [StringComparison]::OrdinalIgnoreCase)) {
            $found = $index
        }
    }

    $found
}

# The table's index of the subcategory a row names, by GPMC's name or the name auditpol /backup
# writes (`backupName`), or -1.
$script:AuditSubcategoryNamed = {
    [CmdletBinding()]
    param ([object]$Row)

    $found = [array]::IndexOf($script:AuditSubcategoryName, $Row.Subcategory)

    for ($index = 0; $index -lt $script:AuditData.subcategories.Count -and $found -lt 0; $index++) {
        if ($script:AuditData.subcategories[$index].backupName -ceq $Row.Subcategory) {
            $found = $index
        }
    }

    $found
}

$script:AuditShapeKind = {
    [CmdletBinding()]
    param ([object]$Row)

    $where = "Advanced audit policy row $($Row.Position)"
    $lists = @($script:AuditList.Keys | Where-Object -FilterScript {
            $script:AuditList[$_].Row -ceq $Row.Subcategory
        })

    if ($Row.ExclusionSetting.Length -gt 0) {
        $text = "$where has Exclusion Setting '$($Row.ExclusionSetting)', which GPMC does not write"
        throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.exclusion', $null)
    }

    if ($lists.Count -eq 1) {
        $blank = @($Row.PolicyTarget, $Row.SubcategoryGuid, $Row.InclusionSetting) -join ''

        if ($blank.Length -gt 0 -or -not $Row.SettingValue.StartsWith('S:', [StringComparison]::Ordinal)) {
            $text = "$where, $($Row.Subcategory), is not the captured shape: every field blank but the name and" +
            ' an S: SACL'
            throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.row-shape', $null)
        }

        $lists[0]
    } else {
        $index = & $script:AuditSubcategoryNamed -Row $Row

        if ($Row.PolicyTarget -cne 'System') {
            $text = "$where has Policy Target '$($Row.PolicyTarget)'; a subcategory row's is System"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.row-shape', $null)
        }

        if ($index -lt 0) {
            $text = "$where is subcategory '$($Row.Subcategory)', which is not one GPMC offers " +
            '(src/data/advanced-audit-policy.json)'
            throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.subcategory', $null)
        }

        $guid = $script:AuditData.subcategories[$index].guid

        if ((& $script:AuditSubcategoryIndex -Row $Row) -ne $index) {
            $text = "$where pairs '$($Row.Subcategory)' with $($Row.SubcategoryGuid); GPMC pairs it with $guid"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.row-shape', $null)
        }

        $inclusion = @($script:AuditInclusion.Keys | Where-Object -FilterScript {
                $script:AuditInclusion[$_].Text -ceq $Row.InclusionSetting -and
                $script:AuditInclusion[$_].Value -ceq $Row.SettingValue
            })

        if ($inclusion.Count -ne 1) {
            $text = "$where sets '$($Row.Subcategory)' to '$($Row.InclusionSetting)'," +
            " value '$($Row.SettingValue)'; only Success 1, Failure 2, Success and Failure 3 and" +
            ' No Auditing 0 are supported'
            throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.setting-value', $null)
        }

        'Subcategory'
    }
}

# Why a held audit.csv is not in GPMC's form, or nothing when it is (decision 613 items 2, 3): a
# machine name, an auditpol /backup subcategory name, a GUID not in the table's case, an Option: row,
# or rows out of the table's order (subcategories, then the file system SACL, then the registry's).
# Apply writes the file again in GPMC's form, so these are drift although the settings are the same.
$script:AuditHeldForm = {
    [CmdletBinding()]
    param ([object]$AdvancedAuditPolicy)

    $machine = $false
    $backup = $false
    $guidCase = $false
    $option = $false
    $order = $false
    $last = -1
    $listKeys = @($script:AuditList.Keys)

    foreach ($row in @($AdvancedAuditPolicy.Row)) {
        if ($row.MachineName.Length -gt 0) {
            $machine = $true
        }

        $kind = & $script:AuditRowKind -Row $row
        $rank = -1

        if ($kind -ceq 'Option') {
            $option = $true
            continue
        } elseif ($kind -ceq 'Subcategory') {
            $rank = & $script:AuditSubcategoryNamed -Row $row
            $table = $script:AuditData.subcategories[$rank]

            if ($row.Subcategory -cne $table.name) {
                $backup = $true
            }

            if ($row.SubcategoryGuid -cne $table.guid) {
                $guidCase = $true
            }
        } else {
            $rank = $script:AuditData.subcategories.Count + [array]::IndexOf($listKeys, $kind)
        }

        if ($rank -lt $last) {
            $order = $true
        }

        $last = $rank
    }

    $found = @(
        if ($machine) { 'a machine name on its rows' }
        if ($backup) { 'subcategory names as auditpol /backup writes them' }
        if ($guidCase) { 'GUIDs not in the table''s case' }
        if ($option) { 'Option: rows' }
        if ($order) { 'rows out of GPMC''s order' }
    )

    if ($found.Count -gt 0) {
        "audit.csv holds $($found -join ', '); apply writes GPMC's form"
    }
}

function Get-AuditSubcategory {
    <#
        .SYNOPSIS
            Reads an audit.csv's subcategory rows as audit subcategories.

        .DESCRIPTION
            Emits one GpoHammer.AuditSubcategory per subcategory row, in file order: Name (GPMC's),
            Guid (the table's) and Inclusion (success, failure or successAndFailure). Every row is
            checked against the shapes GPMC writes first (ADR-0020 rule 2), global SACL rows
            included. A machine name is ignored; a subcategory is found by its name, GPMC's or
            auditpol /backup's, and its GUID ignoring case, and read under GPMC's name (decision 613).
            An Option: row `Disabled` with value 0 is no setting. Anything else is refused,
            Category Precondition, naming the row: an Enabled option row (Security Options that
            declare it are named), any other option row, an exclusion setting, a Policy Target other
            than System, a name not in the table, a GUID not paired with it, an inclusion and value
            that are not Success 1, Failure 2, Success and Failure 3 or No Auditing 0, and the same
            subcategory or global SACL twice.

        .PARAMETER AdvancedAuditPolicy
            The decoded file, from Get-AdvancedAuditPolicy.

        .EXAMPLE
            $subcategories = @(Get-AuditSubcategory -AdvancedAuditPolicy $policy)

            Returns the file's audit subcategories.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AuditSubcategory')]
    param (
        # The decoded file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.AdvancedAuditPolicy')]
        [object]$AdvancedAuditPolicy
    )

    process {
        $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($row in @($AdvancedAuditPolicy.Row)) {
            $kind = & $script:AuditRowKind -Row $row
            $index = if ($kind -ceq 'Subcategory') { & $script:AuditSubcategoryNamed -Row $row } else { -1 }
            $key = if ($index -ge 0) { $script:AuditSubcategoryName[$index] } else { $row.Subcategory }

            if (-not $seen.Add($key)) {
                $text = "Advanced audit policy row $($row.Position) repeats '$key'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.duplicate', $null)
            }

            if ($kind -ceq 'Subcategory') {
                $inclusion = @($script:AuditInclusion.Keys | Where-Object -FilterScript {
                        $script:AuditInclusion[$_].Value -ceq $row.SettingValue
                    })[0]

                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.AuditSubcategory'
                    Name       = $key
                    Guid       = $script:AuditData.subcategories[$index].guid
                    Inclusion  = $inclusion
                }
            }
        }
    }
}


function New-AuditSubcategory {
    <#
        .SYNOPSIS
            Builds a declared audit subcategory.

        .DESCRIPTION
            Emits one GpoHammer.AuditSubcategory, as Get-AuditSubcategory reads one, from a name in
            auditPolicies and its value (decision 211). Refused, Category Schema: a name not in the
            table (one in another case is named in GPMC's spelling) and a value other than success,
            failure or successAndFailure.

        .PARAMETER Name
            GPMC's name for the subcategory.

        .PARAMETER Inclusion
            success, failure or successAndFailure.

        .EXAMPLE
            $logon = New-AuditSubcategory -Name 'Audit Logon' -Inclusion 'successAndFailure'

            Returns the declared subcategory.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AuditSubcategory')]
    param (
        # GPMC's name for the subcategory.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Name,

        # success, failure or successAndFailure.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Inclusion
    )

    process {
        $index = [array]::IndexOf($script:AuditSubcategoryName, $Name)
        $where = "$script:AuditPart.auditPolicies '$Name'"

        if ($index -lt 0) {
            $like = @($script:AuditSubcategoryName | Where-Object -FilterScript { $_ -eq $Name })
            $text = if ($like.Count -gt 0) {
                "$where is spelled '$($like[0])' in GPMC"
            } else {
                "$where is not a subcategory GPMC offers (src/data/advanced-audit-policy.json)"
            }
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        }

        if ($Inclusion -isnot [string] -or $script:AuditInclusion.Keys -cnotcontains $Inclusion) {
            $text = "$where is '$Inclusion'; write success, failure, successAndFailure or noAuditing"
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AuditSubcategory'
            Name       = $Name
            Guid       = $script:AuditData.subcategories[$index].guid
            Inclusion  = $Inclusion
        }
    }
}


function Get-GlobalAuditEntry {
    <#
        .SYNOPSIS
            Reads an audit.csv's global SACL rows as global audit entries.

        .DESCRIPTION
            Emits one GpoHammer.GlobalAuditEntry per SACL entry, File system's row first, each in
            file order: List (fileSystem or registry), Principal, Key, Audit, Rights, Mask and Dead.

            Principal is a GpoHammer.Principal with the SID and the name the map gives it, or the
            word localAdministrator or localGuest for LA or LG (decision 216); Key is the SID or the
            word. Audit is success (SA), failure (FA) or successAndFailure (both); Rights is the
            mask's one spelling (decision 215). A SID the map names $null or '' is dead: Dead is
            set and the name is null (ADR-0009 rule 7).

            A machine name on a row is ignored, and a Disabled Option: row is skipped (decision 613).
            Each SACL is read by the security descriptor codec against -DomainSid. Refused,
            Category Precondition, naming the row: a row in another shape (Get-AuditSubcategory's
            checks run first), anything but a SACL with no list flags, an entry that is not AU, has
            a flag other than SA or FA or neither, a right outside the list's dialog, a trustee that
            is the forest root's, a SID the map does not hold, and the same principal and audit
            twice in one list.

        .PARAMETER AdvancedAuditPolicy
            The decoded file, from Get-AdvancedAuditPolicy.

        .PARAMETER DomainSid
            The domain's SID, for the domain aliases (DU, DA and the rest).

        .PARAMETER NtAccountName
            SID to name, from the adapter: the name GPMC shows, or $null for a dead SID.

        .EXAMPLE
            $entries = @(Get-GlobalAuditEntry -AdvancedAuditPolicy $policy -DomainSid $sid -NtAccountName $names)

            Returns the file's global audit entries.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.GlobalAuditEntry')]
    param (
        # The decoded file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.AdvancedAuditPolicy')]
        [object]$AdvancedAuditPolicy,

        # The domain's SID.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$DomainSid,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $null = @(Get-AuditSubcategory -AdvancedAuditPolicy $AdvancedAuditPolicy)
        $rows = @{}

        foreach ($row in @($AdvancedAuditPolicy.Row)) {
            $rows[(& $script:AuditRowKind -Row $row)] = $row
        }

        foreach ($list in $script:AuditList.Keys) {
            if (-not $rows.ContainsKey($list)) {
                continue
            }

            $row = $rows[$list]
            $where = "Advanced audit policy row $($row.Position), $($row.Subcategory),"
            $descriptor = Get-SecurityDescriptor -Text $row.SettingValue -DomainSid $DomainSid
            $sacl = $descriptor.Sacl

            if ($null -ne $descriptor.Owner -or $null -ne $descriptor.Group -or $null -ne $descriptor.Dacl -or
                @($sacl.Flag).Count -gt 0) {
                $text = "$where holds more than a SACL's entries (an owner, group, DACL or list flag)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:AuditAdr, 'audit.sacl-shape', $null)
            }

            $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
            $table = $script:AuditList[$list]

            foreach ($entry in @($sacl.Entry)) {
                $flags = -join @($entry.Flag)

                if ($entry.Type -cne 'AU' -or $flags -cnotin 'SA', 'FA', 'SAFA') {
                    $text = "$where has entry $($entry.Raw); only AU with SA, FA or both is supported"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:AuditAdr, 'audit.sacl-entry', $null)
                }

                $extra = $entry.Mask -band (-bnot $table.FullControl)

                if ($extra -ne 0) {
                    $text = "$where has entry $($entry.Raw) with rights 0x$('{0:x}' -f $extra) outside the" +
                    " $($table.Label) dialog's"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:AuditAdr, 'audit.sacl-rights', $null)
                }

                $dead = $false

                if ($null -eq $entry.Sid) {
                    if ($script:AuditMachineRelative.Keys -cnotcontains $entry.Trustee) {
                        $text = "$where has entry $($entry.Raw), whose trustee depends on the forest root"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $script:AuditAdr, 'audit.forest-root', $null)
                    }

                    $principal = $script:AuditMachineRelative[$entry.Trustee]
                    $key = $principal
                } else {
                    if (-not $NtAccountName.Contains($entry.Sid)) {
                        $text = "No name lookup result for $($entry.Sid)"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $script:AuditAdr, 'audit.name-lookup', $null)
                    }

                    $name = $NtAccountName[$entry.Sid]
                    $dead = [string]::IsNullOrEmpty($name)
                    $known = if ($dead) { $null } else { $name }
                    $principal = & $script:SettingPrincipal -Sid $entry.Sid -Name $known
                    $key = $entry.Sid
                }

                $audit = @($script:AuditInclusion.Keys | Where-Object -FilterScript {
                        $script:AuditInclusion[$_].Flag -ceq $flags
                    })[0]
                $read = [pscustomobject]@{
                    PSTypeName = 'GpoHammer.GlobalAuditEntry'
                    List       = $list
                    Principal  = $principal
                    Key        = $key
                    Audit      = $audit
                    Rights     = & $script:AuditRightsWord -List $list -Mask $entry.Mask
                    Mask       = [uint32]$entry.Mask
                    Dead       = $dead
                }

                if (-not $seen.Add((& $script:AuditEntryKey -Entry $read))) {
                    $text = "$where audits $(& $script:AuditEntrySubject -Entry $read) twice"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:AuditAdr, 'audit.duplicate', $null)
                }

                $read
            }
        }
    }
}


function New-GlobalAuditEntry {
    <#
        .SYNOPSIS
            Builds a declared global audit entry.

        .DESCRIPTION
            Emits one GpoHammer.GlobalAuditEntry, as Get-GlobalAuditEntry reads one, from an entry of
            globalObjectAccess.fileSystem or .registry (decisions 214-216). Refused, Category
            Schema: a principal that is neither { sid, name } nor localAdministrator or localGuest
            (a { name } principal among them: a SACL entry's trustee is a SID), an audit other than
            success, failure or successAndFailure, and rights that are empty, not the dialog's
            words, or not the mask's one spelling (the message names it).

        .PARAMETER List
            fileSystem or registry.

        .PARAMETER Principal
            The declared principal: a map with sid and name, or the word localAdministrator or
            localGuest.

        .PARAMETER Audit
            success, failure or successAndFailure.

        .PARAMETER Rights
            The rights words.

        .PARAMETER Position
            The entry's 1-based position in its list, for messages.

        .EXAMPLE
            $entryArgs = @{ List = 'registry'; Principal = 'localAdministrator'; Audit = 'success' }
            $entry = New-GlobalAuditEntry @entryArgs -Rights @('fullControl') -Position 1

            Returns the declared entry.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GlobalAuditEntry')]
    param (
        # fileSystem or registry.
        [Parameter(Mandatory)]
        [ValidateSet('fileSystem', 'registry')]
        [string]$List,

        # The declared principal.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Principal,

        # success, failure or successAndFailure.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Audit,

        # The rights words.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Rights,

        # The entry's position in its list.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position
    )

    process {
        $where = "$script:AuditPart.globalObjectAccess.$List[$Position]"

        if ($Principal -is [string] -and $script:AuditMachineRelative.Values -ccontains $Principal) {
            $declared = $Principal
            $key = $Principal
        } elseif ($Principal -is [System.Collections.IDictionary] -and $Principal.Contains('sid') -and
            $Principal['sid'] -is [string] -and $Principal['name'] -is [string]) {
            $declared = New-Principal -Sid $Principal['sid'] -Name $Principal['name']
            $key = $declared.Sid
        } else {
            $text = "$where principal is not { sid, name }, localAdministrator or localGuest; a global audit " +
            "entry's trustee is a SID or the client's own account"
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        }

        $known = $script:AuditInclusion.Keys | Where-Object -FilterScript { $script:AuditInclusion[$_].Flag }

        if ($Audit -isnot [string] -or @($known) -cnotcontains $Audit) {
            $text = "$where audit is '$Audit'; write success, failure or successAndFailure"
            throw [GpoHammerException]::new($text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
        }

        $given = if ($null -eq $Rights) { @() } else { $Rights }
        $words = [string[]]@(foreach ($one in $given) {
                if ($one -isnot [string]) {
                    $text = "$where has a right that is not a word"
                    throw [GpoHammerException]::new(
                        $text, 'Schema', $script:AuditAdr, 'audit.guard-declare', $null)
                }

                $one
            })
        $mask = & $script:AuditRightsMask -List $List -Word $words -Where $where

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GlobalAuditEntry'
            List       = $List
            Principal  = $declared
            Key        = $key
            Audit      = $Audit
            Rights     = $words
            Mask       = [uint32]$mask
            Dead       = $false
        }
    }
}


function Compare-AuditSubcategory {
    <#
        .SYNOPSIS
            Compares a GPO's audit subcategories with the declared ones, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem, Part computer.advancedAuditPolicy and Subject the
            subcategory's name, for each that differs: Add (declared, not held), Remove (held, not
            declared: a definition is total, ADR-0003 rule 11) or Change (a different inclusion).
            Items come in the table's order, so neither side's order counts (ADR-0020 rule 7). The
            same subcategory twice on one side is refused, Category Precondition.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The file's subcategories, from Get-AuditSubcategory.

        .PARAMETER Desired
            The declared subcategories, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $drift = Compare-AuditSubcategory -Gpo 'prd-comp-audit' -Current $held -Desired $declared

            Returns the GPO's subcategory drift; nothing when they match.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The file's subcategories.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AuditSubcategory')]
        [object[]]$Current,

        # The declared subcategories.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AuditSubcategory')]
        [object[]]$Desired
    )

    process {
        $found = @{}

        foreach ($side in 'current', 'desired') {
            $found[$side] = [Dictionary[string, object]]::new([StringComparer]::Ordinal)
            $items = if ($side -ceq 'current') { $Current } else { $Desired }

            foreach ($item in $items) {
                if ($found[$side].ContainsKey($item.Name)) {
                    $text = "Audit subcategory '$($item.Name)' appears twice in the $side settings"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:AuditAdr, 'audit.guard-compare', $null)
                }

                $found[$side][$item.Name] = $item
            }
        }

        foreach ($name in $script:AuditSubcategoryName) {
            $held = $null
            $declared = $null
            $null = $found.current.TryGetValue($name, [ref]$held)
            $null = $found.desired.TryGetValue($name, [ref]$declared)
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:AuditPart
                Subject    = $name
                Current    = $held
                Desired    = $declared
            }

            if ($null -eq $held -and $null -ne $declared) {
                New-DriftItem @itemArgs -Action 'Add'
            } elseif ($null -ne $held -and $null -eq $declared) {
                New-DriftItem @itemArgs -Action 'Remove'
            } elseif ($null -ne $held -and $held.Inclusion -cne $declared.Inclusion) {
                New-DriftItem @itemArgs -Action 'Change'
            }
        }
    }
}


function Compare-GlobalAuditEntry {
    <#
        .SYNOPSIS
            Compares a GPO's global audit entries with the declared ones, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem, Part computer.advancedAuditPolicy and Subject the list's
            label, the principal and the audit ('File system: CONTOSO\SID500, success'), for each entry
            that differs. Entries pair by list, principal (SID, or the machine-relative word) and
            audit (ADR-0020 rule 7): Add, Remove, or Change for different rights. A held entry whose
            SID is dead is a Remove carrying import's dead-SID reason (ADR-0009 rule 7). Items come
            File system first, then by principal and audit (ordinal), so neither side's order
            counts. The same pairing twice on one side is refused, Category Precondition.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The file's entries, from Get-GlobalAuditEntry.

        .PARAMETER Desired
            The declared entries, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $drift = Compare-GlobalAuditEntry -Gpo 'prd-comp-audit' -Current $held -Desired $declared

            Returns the GPO's global audit entry drift; nothing when they match.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The file's entries.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GlobalAuditEntry')]
        [object[]]$Current,

        # The declared entries.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GlobalAuditEntry')]
        [object[]]$Desired
    )

    process {
        $found = @{}
        $keys = [SortedSet[string]]::new([StringComparer]::Ordinal)
        $lists = @($script:AuditList.Keys)

        foreach ($side in 'current', 'desired') {
            $found[$side] = [Dictionary[string, object]]::new([StringComparer]::Ordinal)
            $items = if ($side -ceq 'current') { $Current } else { $Desired }

            foreach ($item in $items) {
                $key = & $script:AuditEntryKey -Entry $item

                if ($found[$side].ContainsKey($key)) {
                    $text = "$(& $script:AuditEntrySubject -Entry $item) appears twice in the $side settings"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:AuditAdr, 'audit.guard-compare', $null)
                }

                $found[$side][$key] = $item
                $null = $keys.Add("$([array]::IndexOf($lists, $item.List))|$key")
            }
        }

        foreach ($ranked in $keys) {
            $key = $ranked.Substring($ranked.IndexOf('|') + 1)
            $held = $null
            $declared = $null
            $null = $found.current.TryGetValue($key, [ref]$held)
            $null = $found.desired.TryGetValue($key, [ref]$declared)
            $either = if ($null -eq $held) { $declared } else { $held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = $script:AuditPart
                Subject    = & $script:AuditEntrySubject -Entry $either
                Current    = $held
                Desired    = $declared
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action 'Add'
            } elseif ($null -eq $declared) {
                $deadArgs = @{}

                if ($held.Dead) {
                    $deadArgs['Cleanup'] = & $script:SettingDeadSidReason -Sid $held.Key
                }
                New-DriftItem @itemArgs @deadArgs -Action 'Remove'
            } elseif ($held.Mask -ne $declared.Mask) {
                New-DriftItem @itemArgs -Action 'Change'
            }
        }
    }
}


function New-AdvancedAuditPolicy {
    <#
        .SYNOPSIS
            Renders declared audit subcategories and global audit entries as audit.csv's rows.

        .DESCRIPTION
            Emits one GpoHammer.AdvancedAuditPolicy for Set-AdvancedAuditPolicy, written as GPMC
            writes it (ADR-0020 rule 6): a row per subcategory in the table's order,
            ',System,<name>,<guid>,<inclusion>,,<value>'; then FileGlobalSacl and RegistryGlobalSacl,
            each only when it has an entry, ',,<row>,,,,S:' and its entries in the order given,
            '(AU;<SA|FA|SAFA>;<rights>;;;<trustee>)', rights as letter codes in bit order or the
            registry's KA, KR, KW, the trustee a SID or LA / LG. With nothing given it has no rows;
            the caller deletes the file rather than write it (decision 50).

        .PARAMETER AuditSubcategory
            The declared subcategories.

        .PARAMETER GlobalAuditEntry
            The declared global audit entries.

        .EXAMPLE
            $policy = New-AdvancedAuditPolicy -AuditSubcategory $subcategories -GlobalAuditEntry $entries
            $bytes = Set-AdvancedAuditPolicy -Row @($policy.Row)

            Returns the file to write.

        .LINK
            docs/adr/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AdvancedAuditPolicy')]
    param (
        # The declared subcategories.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AuditSubcategory')]
        [object[]]$AuditSubcategory,

        # The declared global audit entries.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GlobalAuditEntry')]
        [object[]]$GlobalAuditEntry
    )

    process {
        $rows = [List[object]]::new()
        $byName = @{}

        foreach ($item in $AuditSubcategory) {
            $byName[$item.Name] = $item
        }

        foreach ($subcategory in $script:AuditData.subcategories) {
            if ($byName.ContainsKey($subcategory.name)) {
                $inclusion = $script:AuditInclusion[$byName[$subcategory.name].Inclusion]
                $fields = @(
                    '', 'System', $subcategory.name, $subcategory.guid, $inclusion.Text, '', $inclusion.Value
                )
                $rows.Add((& $script:AdvancedAuditPolicyRow -Position ($rows.Count + 1) -Field $fields))
            }
        }

        foreach ($list in $script:AuditList.Keys) {
            $entries = @($GlobalAuditEntry | Where-Object -FilterScript { $_.List -ceq $list })

            if ($entries.Count -gt 0) {
                $aces = foreach ($entry in $entries) {
                    $trustee = if ($entry.Principal -is [string]) {
                        @($script:AuditMachineRelative.Keys | Where-Object -FilterScript {
                                $script:AuditMachineRelative[$_] -ceq $entry.Principal
                            })[0]
                    } else {
                        $entry.Principal.Sid
                    }
                    $flag = $script:AuditInclusion[$entry.Audit].Flag
                    $rights = & $script:AuditRightsCode -List $list -Mask $entry.Mask
                    "(AU;$flag;$rights;;;$trustee)"
                }
                $sacl = 'S:' + (@($aces) -join '')
                $fields = @('', '', $script:AuditList[$list].Row, '', '', '', $sacl)
                $rows.Add((& $script:AdvancedAuditPolicyRow -Position ($rows.Count + 1) -Field $fields))
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdvancedAuditPolicy'
            Path       = ''
            Row        = @($rows.ToArray())
        }
    }
}
