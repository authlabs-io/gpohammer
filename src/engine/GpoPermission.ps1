# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO permission value layer - ADR-0010, PRD-0006 decision 6, project decisions 36 to 41.
#
# Reads a GPO's two access lists, the Group Policy container's DACL and the GPT folder's DACL as SDDL
# (the readers' AccessList), into one GPO permission per principal: a level, a deny-apply, both,
# custom entries, or a cleanup. The forms GPMC writes are data, in src/data/permission-forms.json.
#
# Pure: names come in as a SID-to-name map (ADR-0009 rule 8). The SDDL is read by the security
# descriptor codec, not by Windows: Windows resolves 'DA' against the machine's own domain, so the
# codec maps the aliases, those relative to a domain against the domain SID given (ADR-0010 rule 7,
# project decisions 101 and 120). Custom entries are compared by meaning, through the codec.

$script:GpoPermissionAdr = 'docs/adr/0010-gpo-permissions.md'
$script:GpoPermissionDataPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
$script:GpoPermissionFormPath = Join-Path -Path $script:GpoPermissionDataPath -ChildPath 'permission-forms.json'
$script:GpoPermissionForms = Get-Content -LiteralPath $script:GpoPermissionFormPath -Raw | ConvertFrom-Json
$script:GpoPermissionCompare = [StringComparer]::OrdinalIgnoreCase

# A list of entry forms as one comparable key: sorted, so two lists match as multisets.
$script:GpoPermissionKey = {
    [CmdletBinding()]
    param ([string[]]$Form)

    $sorted = [List[string]]::new()

    foreach ($item in $Form) {
        $sorted.Add($item)
    }

    $sorted.Sort([StringComparer]::Ordinal)
    $sorted -join "`n"
}

# One side's access list to its entries, each with its principal's SID, its form and its exact text.
$script:GpoPermissionParse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Side, [string]$DomainSid)

    $descriptor = Get-SecurityDescriptor -Text $Text -DomainSid $DomainSid
    $dacl = $descriptor.Dacl
    # Protected, with or without AI: SYSVOL holds 63 'D:P' and 14 'D:PAI', the directory 77 'D:PAI'
    # (fixture, 2026-10-18). AI only records an inheritance-aware writer; it changes no one's access.
    $protected = $null -ne $dacl -and $dacl.Flag -ccontains 'P' -and $dacl.Flag -cnotcontains 'AR'

    if (-not $protected -or $null -ne $descriptor.Owner -or $null -ne $descriptor.Group -or
        $null -ne $descriptor.Sacl) {
        $message = "The $Side access list '$Text' is not a protected DACL (D:P or D:PAI), the form every GPO has"
        throw [GpoHammerException]::new($message, 'Codec', $script:GpoPermissionAdr, 'perm.dacl-form', $null)
    }

    foreach ($entry in $dacl.Entry) {
        if ($null -eq $entry.Sid) {
            $message = "Access list alias '$($entry.Trustee)' is not one mapped (SA, EA and RO depend on the" +
            ' forest root, LA and LG on the machine reading); refused rather than guessed'
            throw [GpoHammerException]::new($message, 'Codec', $script:GpoPermissionAdr, 'perm.alias', $null)
        }

        [pscustomobject]@{
            Sid  = $entry.Sid
            Form = $entry.Form
            Raw  = $entry.Raw
        }
    }
}

# One principal's entries on both sides to its level, deny-apply, custom entries and cleanup.
$script:GpoPermissionRead = {
    [CmdletBinding()]
    param ([object[]]$Directory, [object[]]$Sysvol)

    $directoryForm = @($Directory | ForEach-Object -Process { $_.Form })
    $sysvolForm = @($Sysvol | ForEach-Object -Process { $_.Form })
    $deny = $script:GpoPermissionForms.denyApply
    $denyCount = @($directoryForm | Where-Object -FilterScript { $_ -ceq $deny }).Count
    $rest = @($directoryForm | Where-Object -FilterScript { $_ -cne $deny })
    $result = [ordered]@{ Level = $null; DenyApply = $false; Custom = $null; Cleanup = $null }
    $matched = $false

    if ($denyCount -le 1) {
        if ($rest.Count -eq 0 -and $sysvolForm.Count -eq 0) {
            $matched = $denyCount -eq 1
        } else {
            $restKey = & $script:GpoPermissionKey -Form $rest
            $sysvolKey = & $script:GpoPermissionKey -Form $sysvolForm

            foreach ($row in $script:GpoPermissionForms.levels) {
                $rowDirectory = & $script:GpoPermissionKey -Form @($row.directory)
                $rowSysvol = & $script:GpoPermissionKey -Form @($row.sysvol)

                if ($rowDirectory -ceq $restKey -and $rowSysvol -ceq $sysvolKey) {
                    $result.Level = $row.level
                    $matched = $true

                    if ($row.PSObject.Properties.Name -contains 'cleanup') {
                        $result.Cleanup = $row.cleanup
                    }

                    break
                }
            }
        }
    }

    if ($matched) {
        $result.DenyApply = $denyCount -eq 1
    } else {
        $result.Custom = [pscustomobject]@{
            PSTypeName = 'GpoHammer.GpoPermissionCustom'
            Directory  = -join @($Directory | ForEach-Object -Process { $_.Raw })
            Sysvol     = -join @($Sysvol | ForEach-Object -Process { $_.Raw })
        }
    }

    $result
}


function Get-GpoPermission {
    <#
        .SYNOPSIS
            Reads a GPO's two access lists into one GPO permission per principal.

        .DESCRIPTION
            Emits one GpoHammer.GpoPermission per principal holding entries in either access list,
            ordered by SID: Principal (a GpoHammer.Principal with its NT account name), Level (Read,
            Apply, Edit, EditDeleteModifySecurity, or null), DenyApply, Custom (the principal's exact
            entries on each side, when no captured form explains them), Cleanup (the reason, for
            the one known form GPMC does not write, or for a dead SID) and Dead.

            A dead SID (one the map names $null or '') is kept, named by its SID, with Dead set and
            the dead-SID reason as its Cleanup (project decision 56): import leaves it out of the
            declaration and lists it, plan removes it, as the security template does.

            A deny-apply entry is taken off first; what remains on both sides must equal one form
            in src/data/permission-forms.json exactly, or be empty on both. Anything else is custom.
            CREATOR OWNER's standard pair is implicit and not emitted (ADR-0010).

            Refused with a GpoHammerException:
              - Codec: an access list that is not a protected DACL alone, an entry without six
                fields, or an alias not captured in the domain;
              - Precondition: a SID with no name lookup result.

        .PARAMETER DirectoryAccessList
            The Group Policy container's DACL as SDDL, from Get-GroupPolicyContainer.

        .PARAMETER SysvolAccessList
            The GPT folder's DACL as SDDL, from Get-GroupPolicyTemplate.

        .PARAMETER DomainSid
            The domain's SID, for the domain-relative alias DA.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName: the name GPMC shows, or $null for a dead SID.

        .EXAMPLE
            $readArgs = @{
                DirectoryAccessList = $gpc.AccessList
                SysvolAccessList    = $gpt.AccessList
                DomainSid           = $domain.DomainSID.Value
                NtAccountName       = $names
            }
            $permissions = Get-GpoPermission @readArgs

            Returns the GPO's permissions, one per principal.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoPermission')]
    param (
        # The Group Policy container's DACL.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$DirectoryAccessList,

        # The GPT folder's DACL.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$SysvolAccessList,

        # The domain's SID.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$DomainSid,

        # SID to name.
        [Parameter(Mandatory)]
        [hashtable]$NtAccountName
    )

    process {
        $names = [Dictionary[string, object]]::new($script:GpoPermissionCompare)

        foreach ($pair in $NtAccountName.GetEnumerator()) {
            $names[[string]$pair.Key] = $pair.Value
        }

        $parse = $script:GpoPermissionParse
        $sides = @{
            Directory = @(& $parse -Text $DirectoryAccessList -Side 'directory' -DomainSid $DomainSid)
            Sysvol    = @(& $parse -Text $SysvolAccessList -Side 'SYSVOL' -DomainSid $DomainSid)
        }
        $sids = [SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($entry in $sides.Directory + $sides.Sysvol) {
            $null = $sids.Add($entry.Sid)
        }

        $readings = foreach ($sid in $sids) {
            $directory = @($sides.Directory | Where-Object -FilterScript { $_.Sid -eq $sid })
            $sysvol = @($sides.Sysvol | Where-Object -FilterScript { $_.Sid -eq $sid })
            $implicit = @($script:GpoPermissionForms.implicit | Where-Object -FilterScript {
                    $_.sid -eq $sid -and
                    (& $script:GpoPermissionKey -Form @($_.directory)) -ceq
                    (& $script:GpoPermissionKey -Form @($directory | ForEach-Object -Process { $_.Form })) -and
                    (& $script:GpoPermissionKey -Form @($_.sysvol)) -ceq
                    (& $script:GpoPermissionKey -Form @($sysvol | ForEach-Object -Process { $_.Form }))
                })

            if ($implicit.Count -eq 0) {
                [pscustomobject]@{
                    Sid     = $sid
                    Reading = & $script:GpoPermissionRead -Directory $directory -Sysvol $sysvol
                }
            }
        }

        $missing = @($readings | Where-Object -FilterScript { -not $names.ContainsKey($_.Sid) } |
                ForEach-Object -Process { $_.Sid })

        if ($missing.Count -gt 0) {
            $text = "No name lookup result for $($missing -join ', ')"
            throw [GpoHammerException]::new($text, 'Precondition', $script:GpoPermissionAdr,
                'perm.guard-no-lookup', $null)
        }

        foreach ($item in $readings) {
            $name = $names[$item.Sid]
            # A dead SID is a cleanup (project decision 56): named by the SID, as GPMC shows it.
            $dead = [string]::IsNullOrEmpty($name)
            $reason = $item.Reading.Cleanup

            if ($dead) {
                $name = $item.Sid
                $reason = & $script:SettingDeadSidReason -Sid $item.Sid
            }

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.GpoPermission'
                Principal  = New-Principal -Sid $item.Sid -Name $name
                Level      = $item.Reading.Level
                DenyApply  = $item.Reading.DenyApply
                Custom     = $item.Reading.Custom
                Cleanup    = $reason
                Dead       = $dead
            }
        }
    }
}


# A principal's custom entries as one comparable text, both sides, each in the security descriptor
# codec's canonical spelling, so 'DA' and the Domain Admins SID are one trustee (decision 120 item
# 5): null when it has none. Without a domain SID a domain alias stays as written.
$script:GpoPermissionCustomText = {
    [CmdletBinding()]
    param ([object]$Custom, [string]$DomainSid)

    if ($null -ne $Custom) {
        $sidArgs = if ([string]::IsNullOrEmpty($DomainSid)) { @{} } else { @{ DomainSid = $DomainSid } }
        $sides = foreach ($entries in $Custom.Directory, $Custom.Sysvol) {
            $descriptor = Get-SecurityDescriptor -Text ('D:' + $entries) @sidArgs
            Set-SecurityDescriptor -SecurityDescriptor $descriptor
        }

        $sides -join "`n"
    }
}

# The permission lists of a definition's permissions block, in the schema's order (project decision 55).
$script:GpoPermissionLists = @('securityFiltering', 'delegation', 'denyApply', 'custom')

# The list a level is declared in, as a drift item's or cleanup's Part.
$script:GpoPermissionLevelPart = {
    [CmdletBinding()]
    param ([string]$Level)

    if ($Level -ceq 'Apply') { 'permissions.securityFiltering' } else { 'permissions.delegation' }
}

# What one list holds for a principal, as text to compare; null when the list does not hold it.
$script:GpoPermissionListValue = {
    [CmdletBinding()]
    param ([object]$Permission, [string]$List, [string]$DomainSid)

    if ($null -ne $Permission) {
        switch ($List) {
            'securityFiltering' { if ($Permission.Level -ceq 'Apply') { 'Apply' } }
            'delegation' {
                if ($null -ne $Permission.Level -and $Permission.Level -cne 'Apply') { $Permission.Level }
            }
            'denyApply' { if ($Permission.DenyApply) { 'Deny' } }
            'custom' { & $script:GpoPermissionCustomText -Custom $Permission.Custom -DomainSid $DomainSid }
        }
    }
}


function Compare-GpoPermission {
    <#
        .SYNOPSIS
            Compares a GPO's permissions with the declared ones, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) per principal and list it differs
            in, Part the list's YAML path (project decision 55): permissions.securityFiltering
            (level Apply), permissions.delegation (Read, Edit, EditDeleteModifySecurity),
            permissions.denyApply or permissions.custom. Subject is the principal's name. Items come
            by list in that order, then by SID:
              - Add: the declaration has the principal in the list, the GPO does not;
              - Remove: the GPO has it in the list, the declaration does not (a definition is
                total, ADR-0003 rule 11);
              - Change: both, with a different delegation level or different custom entries (on
                either side, by meaning: through the security descriptor codec against -DomainSid,
                so entries that differ in spelling only are equal, decision 120 item 5).
            Current and Desired are the principal's GpoHammer.GpoPermission on each side that has
            it in the list, otherwise null. So a principal moving between lists is a Remove in one
            and an Add in the other: Authenticated Users from Security Filtering to Read is two.
            A principal held in a cleanup form (ADR-0010 rule 4) is a Change in its level's list
            carrying the reason, even at the level declared: apply rewrites it in GPMC's form. Not
            declared in that list, it is a plain Remove, with no reason. A dead SID (Dead set, named
            by its SID) is a Remove carrying the dead-SID reason in every list it is in, as import
            lists it (project decision 56).

            SIDs match exactly, as New-Principal spells them. A declared name that is not the
            directory's name for the SID, ignoring case, is refused, naming both (Category
            Precondition): the declaration is out of date, as in ADR-0009 rule 4.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's permissions, from Get-GpoPermission.

        .PARAMETER Desired
            The declared permissions, from ConvertFrom-GpoDefinition.

        .PARAMETER DomainSid
            The domain's SID, for the domain aliases in custom entries.

        .EXAMPLE
            $compareArgs = @{ Gpo = 'prd_comp_example'; Current = $read; Desired = $desired.Permission }
            $drift = Compare-GpoPermission @compareArgs -DomainSid $domainSid

            Returns the GPO's permission drift; nothing when the permissions match.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's permissions.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GpoPermission')]
        [object[]]$Current,

        # The declared permissions.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GpoPermission')]
        [object[]]$Desired,

        # The domain's SID, for the domain aliases in custom entries.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$DomainSid
    )

    process {
        # Ordinal: New-Principal spells every SID upper case, on both sides.
        $have = [Dictionary[string, object]]::new([StringComparer]::Ordinal)
        $want = [Dictionary[string, object]]::new([StringComparer]::Ordinal)
        $sids = [SortedSet[string]]::new([StringComparer]::Ordinal)

        foreach ($item in $Current) {
            $have[$item.Principal.Sid] = $item
            $null = $sids.Add($item.Principal.Sid)
        }

        foreach ($item in $Desired) {
            $want[$item.Principal.Sid] = $item
            $null = $sids.Add($item.Principal.Sid)
        }

        foreach ($sid in $sids) {
            $held = $null
            $declared = $null
            $null = $have.TryGetValue($sid, [ref]$held)
            $null = $want.TryGetValue($sid, [ref]$declared)

            if ($null -ne $held -and $null -ne $declared -and
                -not $script:GpoPermissionCompare.Equals($held.Principal.Name, $declared.Principal.Name)) {
                $text = "Principal $sid is named '$($held.Principal.Name)', the declaration says " +
                "'$($declared.Principal.Name)'"

                if ($held.Dead) {
                    # Named by its SID because no account answered: a SID of another domain also
                    # resolves to none while the trust to it is down (project decision 440).
                    $text = "Principal $sid resolves to no account, the declaration says " +
                    "'$($declared.Principal.Name)'; a SID of another domain also resolves to none " +
                    'while the trust to it is down'
                }
                throw [GpoHammerException]::new($text, 'Precondition', $script:GpoPermissionAdr,
                    'perm.guard-name-mismatch', $null)
            }
        }

        # One item per list a principal differs in, lists in the schema's order, then by SID.
        foreach ($list in $script:GpoPermissionLists) {
            foreach ($sid in $sids) {
                $held = $null
                $declared = $null
                $null = $have.TryGetValue($sid, [ref]$held)
                $null = $want.TryGetValue($sid, [ref]$declared)
                $valueArgs = @{ List = $list; DomainSid = $DomainSid }
                $heldValue = & $script:GpoPermissionListValue -Permission $held @valueArgs
                $declaredValue = & $script:GpoPermissionListValue -Permission $declared @valueArgs
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = 'permissions.' + $list
                    Current    = if ($null -eq $heldValue) { $null } else { $held }
                    Desired    = if ($null -eq $declaredValue) { $null } else { $declared }
                }

                if ($null -eq $heldValue -and $null -ne $declaredValue) {
                    New-DriftItem @itemArgs -Subject $declared.Principal.Name -Action 'Add'
                } elseif ($null -ne $heldValue -and $null -eq $declaredValue) {
                    # A dead SID is removed from every list as import's cleanup (project decision 56).
                    $deadArgs = if ($held.Dead) { @{ Cleanup = $held.Cleanup } } else { @{} }
                    New-DriftItem @itemArgs @deadArgs -Subject $held.Principal.Name -Action 'Remove'
                } elseif ($null -ne $heldValue) {
                    # A cleanup form is a level's entries, so its cleanup belongs to that level's list.
                    $isCleanup = $null -ne $held.Cleanup -and
                    $itemArgs.Part -ceq (& $script:GpoPermissionLevelPart -Level $held.Level)
                    $cleanupArgs = if ($isCleanup) { @{ Cleanup = $held.Cleanup } } else { @{} }

                    if ($heldValue -cne $declaredValue -or $isCleanup) {
                        New-DriftItem @itemArgs @cleanupArgs -Subject $held.Principal.Name -Action 'Change'
                    }
                }
            }
        }
    }
}
