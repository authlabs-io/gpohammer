# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Group Policy container reads, writes, creates and deletes - ADR-0004 (a GPO is its GUID), ADR-0002
# rule 2a (reads go through the ActiveDirectory module, not GroupPolicy; a create through New-GPO and
# a delete through Remove-GPO, project decisions 116 and 117).
#
# A Group Policy container is the AD half of a GPO: CN={GUID},CN=Policies,CN=System,<domain>, with the
# attributes MS-GPOL 2.2.4 lists. They are read from the server given, which is the PDC emulator
# (ADR-0005 rule 1), and emitted as stored: the codecs and the engine decode them, not this adapter.
#
# Measured in a test domain, 2026-10-18: 72 containers. Every one has displayName, flags,
# versionNumber, gPCFileSysPath and gPCFunctionalityVersion; 64 have gPCMachineExtensionNames,
# 6 gPCUserExtensionNames and 1 gPCWQLFilter. A requested attribute that is absent comes back as a
# null property. One name, the Default Domain Controllers Policy's, has a mixed-case GUID, so the
# name is read as a GUID in any case.

$script:GroupPolicyContainerAdr = 'docs/adr/0004-gpo-identity.md'
#
# The access list (project decision 35) is the DACL of nTSecurityDescriptor as SDDL, as stored; the
# engine maps it, with the GPT folder's, onto the declared permissions. Measured: 517 entries across
# the 72, all explicit, every DACL protected, owner Domain Admins, no audit list.
$script:GroupPolicyContainerRequired = @(
    'displayName', 'flags', 'versionNumber', 'gPCFileSysPath', 'gPCFunctionalityVersion',
    'nTSecurityDescriptor'
)
$script:GroupPolicyContainerOptional = @('gPCMachineExtensionNames', 'gPCUserExtensionNames', 'gPCWQLFilter')


function Get-GroupPolicyContainer {
    <#
        .SYNOPSIS
            Reads every Group Policy container in the domain from the server given.

        .DESCRIPTION
            Emits one GpoHammer.GroupPolicyContainer per groupPolicyContainer one level under the
            domain's CN=Policies,CN=System, ordered by GUID. Each carries the attributes as stored:
            Id (the GUID read from its name), DistinguishedName, DisplayName, Flags, VersionNumber,
            FileSysPath, MachineExtensionNames, UserExtensionNames, WmiFilter (gPCWQLFilter),
            FunctionalityVersion and AccessList (the DACL of nTSecurityDescriptor, as SDDL). The
            extension names and WmiFilter are null when absent.

            Every object one level down is searched, and one of another class is left out. A GPO the
            account cannot read comes back as its DN alone, with no class, so a class filter would
            drop it without a trace (project decision 40); it is refused instead. With
            -SkipUnreadable, such a GPO is emitted in its place in the GUID order, with Id (the GUID
            its DN names) and DistinguishedName, and every other property null: a GPO the account
            can read always has a DisplayName.

            Refused with a GpoHammerException, Category Precondition:
              - the directory cannot be read (Active Directory Web Services, TCP 9389), with the
                cause as the inner exception;
              - an object whose class the account cannot read, named by its DN: the account running
                GPOHammer needs Read on every GPO; with -SkipUnreadable, only one whose DN does not
                start CN=<braced GUID>;
              - a container whose name is not a braced GUID;
              - a container missing displayName, flags, versionNumber, gPCFileSysPath,
                gPCFunctionalityVersion or nTSecurityDescriptor, which every container in the domain
                has.

        .PARAMETER Server
            The DC to read from: the PDC emulator, from Get-PdcEmulator.

        .PARAMETER SkipUnreadable
            Emits a GPO the account cannot read by its ID and DN alone, rather than refusing it: a
            mirror's run (PRD-0038).

        .EXAMPLE
            $containers = @(Get-GroupPolicyContainer -Server $pdc.Name)

            Returns the domain's 72 GPOs as the PDC emulator holds them.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GroupPolicyContainer')]
    param (
        # The DC to read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # Emit a GPO the account cannot read by its ID and DN, rather than refusing it.
        [Parameter()]
        [switch]$SkipUnreadable
    )

    process {
        $found = @()

        try {
            $domain = Get-ADDomain -Server $Server -ErrorAction Stop
            $searchArgs = @{
                Server      = $Server
                SearchBase  = "CN=Policies,CN=System,$($domain.DistinguishedName)"
                SearchScope = 'OneLevel'
                LDAPFilter  = '(objectClass=*)'
                Properties  = $script:GroupPolicyContainerRequired + $script:GroupPolicyContainerOptional
                ErrorAction = 'Stop'
            }
            $found = @(Get-ADObject @searchArgs)
        } catch {
            $text = "Cannot read the Group Policy containers from '$Server' through Active Directory Web"
            $text += " Services (TCP 9389): $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyContainerAdr, $_.Exception)
        }

        $containers = foreach ($item in $found) {
            $class = [string]$item.ObjectClass

            if ($class -eq '') {
                $hiddenName = [regex]::Match([string]$item.DistinguishedName, '^CN=(?<name>[^,]+),')
                $hiddenId = [guid]::Empty

                if (-not $SkipUnreadable -or -not $hiddenName.Success -or
                    -not [guid]::TryParseExact($hiddenName.Groups['name'].Value, 'B', [ref]$hiddenId)) {
                    $text = "Cannot read '$($item.DistinguishedName)' on '$Server': the account running"
                    $text += ' GPOHammer needs Read on every GPO'
                    throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyContainerAdr)
                }

                # PRD-0038: a mirror skips it, and lists it by its ID and DN.
                [pscustomobject]@{
                    PSTypeName            = 'GpoHammer.GroupPolicyContainer'
                    Id                    = $hiddenId
                    DistinguishedName     = [string]$item.DistinguishedName
                    DisplayName           = $null
                    Flags                 = $null
                    VersionNumber         = $null
                    FileSysPath           = $null
                    MachineExtensionNames = $null
                    UserExtensionNames    = $null
                    WmiFilter             = $null
                    FunctionalityVersion  = $null
                    AccessList            = $null
                }

                continue
            }

            if ($class -cne 'groupPolicyContainer') {
                continue
            }

            $name = [string]$item.Name
            $id = [guid]::Empty

            if (-not [guid]::TryParseExact($name, 'B', [ref]$id)) {
                $text = "Group Policy container '$name' does not have a braced GUID as its name"
                throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyContainerAdr)
            }

            foreach ($attribute in $script:GroupPolicyContainerRequired) {
                if ($null -eq $item.$attribute -or [string]$item.$attribute -eq '') {
                    $text = "Group Policy container '$name' has no $attribute, which every GPO has"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyContainerAdr)
                }
            }

            [pscustomobject]@{
                PSTypeName            = 'GpoHammer.GroupPolicyContainer'
                Id                    = $id
                DistinguishedName     = [string]$item.DistinguishedName
                DisplayName           = [string]$item.displayName
                Flags                 = [int]$item.flags
                VersionNumber         = [int]$item.versionNumber
                FileSysPath           = [string]$item.gPCFileSysPath
                MachineExtensionNames = $item.gPCMachineExtensionNames
                UserExtensionNames    = $item.gPCUserExtensionNames
                WmiFilter             = $item.gPCWQLFilter
                FunctionalityVersion  = [int]$item.gPCFunctionalityVersion
                AccessList            = $item.nTSecurityDescriptor.GetSecurityDescriptorSddlForm('Access')
            }
        }

        $containers | Sort-Object -Property { $_.Id.ToString() }
    }
}


# The attributes apply sets on a container (ADR-0005 rules 2 and 3), and nothing else: a GPO's name,
# status and WMI filter reference are each one attribute, as GPMC writes them (the name and status
# probe, docs/reference/live-probes.md).
$script:GroupPolicyContainerWritable = @(
    'gPCMachineExtensionNames', 'gPCUserExtensionNames', 'versionNumber', 'displayName', 'flags', 'gPCWQLFilter'
)


function Set-GroupPolicyContainer {
    <#
        .SYNOPSIS
            Sets attributes of one Group Policy container, on the server given.

        .DESCRIPTION
            Replaces each attribute given with its value, or clears it when the value is null or
            empty, in one Set-ADObject call on the server, which is the PDC emulator (ADR-0005 rule
            1). Only gPCMachineExtensionNames, gPCUserExtensionNames, versionNumber, displayName,
            flags and gPCWQLFilter, spelled exactly; any other is refused, Category Write. A failed
            write is refused, Category Write, with the cause as the
            inner exception. Emits the container's distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The container, from Get-GroupPolicyContainer.

        .PARAMETER Attribute
            Each attribute to set, to its value; null or empty clears it.

        .EXAMPLE
            $setArgs = @{ Server = $pdc; DistinguishedName = $gpc.DistinguishedName }
            $null = Set-GroupPolicyContainer @setArgs -Attribute @{ versionNumber = 13 }

            Sets the GPO's directory version.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The container.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        # Each attribute to its value.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Attribute
    )

    process {
        $replace = @{}
        $clear = [System.Collections.Generic.List[string]]::new()

        foreach ($name in @($Attribute.Keys)) {
            if ($name -cnotin $script:GroupPolicyContainerWritable) {
                $text = "'$name' is not an attribute apply sets on a Group Policy container"
                throw [GpoHammerException]::new($text, 'Write', 'docs/adr/0005-sysvol-write-model.md')
            }

            $value = $Attribute[$name]

            if ($null -eq $value -or [string]$value -eq '') {
                $clear.Add($name)
            } else {
                $replace[$name] = $value
            }
        }

        if ($PSCmdlet.ShouldProcess($DistinguishedName, "Set $(@($Attribute.Keys) -join ', ')")) {
            $setArgs = @{ Server = $Server; Identity = $DistinguishedName; ErrorAction = 'Stop' }

            if ($replace.Count -gt 0) {
                $setArgs['Replace'] = $replace
            }

            if ($clear.Count -gt 0) {
                $setArgs['Clear'] = $clear.ToArray()
            }

            try {
                Set-ADObject @setArgs
            } catch {
                $text = "Cannot set $(@($Attribute.Keys) -join ', ') on '$DistinguishedName' at '$Server': "
                $text += $_.Exception.Message
                $adr = 'docs/adr/0005-sysvol-write-model.md'
                throw [GpoHammerException]::new($text, 'Write', $adr, $_.Exception)
            }

            $DistinguishedName
        }
    }
}


function New-GroupPolicyContainer {
    <#
        .SYNOPSIS
            Creates one GPO through New-GPO, on the server given, and emits its GUID.

        .DESCRIPTION
            Calls New-GPO with the name, the domain and the server, which is the PDC emulator
            (ADR-0005 rule 1), and emits the new GPO's GUID. New-GPO makes the Group Policy
            container, its Machine and User containers and the GPT folder, as GPMC does (project
            decision 116 item 1, the create probe): version 0, no content, the default permissions.
            A failed create is refused, Category Write, with the cause as the inner exception; so is
            a call that returns no GPO, as New-GPO can through the compatibility session
            (.claude/rules/traps-group-policy-ad.md).

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER Domain
            The domain's DNS name.

        .PARAMETER Name
            The GPO's display name, the definition's name: field.

        .EXAMPLE
            $id = New-GroupPolicyContainer -Server $pdc -Domain 'contoso.com' -Name 'prd_comp_x'

            Creates the GPO and returns its GUID.

        .LINK
            docs/decisions/0116-apply-creates-new-gpos.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([guid])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The domain's DNS name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # The GPO's display name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    process {
        if ($PSCmdlet.ShouldProcess("GPO '$Name' at '$Server'", 'Create')) {
            $adr = 'docs/adr/0005-sysvol-write-model.md'
            $made = $null

            try {
                $made = New-GPO -Name $Name -Domain $Domain -Server $Server -ErrorAction Stop
            } catch {
                $text = "Cannot create GPO '$Name' at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $adr, $_.Exception)
            }

            if ($null -eq $made -or $null -eq $made.Id) {
                $text = "Cannot create GPO '$Name' at '$Server': New-GPO returned no GPO"
                throw [GpoHammerException]::new($text, 'Write', $adr)
            }

            [guid]$made.Id
        }
    }
}


function Remove-GroupPolicyContainer {
    <#
        .SYNOPSIS
            Deletes one GPO through Remove-GPO, on the server given, after a Backup-GPO when asked.

        .DESCRIPTION
            Calls Remove-GPO with the GUID, the domain, the server, which is the PDC emulator
            (ADR-0005 rule 1), and -KeepLinks: apply removes a deleted GPO's links in managed scopes
            itself and refuses one linked anywhere else (project decision 117), so Remove-GPO never
            leaves its single-space gPLink behind (the delete probe). Remove-GPO deletes the
            container, which the AD recycle bin keeps, and the GPT folder, which nothing keeps.

            With -BackupPath, Backup-GPO first backs the GPO up into that folder, as GPMC's Manage
            Backups can restore it, GUID and all, and the backup's own folder is emitted; without
            it, nothing is emitted. A failed backup or delete is refused, Category Write, with the
            cause as the inner exception; a failed backup deletes nothing.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER Domain
            The domain's DNS name.

        .PARAMETER Id
            The GPO's GUID, from its binding.

        .PARAMETER BackupPath
            A folder to back the GPO up into first. Omit it for no backup.

        .EXAMPLE
            $null = Remove-GroupPolicyContainer -Server $pdc -Domain 'contoso.com' -Id $id

            Deletes the GPO.

        .EXAMPLE
            $folder = Remove-GroupPolicyContainer -Server $pdc -Domain $dns -Id $id -BackupPath 'D:\GpoBackups'

            Backs the GPO up, deletes it and returns the backup's folder.

        .LINK
            docs/decisions/0117-apply-deletes-orphans.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The domain's DNS name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # The GPO's GUID.
        [Parameter(Mandatory)]
        [guid]$Id,

        # A folder to back the GPO up into first.
        [Parameter()]
        [string]$BackupPath = ''
    )

    process {
        $braced = '{' + $Id.ToString().ToUpperInvariant() + '}'

        if ($PSCmdlet.ShouldProcess("GPO $braced at '$Server'", 'Delete')) {
            $adr = 'docs/adr/0005-sysvol-write-model.md'

            if ($BackupPath.Length -gt 0) {
                $backup = $null

                try {
                    $backupArgs = @{ Guid = $Id; Path = $BackupPath; Domain = $Domain; Server = $Server }
                    $backup = Backup-GPO @backupArgs -ErrorAction Stop
                } catch {
                    $text = "Cannot back up GPO $braced to '$BackupPath' from '$Server': $($_.Exception.Message)"
                    throw [GpoHammerException]::new($text, 'Write', $adr, $_.Exception)
                }

                if ($null -eq $backup -or $null -eq $backup.Id) {
                    $text = "Cannot back up GPO $braced to '$BackupPath' from '$Server': Backup-GPO returned no" +
                    ' backup'
                    throw [GpoHammerException]::new($text, 'Write', $adr)
                }

                $folder = '{' + ([guid]$backup.Id).ToString().ToUpperInvariant() + '}'
                Join-Path -Path $BackupPath -ChildPath $folder
            }

            try {
                Remove-GPO -Guid $Id -Domain $Domain -Server $Server -KeepLinks -ErrorAction Stop -Confirm:$false
            } catch {
                $text = "Cannot delete GPO $braced at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $adr, $_.Exception)
            }
        }
    }
}
