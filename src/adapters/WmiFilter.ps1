# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# WMI filter reads - ADR-0003 rule 9, PRD-0006 decision 8, ADR-0002 rule 2a (read through the
# ActiveDirectory module; GroupPolicy has no WMI filter commands).
#
# A WMI filter is an msWMI-Som object, CN=<filter ID>,CN=SOM,CN=WMIPolicy,CN=System,<domain>. A client
# finds it by that name, from the ID in the GPO's gPCWQLFilter (MS-GPOL 2.2.5, a base-object search),
# so the name is the ID a GPO points at, and msWMI-ID must agree with it.
#
# Every filter is emitted as stored: msWMI-Parm2 is not decoded here. A filter no definition uses is
# left alone, so it is never decoded either, and an unused filter the codec would refuse cannot stop
# a run (PRD-0006 decision 8, project decision 32). The engine decodes the filters a run uses.
#
# Measured in a test domain, 2026-10-18: one filter, its name and msWMI-ID the same upper-case braced GUID,
# with all seven attributes MS-GPOL 2.2.5 lists. The codec in src/codecs/WmiFilter.ps1 shares this
# module's script scope and owns the $script:WmiFilter* names, hence the WmiFilterRead prefix.

$script:WmiFilterReadAdr = 'docs/adr/0003-declaration-model.md'
$script:WmiFilterReadRequired = @('msWMI-ID', 'msWMI-Name', 'msWMI-Parm2')
$script:WmiFilterReadOptional = @('msWMI-Parm1', 'msWMI-Author', 'msWMI-ChangeDate', 'msWMI-CreationDate')


function Get-WmiFilter {
    <#
        .SYNOPSIS
            Reads every WMI filter in the domain from the server given.

        .DESCRIPTION
            Emits one GpoHammer.WmiFilter per msWMI-Som one level under the domain's
            CN=SOM,CN=WMIPolicy,CN=System, ordered by ID. Each carries its attributes as stored:
            Id (the GUID read from its name), DistinguishedName, Name (msWMI-Name), Description
            (msWMI-Parm1), Query (msWMI-Parm2, the WMI filter query text, not decoded), Author,
            ChangeDate and CreationDate. Description, Author and the dates are null when absent.

            Every object one level down is searched, and one of another class is left out. A filter
            the account cannot read comes back as its DN alone, with no class, so it is refused
            rather than dropped (project decision 40).

            Refused with a GpoHammerException, Category Precondition:
              - the directory cannot be read (Active Directory Web Services, TCP 9389), with the
                cause as the inner exception;
              - an object whose class the account cannot read, named by its DN;
              - a filter whose name is not a braced GUID;
              - a filter missing msWMI-ID, msWMI-Name or msWMI-Parm2, or holding them empty;
              - a filter whose msWMI-ID is not a braced GUID equal to its name's.

        .PARAMETER Server
            The DC to read from: the PDC emulator, from Get-PdcEmulator.

        .EXAMPLE
            $filters = @(Get-WmiFilter -Server $pdc.Name)

            Returns the domain's WMI filters as the PDC emulator holds them.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WmiFilter')]
    param (
        # The DC to read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server
    )

    process {
        $found = @()

        try {
            $domain = Get-ADDomain -Server $Server -ErrorAction Stop
            $searchArgs = @{
                Server      = $Server
                SearchBase  = "CN=SOM,CN=WMIPolicy,CN=System,$($domain.DistinguishedName)"
                SearchScope = 'OneLevel'
                LDAPFilter  = '(objectClass=*)'
                Properties  = $script:WmiFilterReadRequired + $script:WmiFilterReadOptional
                ErrorAction = 'Stop'
            }
            $found = @(Get-ADObject @searchArgs)
        } catch {
            $text = "Cannot read the WMI filters from '$Server' through Active Directory Web Services"
            $text += " (TCP 9389): $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:WmiFilterReadAdr, $_.Exception)
        }

        $filters = foreach ($item in $found) {
            $class = [string]$item.ObjectClass

            if ($class -eq '') {
                $text = "Cannot read '$($item.DistinguishedName)' on '$Server': the account running GPOHammer"
                $text += ' needs Read on every WMI filter'
                throw [GpoHammerException]::new($text, 'Precondition', $script:WmiFilterReadAdr)
            }

            if ($class -cne 'msWMI-Som') {
                continue
            }

            $name = [string]$item.Name
            $id = [guid]::Empty

            if (-not [guid]::TryParseExact($name, 'B', [ref]$id)) {
                $text = "WMI filter '$name' does not have a braced GUID as its name"
                throw [GpoHammerException]::new($text, 'Precondition', $script:WmiFilterReadAdr)
            }

            foreach ($attribute in $script:WmiFilterReadRequired) {
                if ($null -eq $item.$attribute -or [string]$item.$attribute -eq '') {
                    $text = "WMI filter '$name' has no $attribute, which every filter has"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:WmiFilterReadAdr)
                }
            }

            $idText = [string]$item.'msWMI-ID'
            $stated = [guid]::Empty

            if (-not [guid]::TryParseExact($idText, 'B', [ref]$stated) -or $stated -ne $id) {
                $text = "WMI filter '$name' has msWMI-ID '$idText', not its name's braced GUID;"
                $text += ' a GPO points at a filter by its name'
                throw [GpoHammerException]::new($text, 'Precondition', $script:WmiFilterReadAdr)
            }

            [pscustomobject]@{
                PSTypeName        = 'GpoHammer.WmiFilter'
                Id                = $id
                DistinguishedName = [string]$item.DistinguishedName
                Name              = [string]$item.'msWMI-Name'
                Description       = $item.'msWMI-Parm1'
                Query             = [string]$item.'msWMI-Parm2'
                Author            = $item.'msWMI-Author'
                ChangeDate        = $item.'msWMI-ChangeDate'
                CreationDate      = $item.'msWMI-CreationDate'
            }
        }

        $filters | Sort-Object -Property { $_.Id.ToString() }
    }
}



# WMI filter writes and deletes (project decisions 113 and 117, the WMI filter and delete probes in
# docs/reference/live-probes.md):
# what GPMC writes, on the server given, which is the PDC emulator (ADR-0005 rule 1). The author is
# GPOHammer on every filter apply creates or edits (decision 113 item 1); the owner and permissions
# are AD's defaults (item 2; not what GPMC gives one, measured). Dates are UTC, as yyyyMMddHHmmss.fff000-000.
$script:WmiFilterWriteAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:WmiFilterWriteAuthor = 'GPOHammer'
$script:WmiFilterWritable = @('msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2')

$script:WmiFilterWriteDate = {
    [CmdletBinding()]
    param ([datetime]$Date)

    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $Date.ToUniversalTime().ToString('yyyyMMddHHmmss.fff', $invariant) + '000-000'
}


function New-WmiFilter {
    <#
        .SYNOPSIS
            Creates one WMI filter, as GPMC does, on the server given.

        .DESCRIPTION
            Creates an msWMI-Som named by the filter's ID, upper case and braced, under the
            domain's CN=SOM,CN=WMIPolicy,CN=System, in one New-ADObject call on the server: msWMI-ID
            the same text, msWMI-Name, msWMI-Parm1 (left out when the description is empty, as GPMC
            leaves it out), msWMI-Parm2, msWMI-Author GPOHammer (project decision 113 item 1),
            msWMI-CreationDate and msWMI-ChangeDate both the date given, and showInAdvancedViewOnly
            TRUE. The owner and the access list are what AD gives a new object (decision 113 item
            2): measured, owner Domain Admins and the class's default entries, unlike GPMC's
            filters. Emits the filter's distinguished name. A failed create is refused, Category Write,
            with the cause as the inner exception.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER Domain
            The domain's DNS name, which names the container.

        .PARAMETER Id
            The new filter's ID.

        .PARAMETER Name
            The filter's name, msWMI-Name.

        .PARAMETER Description
            The filter's description; empty for none.

        .PARAMETER Query
            The WMI filter query text, msWMI-Parm2, from Get-WmiFilterQuery.

        .PARAMETER Date
            When it is made, written in UTC.

        .EXAMPLE
            $newArgs = @{
                Server = $pdc; Domain = 'contoso.com'; Id = [guid]::NewGuid(); Name = 'PDC'
                Description = ''; Query = $query.Raw; Date = [datetime]::UtcNow
            }
            $dn = New-WmiFilter @newArgs -Confirm:$false

            Creates the filter and returns its distinguished name.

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

        # The domain's DNS name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # The new filter's ID.
        [Parameter(Mandatory)]
        [guid]$Id,

        # The filter's name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The filter's description, empty for none.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Description,

        # The WMI filter query text.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Query,

        # When it is made.
        [Parameter(Mandatory)]
        [datetime]$Date
    )

    process {
        $braced = '{' + $Id.ToString().ToUpperInvariant() + '}'
        $container = 'CN=SOM,CN=WMIPolicy,CN=System,DC=' + ($Domain.Split('.') -join ',DC=')
        $stamp = & $script:WmiFilterWriteDate -Date $Date
        $attribute = @{
            'msWMI-ID'               = $braced
            'msWMI-Name'             = $Name
            'msWMI-Parm2'            = $Query
            'msWMI-Author'           = $script:WmiFilterWriteAuthor
            'msWMI-CreationDate'     = $stamp
            'msWMI-ChangeDate'       = $stamp
            'showInAdvancedViewOnly' = 'TRUE'
        }

        if ($Description.Length -gt 0) {
            $attribute['msWMI-Parm1'] = $Description
        }

        $made = "CN=$braced,$container"

        if ($PSCmdlet.ShouldProcess($made, "Create WMI filter '$Name'")) {
            $newArgs = @{
                Server          = $Server
                Name            = $braced
                Type            = 'msWMI-Som'
                Path            = $container
                OtherAttributes = $attribute
                ErrorAction     = 'Stop'
            }

            try {
                New-ADObject @newArgs
            } catch {
                $text = "Cannot create WMI filter '$Name' ($braced) at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $script:WmiFilterWriteAdr, $_.Exception)
            }

            $made
        }
    }
}


function Set-WmiFilter {
    <#
        .SYNOPSIS
            Sets fields of one WMI filter, as GPMC does, on the server given.

        .DESCRIPTION
            Replaces each attribute given with its value, or clears it when the value is null or
            empty (an empty description is no msWMI-Parm1, as GPMC writes it), with msWMI-Author
            GPOHammer (project decision 113 item 1) and msWMI-ChangeDate the date given, in one
            Set-ADObject call on the server. Only msWMI-Name, msWMI-Parm1 and msWMI-Parm2, spelled
            exactly; any other is refused, Category Write. A failed write is refused, Category
            Write, with the cause as the inner exception. Emits the filter's distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The filter, from Get-WmiFilter.

        .PARAMETER Attribute
            Each attribute to set, to its value; null or empty clears it.

        .PARAMETER Date
            When it is changed, written in UTC.

        .EXAMPLE
            $setArgs = @{ Server = $pdc; DistinguishedName = $filter.DistinguishedName }
            $null = Set-WmiFilter @setArgs -Attribute @{ 'msWMI-Name' = 'PDC' } -Date ([datetime]::UtcNow)

            Renames the filter.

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

        # The filter.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        # Each attribute to its value.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Attribute,

        # When it is changed.
        [Parameter(Mandatory)]
        [datetime]$Date
    )

    process {
        $replace = @{
            'msWMI-Author'     = $script:WmiFilterWriteAuthor
            'msWMI-ChangeDate' = & $script:WmiFilterWriteDate -Date $Date
        }
        $clear = [System.Collections.Generic.List[string]]::new()

        foreach ($name in @($Attribute.Keys)) {
            if ($name -cnotin $script:WmiFilterWritable) {
                $text = "'$name' is not an attribute apply sets on a WMI filter"
                throw [GpoHammerException]::new($text, 'Write', $script:WmiFilterWriteAdr)
            }

            $value = $Attribute[$name]

            if ($null -eq $value -or [string]$value -eq '') {
                $clear.Add($name)
            } else {
                $replace[$name] = $value
            }
        }

        $names = @($Attribute.Keys) -join ', '

        if ($PSCmdlet.ShouldProcess($DistinguishedName, "Set $names")) {
            $setArgs = @{
                Server      = $Server
                Identity    = $DistinguishedName
                Replace     = $replace
                ErrorAction = 'Stop'
            }

            if ($clear.Count -gt 0) {
                $setArgs['Clear'] = $clear.ToArray()
            }

            try {
                Set-ADObject @setArgs
            } catch {
                $text = "Cannot set $names on '$DistinguishedName' at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $script:WmiFilterWriteAdr, $_.Exception)
            }

            $DistinguishedName
        }
    }
}


function Remove-WmiFilter {
    <#
        .SYNOPSIS
            Deletes one WMI filter, as GPMC does, on the server given.

        .DESCRIPTION
            Deletes the filter's msWMI-Som object in one Remove-ADObject call on the server, which
            is the PDC emulator (ADR-0005 rule 1). GPMC's delete is the same plain object delete,
            which the AD recycle bin keeps with every msWMI-* attribute (the delete probe, project
            decision 117). The caller checks first that no GPO it does not manage uses the filter:
            GPMC deletes a used one without a warning. A failed delete is refused, Category Write,
            with the cause as the inner exception. Emits the filter's distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The filter, from Get-WmiFilter.

        .EXAMPLE
            $null = Remove-WmiFilter -Server $pdc -DistinguishedName $filter.DistinguishedName

            Deletes the filter.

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

        # The filter.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        if ($PSCmdlet.ShouldProcess($DistinguishedName, 'Delete')) {
            try {
                Remove-ADObject -Server $Server -Identity $DistinguishedName -ErrorAction Stop -Confirm:$false
            } catch {
                $text = "Cannot delete '$DistinguishedName' at '$Server': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $script:WmiFilterWriteAdr, $_.Exception)
            }

            $DistinguishedName
        }
    }
}
