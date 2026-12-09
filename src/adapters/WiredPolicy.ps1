# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Wired policy writes - ADR-0022, PRD-0024. A GPO's wired policy is one ms-net-ieee-8023-GroupPolicy
# object at CN=<name>,CN=IEEE8023,CN=Windows,CN=Microsoft,CN=Machine,<GPC>, written as GPMC does
# (live-probes, Wired network policy probes 1 to 4): created with the containers above it when they
# are missing, edited and renamed in place, deleted alone, the containers left. Every write is on the
# server given, which is the PDC emulator (ADR-0005 rule 1). The read is in DomainSnapshot.ps1
# (PRD-0024 build choice 8). The engine in src/engine/WiredPolicy.ps1 owns the $script:WiredPolicy*
# names, hence the WiredPolicyWrite prefix.

$script:WiredPolicyWriteAdr = 'docs/adr/0022-gpo-content-as-ad-objects.md'
# The wired area, for the object writes below: its word in messages, class, path and attributes.
$script:WiredPolicyWriteKind = @{
    Word  = 'wired policy'
    Class = $script:WiredPolicyClass
    Path  = $script:WiredPolicyPath
    Guid  = 'ms-net-ieee-8023-GP-PolicyGUID'
    Data  = 'ms-net-ieee-8023-GP-PolicyData'
}

# Runs one AD call; a failure is refused, Category Write, with the cause as the inner exception.
$script:WiredPolicyWriteCall = {
    [CmdletBinding()]
    param ([scriptblock]$Call, [string]$What)

    try {
        & $Call
    } catch {
        $text = 'Cannot ' + $What + ': ' + $_.Exception.Message
        throw [GpoHammerException]::new($text, 'Write', $script:WiredPolicyWriteAdr, $_.Exception)
    }
}


# Creates or edits one policy object, as Set-WiredPolicy describes, for the area $Kind names (Word,
# Class, Path, Guid, Data): wired's here, wireless's in WirelessPolicy.ps1 (PRD-0026 build choice 9).
# $Given holds the caller's bound parameters; the caller has asked ShouldProcess. Emits the object's
# distinguished name after the writes.
$script:WiredPolicyWriteObject = {
    [CmdletBinding()]
    param ([hashtable]$Kind, [object]$Given)

    $objectServer = [string]$Given['Server']
    $objectContainer = [string]$Given['Container']
    $objectName = [string]$Given['Name']
    $objectDescription = [string]$Given['Description']
    $objectData = [string]$Given['PolicyData']
    $objectDn = [string]$Given['DistinguishedName']
    $guidAttribute = $Kind.Guid
    $dataAttribute = $Kind.Data

    $parent = "$($Kind.Path),$objectContainer"
    # The path's containers top down, below the GPO's CN=Machine, which every GPO has.
    $level = @($Kind.Path -split ',')
    [array]::Reverse($level)

    if (-not $Given.ContainsKey('DistinguishedName')) {
        $made = "CN=$objectName,$parent"
        $above = "$($level[0]),$objectContainer"

        foreach ($cn in @($level | Select-Object -Skip 1 | ForEach-Object -Process { $_.Substring(3) })) {
            $findArgs = @{
                Server      = $objectServer
                SearchBase  = $above
                SearchScope = 'OneLevel'
                LDAPFilter  = "(cn=$cn)"
                ErrorAction = 'Stop'
            }
            $held = @(& $script:WiredPolicyWriteCall -What "read '$above' at '$objectServer'" -Call {
                    Get-ADObject @findArgs
                })

            if ($held.Count -eq 0) {
                $containerArgs = @{
                    Server      = $objectServer
                    Name        = $cn
                    Type        = 'container'
                    Path        = $above
                    ErrorAction = 'Stop'
                }
                & $script:WiredPolicyWriteCall -What "create 'CN=$cn,$above' at '$objectServer'" -Call {
                    New-ADObject @containerArgs
                }
            }

            $above = "CN=$cn,$above"
        }

        $attribute = @{
            $guidAttribute           = '{' + [guid]::NewGuid().ToString() + '}'
            $dataAttribute           = $objectData
            'showInAdvancedViewOnly' = 'TRUE'
        }

        if ($objectDescription.Length -gt 0) {
            $attribute['description'] = $objectDescription
        }

        $newArgs = @{
            Server          = $objectServer
            Name            = $objectName
            Type            = $Kind.Class
            Path            = $parent
            OtherAttributes = $attribute
            ErrorAction     = 'Stop'
        }
        & $script:WiredPolicyWriteCall -What "create $($Kind.Word) '$made' at '$objectServer'" -Call {
            New-ADObject @newArgs
        }

        $made
    } else {
        $setArgs = @{
            Server      = $objectServer
            Identity    = $objectDn
            Replace     = @{ $dataAttribute = $objectData }
            ErrorAction = 'Stop'
        }

        if ($objectDescription.Length -gt 0) {
            $setArgs['Replace']['description'] = $objectDescription
        } else {
            $setArgs['Clear'] = @('description')
        }

        & $script:WiredPolicyWriteCall -What "set '$objectDn' at '$objectServer'" -Call {
            Set-ADObject @setArgs
        }

        $rdn = ($objectDn -split ',', 2)[0]
        $now = $objectDn

        if ($rdn -cne "CN=$objectName") {
            $renameArgs = @{
                Server      = $objectServer
                Identity    = $objectDn
                NewName     = $objectName
                ErrorAction = 'Stop'
            }
            & $script:WiredPolicyWriteCall -What "rename '$objectDn' at '$objectServer'" -Call {
                Rename-ADObject @renameArgs
            }
            $now = "CN=$objectName,$parent"
        }

        $now
    }
}


function Set-WiredPolicy {
    <#
        .SYNOPSIS
            Creates or edits one GPO's wired policy, as GPMC does, on the server given.

        .DESCRIPTION
            Without -DistinguishedName, creates the policy: each of CN=Microsoft, CN=Windows and
            CN=IEEE8023 under the GPO's CN=Machine that is missing, top down, as a plain container
            (ADR-0022 rule 3), then the ms-net-ieee-8023-GroupPolicy named by -Name, in one
            New-ADObject call, with ms-net-ieee-8023-GP-PolicyGUID a new GUID in GPMC's form (lower
            case, braced; ADR-0022 rule 5), ms-net-ieee-8023-GP-PolicyData, description (left out when
            empty) and showInAdvancedViewOnly TRUE. No security descriptor is written (ADR-0022 rule
            9).

            With it, edits that object in place (ADR-0022 rule 4): one Set-ADObject call replacing
            ms-net-ieee-8023-GP-PolicyData and description, or clearing description when empty
            (project decision 311), then a Rename-ADObject call when -Name is not the object's RDN.
            The policy GUID is kept.

            Emits the policy's distinguished name after the writes. A failed write is refused,
            Category Write, with the cause as the inner exception; the writes made before it stay.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER Container
            The GPO's Group Policy container, by distinguished name.

        .PARAMETER Name
            The policy's name, its RDN; one that needs RDN escaping is refused before this
            (ADR-0022 rule 7).

        .PARAMETER Description
            The policy's description; empty for none.

        .PARAMETER PolicyData
            The policy's XML, from the engine's render.

        .PARAMETER DistinguishedName
            The policy held, to edit; left out, a policy is created.

        .EXAMPLE
            $setArgs = @{ Server = $pdc; Container = $gpc.DistinguishedName; Name = 'Wired' }
            $dn = Set-WiredPolicy @setArgs -Description '' -PolicyData $xml -Confirm:$false

            Creates the GPO's wired policy and returns its distinguished name.

        .LINK
            docs/adr/0022-gpo-content-as-ad-objects.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The GPO's container.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Container,

        # The policy's name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The policy's description, empty for none.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Description,

        # The policy's XML.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyData,

        # The policy held, to edit.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        if ($PSBoundParameters.ContainsKey('DistinguishedName')) {
            $target = $DistinguishedName
            $action = "Set wired policy '$Name'"
        } else {
            $target = "CN=$Name,$script:WiredPolicyPath,$Container"
            $action = "Create wired policy '$Name'"
        }

        if ($PSCmdlet.ShouldProcess($target, $action)) {
            & $script:WiredPolicyWriteObject -Kind $script:WiredPolicyWriteKind -Given $PSBoundParameters
        }
    }
}


function Remove-WiredPolicy {
    <#
        .SYNOPSIS
            Deletes one GPO's wired policy, as GPMC does, on the server given.

        .DESCRIPTION
            Deletes the policy's object alone, in one Remove-ADObject call on the server; the
            containers above it stay, as GPMC leaves them (ADR-0022 rule 3, probe 4). A failed delete
            is refused, Category Write, with the cause as the inner exception. Emits the policy's
            distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The policy, from the domain snapshot.

        .EXAMPLE
            $null = Remove-WiredPolicy -Server $pdc -DistinguishedName $held.DistinguishedName

            Deletes the policy.

        .LINK
            docs/adr/0022-gpo-content-as-ad-objects.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The policy.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        if ($PSCmdlet.ShouldProcess($DistinguishedName, 'Delete')) {
            $removeArgs = @{
                Server      = $Server
                Identity    = $DistinguishedName
                ErrorAction = 'Stop'
                Confirm     = $false
            }
            & $script:WiredPolicyWriteCall -What "delete '$DistinguishedName' at '$Server'" -Call {
                Remove-ADObject @removeArgs
            }

            $DistinguishedName
        }
    }
}
