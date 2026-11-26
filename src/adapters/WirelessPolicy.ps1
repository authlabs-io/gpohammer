# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Wireless policy writes - ADR-0022, PRD-0026. A GPO's wireless policy is one
# ms-net-ieee-80211-GroupPolicy object at CN=<name>,CN=IEEE80211,CN=Windows,CN=Microsoft,CN=Machine,
# <GPC>, written as GPMC writes wired's (decision 309): created with the containers above it when they
# are missing, edited and renamed in place, deleted alone, the containers left (wireless probe 14).
# The object writes are wired's adapter's, given the wireless area (PRD-0026 build choice 9). Every
# write is on the server given, which is the PDC emulator (ADR-0005 rule 1). The read is in
# DomainSnapshot.ps1. The engine owns the $script:WirelessPolicy* names, hence WirelessPolicyWrite.

# The wireless area, for wired's object writes: its word in messages, class, path and attributes.
$script:WirelessPolicyWriteKind = @{
    Word  = 'wireless policy'
    Class = $script:WirelessPolicyClass
    Path  = $script:WirelessPolicyPath
    Guid  = 'ms-net-ieee-80211-GP-PolicyGUID'
    Data  = 'ms-net-ieee-80211-GP-PolicyData'
}


function Set-WirelessPolicy {
    <#
        .SYNOPSIS
            Creates or edits one GPO's wireless policy, as GPMC does, on the server given.

        .DESCRIPTION
            Without -DistinguishedName, creates the policy: each of CN=Microsoft, CN=Windows and
            CN=IEEE80211 under the GPO's CN=Machine that is missing, top down, as a plain container
            (ADR-0022 rule 3), then the ms-net-ieee-80211-GroupPolicy named by -Name, in one
            New-ADObject call, with ms-net-ieee-80211-GP-PolicyGUID a new GUID in GPMC's form (lower
            case, braced; ADR-0022 rule 5), ms-net-ieee-80211-GP-PolicyData, description (left out
            when empty) and showInAdvancedViewOnly TRUE. No security descriptor is written (ADR-0022
            rule 9).

            With it, edits that object in place (ADR-0022 rule 4): one Set-ADObject call replacing
            ms-net-ieee-80211-GP-PolicyData and description, or clearing description when empty
            (decision 311), then a Rename-ADObject call when -Name is not the object's RDN. The
            policy GUID is kept.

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
            $setArgs = @{ Server = $pdc; Container = $gpc.DistinguishedName; Name = 'Wireless' }
            $dn = Set-WirelessPolicy @setArgs -Description '' -PolicyData $xml -Confirm:$false

            Creates the GPO's wireless policy and returns its distinguished name.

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
            $action = "Set wireless policy '$Name'"
        } else {
            $target = "CN=$Name,$script:WirelessPolicyPath,$Container"
            $action = "Create wireless policy '$Name'"
        }

        if ($PSCmdlet.ShouldProcess($target, $action)) {
            & $script:WiredPolicyWriteObject -Kind $script:WirelessPolicyWriteKind -Given $PSBoundParameters
        }
    }
}


function Remove-WirelessPolicy {
    <#
        .SYNOPSIS
            Deletes one GPO's wireless policy, as GPMC does, on the server given.

        .DESCRIPTION
            Deletes the policy's object alone, in one Remove-ADObject call on the server; the
            containers above it stay, as GPMC leaves them (ADR-0022 rule 3, wireless probe 14). A
            failed delete is refused, Category Write, with the cause as the inner exception. Emits
            the policy's distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The policy, from the domain snapshot.

        .EXAMPLE
            $null = Remove-WirelessPolicy -Server $pdc -DistinguishedName $held.DistinguishedName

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
