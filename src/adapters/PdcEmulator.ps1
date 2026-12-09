# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# PDC discovery - ADR-0005 rule 1. Every run reads from and writes to the PDC emulator, so finding it
# must not depend on which DC the locator hands out: on the admin PC the locator returns DC02,
# and writes that followed it would land on the wrong DC.
#
# The role is read from the directory (Get-ADDomain's PDCEmulator, the fSMORoleOwner of the domain
# head) through whichever DC answers for the domain, then read again from the DC it names. That DC
# holds the role's own record, so it must name itself. If it does not, the role is being moved or
# has not replicated, and the run refuses rather than pick one. Measured 2026-10-17: the locator,
# DC01 and DC02 all name DC01.
#
# The one exception is -OverridePdcEmulator (decision 344): the admin names another DC, as GPMC's
# Change Domain Controller does, and the run reads and writes that DC and never contacts the PDC
# emulator, so it works with the PDC emulator down.
#
# Startup order: this runs before Test-Prerequisite, which probes Active Directory Web Services on
# the DC found here. If the ActiveDirectory module is missing, the failure surfaces here, as a
# refusal carrying the cause.

$script:PdcEmulatorAdr = 'docs/adr/0005-sysvol-write-model.md'


function Get-PdcEmulator {
    <#
        .SYNOPSIS
            Finds the domain's PDC emulator from the directory, and has it confirm the role.

        .DESCRIPTION
            Emits one GpoHammer.PdcEmulator: Domain (the domain's DNS name, as the directory spells
            it) and Name (the PDC emulator's DNS host name); then, as the PDC emulator's own read
            gives them, NetBiosName, DistinguishedName and Sid (the domain SID as text), which
            export finds the domain by (project decision 119 item 26.4); and ForestRootSid, the
            forest root domain's SID, the domain's own unless its forest is named otherwise, then
            read from the root domain, which import finds a forest group's RID in (item 27.6).

            Refused with a GpoHammerException, Category Precondition:
              - the directory cannot be read (Active Directory Web Services, TCP 9389), with the
                cause as the inner exception;
              - the directory names no PDC emulator;
              - the DC named does not name itself (compared ignoring case).

            With -OverridePdcEmulator (project decision 344), the PDC emulator is overridden: the
            domain is read through the DC named, and nowhere else. Name is that DC's DNS host name,
            the other properties are as that DC reads them, and one information record names it and
            the PDC emulator it stands in for. Refused, Category Precondition, when the DC named
            cannot be read (with the cause), or is a domain controller of another domain.

        .PARAMETER Domain
            The domain's DNS name, for example contoso.com.

        .PARAMETER OverridePdcEmulator
            A domain controller of the domain to read from and write to in place of the PDC
            emulator, by DNS host name or short name. Empty or left out, the PDC emulator.

        .EXAMPLE
            $pdc = Get-PdcEmulator -Domain 'contoso.com'

            Returns DC01.contoso.com as Name.

        .EXAMPLE
            $dc = Get-PdcEmulator -Domain 'contoso.com' -OverridePdcEmulator 'DC02'

            Returns DC02.contoso.com as Name, without contacting DC01.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: a lookup changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PdcEmulator')]
    param (
        # The domain's DNS name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator (decision 344); empty, none.
        [Parameter()]
        [AllowEmptyString()]
        [string]$OverridePdcEmulator
    )

    process {
        if ($OverridePdcEmulator.Length -gt 0) {
            & $script:PdcEmulatorOverride -Domain $Domain -Controller $OverridePdcEmulator
        } else {
            & $script:PdcEmulatorFind -Domain $Domain
        }
    }
}


# The PDC emulator, read from the role and confirmed by the DC it names (ADR-0005 rule 1).
$script:PdcEmulatorFind = {
    [CmdletBinding()]
    param ([string]$Domain)

    $named = $null
    $confirmed = $null
    $root = $Domain

    try {
        $viaDomain = Get-ADDomain -Identity $Domain -Server $Domain -ErrorAction Stop
        $named = [string]$viaDomain.PDCEmulator
        $root = [string]$viaDomain.DNSRoot

        if ($named.Length -gt 0) {
            $viaPdc = Get-ADDomain -Identity $Domain -Server $named -ErrorAction Stop
            $confirmed = [string]$viaPdc.PDCEmulator
            $forestRoot = [string]$viaPdc.DomainSID.Value
            $forest = [string]$viaPdc.Forest

            if (-not [string]::Equals($forest, $root, [System.StringComparison]::OrdinalIgnoreCase)) {
                $viaRoot = Get-ADDomain -Identity $forest -Server $forest -ErrorAction Stop
                $forestRoot = [string]$viaRoot.DomainSID.Value
            }
        }
    } catch {
        $text = "Cannot read the PDC emulator of '$Domain' through Active Directory Web Services"
        $text += " (TCP 9389): $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:PdcEmulatorAdr, $_.Exception)
    }

    if ($named.Length -eq 0) {
        $text = "'$Domain' names no PDC emulator"
        throw [GpoHammerException]::new($text, 'Precondition', $script:PdcEmulatorAdr)
    }

    if (-not [string]::Equals($named, $confirmed, [System.StringComparison]::OrdinalIgnoreCase)) {
        $text = "'$Domain' names '$named' as its PDC emulator, but '$named' names '$confirmed'; the role is"
        $text += ' moving or has not replicated. Retry once the role transfer has replicated'
        throw [GpoHammerException]::new($text, 'Precondition', $script:PdcEmulatorAdr)
    }

    [pscustomobject]@{
        PSTypeName        = 'GpoHammer.PdcEmulator'
        Domain            = $root
        Name              = $named
        NetBiosName       = [string]$viaPdc.NetBIOSName
        DistinguishedName = [string]$viaPdc.DistinguishedName
        Sid               = [string]$viaPdc.DomainSID.Value
        ForestRootSid     = $forestRoot
    }
}


# The DC -OverridePdcEmulator names, in place of the PDC emulator (decision 344). Everything is read
# through that DC, the PDC emulator's name for the information record included.
$script:PdcEmulatorOverride = {
    [CmdletBinding()]
    param ([string]$Domain, [string]$Controller)

    $flag = '-OverridePdcEmulator'

    try {
        $dc = Get-ADDomainController -Identity $Controller -Server $Controller -ErrorAction Stop
        $viaDc = Get-ADDomain -Identity $Domain -Server $Controller -ErrorAction Stop
        $dcRoot = [string]$viaDc.DNSRoot
        $dcForest = [string]$viaDc.Forest
        $dcForestRoot = [string]$viaDc.DomainSID.Value

        if (-not [string]::Equals($dcForest, $dcRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            $viaDcRoot = Get-ADDomain -Identity $dcForest -Server $dcForest -ErrorAction Stop
            $dcForestRoot = [string]$viaDcRoot.DomainSID.Value
        }
    } catch {
        $text = "Cannot read '$Domain' through '$Controller', the DC $flag names, over Active Directory Web"
        $text += " Services (TCP 9389): $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:PdcEmulatorAdr, $_.Exception)
    }

    $hostName = [string]$dc.HostName
    $dcDomain = [string]$dc.Domain

    if (-not [string]::Equals($dcDomain, $dcRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        $text = "$flag names '$hostName', a domain controller of '$dcDomain', not of '$Domain'"
        throw [GpoHammerException]::new($text, 'Precondition', $script:PdcEmulatorAdr)
    }

    $pdcName = [string]$viaDc.PDCEmulator
    $said = "${flag}: reading and writing '$hostName', not the PDC emulator '$pdcName'"

    if ([string]::Equals($hostName, $pdcName, [System.StringComparison]::OrdinalIgnoreCase)) {
        $said = "${flag}: reading and writing '$hostName', the PDC emulator"
    }

    Write-Information -MessageData $said

    [pscustomobject]@{
        PSTypeName        = 'GpoHammer.PdcEmulator'
        Domain            = $dcRoot
        Name              = $hostName
        NetBiosName       = [string]$viaDc.NetBIOSName
        DistinguishedName = [string]$viaDc.DistinguishedName
        Sid               = [string]$viaDc.DomainSID.Value
        ForestRootSid     = $dcForestRoot
    }
}
