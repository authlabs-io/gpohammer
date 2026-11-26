# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The central store copy command - decisions 375 and 379. Export-CentralStore copies the domain's
# central store into PolicyDefinitions/ beside a policy folder, for validate. It is not a run, and it
# changes nothing in the domain.

$script:CentralStoreExportAdr = 'docs/adr/0021-settings-catalog.md'


function Export-CentralStore {
    <#
        .SYNOPSIS
            Copies the domain's central store beside a policy folder, for validate.

        .DESCRIPTION
            Copies every ADMX file of the PDC emulator's central store, and the ADML files of each
            language asked for, into <repo>/PolicyDefinitions/ in Windows' own layout, where <repo>
            is the policy folder's parent, and writes its hash list, central-store.json. Validate finds the
            copy there with no domain; plan notes
            when it no longer matches SYSVOL's store. Commit the folder with the policy folder.

            A rerun that finds the same files writes the same bytes. A template the store no longer
            holds is removed from the copy.

            Emits one GpoHammer.CentralStoreCopy: Path, the copy's folder; Source, the store read;
            Server; Language; File, each file's Path and Sha256. Nothing under -WhatIf.

            Refused with a GpoHammerException, Category Precondition: a policy folder that does not
            exist; no domain to find the PDC emulator in; a language the store has no folder for.
            What Get-PdcEmulator refuses passes through.

        .PARAMETER Path
            The policy folder. A relative path is taken from the current location.

        .PARAMETER Language
            The languages whose ADML files to copy, as the store's folders name them. Defaults to
            en-US.

        .PARAMETER Domain
            The domain's DNS name, to find the PDC emulator in. Defaults to the signed-in user's.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read the central store from
            this domain controller of the domain instead, by DNS host name or short name. The PDC
            emulator is not contacted.

        .EXAMPLE
            $copy = Export-CentralStore -Path 'C:\repos\gpo\policy'

            Copies the domain's central store, en-US only, into C:\repos\gpo\PolicyDefinitions.

        .EXAMPLE
            $copy = Export-CentralStore -Path './policy' -Language 'en-US', 'en-GB'

            Copies two languages' ADML files.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.CentralStoreCopy')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The languages to copy.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Language = @('en-US'),

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain = $env:UserDnsDomain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        if (-not (Test-Path -LiteralPath $full -PathType Container)) {
            $text = "Policy folder '$full' does not exist"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreExportAdr)
        }

        # The domain setting (decision 521): a settings file that names a domain, names this run's.
        $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
        $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
        $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

        if ([string]::IsNullOrEmpty($domainName)) {
            $domainName = $Domain
        }

        if ([string]::IsNullOrEmpty($domainName)) {
            $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s DNS name'
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreExportAdr)
        }

        $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
        $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
        $source = & $script:CentralStoreCopySysvol -Server $pdc.Name -DnsRoot $pdc.Domain
        $repo = Split-Path -Path $full.TrimEnd('\', '/') -Parent
        $folder = Join-Path -Path $repo -ChildPath 'PolicyDefinitions'

        if ($PSCmdlet.ShouldProcess($folder, 'Copy the central store beside this policy folder')) {
            # Confirmed by this command's own ShouldProcess.
            $copyArgs = @{ Path = $folder; Source = $source; Server = $pdc.Name; Language = $Language }
            Set-CentralStoreCopy @copyArgs -Confirm:$false
        }
    }
}
