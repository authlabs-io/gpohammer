# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# AppContainer mappings - PRD-0017, decisions 252 and 254 item 9. A firewall rule stores an app
# package as its SID (AppPkgId=S-1-15-2-...), which is a hash of the package family name and cannot
# be reversed. Import names the package when the run machine has seen it: Windows keeps each
# package's SID under the running user's AppContainer Mappings key, with the family name as Moniker.
# A package missing there is imported by SID; nothing is refused.

$script:AppContainerMappingRoot = {
    [CmdletBinding()]
    param ()
    'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
}
$script:AppContainerMappingPattern = '^S-1-15-2(-\d+){7}$'


function Get-AppContainerMapping {
    <#
        .SYNOPSIS
            Reads the app packages the run machine has seen, by SID.

        .DESCRIPTION
            Emits one hashtable, an app package's SID (upper case) to its Moniker, the package
            family name, for each AppContainer mapping of the running user. A key that is not an app
            package SID, or holds no Moniker, is left out. No mappings, or no Mappings key, is an
            empty hashtable. Read once per run (decision 254 item 9).

        .EXAMPLE
            $packages = Get-AppContainerMapping

            Returns the mappings that Get-FirewallRule names app packages by.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: a lookup changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([hashtable])]
    param ()

    process {
        $mapping = @{}
        $root = & $script:AppContainerMappingRoot

        if (Test-Path -LiteralPath $root) {
            foreach ($key in Get-ChildItem -LiteralPath $root) {
                $sid = $key.PSChildName
                $moniker = $key.GetValue('Moniker')

                if ($sid -match $script:AppContainerMappingPattern -and $moniker -is [string] -and
                    $moniker.Length -gt 0) {
                    $mapping[$sid.ToUpperInvariant()] = $moniker
                }
            }
        }

        $mapping
    }
}
