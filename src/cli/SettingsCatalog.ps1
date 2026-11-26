# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings catalog commands - decisions 330 and 332. Export-AdmxCatalog builds a repo's ADMX
# catalog from a central store; Get-SettingsCatalogEntry searches it together with the catalog the
# module ships (src/catalog/settings-catalog.json). Neither is a run, and neither changes the domain.

$script:CatalogCommandAdr = 'docs/adr/0021-settings-catalog.md'
$script:SettingsCatalogFile = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'catalog' |
    Join-Path -ChildPath 'settings-catalog.json'

# Where a search word was found, best first (decision 332 item 7): label and keywords, then the GPMC
# path and the ID, then the description.
$script:SettingsCatalogField = @(
    @{ Rank = 0; Field = @('label', 'keywords') }
    @{ Rank = 1; Field = @('gpmc', 'id') }
    @{ Rank = 2; Field = @('description') }
)


function Export-AdmxCatalog {
    <#
        .SYNOPSIS
            Builds a repo's ADMX catalog from a central store.

        .DESCRIPTION
            Reads the central store (Get-CentralStore), builds the ADMX catalog
            (ConvertTo-AdmxCatalog) and writes it to <repo>/.gpohammer/admx-catalog.json, where
            <repo> is the policy folder's parent, with a .gitignore that keeps it out of git
            (Set-AdmxCatalog). The store is -CentralStore, else the settings
            file's centralStore, else the PDC emulator's, the one plan reads. Build it
            again when the store changes: Get-SettingsCatalogEntry marks each ADMX entry StoreChanged
            once it has.

            Emits one GpoHammer.AdmxCatalogFile: Path, the file written; Store; Hash, the store's
            content hash; Built; Policies, the number of entries; and Unsupported, how many of
            them import refuses. Nothing under -WhatIf.

            Refused with a GpoHammerException, Category Precondition: a policy folder that does not
            exist; no -CentralStore and no domain to find the PDC emulator in. What
            Get-PdcEmulator and Get-CentralStore refuse passes through.

        .PARAMETER Path
            The policy folder. A relative path is taken from the current location.

        .PARAMETER CentralStore
            The PolicyDefinitions folder to read, for this run. Left out, the one centralStore names in
            policy/gpohammer.yaml, else the PDC emulator's:
            \\<PDC emulator>\SYSVOL\<domain>\Policies\PolicyDefinitions.

        .PARAMETER Domain
            The domain's DNS name, to find the PDC emulator in. Defaults to the signed-in user's.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read the central store from
            this domain controller of the domain instead, by DNS host name or short name. The PDC
            emulator is not contacted.

        .EXAMPLE
            $built = Export-AdmxCatalog -Path 'C:\repos\gpo\policy'

            Builds C:\repos\gpo\.gpohammer\admx-catalog.json from the domain's central store.

        .EXAMPLE
            $built = Export-AdmxCatalog -Path './policy' -CentralStore 'C:\Windows\PolicyDefinitions'

            Builds it from this computer's local store instead.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.AdmxCatalogFile')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The PolicyDefinitions folder to read.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$CentralStore,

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
            throw [GpoHammerException]::new($text, 'Precondition', $script:CatalogCommandAdr)
        }

        $storeNamed = ''

        if (-not $PSBoundParameters.ContainsKey('CentralStore')) {
            # The settings file's centralStore (decision 465); one the reader refuses names none.
            $settingsPath = Join-Path -Path $full -ChildPath 'gpohammer.yaml'
            $settingsRead = & $script:SettingsFileReadAll -Path $settingsPath -Collect $true
            $storeRepo = Split-Path -Path $full -Parent
            $storeNamed = & $script:SettingsFileCentralStorePath -Entry $settingsRead.Entry -Repo $storeRepo
        }

        $storePath = if ($PSBoundParameters.ContainsKey('CentralStore')) {
            $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CentralStore)
        } elseif ($storeNamed.Length -gt 0) {
            $storeNamed
        } else {
            # The domain setting (decision 521): a settings file that names a domain, names this run's.
            $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

            if ([string]::IsNullOrEmpty($domainName)) {
                $domainName = $Domain
            }

            if ([string]::IsNullOrEmpty($domainName)) {
                $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s DNS' +
                ' name, or -CentralStore'
                throw [GpoHammerException]::new($text, 'Precondition', $script:CatalogCommandAdr)
            }

            $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            '\\{0}\SYSVOL\{1}\Policies\PolicyDefinitions' -f $pdc.Name, $pdc.Domain
        }

        $store = Get-CentralStore -Path $storePath
        $catalog = ConvertTo-AdmxCatalog -CentralStore $store

        if ($PSCmdlet.ShouldProcess($full, 'Write the ADMX catalog beside this policy folder')) {
            # Confirmed by this command's own ShouldProcess.
            $written = Set-AdmxCatalog -Path $full -AdmxCatalog $catalog -Confirm:$false
            $refused = @($catalog.Entry | Where-Object -FilterScript { @($_['unsupported']).Count -gt 0 })

            [pscustomobject]@{
                PSTypeName  = 'GpoHammer.AdmxCatalogFile'
                Path        = $written
                Store       = $catalog.Header['store']
                Hash        = $catalog.Header['hash']
                Built       = $catalog.Header['built']
                Policies    = $catalog.Header['policies']
                Unsupported = $refused.Count
            }
        }
    }
}


function Get-SettingsCatalogEntry {
    <#
        .SYNOPSIS
            Lists or searches the settings catalog: what a declaration can hold, and how GPMC names it.

        .DESCRIPTION
            Reads the catalog the module ships, and the repo's ADMX catalog when -Path is given
, and emits one GpoHammer.SettingsCatalogEntry per entry:

              - Part: shipped or admx.
              - Kind: the declaration kind (gpo, wmi-filter, link-order, bindings, gpo-blueprint).
              - Id: the RFC 9535 JSONPath of the key in a declaration.
              - Label, Gpmc (the GPMC path), Node, Description, Type (the catalog's type word),
                Values (a choice's values), Keywords, Described (false for a key no one has
                described yet).
              - Elements: an ADMX policy's elements, each with its ID, label, type, limits and
                GPMC's default.
              - Unsupported: why import refuses an ADMX policy, empty when it does not.
              - StoreChanged: for an ADMX entry, whether the central store changed since the build
                (true, false, or null when the store cannot be reached); null for a shipped entry.
              - Detail: the catalog's entry as it is written.

            With -Search, only the entries that hold every word, ignoring case, in their label,
            keywords, GPMC path, ID or description, ranked by where the words were found: label
            and keywords first, then the path and ID, then the description. Without it, every
            entry, shipped first, in catalog order.

            Refused with a GpoHammerException, Category Precondition: -Path given and no ADMX
            catalog beside it (the message names Export-AdmxCatalog).

        .PARAMETER Search
            Words to search for; an entry must hold all of them.

        .PARAMETER Path
            The policy folder whose ADMX catalog to include. Left out, the shipped catalog alone.

        .PARAMETER First
            Return at most this many entries. Left out, every one found.

        .EXAMPLE
            Get-SettingsCatalogEntry -Search 'credential validation'

            Finds the advanced audit subcategory and its declaration path.

        .EXAMPLE
            Get-SettingsCatalogEntry -Search 'ntp client' -Path './policy' -First 5

            Finds the Administrative Templates policies for the Windows NTP client, from the
            repo's ADMX catalog.
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SettingsCatalogEntry')]
    param (
        # Words to search for.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Search,

        # The policy folder whose ADMX catalog to include.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # At most this many entries.
        [Parameter()]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$First
    )

    process {
        $shipped = Get-Content -LiteralPath $script:SettingsCatalogFile -Raw | ConvertFrom-Json -AsHashtable
        $nodePath = @{}

        foreach ($node in $shipped['nodes']) {
            $nodePath[$node['id']] = $node['gpmc']
        }

        $all = [System.Collections.Generic.List[object]]::new()

        foreach ($entry in $shipped['entries']) {
            $text = @{}

            foreach ($field in 'node', 'label', 'description') {
                $text[$field] = if ($entry.ContainsKey($field)) { [string]$entry[$field] } else { '' }
            }

            $node = $text['node']
            $values = @()

            if ($entry.ContainsKey('values')) {
                $values = @($entry['values'] | ForEach-Object -Process { $_['value'] })
            }

            $all.Add([pscustomobject]@{
                    PSTypeName   = 'GpoHammer.SettingsCatalogEntry'
                    Part         = 'shipped'
                    Kind         = [string]$entry['kind']
                    Id           = [string]$entry['id']
                    Label        = $text['label']
                    Gpmc         = if ($nodePath.ContainsKey($node)) { [string]$nodePath[$node] } else { '' }
                    Node         = $node
                    Description  = $text['description']
                    Type         = [string]$entry['type']
                    Values       = $values
                    Keywords     = if ($entry.ContainsKey('keywords')) { @($entry['keywords']) } else { @() }
                    Described    = [bool]$entry['described']
                    Elements     = @()
                    Unsupported  = @()
                    StoreChanged = $null
                    Detail       = $entry
                })
        }

        if ($PSBoundParameters.ContainsKey('Path')) {
            $admx = Get-AdmxCatalog -Path $Path
            $current = Test-AdmxCatalog -Header $admx.Header
            $changed = if ($null -eq $current) { $null } else { -not $current }

            foreach ($entry in $admx.Entry) {
                $all.Add([pscustomobject]@{
                        PSTypeName   = 'GpoHammer.SettingsCatalogEntry'
                        Part         = 'admx'
                        Kind         = 'gpo'
                        Id           = [string]$entry['id']
                        Label        = [string]$entry['label']
                        Gpmc         = [string]$entry['gpmc']
                        Node         = [string]$entry['node']
                        Description  = [string]$entry['description']
                        Type         = 'object'
                        Values       = @()
                        Keywords     = @()
                        Described    = $true
                        Elements     = @($entry['elements'])
                        Unsupported  = @($entry['unsupported'])
                        StoreChanged = $changed
                        Detail       = $entry
                    })
            }
        }

        $found = $all

        if ($PSBoundParameters.ContainsKey('Search')) {
            $words = @($Search -split '\s+' | Where-Object -FilterScript { $_.Length -gt 0 })
            $ranked = foreach ($one in $all) {
                $text = @{
                    label       = $one.Label
                    keywords    = $one.Keywords -join "`n"
                    gpmc        = $one.Gpmc
                    id          = $one.Id
                    description = $one.Description
                }
                $worst = 0

                foreach ($word in $words) {
                    $best = $null

                    foreach ($tier in $script:SettingsCatalogField) {
                        $hit = @($tier.Field | Where-Object -FilterScript {
                                $text[$_].IndexOf($word, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            })

                        if ($hit.Count -gt 0) {
                            $best = $tier.Rank
                            break
                        }
                    }

                    if ($null -eq $best) {
                        $worst = -1
                        break
                    }

                    $worst = [System.Math]::Max($worst, $best)
                }

                if ($worst -ge 0) {
                    [pscustomobject]@{ Rank = $worst; Entry = $one }
                }
            }

            $found = @($ranked | Sort-Object -Property 'Rank' -Stable | ForEach-Object -Process { $_.Entry })
        }

        if ($PSBoundParameters.ContainsKey('First')) {
            $found = @($found | Select-Object -First $First)
        }

        $found
    }
}
