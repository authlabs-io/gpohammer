# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ADMX catalog file - decision 332. The catalog ConvertTo-AdmxCatalog builds, kept as JSON Lines at
# <repo>/.gpohammer/admx-catalog.json: the header on the first line, then one entry per line. The
# folder holds a .gitignore of '*', so the file stays out of git without touching the repo's own.

$script:AdmxCatalogAdr = 'docs/adr/0021-settings-catalog.md'
$script:AdmxCatalogFolder = '.gpohammer'
$script:AdmxCatalogFileName = 'admx-catalog.json'

# Where a policy folder's catalog lives: <repo>/.gpohammer/admx-catalog.json, <repo> being the policy
# folder's parent (decision 332 item 2). Takes the policy folder's full path.
$script:AdmxCatalogFile = {
    [CmdletBinding()]
    param ([string]$PolicyPath)

    $repo = Split-Path -Path $PolicyPath.TrimEnd('\', '/') -Parent
    $folder = Join-Path -Path $repo -ChildPath $script:AdmxCatalogFolder
    Join-Path -Path $folder -ChildPath $script:AdmxCatalogFileName
}

# A header's or a file's time as the header writes it. ConvertFrom-Json reads an ISO 8601 string as a
# DateTime, so a time read back is turned into text again.
$script:AdmxCatalogTime = {
    [CmdletBinding()]
    param ([object]$Time)

    if ($Time -is [datetime]) {
        $Time.ToUniversalTime().ToString('o')
    } else {
        [string]$Time
    }
}


function Get-AdmxCatalog {
    <#
        .SYNOPSIS
            Reads the ADMX catalog file.

        .DESCRIPTION
            Reads <repo>/.gpohammer/admx-catalog.json, where <repo> is the policy folder's parent,
            and returns one GpoHammer.AdmxCatalog: Header, the first line, and Entry, every other
            line, each as an ordered dictionary.

            Refused with a GpoHammerException, Category Precondition: no file there (the message
            names Export-AdmxCatalog), or a first line that is not an ADMX catalog header.

        .PARAMETER Path
            The policy folder. A relative path is taken from the current location.

        .EXAMPLE
            $catalog = Get-AdmxCatalog -Path 'C:\repos\gpo\policy'

            Reads C:\repos\gpo\.gpohammer\admx-catalog.json.

        .LINK
            docs/decisions/0332-admx-catalog-commands.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxCatalog')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $file = & $script:AdmxCatalogFile -PolicyPath $full

        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            $text = "No ADMX catalog at '$file'; build it with Export-AdmxCatalog -Path '$Path'"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxCatalogAdr)
        }

        $lines = @([System.IO.File]::ReadAllLines($file) | Where-Object -FilterScript { $_.Length -gt 0 })
        # One parse of every line as an array is far faster than one per line.
        $parsed = @(('[' + ($lines -join ',') + ']') | ConvertFrom-Json -AsHashtable -NoEnumerate)[0]

        if ($parsed.Count -eq 0 -or $parsed[0] -isnot [System.Collections.IDictionary] -or
            $parsed[0]['kind'] -ne 'admx-catalog') {
            $text = "'$file' is not an ADMX catalog; build it again with Export-AdmxCatalog -Path '$Path'"
            throw [GpoHammerException]::new($text, 'Precondition', $script:AdmxCatalogAdr)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdmxCatalog'
            Header     = $parsed[0]
            Entry      = @($parsed | Select-Object -Skip 1)
        }
    }
}


function Set-AdmxCatalog {
    <#
        .SYNOPSIS
            Writes the ADMX catalog file.

        .DESCRIPTION
            Writes the catalog as JSON Lines (UTF-8 without a BOM, LF line ends) to
            <repo>/.gpohammer/admx-catalog.json, where <repo> is the policy folder's parent, and
            .gpohammer/.gitignore holding '*'. The catalog is written beside the file and then
            moved over it, so a reader never sees half a file. Returns the file's full path.

        .PARAMETER Path
            The policy folder. A relative path is taken from the current location.

        .PARAMETER AdmxCatalog
            The catalog, from ConvertTo-AdmxCatalog.

        .EXAMPLE
            $file = Set-AdmxCatalog -Path 'C:\repos\gpo\policy' -AdmxCatalog $catalog

            Writes C:\repos\gpo\.gpohammer\admx-catalog.json.

        .LINK
            docs/decisions/0332-admx-catalog-commands.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The catalog.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.AdmxCatalog')]
        [object]$AdmxCatalog
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $file = & $script:AdmxCatalogFile -PolicyPath $full
        $folder = Split-Path -Path $file -Parent

        if ($PSCmdlet.ShouldProcess($file, 'Write the ADMX catalog')) {
            $null = New-Item -Path $folder -ItemType Directory -Force
            $noBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText((Join-Path -Path $folder -ChildPath '.gitignore'), "*`n", $noBom)

            $text = [System.Text.StringBuilder]::new()
            $null = $text.Append(($AdmxCatalog.Header | ConvertTo-Json -Depth 8 -Compress)).Append("`n")

            foreach ($entry in $AdmxCatalog.Entry) {
                $null = $text.Append(($entry | ConvertTo-Json -Depth 8 -Compress)).Append("`n")
            }

            $staged = "$file.new"
            [System.IO.File]::WriteAllText($staged, $text.ToString(), $noBom)
            Move-Item -LiteralPath $staged -Destination $file -Force
            $file
        }
    }
}


function Test-AdmxCatalog {
    <#
        .SYNOPSIS
            Tests whether the central store an ADMX catalog was built from is unchanged.

        .DESCRIPTION
            Lists the store's .admx files and its en-US .adml files, as Get-CentralStore reads
            them, and compares each one's path, size and last write time with the files the
            header lists (project decision 332 item 5). Hashes are not compared, so the test stays
            fast. Returns true when they match, false when a file was added, removed, resized or
            rewritten, and null when the store cannot be reached.

        .PARAMETER Header
            The catalog's header, from Get-AdmxCatalog.

        .EXAMPLE
            $current = Test-AdmxCatalog -Header $catalog.Header

            Returns $false once a file in the store has been replaced.

        .LINK
            docs/decisions/0332-admx-catalog-commands.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The catalog's header.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Header
    )

    process {
        $store = [string]$Header['store']

        if ($store.Length -eq 0 -or -not (Test-Path -LiteralPath $store -PathType Container)) {
            $null
        } else {
            $root = (Resolve-Path -LiteralPath $store).ProviderPath
            $found = [System.Collections.Generic.List[object]]::new()
            $found.AddRange([object[]]@(Get-ChildItem -LiteralPath $root -Filter '*.admx' -File))
            $language = @(Get-ChildItem -LiteralPath $root -Directory |
                    Where-Object -FilterScript { $_.Name -eq [string]$Header['language'] })

            if ($language.Count -eq 1) {
                $adml = @(Get-ChildItem -LiteralPath $language[0].FullName -Filter '*.adml' -File)
                $found.AddRange([object[]]$adml)
            }

            $now = @(foreach ($file in $found) {
                    $relative = [System.IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/')
                    $written = $file.LastWriteTimeUtc.ToString('o')
                    '{0}|{1}|{2}' -f $relative.ToLowerInvariant(), $file.Length, $written
                }) | Sort-Object -CaseSensitive
            $then = @(foreach ($file in @($Header['files'])) {
                    $written = & $script:AdmxCatalogTime -Time $file['lastWriteTimeUtc']
                    '{0}|{1}|{2}' -f $file['path'], $file['length'], $written
                }) | Sort-Object -CaseSensitive

            (@($now) -join "`n") -ceq (@($then) -join "`n")
        }
    }
}

