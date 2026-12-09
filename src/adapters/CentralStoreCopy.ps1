# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Central store copy - decisions 375, 379 and 392. The domain's central store copied into
# <repo>/PolicyDefinitions/, in Windows' layout, with its hash list central-store.json: every ADMX
# file and the chosen languages' ADML files, each path and SHA-256, so validate can run with no domain
# and plan can tell when the copy no longer matches SYSVOL's store.

$script:CentralStoreCopyAdr = 'docs/adr/0021-settings-catalog.md'
$script:CentralStoreCopyFileName = 'central-store.json'

# A domain's central store on one DC. A spec points it at TestDrive.
$script:CentralStoreCopySysvol = {
    [CmdletBinding()]
    param ([string]$Server, [string]$DnsRoot)

    '\\{0}\SYSVOL\{1}\Policies\PolicyDefinitions' -f $Server, $DnsRoot
}

# The files of a store that a copy holds: every .admx file at its top and every .adml file in each
# language's folder, the folder found ignoring case as Windows finds it. Emits one object per file:
# Path, relative with forward slashes, the language folder spelled as on disk; Full, the file's full
# path; Sha256, lower-case hex. Sorted by Path, ordinal (decision 392 item 3). A language the store
# lacks is refused.
$script:CentralStoreCopyList = {
    [CmdletBinding()]
    param ([string]$StorePath, [string[]]$Language)

    $root = (Resolve-Path -LiteralPath $StorePath).ProviderPath
    $found = [System.Collections.Generic.List[object]]::new()
    $found.AddRange([object[]]@(Get-ChildItem -LiteralPath $root -Filter '*.admx' -File))
    $folders = @(Get-ChildItem -LiteralPath $root -Directory)

    foreach ($tag in $Language) {
        $folder = @($folders | Where-Object -FilterScript { $_.Name -eq $tag })

        if ($folder.Count -eq 0) {
            $text = "The central store at '$root' has no '$tag' folder; name a language it holds with -Language"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreCopyAdr)
        }

        $found.AddRange([object[]]@(Get-ChildItem -LiteralPath $folder[0].FullName -Filter '*.adml' -File))
    }

    $rows = [System.Collections.Generic.List[object]]::new()

    foreach ($file in $found) {
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $rows.Add([pscustomobject]@{
                Path   = [System.IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/')
                Full   = $file.FullName
                Sha256 = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).
                ToLowerInvariant()
            })
    }

    $rows.Sort([System.Comparison[object]] { param ($a, $b) [string]::CompareOrdinal($a.Path, $b.Path) })
    [object[]]$rows.ToArray()
}

# The hash list's text (decision 392): camelCase keys, files one entry per line, LF line ends, no
# timestamp, so copying the same files again writes the same bytes.
$script:CentralStoreCopyText = {
    [CmdletBinding()]
    param ([string]$Source, [string]$Server, [string[]]$Language, [object[]]$File)

    $json = { param ([object]$Value) ConvertTo-Json -InputObject $Value -Compress -Depth 4 }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('{')
    $lines.Add('  "kind": "central-store",')
    $lines.Add('  "formatVersion": 1,')
    $lines.Add('  "source": ' + (& $json -Value $Source) + ',')
    $lines.Add('  "server": ' + (& $json -Value $Server) + ',')
    $lines.Add('  "languages": ' + (& $json -Value ([string[]]@($Language))) + ',')
    $lines.Add('  "files": [')

    for ($index = 0; $index -lt $File.Count; $index++) {
        $entry = [ordered]@{ path = $File[$index].Path; sha256 = $File[$index].Sha256 }
        $comma = if ($index -lt $File.Count - 1) { ',' } else { '' }
        $lines.Add('    ' + (& $json -Value $entry) + $comma)
    }

    $lines.Add('  ]')
    $lines.Add('}')
    ($lines -join "`n") + "`n"
}


function Get-CentralStoreCopy {
    <#
        .SYNOPSIS
            Reads a central store copy's hash list.

        .DESCRIPTION
            Reads central-store.json in a central store copy's folder and returns one
            GpoHammer.CentralStoreCopy: Path, the folder; Source, the store it was copied from;
            Server, the domain controller read; Language, the languages copied; File, each file's
            Path (relative, forward slashes) and Sha256, as listed.

            Refused with a GpoHammerException, Category Precondition: no hash list in the folder
            (the message names Export-CentralStore), or a file that is not a central store hash list.

        .PARAMETER Path
            The copy's folder, PolicyDefinitions beside the policy folder.

        .EXAMPLE
            $copy = Get-CentralStoreCopy -Path 'C:\repos\gpo\PolicyDefinitions'

            Reads C:\repos\gpo\PolicyDefinitions\central-store.json.

        .LINK
            docs/decisions/0392-central-store-hash-list-shape.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.CentralStoreCopy')]
    param (
        # The copy's folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $file = Join-Path -Path $full -ChildPath $script:CentralStoreCopyFileName

        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            $text = "No central store hash list at '$file'; copy the store with Export-CentralStore"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreCopyAdr)
        }

        $notList = "'$file' is not a central store hash list; copy the store again with Export-CentralStore"

        try {
            $parsed = [System.IO.File]::ReadAllText($file) | ConvertFrom-Json -AsHashtable
        } catch [System.ArgumentException] {
            throw [GpoHammerException]::new($notList, 'Precondition', $script:CentralStoreCopyAdr)
        }

        $isList = $parsed -is [System.Collections.IDictionary] -and $parsed['kind'] -ceq 'central-store' -and
        $parsed['files'] -is [System.Collections.IList]

        if (-not $isList) {
            throw [GpoHammerException]::new($notList, 'Precondition', $script:CentralStoreCopyAdr)
        }

        $rows = @(foreach ($entry in $parsed['files']) {
                [pscustomobject]@{ Path = [string]$entry['path']; Sha256 = [string]$entry['sha256'] }
            })

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.CentralStoreCopy'
            Path       = $full
            Source     = [string]$parsed['source']
            Server     = [string]$parsed['server']
            Language   = [string[]]@($parsed['languages'])
            File       = [object[]]$rows
        }
    }
}


function Set-CentralStoreCopy {
    <#
        .SYNOPSIS
            Copies a central store into a central store copy's folder, with its hash list.

        .DESCRIPTION
            Copies every .admx file of the store and every .adml file of each language into the
            folder, in Windows' layout (project decisions 375, 379), and writes central-store.json
            (decision 392; UTF-8 without a BOM, LF line ends). A file whose bytes are unchanged is
            left as it is. An .admx or .adml file in the folder that the store no longer holds is
            removed, so the copy matches the store; other files are left alone. Returns the copy as
            Get-CentralStoreCopy reads it.

            Refused with a GpoHammerException, Category Precondition: a store that does not exist,
            or a language with no folder in it.

        .PARAMETER Path
            The copy's folder, PolicyDefinitions beside the policy folder. Created when missing.

        .PARAMETER Source
            The central store to copy.

        .PARAMETER Server
            The domain controller the store is read from, for the hash list.

        .PARAMETER Language
            The languages whose ADML files to copy.

        .EXAMPLE
            $copy = Set-CentralStoreCopy -Path $copyFolder -Source $store -Server 'dc1' -Language 'en-US'

            Copies the store's ADMX files and en-US ADML files, and writes the hash list.

        .LINK
            docs/decisions/0379-central-store-copy-names.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.CentralStoreCopy')]
    param (
        # The copy's folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The central store to copy.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Source,

        # The domain controller read.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The languages to copy.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Language
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        if (-not (Test-Path -LiteralPath $Source -PathType Container)) {
            $text = "No central store at '$Source'"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreCopyAdr)
        }

        $rows = & $script:CentralStoreCopyList -StorePath $Source -Language $Language

        if ($PSCmdlet.ShouldProcess($full, 'Copy the central store and write its hash list')) {
            $null = New-Item -Path $full -ItemType Directory -Force
            $kept = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

            foreach ($row in $rows) {
                $target = Join-Path -Path $full -ChildPath $row.Path
                $null = $kept.Add([System.IO.Path]::GetFullPath($target))
                $same = $false

                if (Test-Path -LiteralPath $target -PathType Leaf) {
                    $bytes = [System.IO.File]::ReadAllBytes($target)
                    $hash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes))
                    $same = $hash -eq $row.Sha256
                }

                if (-not $same) {
                    $null = New-Item -Path (Split-Path -Path $target -Parent) -ItemType Directory -Force
                    [System.IO.File]::Copy($row.Full, $target, $true)
                }
            }

            $stale = @(Get-ChildItem -LiteralPath $full -Recurse -File | Where-Object -FilterScript {
                    $_.Extension -in '.admx', '.adml' -and -not $kept.Contains($_.FullName)
                })

            foreach ($file in $stale) {
                Remove-Item -LiteralPath $file.FullName
            }

            $textArgs = @{ Source = $Source; Server = $Server; Language = $Language; File = $rows }
            $noBom = [System.Text.UTF8Encoding]::new($false)
            $listFile = Join-Path -Path $full -ChildPath $script:CentralStoreCopyFileName
            [System.IO.File]::WriteAllText($listFile, (& $script:CentralStoreCopyText @textArgs), $noBom)
            Get-CentralStoreCopy -Path $full
        }
    }
}


function Compare-CentralStoreCopy {
    <#
        .SYNOPSIS
            Compares a central store copy with the store it was copied from, for plan's note.

        .DESCRIPTION
            Hashes the store's .admx files and the copy's languages' .adml files, and compares them
            with the copy's hash list (project decision 392 item 5): the same paths, ignoring case as
            Windows does, and the same hashes. A language the store holds that the copy left out is
            not a difference. Emits nothing when they match; otherwise one line (decision 393 item 4)
            with the counts of changed files, files only in SYSVOL and files only in the copy, up to
            five of their paths, and the fix. A language the copy lists that the store no longer
            holds counts its files as only in the copy.

        .PARAMETER CentralStoreCopy
            The copy, from Get-CentralStoreCopy.

        .PARAMETER Path
            The central store to compare with, SYSVOL's.

        .PARAMETER Server
            The domain controller the store is read from, for the note.

        .EXAMPLE
            $note = @(Compare-CentralStoreCopy -CentralStoreCopy $copy -Path $store -Server 'dc1')

            Emits a note when the copy is stale.

        .LINK
            docs/decisions/0393-plan-notes-a-stale-central-store-copy.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The copy.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.CentralStoreCopy')]
        [object]$CentralStoreCopy,

        # The central store to compare with.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain controller the store is read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server
    )

    process {
        $root = (Resolve-Path -LiteralPath $Path).ProviderPath
        $held = @(Get-ChildItem -LiteralPath $root -Directory | ForEach-Object -MemberName 'Name')
        $languages = @($CentralStoreCopy.Language | Where-Object -FilterScript { $_ -in $held })
        $now = & $script:CentralStoreCopyList -StorePath $root -Language $languages
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $then = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

        foreach ($entry in $CentralStoreCopy.File) {
            $then[$entry.Path] = $entry.Sha256
        }

        $changed = [System.Collections.Generic.List[string]]::new()
        $sysvolOnly = [System.Collections.Generic.List[string]]::new()

        foreach ($row in $now) {
            if (-not $then.ContainsKey($row.Path)) {
                $sysvolOnly.Add($row.Path)
            } else {
                if ($then[$row.Path] -ne $row.Sha256) {
                    $changed.Add($row.Path)
                }

                $null = $then.Remove($row.Path)
            }
        }

        # What is left, in the hash list's order.
        $copyOnly = [string[]]@($then.Keys)
        $named = @($changed) + @($sysvolOnly) + @($copyOnly)

        if ($named.Count -gt 0) {
            $shown = ($named | Select-Object -First 5) -join ', '

            if ($named.Count -gt 5) {
                $shown += ", and $($named.Count - 5) more"
            }

            "PolicyDefinitions/ differs from the central store on ${Server}: $($changed.Count) changed, " +
            "$($sysvolOnly.Count) only in SYSVOL, $($copyOnly.Count) only in the copy ($shown); run " +
            'Export-CentralStore and commit the result'
        }
    }
}
