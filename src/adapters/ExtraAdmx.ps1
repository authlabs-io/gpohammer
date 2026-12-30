# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Extra ADMX - decision 591 item 3. The ADMX files a set of blueprints needs that a clean Windows
# install lacks, copied from a central store into extra-admx beside the blueprints, in a store's
# layout (.admx at the top, en-US\*.adml below), so SetCentralStore can add them to a new domain's
# store. A built-in file, one src/data/builtin-admx.json names, is never copied; a file already there
# is never replaced.

$script:ExtraAdmxAdr = 'docs/adr/0021-settings-catalog.md'
$script:ExtraAdmxLanguage = 'en-US'

# The built-in list: the .admx file names every clean install measured holds. A spec points it at
# TestDrive.
$script:ExtraAdmxBuiltinPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data' |
    Join-Path -ChildPath 'builtin-admx.json'

# The built-in .admx file names, as a set that ignores case (decision 591 item 3: matched by name).
$script:ExtraAdmxBuiltin = {
    [CmdletBinding()]
    param ([string]$ListPath)

    $notList = "'$ListPath' is not a built-in ADMX list; reinstall GPOHammer"

    try {
        $parsed = [System.IO.File]::ReadAllText($ListPath) | ConvertFrom-Json -AsHashtable
    } catch [System.ArgumentException], [System.IO.IOException] {
        throw [GpoHammerException]::new($notList, 'Precondition', $script:ExtraAdmxAdr)
    }

    $isList = $parsed -is [System.Collections.IDictionary] -and $parsed['kind'] -ceq 'builtin-admx' -and
    $parsed['files'] -is [System.Collections.IList]

    if (-not $isList) {
        throw [GpoHammerException]::new($notList, 'Precondition', $script:ExtraAdmxAdr)
    }

    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($fileName in $parsed['files']) {
        $null = $names.Add([string]$fileName)
    }

    , $names
}

# One .admx file's policyNamespaces: Target, the namespace it defines, and Using, the namespaces its
# <using> elements name. Reads only as far as the end of policyNamespaces.
$script:ExtraAdmxNamespace = {
    [CmdletBinding()]
    param ([string]$AdmxPath)

    $target = ''
    $using = [System.Collections.Generic.List[string]]::new()
    $reader = [System.Xml.XmlReader]::Create($AdmxPath)

    try {
        $inside = $false

        while ($reader.Read()) {
            $isElement = $reader.NodeType -eq [System.Xml.XmlNodeType]::Element

            if ($isElement -and $reader.LocalName -ceq 'policyNamespaces') {
                $inside = -not $reader.IsEmptyElement
            } elseif ($isElement -and $inside -and $reader.LocalName -ceq 'target') {
                $target = [string]$reader.GetAttribute('namespace')
            } elseif ($isElement -and $inside -and $reader.LocalName -ceq 'using') {
                $using.Add([string]$reader.GetAttribute('namespace'))
            } elseif ($reader.NodeType -eq [System.Xml.XmlNodeType]::EndElement -and
                $reader.LocalName -ceq 'policyNamespaces') {
                break
            }
        }
    } catch [System.Xml.XmlException] {
        $text = "'$AdmxPath' is not a readable ADMX file: $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
    } finally {
        $reader.Dispose()
    }

    [pscustomobject]@{ Target = $target; Using = [string[]]$using.ToArray() }
}

# The store's .admx files that the names need: each named file and every file its <using> elements
# name, followed through each file reached, leaving out the built-in files (and what only they
# use). Emits one object per file (File, the .admx FileInfo), in no set order. A name the store lacks,
# or a <using> no store file targets or two files target, is refused.
$script:ExtraAdmxClosure = {
    [CmdletBinding()]
    param ([string]$StorePath, [string[]]$AdmxName, [System.Collections.Generic.HashSet[string]]$Builtin)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $byName = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
    $byNamespace = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

    foreach ($file in Get-ChildItem -LiteralPath $StorePath -Filter '*.admx' -File) {
        $read = & $script:ExtraAdmxNamespace -AdmxPath $file.FullName
        $byName[$file.BaseName] = [pscustomobject]@{ File = $file; Using = $read.Using }

        if (-not $byNamespace.ContainsKey($read.Target)) {
            $byNamespace[$read.Target] = [System.Collections.Generic.List[object]]::new()
        }

        $byNamespace[$read.Target].Add($file)
    }

    $queue = [System.Collections.Generic.Queue[object]]::new()

    foreach ($wanted in $AdmxName) {
        if (-not $byName.ContainsKey($wanted)) {
            $text = "The central store at '$StorePath' has no '$wanted.admx'"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
        }

        $queue.Enqueue($byName[$wanted])
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

    while ($queue.Count -gt 0) {
        $entry = $queue.Dequeue()

        if (-not $seen.Add($entry.File.BaseName) -or $Builtin.Contains($entry.File.Name)) {
            continue
        }

        [pscustomobject]@{ File = $entry.File }

        foreach ($namespace in $entry.Using) {
            $owners = $null

            if (-not $byNamespace.TryGetValue($namespace, [ref]$owners)) {
                $text = "'$($entry.File.Name)' uses namespace '$namespace', which no .admx file in the " +
                "central store at '$StorePath' defines"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
            }

            if ($owners.Count -gt 1) {
                $both = ($owners | ForEach-Object -Process { "'$($_.Name)'" }) -join ' and '
                $text = "'$($entry.File.Name)' uses namespace '$namespace', which $both in the central " +
                "store at '$StorePath' both define"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
            }

            $queue.Enqueue($byName[$owners[0].BaseName])
        }
    }
}

# The lower-case SHA-256 of a file's bytes.
$script:ExtraAdmxHash = {
    [CmdletBinding()]
    param ([string]$FilePath)

    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}


function Set-ExtraAdmx {
    <#
        .SYNOPSIS
            Copies the ADMX files a set of GPO blueprints needs, and that Windows lacks, into a
            folder shaped like a central store.

        .DESCRIPTION
            Copies each named .admx file of the store, with its en-US .adml file, into the folder:
            the .admx file at the top, the .adml file in en-US below it. Every file a copied file's
            using elements name, by the namespace its policyNamespaces target defines, is copied
            too, and so on for each file reached. A file every clean Windows install holds (the
            built-in ADMX list shipped with the module, matched by file name ignoring case) is not
            copied, nor followed.

            A file already in the folder with the same bytes is left and not listed. Emits one
            GpoHammer.ImportFile per file written (Path, in full; Kind admx or adml; Action
            Written): each .admx file and then its .adml file, by file name, ordinal ignoring case.

            Refused with a GpoHammerException, Category Precondition, before anything is written:
            a store that does not exist; a name the store has no .admx file for; a using element
            no store file defines, or two files define; a copied file with no en-US .adml file in
            the store; or a file already in the folder with other bytes.

        .PARAMETER Path
            The folder to copy into, extra-admx beside the blueprints. Created when missing.

        .PARAMETER Source
            The central store to copy from, a folder holding .admx files and an en-US folder.

        .PARAMETER Name
            The .admx files to copy, by base name (chrome for chrome.admx), found ignoring case.

        .EXAMPLE
            $written = Set-ExtraAdmx -Path 'C:\repos\gpo\extra-admx' -Source $store -Name 'chrome'

            Copies chrome.admx, en-US\chrome.adml and the files they use that Windows lacks.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.ImportFile')]
    param (
        # The folder to copy into.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The central store to copy from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Source,

        # The .admx base names to copy.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        if (-not (Test-Path -LiteralPath $Source -PathType Container)) {
            $text = "No central store at '$Source'"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
        }

        $root = (Resolve-Path -LiteralPath $Source).ProviderPath
        $builtin = & $script:ExtraAdmxBuiltin -ListPath $script:ExtraAdmxBuiltinPath
        $chosen = [System.Collections.Generic.List[object]]::new()
        $needed = @(& $script:ExtraAdmxClosure -StorePath $root -AdmxName $Name -Builtin $builtin)
        $chosen.AddRange([object[]]$needed)
        $chosen.Sort([System.Comparison[object]] {
                param ($a, $b)
                [string]::Compare($a.File.BaseName, $b.File.BaseName, [System.StringComparison]::OrdinalIgnoreCase)
            })

        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $adml = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
        $languageDir = @(Get-ChildItem -LiteralPath $root -Directory |
                Where-Object -FilterScript { $_.Name -eq $script:ExtraAdmxLanguage })

        if ($languageDir.Count -gt 0) {
            foreach ($file in Get-ChildItem -LiteralPath $languageDir[0].FullName -Filter '*.adml' -File) {
                $adml[$file.BaseName] = $file
            }
        }

        $rows = [System.Collections.Generic.List[object]]::new()

        foreach ($entry in $chosen) {
            if (-not $adml.ContainsKey($entry.File.BaseName)) {
                $text = "'$($entry.File.Name)' has no $script:ExtraAdmxLanguage ADML file " +
                "('$($entry.File.BaseName).adml') in the central store at '$root'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
            }

            $languageFile = $adml[$entry.File.BaseName]
            $rows.Add([pscustomobject]@{
                    From = $entry.File.FullName
                    To   = [System.IO.Path]::Combine($full, $entry.File.Name)
                    Kind = 'admx'
                })
            $rows.Add([pscustomobject]@{
                    From = $languageFile.FullName
                    To   = [System.IO.Path]::Combine($full, $script:ExtraAdmxLanguage, $languageFile.Name)
                    Kind = 'adml'
                })
        }

        $toWrite = [System.Collections.Generic.List[object]]::new()
        $clashes = [System.Collections.Generic.List[string]]::new()

        foreach ($row in $rows) {
            if (-not [System.IO.File]::Exists($row.To)) {
                $toWrite.Add($row)
            } else {
                $held = & $script:ExtraAdmxHash -FilePath $row.To

                if ($held -ne (& $script:ExtraAdmxHash -FilePath $row.From)) {
                    $clashes.Add("'$($row.To)'")
                }
            }
        }

        if ($clashes.Count -gt 0) {
            $text = "The folder already holds $($clashes -join ', ') with bytes other than the central store's " +
            "at '$root'; a file there is never replaced, so remove it or bring the two versions together"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ExtraAdmxAdr)
        }

        foreach ($row in $toWrite) {
            if ($PSCmdlet.ShouldProcess($row.To, "Copy '$($row.From)'")) {
                $null = New-Item -Path ([System.IO.Path]::GetDirectoryName($row.To)) -ItemType Directory -Force
                [System.IO.File]::Copy($row.From, $row.To, $false)
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.ImportFile'
                    Path       = $row.To
                    Kind       = $row.Kind
                    Action     = 'Written'
                }
            }
        }
    }
}
