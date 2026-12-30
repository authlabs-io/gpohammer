# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Making a central store - decision 591 item 3. The SYSVOL and machine-folder work behind
# Set-CentralStore (src/cli/CentralStore.ps1): make the domain's central store on the PDC emulator (or
# the DC named in its place, ADR-0005) from this machine's PolicyDefinitions when there is none, then add
# each Extra ADMX file the store lacks. A store file is never replaced, and a template whose target
# namespace another store file defines is refused before anything is written, as the store would no
# longer load. The loader of a store is src/engine/CentralStore.ps1; this file's names start
# CentralStoreSet, and it exports no function.

$script:CentralStoreSetAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:CentralStoreSetLanguage = 'en-US'

# This machine's own templates, which a new store is made from. A spec points it at TestDrive.
$script:CentralStoreSetMachine = [System.IO.Path]::Combine(
    [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::Windows), 'PolicyDefinitions')

# The templates a folder shaped like a store holds: each .admx file at its top and each .adml file in its
# en-US folder, the folder found ignoring case, hidden files included. Emits one object per file: Name,
# the file name; Kind, admx or adml; From, its full path; Relative, its place in a store. A folder that
# does not exist, or has no en-US folder, holds none (or no .adml files).
$script:CentralStoreSetList = {
    [CmdletBinding()]
    param ([string]$Folder)

    if (Test-Path -LiteralPath $Folder -PathType Container) {
        foreach ($file in Get-ChildItem -LiteralPath $Folder -Filter '*.admx' -File -Force) {
            [pscustomobject]@{ Name = $file.Name; Kind = 'admx'; From = $file.FullName; Relative = $file.Name }
        }

        $languageDir = @(Get-ChildItem -LiteralPath $Folder -Directory -Force |
                Where-Object -FilterScript { $_.Name -eq $script:CentralStoreSetLanguage })

        if ($languageDir.Count -gt 0) {
            foreach ($file in Get-ChildItem -LiteralPath $languageDir[0].FullName -Filter '*.adml' -File -Force) {
                [pscustomobject]@{
                    Name     = $file.Name
                    Kind     = 'adml'
                    From     = $file.FullName
                    Relative = [System.IO.Path]::Combine($script:CentralStoreSetLanguage, $file.Name)
                }
            }
        }
    }
}

# Refuses, Precondition, when an .admx file to add defines a target namespace that another file defines:
# one the store holds, or another one to add. Every clash is named, each file by its full path. Held and
# Adding are CentralStoreSetList's .admx entries. A file with no target namespace is not compared.
$script:CentralStoreSetClash = {
    [CmdletBinding()]
    param ([string]$StorePath, [object[]]$Held, [object[]]$Adding)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $owners = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
    $targets = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

    foreach ($entry in @($Held) + @($Adding)) {
        $namespace = (& $script:ExtraAdmxNamespace -AdmxPath $entry.From).Target
        $targets[$entry.From] = $namespace

        if ($namespace.Length -gt 0) {
            if (-not $owners.ContainsKey($namespace)) {
                $owners[$namespace] = [System.Collections.Generic.List[string]]::new()
            }

            $owners[$namespace].Add($entry.From)
        }
    }

    $clashes = [System.Collections.Generic.List[string]]::new()

    foreach ($entry in $Adding) {
        $namespace = $targets[$entry.From]

        if ($namespace.Length -gt 0 -and $owners[$namespace].Count -gt 1) {
            $others = @($owners[$namespace] | Where-Object -FilterScript { $_ -ne $entry.From } |
                    ForEach-Object -Process { "'$_'" })
            $clashes.Add("'$($entry.From)' defines namespace '$namespace', which $($others -join ' and ') " +
                'also defines')
        }
    }

    if ($clashes.Count -gt 0) {
        $text = 'A central store loads only when each namespace is defined once, so nothing was written to ' +
        "'$StorePath': $($clashes -join '; '). Leave one of each pair out of the files to add"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreSetAdr)
    }
}

# Refuses, Precondition, an .admx file of the extra ADMX folder with no .adml file of the same base name in
# its en-US folder, every missing path named, as Set-ExtraAdmx refuses one. Extra is CentralStoreSetList's
# entries for the folder.
$script:CentralStoreSetPaired = {
    [CmdletBinding()]
    param ([string]$ExtraFolder, [object[]]$Extra)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $languageNames = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

    foreach ($entry in $Extra) {
        if ($entry.Kind -ceq 'adml') {
            $null = $languageNames.Add($entry.Name)
        }
    }

    $missing = [System.Collections.Generic.List[string]]::new()

    foreach ($entry in $Extra) {
        $wanted = [System.IO.Path]::GetFileNameWithoutExtension($entry.Name) + '.adml'

        if ($entry.Kind -ceq 'admx' -and -not $languageNames.Contains($wanted)) {
            $wantedPath = [System.IO.Path]::Combine($ExtraFolder, $script:CentralStoreSetLanguage, $wanted)
            $missing.Add("'$wantedPath'")
        }
    }

    if ($missing.Count -gt 0) {
        $text = "The extra ADMX folder '$ExtraFolder' lacks $($missing -join ', '): each template needs its " +
        "$script:CentralStoreSetLanguage language file beside it, so nothing was written"
        throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreSetAdr)
    }
}

# Set-CentralStore's work on one central store, StorePath, on the PDC emulator or the DC named in its place
# (ADR-0005). With no store, makes it from this machine's templates (CentralStoreSetMachine); then adds each
# file of ExtraFolder ('' for none) the store lacks, matched by name ignoring case, the machine's first. A
# store file is never replaced. The .admx files are written before the .adml files, each group by name;
# en-US is made when missing. Emits one object: Outcome, Created (there was no store), Extended or
# Unchanged; File, one GpoHammer.ImportFile per file written (Path, in the store; Kind; Action Written).
# Under -WhatIf, the planned Outcome and no file.
#
# Refused, Precondition, before anything is written: an ExtraFolder that does not exist; an extra .admx
# file with no en-US .adml file beside it; no store and no machine folder; an .admx file that is not
# readable; an .admx file to add whose target namespace another file defines (CentralStoreSetClash).
$script:CentralStoreSetWrite = {
    [CmdletBinding(SupportsShouldProcess)]
    param ([string]$StorePath, [string]$ExtraFolder)

    $offered = [System.Collections.Generic.List[object]]::new()
    $extra = [object[]]@()

    if ($ExtraFolder.Length -gt 0) {
        if (-not (Test-Path -LiteralPath $ExtraFolder -PathType Container)) {
            $text = "The extra ADMX folder '$ExtraFolder' does not exist"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreSetAdr)
        }

        $extra = [object[]]@(& $script:CentralStoreSetList -Folder $ExtraFolder)
        & $script:CentralStoreSetPaired -ExtraFolder $ExtraFolder -Extra $extra
    }

    $hasStore = Test-Path -LiteralPath $StorePath -PathType Container
    $held = @(if ($hasStore) { & $script:CentralStoreSetList -Folder $StorePath })

    if (-not $hasStore) {
        $machine = $script:CentralStoreSetMachine

        if (-not (Test-Path -LiteralPath $machine -PathType Container)) {
            $text = "The domain has no central store at '$StorePath', and this machine has no '$machine' " +
            'to make one from'
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreSetAdr)
        }

        $offered.AddRange([object[]]@(& $script:CentralStoreSetList -Folder $machine))
    }

    $offered.AddRange($extra)

    # Never replace: a name the store holds, or one offered before (the machine's first), is skipped.
    $taken = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in $held) {
        $null = $taken.Add($entry.Relative)
    }

    $adding = [System.Collections.Generic.List[object]]::new()

    foreach ($entry in $offered) {
        if ($taken.Add($entry.Relative)) {
            $adding.Add($entry)
        }
    }

    $addingAdmx = @($adding | Where-Object -FilterScript { $_.Kind -ceq 'admx' })

    if ($addingAdmx.Count -gt 0) {
        $heldAdmx = @($held | Where-Object -FilterScript { $_.Kind -ceq 'admx' })
        & $script:CentralStoreSetClash -StorePath $StorePath -Held $heldAdmx -Adding $addingAdmx
    }

    $adding.Sort([System.Comparison[object]] {
            param ($a, $b)

            $byKind = [int]($a.Kind -ceq 'adml') - [int]($b.Kind -ceq 'adml')

            if ($byKind -ne 0) {
                $byKind
            } else {
                [string]::Compare($a.Name, $b.Name, [System.StringComparison]::OrdinalIgnoreCase)
            }
        })

    $outcome = 'Unchanged'

    if (-not $hasStore) {
        $outcome = 'Created'
    } elseif ($adding.Count -gt 0) {
        $outcome = 'Extended'
    }

    $files = [System.Collections.Generic.List[object]]::new()

    foreach ($entry in $adding) {
        $target = [System.IO.Path]::Combine($StorePath, $entry.Relative)

        if ($PSCmdlet.ShouldProcess($target, "Copy '$($entry.From)'")) {
            $null = New-Item -Path ([System.IO.Path]::GetDirectoryName($target)) -ItemType Directory -Force
            # Overwrite false: a file that appeared since the store was read is still never replaced.
            [System.IO.File]::Copy($entry.From, $target, $false)
            $files.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.ImportFile'
                    Path       = $target
                    Kind       = $entry.Kind
                    Action     = 'Written'
                })
        }
    }

    [pscustomobject]@{ Outcome = $outcome; File = [object[]]$files.ToArray() }
}
