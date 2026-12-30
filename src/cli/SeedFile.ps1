# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# New-SeedFile (project decision 586): writes a starter seed file from a folder of GPO blueprints, for a
# person to fill in and commit. A module command, no CLI mode. The reader of a seed file is
# adapters/SeedFile.ps1; the names here carry the prefix SeedFileNew.

$script:SeedFileNewAdr = 'docs/adr/0003-declaration-model.md'
$script:SeedFileNewHint = '^<(group|user|computer|value|file)>$'

# A scalar as YAML single-quoted text, a quote doubled, on one line.
$script:SeedFileNewQuote = {
    [CmdletBinding()]
    param ([string]$Text)

    "'" + ($Text -replace '[\r\n]+', ' ').Replace("'", "''") + "'"
}

# A comment's text on one line.
$script:SeedFileNewOneLine = {
    [CmdletBinding()]
    param ([string]$Text)

    $Text -replace '[\r\n]+', ' '
}

# A variable name: lower case, each run of characters other than a-z0-9 one '_', '_' trimmed.
$script:SeedFileNewVariable = {
    [CmdletBinding()]
    param ([string]$Text)

    (& $script:DefinitionNameNormal -Text $Text).Replace('-', '_')
}

# The name for a variable of one source: the base name, or the base with _2, _3 when another source
# already holds it. Taken is name to source key.
$script:SeedFileNewAllocate = {
    [CmdletBinding()]
    param ([object]$Taken, [string]$Base, [string]$Key)

    $count = 1
    $candidate = $Base

    while ($Taken.ContainsKey($candidate) -and -not [string]::Equals($Taken[$candidate], $Key, 'Ordinal')) {
        $count++
        $candidate = $Base + '_' + $count
    }

    $Taken[$candidate] = $Key
    $candidate
}

# Every blueprint of the folder read, in ordinal file-name order, as { File, Stem, Blueprint }; all
# faults are collected and refused together.
$script:SeedFileNewRead = {
    [CmdletBinding()]
    param ([string]$Folder, [string]$Destination)

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        $text = "'$Folder' is not a folder; New-SeedFile reads the GPO blueprints in it"
        throw [GpoHammerException]::new($text, 'Precondition', $script:SeedFileNewAdr)
    }

    # A seed file's blueprint: path is '<folder>/<file>.yaml' of these characters only.
    $folderName = Split-Path -Path $Folder -Leaf

    if ($folderName -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9._-]*$') {
        $text = "'$folderName' cannot be a seed file's blueprint folder: use letters, digits, '.', '_' and '-'" +
        ' only, and do not start with a dot'
        throw [GpoHammerException]::new($text, 'Precondition', $script:SeedFileNewAdr)
    }

    $files = [System.Collections.Generic.List[object]]::new()

    foreach ($file in Get-ChildItem -LiteralPath $Folder -File) {
        if ($file.Extension -ceq '.yaml') {
            $files.Add($file)
        }
    }

    if ($files.Count -eq 0) {
        $text = "'$Folder' holds no GPO blueprint (*.yaml); there is nothing to make a seed file from"
        throw [GpoHammerException]::new($text, 'Precondition', $script:SeedFileNewAdr)
    }

    if (Test-Path -LiteralPath $Destination) {
        $text = "'$Destination' exists; New-SeedFile does not overwrite a file. Remove it or name another"
        throw [GpoHammerException]::new($text, 'Precondition', $script:SeedFileNewAdr)
    }

    $files.Sort([System.Comparison[object]] {
            param ($left, $right)
            [string]::CompareOrdinal($left.Name, $right.Name)
        })

    $read = [System.Collections.Generic.List[object]]::new()
    $faults = [System.Collections.Generic.List[string]]::new()

    foreach ($file in $files) {
        if ($file.Name -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9._-]*\.yaml$') {
            $nameFault = "'$($file.Name)' cannot be named in a seed file: rename it to letters, digits," +
            " '.', '_' and '-'"
            $faults.Add($nameFault)
            continue
        }

        try {
            $blueprint = Get-GpoBlueprint -Path $file.FullName
            $stem = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
            $read.Add([pscustomobject]@{ File = $file.Name; Stem = $stem; Blueprint = $blueprint })
        } catch [GpoHammerException] {
            $faults.Add($_.Exception.Message)
        }
    }

    if ($faults.Count -gt 0) {
        $text = "No seed file written: $($faults.Count) of $($files.Count) blueprints refused.`n" +
        ($faults -join "`n")
        throw [GpoHammerException]::new($text, 'Schema', $script:SeedFileNewAdr)
    }

    , $read.ToArray()
}

# How a placeholder is written: Kind is bare (copied as it is), shared (a principal of another domain,
# one variable for every blueprint, with Key and Base), own (a variable of its blueprint) or cert.
$script:SeedFileNewForm = {
    [CmdletBinding()]
    param ([string]$Name, [object]$Value)

    $kind = $Name -creplace '[0-9]+$', ''
    $text = if ($Value -is [System.Collections.IDictionary]) { [string]$Value['file'] } else { [string]$Value }

    $form = 'bare'
    $key = ''
    $base = ''

    if ($kind -ceq 'cert') {
        $form = 'cert'
    } elseif ($kind -ceq 'value' -or $text -cmatch $script:SeedFileNewHint) {
        $form = 'own'
    } elseif ($text.Contains('\')) {
        $form = 'shared'
        $base = & $script:SeedFileNewVariable -Text ($kind + '_' + $text)
        $key = 'p|' + $base
    }

    [pscustomobject]@{ Kind = $form; Shared = ($form -ceq 'shared'); Key = $key; Base = $base }
}

# One blueprint's gpos entry: its comment and YAML lines added to Line, and the entry's ordered map
# returned. Taken is the variable names given so far, SharedBy the blueprints naming each shared one.
$script:SeedFileNewEntry = {
    [CmdletBinding()]
    param ([object]$Item, [string]$FolderName, [object]$Taken, [object]$SharedBy, [object]$Line)

    $stem = $Item.Stem
    $blueprint = $Item.Blueprint
    $variable = @{}

    foreach ($pair in $blueprint.Placeholders.GetEnumerator()) {
        $form = & $script:SeedFileNewForm -Name $pair.Key -Value $pair.Value
        $own = $stem + '_' + $pair.Key

        if ($form.Kind -ceq 'shared') {
            $variable[$pair.Key] = & $script:SeedFileNewAllocate -Taken $Taken -Base $form.Base -Key $form.Key
        } elseif ($form.Kind -ceq 'own') {
            $ownBase = & $script:SeedFileNewVariable -Text $own
            $variable[$pair.Key] = & $script:SeedFileNewAllocate -Taken $Taken -Base $ownBase -Key ('b|' + $own)
        } elseif ($form.Kind -ceq 'cert') {
            $fileBase = & $script:SeedFileNewVariable -Text ($own + '_file')
            $thumbBase = & $script:SeedFileNewVariable -Text ($own + '_thumbprint')
            $variable[$pair.Key] = [pscustomobject]@{
                File       = & $script:SeedFileNewAllocate -Taken $Taken -Base $fileBase -Key ('b|' + $own + '|f')
                Thumbprint = & $script:SeedFileNewAllocate -Taken $Taken -Base $thumbBase -Key ('b|' + $own + '|t')
            }
        }
    }

    # A ${valueNN} in the name is not a seed file's to hold: it becomes that value's variable.
    $name = [string]$blueprint.Name

    foreach ($pair in $variable.GetEnumerator()) {
        $name = $name.Replace('${' + $pair.Key + '}', '{{ ' + $pair.Value + ' }}')
    }

    $quote = $script:SeedFileNewQuote
    $oneLine = $script:SeedFileNewOneLine
    $placeholders = [ordered]@{}
    $Line.Add('  - blueprint: ' + (& $quote -Text ($FolderName + '/' + $Item.File)))
    $Line.Add('    name: ' + (& $quote -Text $name))

    if ($blueprint.Placeholders.Count -eq 0) {
        $Line.Add('    # This blueprint has no placeholders.')
        $Line.Add('    placeholders: {}')
    } else {
        $Line.Add('    placeholders:')
    }

    foreach ($pair in $blueprint.Placeholders.GetEnumerator()) {
        $form = & $script:SeedFileNewForm -Name $pair.Key -Value $pair.Value
        $note = $blueprint.PlaceholderNote[$pair.Key]
        $header = if ($pair.Value -is [System.Collections.IDictionary]) {
            $certHeader = [string]$pair.Value['file']

            if ($pair.Value.Contains('thumbprint')) {
                $certHeader += ', thumbprint ' + $pair.Value['thumbprint']
            }

            $certHeader
        } else {
            [string]$pair.Value
        }

        if ($form.Shared) {
            $others = @($SharedBy[$form.Key] | Where-Object -FilterScript { $_ -cne $stem })

            if ($others.Count -gt 0) {
                $header += ' (also in: ' + ($others -join ', ') + ')'
            }
        }

        $Line.Add('      # Header: ' + (& $oneLine -Text $header))

        if ($null -ne $note -and -not [string]::IsNullOrEmpty($note.Description)) {
            $Line.Add('      # Description: ' + (& $oneLine -Text $note.Description))
        }

        if ($null -ne $note -and @($note.UsedAt).Count -gt 0) {
            $Line.Add('      # Used at: ' + (& $oneLine -Text (@($note.UsedAt) -join ', ')))
        }

        if ($form.Kind -ceq 'bare') {
            $placeholders[$pair.Key] = [string]$pair.Value
            $Line.Add('      ' + $pair.Key + ': ' + (& $quote -Text $placeholders[$pair.Key]))
        } elseif ($form.Kind -ceq 'cert') {
            $fileText = '{{ ' + $variable[$pair.Key].File + ' }}'
            $thumbText = '{{ ' + $variable[$pair.Key].Thumbprint + ' }}'
            $placeholders[$pair.Key] = [ordered]@{ file = $fileText; thumbprint = $thumbText }
            $Line.Add('      ' + $pair.Key + ':')
            $Line.Add('        file: ' + (& $quote -Text $fileText))
            $Line.Add('        thumbprint: ' + (& $quote -Text $thumbText))
        } else {
            $placeholders[$pair.Key] = '{{ ' + $variable[$pair.Key] + ' }}'
            $Line.Add('      ' + $pair.Key + ': ' + (& $quote -Text $placeholders[$pair.Key]))
        }
    }

    [ordered]@{ blueprint = $FolderName + '/' + $Item.File; name = $name; placeholders = $placeholders }
}

function New-SeedFile {
    <#
        .SYNOPSIS
            Writes a starter seed file from a folder of GPO blueprints.

        .DESCRIPTION
            Reads each *.yaml file in the folder (not its subfolders), in file-name order,
            with Get-GpoBlueprint, and writes a seed file with one gpos entry per blueprint. Above
            each placeholder, comments copy the blueprint's header: its value, its description and
            where it is used, and the other blueprints that name the same principal.

            A group, user or computer the header names bare is copied as it is: it means the domain
            the seed runs in. A principal with a domain in front is another domain's: it becomes one
            variable, shared by every blueprint naming it, such as {{ group_root_domain_admins }}. A
            redacted hint, a value and a certificate become variables of their blueprint, such as
            {{ clients_value01 }}. Two different sources that give one name get _2, _3 in reading order.
            Fill each variable by template, or write the value in its place: Seed refuses a file that
            still holds one.

            The file is UTF-8 with LF line ends and no byte order mark, ending with linkOrders: [] and
            a commented example. Each blueprint path is written as the folder's name and the file's
            name, so keep the blueprints folder beside policy/.

            Emits one GpoHammer.SeedFile: Path, the file; Gpo, one ordered map per gpos entry written;
            and LinkOrder, empty. Under -WhatIf nothing is written.

            Refused with a GpoHammerException, Category Precondition, when the folder is missing or holds
            no blueprint, or the destination exists; nothing is written. Category Schema when a blueprint
            is refused: the message lists the faults of each one.

        .PARAMETER BlueprintPath
            The folder of GPO blueprints. A relative path is taken from the current location.

        .PARAMETER Destination
            The seed file to write. It must not exist; a missing folder is made.

        .EXAMPLE
            New-SeedFile -BlueprintPath '.\blueprints' -Destination '.\seed.yaml'

            Writes seed.yaml with an entry for each blueprint in .\blueprints.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.SeedFile')]
    param (
        # The folder of GPO blueprints.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$BlueprintPath,

        # The seed file to write.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Destination
    )

    process {
        $folder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BlueprintPath)
        $target = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        $folderName = [System.IO.Path]::GetFileName($folder.TrimEnd('\', '/'))
        $items = [object[]](& $script:SeedFileNewRead -Folder $folder -Destination $target)

        # Which blueprints name each principal of another domain, by its source key.
        $sharedBy = @{}

        foreach ($item in $items) {
            foreach ($pair in $item.Blueprint.Placeholders.GetEnumerator()) {
                $form = & $script:SeedFileNewForm -Name $pair.Key -Value $pair.Value
                if ($form.Shared) {
                    if (-not $sharedBy.ContainsKey($form.Key)) {
                        $sharedBy[$form.Key] = [System.Collections.Generic.List[string]]::new()
                    }

                    if (-not $sharedBy[$form.Key].Contains($item.Stem)) {
                        $sharedBy[$form.Key].Add($item.Stem)
                    }
                }
            }
        }

        $taken = @{}
        $lines = [System.Collections.Generic.List[string]]::new()
        $entries = [System.Collections.Generic.List[object]]::new()
        $lines.Add("# Starter seed file made by New-SeedFile from the blueprints in '$folderName'.")
        $lines.Add('# A group, user or computer name written bare means the domain the seed runs in;' +
            ' a name with a')
        $lines.Add('# domain in front belongs to that domain. Fill each variable in double braces,' +
            ' or write a value.')
        $lines.Add('# Seed refuses a file that still holds a variable in double braces, so an unfilled one fails.')
        $lines.Add('kind: seed')
        $lines.Add('gpos:')

        foreach ($item in $items) {
            $entryArgs = @{
                Item = $item; FolderName = $folderName; Taken = $taken; SharedBy = $sharedBy; Line = $lines
            }
            $entries.Add((& $script:SeedFileNewEntry @entryArgs))
        }

        $first = New-DefinitionName -Name ([string]$items[0].Blueprint.Name)
        $lines.Add('linkOrders: []')
        $lines.Add('# Link orders, once the GPOs above are right. A scope is an OU or the domain head; a site')
        $lines.Add('# is refused. Each gpo is a definition name made from a name above: lower case, each run')
        $lines.Add('# of other characters a hyphen. Links already on a scope are kept below these, and')
        $lines.Add('# blockInheritance left out keeps the scope''s value. ${domainDn} is filled from the domain.')
        $lines.Add('# linkOrders:')
        $lines.Add('#   - scope: ''OU=Workstations,${domainDn}''')
        $lines.Add('#     links:')
        $lines.Add("#       - { gpo: $first, enabled: true, noOverride: false }")
        $body = ($lines -join "`n") + "`n"

        if ($PSCmdlet.ShouldProcess($target, 'Write the starter seed file')) {
            $null = New-Item -ItemType Directory -Force -Path ([System.IO.Path]::GetDirectoryName($target))
            [System.IO.File]::WriteAllText($target, $body, [System.Text.UTF8Encoding]::new($false))
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SeedFile'
            Path       = $target
            Gpo        = [object[]]$entries.ToArray()
            LinkOrder  = [object[]]@()
        }
    }
}
