# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The GPO blueprint reader - project decision 119, PRD-0008, ADR-0003 rule 13.
#
# A GPO blueprint is not a declaration, so it has its own schema (src/schema/gpo-blueprint.schema.json),
# but it is parsed and checked by the declaration reader's own blocks (src/adapters/Declaration.ps1,
# which shares this module's script scope), as the bindings file is. The schema checks each slot's
# placeholder prefix: a principal slot takes group, user or computer, a certificate entry cert, and
# the header gives each prefix its kind of value. The checks below are the ones it cannot make.
#
# Pure: it reads one file and looks nothing up. Resolving placeholders is the import step's.

$script:GpoBlueprintAdr = 'docs/adr/0003-declaration-model.md'
$script:GpoBlueprintSchemaFile = 'schema/gpo-blueprint.schema.json'
$script:GpoBlueprintSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath $script:GpoBlueprintSchemaFile

$script:GpoBlueprintReader = [pscustomobject]@{
    Header = 'GPO blueprint failed validation'
    Adr    = $script:GpoBlueprintAdr
    Noun   = 'a GPO blueprint'
}

$script:GpoBlueprintName = '^(group|user|computer|value|cert)[0-9]{2,}$'
# The reserved placeholders for the domain's own names, which import fills from the target domain
# and the header never holds (decision 349). The engine keeps the same names.
$script:GpoBlueprintReservedName = @('domainNetBios', 'domainDns', 'domainDn')
$script:GpoBlueprintReference = '^\$\{(value[0-9]{2,}|' + ($script:GpoBlueprintReservedName -join '|') + ')\}'

# Where a malformed reference's text is cut, so a long value (an AppLocker rule) is not quoted whole.
$script:GpoBlueprintSnippet = 30

# The keys a blueprint principal holds one of, alone (the schema's blueprintPrincipal and, with
# name, blueprintTemplatePrincipal). No other map in a body holds one of them alone.
$script:GpoBlueprintPrincipalKey = @('placeholder', 'domainRid', 'sid')

# Each principal slot under a value of a body that passed the schema, as its segments, in the
# body's order: every map holding one principal key alone, wherever the GPO definition holds a
# principal (decision 343), so no list of slots is kept here.
$script:GpoBlueprintSlotUnder = {
    [CmdletBinding()]
    param ([object]$Value, [string[]]$Segment)

    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value.Count -eq 1 -and [string]@($Value.Keys)[0] -cin $script:GpoBlueprintPrincipalKey) {
            , $Segment
        } else {
            foreach ($pair in $Value.GetEnumerator()) {
                & $script:GpoBlueprintSlotUnder -Value $pair.Value -Segment ($Segment + [string]$pair.Key)
            }
        }
    } elseif ($Value -is [System.Collections.IList]) {
        for ($index = 0; $index -lt $Value.Count; $index++) {
            & $script:GpoBlueprintSlotUnder -Value $Value[$index] -Segment ($Segment + [string]$index)
        }
    }
}

# Each principal slot in a body that passed the schema, as its segments. The header holds text and
# certificate files, never a principal key alone, so it needs no skipping.
$script:GpoBlueprintPrincipalSlot = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($segment in @(& $script:GpoBlueprintSlotUnder -Value $Content -Segment @())) {
        , [string[]]$segment
    }
}

# Every string in a value, map keys included, that holds '${': its segments, whether it is a key,
# and its text.
$script:GpoBlueprintString = {
    [CmdletBinding()]
    param ([object]$Value, [string[]]$Segment)

    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($pair in $Value.GetEnumerator()) {
            $child = $Segment + [string]$pair.Key

            if (([string]$pair.Key).Contains('${')) {
                [pscustomobject]@{ Segment = $child; Key = $true; Text = [string]$pair.Key }
            }

            & $script:GpoBlueprintString -Value $pair.Value -Segment $child
        }
    } elseif ($Value -is [System.Collections.IList]) {
        for ($index = 0; $index -lt $Value.Count; $index++) {
            & $script:GpoBlueprintString -Value $Value[$index] -Segment ($Segment + [string]$index)
        }
    } elseif ($Value -is [string] -and $Value.Contains('${')) {
        [pscustomobject]@{ Segment = $Segment; Key = $false; Text = $Value }
    }
}

# Every placeholder the body names: Name, Segment and Key (where to report it), or, for a '${' that
# does not begin '${valueNN}' or a reserved placeholder, Name $null and the text that does not.
$script:GpoBlueprintUse = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($segment in @(& $script:GpoBlueprintPrincipalSlot -Content $Content)) {
        $principal = & $script:DeclarationValueAt -Content $Content -Segment $segment

        if ($principal.Contains('placeholder')) {
            $where = $segment + 'placeholder'
            [pscustomobject]@{ Name = $principal['placeholder']; Segment = $where; Key = $false; Text = $null }
        }
    }

    foreach ($side in 'computer', 'user') {
        $certificates = & $script:DeclarationValueAt -Content $Content -Segment @($side, 'certificates')

        if ($null -ne $certificates) {
            for ($index = 0; $index -lt $certificates.Count; $index++) {
                $where = @($side, 'certificates', [string]$index, 'placeholder')
                $name = $certificates[$index]['placeholder']
                [pscustomobject]@{ Name = $name; Segment = $where; Key = $false; Text = $null }
            }
        }
    }

    foreach ($pair in $Content.GetEnumerator()) {
        if ($pair.Key -eq 'placeholders') {
            continue
        }

        foreach ($found in @(& $script:GpoBlueprintString -Value $pair.Value -Segment @([string]$pair.Key))) {
            $at = $found.Text.IndexOf('${', [System.StringComparison]::Ordinal)

            while ($at -ge 0) {
                $rest = $found.Text.Substring($at)
                $match = [regex]::Match($rest, $script:GpoBlueprintReference)

                if ($match.Success) {
                    $name = $match.Groups[1].Value
                    $at += $match.Length
                } else {
                    $name = $null
                    $close = $rest.IndexOf('}')

                    if ($close -ge 0) {
                        $rest = $rest.Substring(0, $close + 1)
                    }

                    if ($rest.Length -gt $script:GpoBlueprintSnippet) {
                        $rest = $rest.Substring(0, $script:GpoBlueprintSnippet) + '...'
                    }

                    $at += 2
                }

                [pscustomobject]@{ Name = $name; Segment = $found.Segment; Key = $found.Key; Text = $rest }
                $at = $found.Text.IndexOf('${', $at, [System.StringComparison]::Ordinal)
            }
        }
    }
}

# Each file of a script folder's tree, at any depth (decision 628 item 5.4): Tree, the path inside the
# folder with backslashes to its bytes, sorted; and Link, each file or folder that is a reparse point,
# which is neither followed nor read.
$script:GpoBlueprintFolderTree = {
    [CmdletBinding()]
    param ([string]$Path)

    $tree = [ordered]@{}
    $link = [System.Collections.Generic.List[string]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push((Convert-Path -LiteralPath $Path))
    $root = $pending.Peek().TrimEnd('\') + '\'

    while ($pending.Count -gt 0) {
        $here = [System.IO.DirectoryInfo]::new($pending.Pop())

        foreach ($item in $here.EnumerateFileSystemInfos()) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $link.Add($item.FullName)
            } elseif ($item -is [System.IO.DirectoryInfo]) {
                $pending.Push($item.FullName)
            } else {
                $tree[$item.FullName.Substring($root.Length)] = [System.IO.File]::ReadAllBytes($item.FullName)
            }
        }
    }

    $sorted = [ordered]@{}

    foreach ($key in @($tree.Keys | Sort-Object -CaseSensitive)) {
        $sorted[$key] = $tree[$key]
    }

    [pscustomobject]@{ Tree = $sorted; Link = $link.ToArray() }
}

# Each script folder the body names, read beside the blueprint (decision 628 item 5): Folder, its tree by
# folder name, and Errors: a folder that does not exist, a link inside one, an entry whose name: is not a
# file in the tree, and two entries of one event whose name: shares a first part but whose folders differ.
$script:GpoBlueprintFolderRead = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $beside = Split-Path -Path $Path -Parent
    $read = [pscustomobject]@{
        Folder = [ordered]@{}
        Errors = [System.Collections.Generic.List[object]]::new()
    }
    $tried = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $owner = [System.Collections.Generic.Dictionary[string, string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $content = $Entry.Content
    $fail = {
        param ([string]$At, [string]$Message)
        $read.Errors.Add((& $script:DeclarationError -File 0 -Path $At -Line 0 -Column 0 -Message $Message))
    }

    foreach ($side in 'computer', 'user') {
        if (-not ($content.Contains($side) -and $content[$side].Contains('scripts'))) {
            continue
        }

        foreach ($scriptEvent in $content[$side]['scripts'].GetEnumerator()) {
            foreach ($list in $scriptEvent.Value.Values) {
                if ($list -isnot [System.Collections.IList]) {
                    continue
                }

                foreach ($one in $list) {
                    if (-not $one.Contains('folder')) {
                        continue
                    }

                    $name = [string]$one['folder']
                    $folderPath = Join-Path -Path $beside -ChildPath $name

                    if ($tried.Add($name)) {
                        if (Test-Path -LiteralPath $folderPath -PathType Container) {
                            $found = & $script:GpoBlueprintFolderTree -Path $folderPath
                            $read.Folder[$name] = $found.Tree

                            foreach ($linked in $found.Link) {
                                $message = "script folder '$name' holds a link, which is not followed or read"
                                & $fail -At $linked -Message $message
                            }
                        } else {
                            $message = "script folder '$name', which the blueprint names, does not exist"
                            & $fail -At $folderPath -Message $message
                        }
                    }

                    $segment = @(([string]$one['name']) -split '\\')
                    $rest = ($segment | Select-Object -Skip 1) -join '\'

                    if ($read.Folder.Contains($name) -and ($segment.Count -lt 2 -or
                            -not $read.Folder[$name].Contains($rest))) {
                        $message = "script '$($one['name'])', which the blueprint names, is not a file in the" +
                        " folder '$name'"
                        & $fail -At $folderPath -Message $message
                    }

                    $key = "$side\$($scriptEvent.Key)\$($segment[0])"

                    if ($owner.ContainsKey($key) -and $owner[$key] -ne $name) {
                        $message = "script '$($one['name'])' stores '$($segment[0])' in $($scriptEvent.Key)" +
                        " from the folder '$name', which another entry stores from '$($owner[$key])';" +
                        ' one folder in the GPT holds one repo folder'
                        & $fail -At $folderPath -Message $message
                    } elseif (-not $owner.ContainsKey($key)) {
                        $owner[$key] = $name
                    }
                }
            }
        }
    }

    $read
}

# Each script file the body names, read beside the blueprint (decision 350 item 4): ScriptFile, its
# bytes by file name, and Errors, a record at each name whose file is missing.
$script:GpoBlueprintScriptRead = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $folder = Split-Path -Path $Path -Parent
    $read = [pscustomobject]@{
        ScriptFile = [ordered]@{}
        Errors     = [System.Collections.Generic.List[object]]::new()
    }

    foreach ($name in @(& $script:BlueprintScriptName -Content $Entry.Content)) {
        $scriptPath = Join-Path -Path $folder -ChildPath $name

        if (Test-Path -LiteralPath $scriptPath -PathType Leaf) {
            $read.ScriptFile[$name] = [System.IO.File]::ReadAllBytes((Convert-Path -LiteralPath $scriptPath))
        } else {
            $read.Errors.Add((& $script:DeclarationError -File 0 -Path $scriptPath -Line 0 -Column 0 -Message (
                        "script file '$name', which the blueprint names, does not exist")))
        }
    }

    $read
}

# Each placeholder a script file names, ${valueNN} or a reserved one, as Name, Line and Column; any
# other '${' is the script's own (decision 350 item 3).
$script:GpoBlueprintScriptUse = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $text = (& $script:BlueprintScriptText -Byte $Byte).Text
    $pattern = $script:GpoBlueprintReference.TrimStart('^')

    foreach ($match in [regex]::Matches($text, $pattern)) {
        $lineStart = 0

        if ($match.Index -gt 0) {
            $lineStart = $text.LastIndexOf("`n", $match.Index - 1) + 1
        }

        [pscustomobject]@{
            Name   = $match.Groups[1].Value
            Line   = & $script:BlueprintLine -Text $text -Index $match.Index
            Column = $match.Index - $lineStart + 1
        }
    }
}

# The checks the schema cannot make, for a file that passed it: a header name that is not a
# placeholder name, a '${' that does not begin '${valueNN}' or a reserved placeholder, a body use
# with no header entry, and a header entry the body never uses (project decision 119 item 16). A
# reserved placeholder has no header entry (decision 349). A script file's placeholders are uses too
# (decision 350 item 4). Emits error records.
$script:GpoBlueprintCheck = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry, [System.Collections.IDictionary]$ScriptFile,
        [System.Collections.IDictionary]$ScriptFolder = ([ordered]@{}))

    $content = $Entry.Content
    $header = $content['placeholders']
    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $found = [System.Collections.Generic.List[object]]::new()
    $folder = Split-Path -Path $Path -Parent

    # A folder's text files are read as a loose script is; a binary is not read (decision 628 item 5).
    $scan = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in $ScriptFile.GetEnumerator()) {
        $scan.Add([pscustomobject]@{ Key = $pair.Key; Value = $pair.Value })
    }

    foreach ($one in $ScriptFolder.GetEnumerator()) {
        foreach ($file in $one.Value.GetEnumerator()) {
            if (-not (& $script:BlueprintScriptBinary -Byte $file.Value)) {
                $key = Join-Path -Path $one.Key -ChildPath $file.Key
                $scan.Add([pscustomobject]@{ Key = $key; Value = $file.Value })
            }
        }
    }

    foreach ($pair in $scan) {
        foreach ($use in @(& $script:GpoBlueprintScriptUse -Byte $pair.Value)) {
            if ($use.Name -cnotin $script:GpoBlueprintReservedName) {
                [void]$used.Add($use.Name)

                if (-not $header.Contains($use.Name)) {
                    $errorArgs = @{
                        File    = 0
                        Path    = Join-Path -Path $folder -ChildPath $pair.Key
                        Line    = $use.Line
                        Column  = $use.Column
                        Message = "placeholder '$($use.Name)' has no entry in placeholders"
                    }
                    & $script:DeclarationError @errorArgs
                }
            }
        }
    }

    foreach ($use in @(& $script:GpoBlueprintUse -Content $content)) {
        $location = & $script:DeclarationLocation -Content $content -Segment $use.Segment
        $message = $null

        if ($null -eq $use.Name) {
            $message = "${location}: '$($use.Text)' is not a placeholder; one inside a value is written"
            $message += ' ${valueNN}, such as ${value01}, or is ${domainNetBios}, ${domainDns} or ${domainDn}'
        } elseif ($use.Name -cnotin $script:GpoBlueprintReservedName) {
            [void]$used.Add($use.Name)

            if (-not $header.Contains($use.Name)) {
                $message = "${location}: placeholder '$($use.Name)' has no entry in placeholders"
            }
        }

        if ($null -ne $message) {
            $found.Add([pscustomobject]@{ Segment = $use.Segment; Key = $use.Key; Message = $message })
        }
    }

    foreach ($pair in $header.GetEnumerator()) {
        $name = [string]$pair.Key
        $segment = @('placeholders', $name)
        $location = & $script:DeclarationLocation -Content $content -Segment $segment

        if ($name -cnotmatch $script:GpoBlueprintName) {
            $message = "${location}: '$name' is not a placeholder name: group, user, computer, value or cert,"
            $message += ' then two or more digits, such as group01'
            $found.Add([pscustomobject]@{ Segment = $segment; Key = $true; Message = $message })
        } elseif (-not $used.Contains($name)) {
            $message = "${location}: placeholder '$name' is used nowhere in the body"
            $found.Add([pscustomobject]@{ Segment = $segment; Key = $true; Message = $message })
        }
    }

    foreach ($one in $found) {
        $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $one.Segment -Key $one.Key
        $errorArgs = @{
            File    = 0
            Path    = $Path
            Line    = $position.Line
            Column  = $position.Column
            Message = $one.Message
        }
        & $script:DeclarationError @errorArgs
    }
}

# Reads and checks one GPO blueprint, collecting every error (decision 420): emits Errors (error
# records, in the order found), Entry (its parse: Path, Root, Content; null when it does not parse) and
# ScriptFile. Text, where given, is read in place of the file's; script files are read beside Path.
$script:GpoBlueprintReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Text = $null)

    $parseArgs = @{ File = 0; Path = $Path; Reader = $script:GpoBlueprintReader; Text = $Text; Collect = $true }
    $one = & $script:DeclarationParse @parseArgs
    $errors = [System.Collections.Generic.List[object]]::new()
    $errors.AddRange([object[]]$one.Errors)
    $entry = $one.Read
    $scripts = $null
    $folders = $null

    if ($null -ne $entry) {
        $loaded = & $script:DeclarationSchemaLoad -Path $script:GpoBlueprintSchemaPath

        foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
            $errors.Add($record)
        }

        if ($errors.Count -eq 0) {
            $scripts = & $script:GpoBlueprintScriptRead -Path $Path -Entry $entry
            $errors.AddRange([object[]]$scripts.Errors)
            $folders = & $script:GpoBlueprintFolderRead -Path $Path -Entry $entry
            $errors.AddRange([object[]]$folders.Errors)
            $checkArgs = @{
                Path         = $Path
                Entry        = $entry
                ScriptFile   = $scripts.ScriptFile
                ScriptFolder = $folders.Folder
            }

            foreach ($record in @(& $script:GpoBlueprintCheck @checkArgs)) {
                $errors.Add($record)
            }
        }
    }

    $scriptFile = if ($null -ne $scripts) { $scripts.ScriptFile } else { [ordered]@{} }
    $scriptFolder = if ($null -ne $folders) { $folders.Folder } else { [ordered]@{} }
    [pscustomobject]@{
        Errors       = $errors.ToArray()
        Entry        = $entry
        ScriptFile   = $scriptFile
        ScriptFolder = $scriptFolder
    }
}

# Reads and checks one GPO blueprint, and emits its parse (Entry: Path, Root, Content) and ScriptFile.
# Any error refuses, every one listed.
$script:GpoBlueprintRead = {
    [CmdletBinding()]
    param ([string]$Path)

    $all = & $script:GpoBlueprintReadAll -Path $Path

    if ($all.Errors.Count -gt 0) {
        $sorted = @($all.Errors | Sort-Object -Property Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:GpoBlueprintReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:GpoBlueprintReader.Adr)
    }

    [pscustomobject]@{ Entry = $all.Entry; ScriptFile = $all.ScriptFile; ScriptFolder = $all.ScriptFolder }
}

# A GPO blueprint request (decision 421): a file asking for one import or one export, read like a
# blueprint against its kind's own schema, src/schema/<kind>.schema.json.
$script:GpoBlueprintRequestReader = [pscustomobject]@{
    Header = 'GPO blueprint request failed validation'
    Adr    = $script:GpoBlueprintAdr
    Noun   = 'a GPO blueprint request'
}

# Reads and checks one GPO blueprint request against Kind's schema (gpo-blueprint-import or
# gpo-blueprint-export), and emits its content. Any error refuses, every one listed.
$script:GpoBlueprintRequestRead = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Kind)

    $parseArgs = @{ File = 0; Path = $Path; Reader = $script:GpoBlueprintRequestReader; Collect = $true }
    $one = & $script:DeclarationParse @parseArgs
    $errors = [System.Collections.Generic.List[object]]::new()
    $errors.AddRange([object[]]$one.Errors)

    if ($null -ne $one.Read) {
        $schemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath "schema/$Kind.schema.json"
        $loaded = & $script:DeclarationSchemaLoad -Path $schemaPath

        foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $one.Read)) {
            $errors.Add($record)
        }
    }

    if ($errors.Count -gt 0) {
        $sorted = @($errors | Sort-Object -Property Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:GpoBlueprintRequestReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:GpoBlueprintRequestReader.Adr)
    }

    $one.Read.Content
}

# Splits a header that passed the schema into each placeholder's value and its note (decision 417):
# an entry is its value as text, or { value, description, usedAt }; a cert entry is { file,
# thumbprint, description, usedAt }. Emits Header (name to value, a cert's { file, thumbprint }) and
# Note (name to { Description, UsedAt }), both in the order written.
$script:GpoBlueprintHeaderRead = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Written)

    $header = [ordered]@{}
    $note = [ordered]@{}

    foreach ($pair in $Written.GetEnumerator()) {
        $value = $pair.Value
        $description = $null
        $usedAt = [string[]]@()

        if ($value -is [System.Collections.IDictionary]) {
            if ($value.Contains('description')) {
                $description = [string]$value['description']
            }
            if ($value.Contains('usedAt')) {
                $usedAt = [string[]]@($value['usedAt'])
            }

            if ($value.Contains('file')) {
                $certificate = [ordered]@{ file = $value['file'] }
                if ($value.Contains('thumbprint')) {
                    $certificate['thumbprint'] = $value['thumbprint']
                }
                $value = $certificate
            } else {
                $value = $value['value']
            }
        }

        $header[$pair.Key] = $value
        $note[$pair.Key] = [pscustomobject]@{ Description = $description; UsedAt = $usedAt }
    }

    [pscustomobject]@{ Header = $header; Note = $note }
}


function Get-GpoBlueprint {
    <#
        .SYNOPSIS
            Reads a GPO blueprint and validates it against src/schema/gpo-blueprint.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.GpoBlueprint: its Path, Name (the blueprint's name: field, the
            GPO's display name), Placeholders (the header, each placeholder to its value, in the
            order written; a cert's value is { file, thumbprint }), PlaceholderNote (each
            placeholder to its Description and UsedAt, as written in its entry, else $null and
            none) and Content (the values, as ConvertFrom-Yaml -Ordered reads them),
            ScriptFile (each script file the body names, read beside the blueprint, its bytes by
            file name) and ScriptFolder (each folder a folder: entry names, read beside the
            blueprint as a tree: the folder's name to each file's path inside it, with backslashes,
            to its bytes). Nothing is looked up: whether each placeholder resolves is
            the import step's.

            Any error refuses the read with one GpoHammerException, Category Schema, that lists
            each error as 'file:line:column  message', by position:
              - a file that does not exist, is empty, or holds more than one YAML document;
              - every schema error, reworded: a principal that is not exactly one of
                { placeholder }, { domainRid } (a fixed RID) and { sid } (a well-known SID, not a
                domain's); a placeholder whose prefix does not fit its slot (a principal takes
                group, user or computer, a certificate entry cert); a header entry whose value
                does not fit its prefix (a cert is { file, thumbprint, description, usedAt }, any
                other its value as text or { value, description, usedAt });
              - for a file that passes the schema: a header name that is not a placeholder name;
                a '${' that does not begin '${valueNN}'; a placeholder the body uses with no
                header entry, at each use; and a header entry the body never uses;
              - a script file the body names that does not exist beside the blueprint, and a
                ${valueNN} in a script file with no header entry, at its line and column there; a
                header entry a script file alone uses is used. Any other '${' in a script is its own;
              - for a folder: entry: a folder that does not exist beside the
                blueprint, a name: that is not a file in it, two entries of one event whose name:
                shares a first part but whose folders differ, a symbolic link or junction inside it
                (never followed), and a ${valueNN} with no header entry in any text file of it, at
                its line and column. A file holding a NUL byte and no UTF-16 BOM is a binary and is
                not read for placeholders.
            A YAML syntax error or duplicate key refuses at once, at YamlDotNet's position, and two
            keys differing only in case are an error at the later key.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12.

        .PARAMETER Path
            The GPO blueprint file. Errors name it as given.

        .EXAMPLE
            $blueprint = Get-GpoBlueprint -Path '.\share\tier0-restricted.yaml'

            Returns the blueprint, or refuses with every error in the file.
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoBlueprint')]
    param (
        # The GPO blueprint file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $read = & $script:GpoBlueprintRead -Path $Path
        $entry = $read.Entry
        $headerRead = & $script:GpoBlueprintHeaderRead -Written $entry.Content['placeholders']

        [pscustomobject]@{
            PSTypeName      = 'GpoHammer.GpoBlueprint'
            Path            = $Path
            Name            = $entry.Content['name']
            Placeholders    = $headerRead.Header
            PlaceholderNote = $headerRead.Note
            Content         = $entry.Content
            ScriptFile      = $read.ScriptFile
            ScriptFolder    = $read.ScriptFolder
        }
    }
}


function Set-GpoBlueprint {
    <#
        .SYNOPSIS
            Writes a GPO blueprint, its certificate and script files, and checks the blueprint reads
            back.

        .DESCRIPTION
            Writes the content as declaration text (Set-DeclarationText, comments included), UTF-8
            without a BOM, creating the file's folder, then each certificate file beside it under its
            own name, as PEM with LF line ends, as import writes one (project decision 118), then each
            script file beside it, its bytes as given (decision 350), then each script folder as a
            tree of its files beside it, each file's bytes as given. Then reads
            the blueprint back with Get-GpoBlueprint and emits what it read, one
            GpoHammer.GpoBlueprint (project decision 119 item 26.10).

            Refused with a GpoHammerException:
              - Precondition: any of the files already exists, every one listed, before anything is
                written (item 26.2), except a file -Replace names; two files to write share a name,
                ignoring case, a script folder's name being one; a link in a script folder -Replace
                names; or a file cannot be written;
              - Codec: content Set-DeclarationText refuses, or a blueprint that reads back
                differently from the content written, naming the first difference (an export bug;
                the files are left for inspection);
              - Schema: a blueprint Get-GpoBlueprint refuses (an export bug too).

        .PARAMETER Path
            The GPO blueprint file to write.

        .PARAMETER Content
            The blueprint's content, as ConvertTo-GpoBlueprint makes it.

        .PARAMETER CertificateFile
            Each certificate file to write beside the blueprint, by its file name, to its DER.

        .PARAMETER ScriptFile
            Each script file to write beside the blueprint, by its file name, to its bytes.

        .PARAMETER ScriptFolder
            Each script folder to write beside the blueprint, by its name, to its files: the path
            inside the folder, with backslashes, to its bytes. A folder name in -Replace replaces
            that folder whole: its files are written over, and a file it holds that the tree does
            not is removed, with any subfolder left empty. A link in such a folder is refused
            (Precondition), before anything is written.

        .PARAMETER Replace
            The file names, in the blueprint's folder, that may be written over: export's -Update
            names the blueprint and the files its earlier version names (decision 418). Matched
            ignoring case.

        .EXAMPLE
            $read = Set-GpoBlueprint -Path '.\share\tier1.yaml' -Content $content -CertificateFile @{}

            Writes the blueprint alone and returns it as read back.

        .LINK
            docs/decisions/0119-gpo-blueprints.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.GpoBlueprint')]
    param (
        # The GPO blueprint file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The blueprint's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Each certificate file's DER, by file name.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$CertificateFile,

        # Each script file's bytes, by file name.
        [System.Collections.IDictionary]$ScriptFile = @{},

        # Each script folder's files, by folder name, then by path inside it, to bytes.
        [System.Collections.IDictionary]$ScriptFolder = @{},

        # The file names that may be written over.
        [string[]]$Replace = @()
    )

    process {
        & $script:DeclarationYamlCheck

        $text = (Set-DeclarationText -Content $Content).Text
        $over = [System.Collections.Generic.HashSet[string]]::new([string[]]$Replace,
            [System.StringComparer]::OrdinalIgnoreCase)
        $folder = Split-Path -Path $Path -Parent
        $names = [string[]]@($CertificateFile.Keys)
        $scriptNames = [string[]]@($ScriptFile.Keys)
        $folderNames = [string[]]@($ScriptFolder.Keys)
        $beside = @($names) + @($scriptNames) + @($folderNames)
        $folderTarget = [System.Collections.Generic.List[object]]::new()

        foreach ($one in $folderNames) {
            foreach ($file in $ScriptFolder[$one].Keys) {
                $folderTarget.Add([pscustomobject]@{
                        Folder = $one
                        Path   = Join-Path -Path (Join-Path -Path $folder -ChildPath $one) -ChildPath $file
                        Byte   = [byte[]]$ScriptFolder[$one][$file]
                    })
            }
        }

        $targets = @($Path) + @($names + $scriptNames | ForEach-Object -Process {
                Join-Path -Path $folder -ChildPath $_
            }) + @($folderTarget | ForEach-Object -Process { $_.Path })
        $distinct = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        [void]$distinct.Add((Split-Path -Path $Path -Leaf))

        foreach ($one in $beside) {
            if (-not $distinct.Add($one)) {
                $message = "Two files to write beside the blueprint, or the blueprint itself, are named '$one'"
                throw [GpoHammerException]::new($message, 'Precondition', $script:GpoBlueprintAdr)
            }
        }

        $replaceable = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $folderTarget) {
            if ($over.Contains($one.Folder)) {
                [void]$replaceable.Add($one.Path)
            }
        }

        $existing = @($targets | Where-Object -FilterScript {
                (Test-Path -LiteralPath $_) -and -not $over.Contains((Split-Path -Path $_ -Leaf)) -and
                -not $replaceable.Contains($_)
            })

        if ($existing.Count -gt 0) {
            $message = "$($existing.Count) files already exist; export writes only new files:"

            if ($existing.Count -eq 1) {
                $message = '1 file already exists; export writes only new files:'
            }

            foreach ($one in $existing) {
                $message += "`n  " + $one
            }

            throw [GpoHammerException]::new($message, 'Precondition', $script:GpoBlueprintAdr)
        }

        # Decision 629: a folder -Replace names is replaced whole, so a file its tree no longer holds goes.
        $stale = [System.Collections.Generic.List[string]]::new()
        $staleFolder = [System.Collections.Generic.List[string]]::new()

        foreach ($one in $folderNames) {
            $treePath = Join-Path -Path $folder -ChildPath $one

            if ($over.Contains($one) -and (Test-Path -LiteralPath $treePath -PathType Container)) {
                $held = & $script:GpoBlueprintFolderTree -Path $treePath

                if ($held.Link.Count -gt 0) {
                    $message = "'$($held.Link[0])' is a link in script folder '$one'; export does not replace it"
                    throw [GpoHammerException]::new($message, 'Precondition', $script:GpoBlueprintAdr)
                }

                $kept = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ScriptFolder[$one].Keys),
                    [System.StringComparer]::OrdinalIgnoreCase)

                foreach ($inner in $held.Tree.Keys) {
                    if (-not $kept.Contains($inner)) {
                        $stale.Add((Join-Path -Path $treePath -ChildPath $inner))
                    }
                }

                $staleFolder.Add($treePath)
            }
        }

        if ($PSCmdlet.ShouldProcess($Path, 'Write GPO blueprint')) {
            foreach ($one in $stale) {
                Remove-Item -LiteralPath $one -Force
            }

            # A subfolder left empty goes too, deepest first.
            foreach ($one in $staleFolder) {
                $inside = @(Get-ChildItem -LiteralPath $one -Directory -Recurse |
                        Sort-Object -Property { $_.FullName.Length } -Descending)

                foreach ($sub in $inside) {
                    if (@(Get-ChildItem -LiteralPath $sub.FullName -Force).Count -eq 0) {
                        Remove-Item -LiteralPath $sub.FullName -Force
                    }
                }
            }

            $writeArgs = @{
                Cmdlet = $PSCmdlet
                Path   = $Path
                Text   = $text
                New    = -not $over.Contains((Split-Path -Path $Path -Leaf))
                Adr    = $script:GpoBlueprintAdr
            }
            & $script:DeclarationWrite @writeArgs

            for ($index = 0; $index -lt $names.Count; $index++) {
                $pem = & $script:DeclarationSetCertificatePem -Der ([byte[]]$CertificateFile[$names[$index]])
                $writeArgs.Path = $targets[$index + 1]
                $writeArgs.New = -not $over.Contains($names[$index])
                $writeArgs.Text = [System.Text.Encoding]::ASCII.GetString($pem)
                & $script:DeclarationWrite @writeArgs
            }

            $writeArgs.Text = ''

            for ($index = 0; $index -lt $scriptNames.Count; $index++) {
                $writeArgs.Path = $targets[$names.Count + $index + 1]
                $writeArgs.New = -not $over.Contains($scriptNames[$index])
                $writeArgs.Byte = [byte[]]$ScriptFile[$scriptNames[$index]]
                & $script:DeclarationWrite @writeArgs
            }

            foreach ($one in $folderTarget) {
                $writeArgs.Path = $one.Path
                $writeArgs.New = -not $replaceable.Contains($one.Path)
                $writeArgs.Byte = $one.Byte
                & $script:DeclarationWrite @writeArgs
            }

            $read = Get-GpoBlueprint -Path $Path
            $difference = & $script:DeclarationSame -Written $Content -Read $read.Content -Location ''

            if ($null -ne $difference) {
                $message = "'$Path' reads back differently from the content written, at $difference"
                throw [GpoHammerException]::new($message, 'Codec', $script:GpoBlueprintAdr)
            }

            $read
        }
    }
}
