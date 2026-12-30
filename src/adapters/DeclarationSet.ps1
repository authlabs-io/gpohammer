# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The declaration set - ADR-0003 rule 10, ADR-0004 rules 1 and 11, project decision 75.
#
# One policy/ folder, read whole in three stages, each refusing with every error it finds:
#   1. every .yaml file is bindings.yaml, scopes.yaml, gpohammer.yaml, teams.yaml,
#      blueprint-seed.yaml or directly in gpos/, wmi-filters/ or links/;
#      anything not a .yaml file is ignored (cites ADR-0003);
#   2. each file through its own reader (src/adapters/Declaration.ps1 and BindingsFile.ps1, which
#      share this module's script scope), refusing as Get-Declaration and Get-BindingsFile do;
#   3. what no single file can show (cites ADR-0004): a file whose kind is not its folder's, a link's
#      gpo: or a wmiFilter: naming no definition (UnknownDefinitionName), and two GPO definitions
#      whose names make one definition name (ADR-0004 rule 7, decision 111), and two link orders of
#      one canonical scope (UniqueScope, ADR-0003 rule 8, decision 308). A binding naming no
#      definition is an orphan (ADR-0004 rule 8, project decision 117), which Get-Binding resolves.
# Stage 3 needs every file read, so it waits for stage 2, and stage 2 for stage 1. These checks run
# at the start of every run, not in tooling/lint.ps1, which lints this repo's PowerShell (decision 75).

$script:DeclarationSetLayoutAdr = 'docs/adr/0003-declaration-model.md'
$script:DeclarationSetAdr = 'docs/adr/0004-gpo-identity.md'
$script:DeclarationSetBindings = 'bindings.yaml'
$script:DeclarationSetScopes = 'scopes.yaml'
# The teams file (decision 512): admitted at the top of policy/, read by its own reader (TeamsFile.ps1).
$script:DeclarationSetTeams = 'teams.yaml'
# The seed record (decisions 582, 584): admitted at the top of policy/, read by its own reader (SeedRecord.ps1).
$script:DeclarationSetSeedRecord = 'blueprint-seed.yaml'
# The settings file (project decision 408 item 7): admitted at the top of policy/, read by its own reader.
$script:DeclarationSetSettings = 'gpohammer.yaml'
# Certificate files (project decision 118): *.cer directly in this folder.
$script:DeclarationSetCertificates = 'certificates'
$script:DeclarationSetCertificateAdr = 'docs/adr/0008-registry-setting-declarations.md'
# Script files (PRD-0014, project decision 202): any file directly in this folder, flat.
$script:DeclarationSetScripts = 'scripts'

# Each declaration kind, in the order its files are read and reported: its folder, the output
# property that holds it, and what one is called in a message.
$script:DeclarationSetKind = [ordered]@{
    'gpo'        = [pscustomobject]@{ Folder = 'gpos'; Property = 'Gpo'; Noun = 'GPO definition' }
    'wmi-filter' = [pscustomobject]@{
        Folder   = 'wmi-filters'
        Property = 'WmiFilter'
        Noun     = 'WMI filter definition'
    }
    'link-order' = [pscustomobject]@{ Folder = 'links'; Property = 'LinkOrder'; Noun = 'link order' }
}

# The items in a folder, ordered ordinally (.claude/rules/traps-powershell.md on culture sort) by name without its
# extension, then by name: a.yaml before a-1.yaml, as the definition names a and a-1 sort.
$script:DeclarationSetChild = {
    [CmdletBinding()]
    param ([string]$Path)

    # Keys sorted alone, then mapped back: [array]::Sort given keys and items leaves the items
    # unsorted (.claude/rules/traps-powershell.md).
    $byKey = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)

    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Force)) {
        $byKey[[System.IO.Path]::GetFileNameWithoutExtension($item.Name) + [char]0 + $item.Name] = $item
    }

    $keys = [string[]]@($byKey.Keys)
    [array]::Sort($keys, [System.StringComparer]::Ordinal)

    foreach ($key in $keys) {
        $byKey[$key]
    }
}

# Stage 1 (decision 75 item 3, as the user changed it): anything that is not a .yaml file is
# ignored, wherever it is; a .yaml file that is not bindings.yaml, scopes.yaml, gpohammer.yaml,
# teams.yaml, blueprint-seed.yaml or directly inside gpos/, wmi-filters/ or links/ is an error record with no
# position. Names compare as Windows compares them, ignoring case, so GPOs/ is gpos/ and a .YAML file is
# read. Emits one object:
# Errors, and Files, the declaration files to read, in kind order then name order. Extra, a draft's
# full path in one of the three folders, is read whether or not it is on disk (project decision 377).
$script:DeclarationSetLayout = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Extra = '')

    $errors = [System.Collections.Generic.List[object]]::new()
    $files = [System.Collections.Generic.List[string]]::new()
    $folders = @($script:DeclarationSetKind.Values | ForEach-Object -Process { $_.Folder })
    $root = (Get-Item -LiteralPath $Path -Force).FullName
    $stray = [System.Collections.Generic.List[string]]::new()
    $notRead = 'is not read from here: a declaration goes directly in gpos/, wmi-filters/ or links/, ' +
    "the bindings file is $script:DeclarationSetBindings, the scopes file $script:DeclarationSetScopes and the " +
    "settings file $script:DeclarationSetSettings"
    $topFile = @($script:DeclarationSetBindings, $script:DeclarationSetScopes, $script:DeclarationSetSettings,
        $script:DeclarationSetTeams, $script:DeclarationSetSeedRecord)

    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force)) {
        if ($item.Extension -ne '.yaml') {
            continue
        }

        $relative = [System.IO.Path]::GetRelativePath($root, $item.FullName)
        $parts = @($relative.Split([System.IO.Path]::DirectorySeparatorChar))
        $isBindings = $topFile -contains $relative
        $isDeclaration = $parts.Count -eq 2 -and $folders -contains $parts[0]

        if (-not $isBindings -and -not $isDeclaration) {
            $stray.Add($relative)
        }
    }

    $strayPaths = $stray.ToArray()
    [array]::Sort($strayPaths, [System.StringComparer]::Ordinal)

    foreach ($relative in $strayPaths) {
        $where = Join-Path -Path $Path -ChildPath $relative
        $errors.Add((& $script:DeclarationError -File 0 -Path $where -Line 0 -Column 0 -Message $notRead))
    }

    foreach ($kind in $script:DeclarationSetKind.Values) {
        $folder = Join-Path -Path $Path -ChildPath $kind.Folder
        $names = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        $isExtraHere = $Extra.Length -gt 0 -and (Split-Path -Path $Extra -Parent) -eq $folder

        if (Test-Path -LiteralPath $folder -PathType Container) {
            foreach ($item in (& $script:DeclarationSetChild -Path $folder)) {
                if (-not $item.PSIsContainer -and $item.Extension -eq '.yaml') {
                    $stem = [System.IO.Path]::GetFileNameWithoutExtension($item.Name)
                    $names[$stem + [char]0 + $item.Name] = $item.Name
                }
            }
        }

        if ($isExtraHere) {
            # A draft of a file already listed takes its key again, so it is read once.
            $leaf = Split-Path -Path $Extra -Leaf
            $names[[System.IO.Path]::GetFileNameWithoutExtension($leaf) + [char]0 + $leaf] = $leaf
        }

        $keys = [string[]]@($names.Keys)
        [array]::Sort($keys, [System.StringComparer]::Ordinal)

        foreach ($key in $keys) {
            $files.Add((Join-Path -Path $folder -ChildPath $names[$key]))
        }
    }

    $certificates = [System.Collections.Generic.List[string]]::new()
    $folder = Join-Path -Path $Path -ChildPath $script:DeclarationSetCertificates

    if (Test-Path -LiteralPath $folder -PathType Container) {
        foreach ($item in (& $script:DeclarationSetChild -Path $folder)) {
            if (-not $item.PSIsContainer -and $item.Extension -eq '.cer') {
                $certificates.Add((Join-Path -Path $folder -ChildPath $item.Name))
            }
        }
    }

    # PRD-0014: a loose stored script is a file directly in scripts/; decision 616: a folder there is
    # an owned script folder, kept whole, its tree read by Get-DeclarationSet.
    $scripts = [System.Collections.Generic.List[string]]::new()
    $scriptFolders = [System.Collections.Generic.List[string]]::new()
    $folder = Join-Path -Path $Path -ChildPath $script:DeclarationSetScripts

    if (Test-Path -LiteralPath $folder -PathType Container) {
        foreach ($item in (& $script:DeclarationSetChild -Path $folder)) {
            $where = Join-Path -Path $folder -ChildPath $item.Name

            if ($item.PSIsContainer) {
                $scriptFolders.Add($where)
            } elseif ($item.Extension -ne '.yaml') {
                $scripts.Add($where)
            }
        }
    }

    [pscustomobject]@{
        Errors        = $errors.ToArray()
        Files         = $files.ToArray()
        Certificates  = $certificates.ToArray()
        Scripts       = $scripts.ToArray()
        ScriptFolders = $scriptFolders.ToArray()
    }
}

# A certificate file's DER (project decision 118 item 6): one PEM CERTIFICATE block's, or the file's
# own bytes. $null for a PEM file that is not one CERTIFICATE block; CertificateX509 checks the DER.
$script:DeclarationSetCertificateDer = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $der = $Byte
    $text = [System.Text.Encoding]::ASCII.GetString($Byte)

    if ($text.TrimStart([char]0xFEFF, ' ', "`t", "`r", "`n").StartsWith('-----BEGIN')) {
        $der = $null
        $found = [System.Security.Cryptography.PemFields]::new()

        if ([System.Security.Cryptography.PemEncoding]::TryFind($text.ToCharArray(), [ref]$found)) {
            $label = $text.Substring($found.Label.Start.Value, $found.Label.End.Value - $found.Label.Start.Value)
            $rest = $text.Substring($found.Location.End.Value)

            if ($label -ceq 'CERTIFICATE' -and -not $rest.Contains('-----BEGIN')) {
                $start = $found.Base64Data.Start.Value
                $base = $text.Substring($start, $found.Base64Data.End.Value - $start)
                $der = [System.Convert]::FromBase64String(($base -replace '\s', ''))
            }
        }
    }

    if ($null -ne $der) {
        Write-Output -InputObject $der -NoEnumerate
    }
}

# A certificate as import writes its file: PEM, 64 base64 characters a line, LF line ends.
$script:DeclarationSetCertificatePem = {
    [CmdletBinding()]
    param ([byte[]]$Der)

    $base = [System.Convert]::ToBase64String($Der)
    $lines = for ($at = 0; $at -lt $base.Length; $at += 64) {
        $base.Substring($at, [System.Math]::Min(64, $base.Length - $at))
    }

    $text = "-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----`n"
    Write-Output -InputObject ([System.Text.Encoding]::ASCII.GetBytes($text)) -NoEnumerate
}

# The certificate files a GPO definition's content names, each with the segment of its entry.
$script:DeclarationSetCertificateUse = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($block in 'computer', 'user') {
        $side = $Content[$block]

        if ($side -is [System.Collections.IDictionary] -and $side.Contains('certificates')) {
            $entries = @($side['certificates'])

            for ($index = 0; $index -lt $entries.Count; $index++) {
                if ($entries[$index] -is [System.Collections.IDictionary]) {
                    [pscustomobject]@{
                        File       = [string]$entries[$index]['file']
                        Thumbprint = [string]$entries[$index]['thumbprint']
                        Segment    = [string[]]@($block, 'certificates', [string]$index)
                    }
                }
            }
        }
    }
}

# The script files a GPO definition's content names (PRD-0014), each with the segment of its entry.
$script:DeclarationSetScriptUse = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($block in 'computer', 'user') {
        $side = $Content[$block]

        $scripts = if ($side -is [System.Collections.IDictionary]) { $side['scripts'] } else { $null }

        if ($scripts -isnot [System.Collections.IDictionary]) {
            continue
        }

        foreach ($eventPair in $scripts.GetEnumerator()) {
            if ($eventPair.Value -isnot [System.Collections.IDictionary]) {
                continue
            }

            foreach ($tab in 'scripts', 'powerShellScripts') {
                $entries = @($eventPair.Value[$tab])

                for ($index = 0; $index -lt $entries.Count; $index++) {
                    $one = $entries[$index]

                    if ($one -is [System.Collections.IDictionary] -and $one.Contains('file')) {
                        [pscustomobject]@{
                            File    = [string]$one['file']
                            Folder  = $null
                            Segment = [string[]]@($block, 'scripts', [string]$eventPair.Key, $tab, [string]$index)
                        }
                    } elseif ($one -is [System.Collections.IDictionary] -and $one.Contains('folder')) {
                        # Decision 616: a folder entry uses the whole repo folder, not one file.
                        [pscustomobject]@{
                            File    = $null
                            Folder  = [string]$one['folder']
                            Segment = [string[]]@($block, 'scripts', [string]$eventPair.Key, $tab, [string]$index)
                        }
                    }
                }
            }
        }
    }
}

# Stage 3: a reference to a definition that does not exist, as an error record at the declaration's
# field. Emits nothing when it exists. A binding naming no definition is an orphan, not an error
# (ADR-0004 rule 8, project decision 117).
$script:DeclarationSetReference = {
    [CmdletBinding()]
    param ([object]$Entry, [string[]]$Segment, [string]$Name, [string]$Kind, [string]$Policy,
        [System.Collections.IDictionary]$Found)

    if (-not $Found[$Kind].ContainsKey($Name)) {
        $target = $script:DeclarationSetKind[$Kind]
        $wanted = Join-Path -Path (Join-Path -Path $Policy -ChildPath $target.Folder) -ChildPath "$Name.yaml"
        $location = & $script:DeclarationLocation -Content $Entry.Content -Segment $Segment
        $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $Segment -Key $false
        $message = "${location}: names no $($target.Noun): '$wanted' does not exist"
        $errorArgs = @{
            File    = $Entry.File
            Path    = $Entry.Path
            Line    = $position.Line
            Column  = $position.Column
            Message = $message
        }
        & $script:DeclarationError @errorArgs
    }
}


# Stage 3, ADR-0004 rule 7 (project decision 111 item 1): GPO definitions whose name: fields make one
# definition name, by the rule src/engine/DefinitionName.ps1 holds. Each later definition is an error
# record at its name: value, naming the first, in read order. A file in gpos/ of another kind is
# refused as misplaced and not compared.
$script:DeclarationSetClash = {
    [CmdletBinding()]
    param ([object[]]$Entry)

    $gpos = @($Entry | Where-Object -FilterScript { [string]$_.Content['kind'] -ceq 'gpo' } |
            ForEach-Object -Process { [pscustomobject]@{ Name = [string]$_.Content['name']; Entry = $_ } })

    foreach ($group in @(& $script:DefinitionNameClash -Item $gpos)) {
        $first = $group.Item[0]
        $at = & $script:DeclarationPosition -Root $first.Entry.Root -Segment @('name') -Key $false
        $where = '{0}:{1}:{2}' -f $first.Entry.Path, $at.Line, $at.Column

        foreach ($other in @($group.Item | Select-Object -Skip 1)) {
            $position = & $script:DeclarationPosition -Root $other.Entry.Root -Segment @('name') -Key $false
            $message = "name: the name '$($other.Name)' makes the definition name '$($group.Name)', as " +
            "'$($first.Name)' in $where does; GPO names must make distinct definition names"
            $errorArgs = @{
                File    = $other.Entry.File
                Path    = $other.Entry.Path
                Line    = $position.Line
                Column  = $position.Column
                Message = $message
            }
            & $script:DeclarationError @errorArgs
        }
    }
}


# Stage 3, ADR-0003 rule 8 (UniqueScope, project decision 308): link orders whose scope: values are one
# distinguished name, compared canonically: RDN by RDN, as src/engine/LinkOrderFileName.ps1 splits them
# (spaces around a type dropped, escapes undone), ignoring case as AD does. Each later link order is an
# error record at its scope: value, naming the first, in read order. A scope the split cannot read is
# not compared; the domain read refuses it. A file in links/ of another kind is refused as misplaced.
$script:DeclarationSetScopeClash = {
    [CmdletBinding()]
    param ([object[]]$Entry)

    $whole = '^(?:' + $script:LinkOrderFileNameRdn + ')+$'
    $first = [System.Collections.Generic.Dictionary[string, object]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)

    foreach ($one in @($Entry | Where-Object -FilterScript { [string]$_.Content['kind'] -ceq 'link-order' })) {
        $scope = [string]$one.Content['scope']
        $parsed = [regex]::Match($scope, $whole)

        if (-not $parsed.Success -or @($parsed.Groups['end'].Captures.Value) -contains '+') {
            continue
        }

        $key = (@(& $script:LinkOrderFileNameSplit -DistinguishedName $scope | ForEach-Object -Process {
                    $_.Type + [char]1 + $_.Value
                }) -join [char]0)
        $position = & $script:DeclarationPosition -Root $one.Root -Segment @('scope') -Key $false

        if (-not $first.ContainsKey($key)) {
            $first[$key] = [pscustomobject]@{ Scope = $scope; Path = $one.Path; Position = $position }
            continue
        }

        $earlier = $first[$key]
        $where = '{0}:{1}:{2}' -f $earlier.Path, $earlier.Position.Line, $earlier.Position.Column
        $errorArgs = @{
            File    = $one.File
            Path    = $one.Path
            Line    = $position.Line
            Column  = $position.Column
            Message = "scope: '$scope' is the scope '$($earlier.Scope)' in $where declares; a scope has one " +
            'link order file'
        }
        & $script:DeclarationError @errorArgs
    }
}


# Get-DeclarationSet's read, stage by stage as its help describes. Emits one object: Errors, Set and
# Entry, each file's parse. Without Collect, the first stage with an error refuses, as the command
# does. With Collect (validate, project decisions 261, 262), every stage runs and Errors holds every
# record, each with its Adr; a file that failed its own checks is left out of Set and of the checks
# across files, and a certificate or script file is not reported unused while any file failed. Draft,
# a path under the folder such as gpos/x.yaml, and DraftText stand in for that file, new or saved
# (project decision 377).
$script:DeclarationSetReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect = $false, [string]$Draft = '', [string]$DraftText = '')

    & $script:DeclarationYamlCheck

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw [GpoHammerException]::new("'$Path' is not a folder", 'Schema', $script:DeclarationSetLayoutAdr)
    }

    $collected = [System.Collections.Generic.List[object]]::new()
    $draftFull = ''
    $textByPath = @{}

    if ($Draft.Length -gt 0) {
        $draftFull = Join-Path -Path $Path -ChildPath $Draft.Replace('/', [System.IO.Path]::DirectorySeparatorChar)
        $textByPath[$draftFull] = $DraftText
    }

    $layout = & $script:DeclarationSetLayout -Path $Path -Extra $draftFull

    if ($layout.Errors.Count -gt 0) {
        if (-not $Collect) {
            $refusal = & $script:DeclarationRefusal -Header $script:DeclarationReader.Header -Record $layout.Errors
            throw [GpoHammerException]::new($refusal, 'Schema', $script:DeclarationSetLayoutAdr)
        }

        & $script:DeclarationErrorAdr -Record $layout.Errors -Adr $script:DeclarationSetLayoutAdr
        $collected.AddRange([object[]]$layout.Errors)
    }

    $all = & $script:DeclarationReadAll -Path $layout.Files -Text $textByPath -Collect $Collect

    if ($all.Errors.Count -gt 0 -and -not $Collect) {
        $sorted = @($all.Errors | Sort-Object -Property File, Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:DeclarationReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:DeclarationReader.Adr)
    }

    $collected.AddRange([object[]]$all.Errors)
    $entries = @($all.Parsed)
    # Validate (project decision 262): a file that failed its own checks is named, so a reference
    # to it is not missing, but its cross-file checks are left until it passes.
    $checked = @($entries | Where-Object -FilterScript { -not $all.Failed.Contains($_.File) })
    # Project decision 118: each certificate file read, refusing one that is no certificate.
    $certificateFiles = [System.Collections.Generic.Dictionary[string, byte[]]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $certificatePaths = @{}
    $unreadable = [System.Collections.Generic.List[object]]::new()

    $message = 'is not one X.509 certificate, in PEM or DER'
    $header = $script:DeclarationReader.Header

    foreach ($file in $layout.Certificates) {
        $der = & $script:DeclarationSetCertificateDer -Byte ([System.IO.File]::ReadAllBytes($file))
        $leaf = Split-Path -Path $file -Leaf
        $record = & $script:DeclarationError -File 0 -Path $file -Line 0 -Column 0 -Message $message

        if ($null -eq $der) {
            $unreadable.Add($record)
        } else {
            $refusal = & $script:DeclarationRefusal -Header $header -Record @($record)
            $x509Args = @{ Der = $der; Refusal = $refusal; Category = 'Schema'; Code = 'cert.guard-x509' }
            $null = & $script:CertificateX509 @x509Args
            $certificateFiles[$leaf] = $der
            $certificatePaths[$leaf] = $file
        }
    }

    if ($unreadable.Count -gt 0 -and -not $Collect) {
        $refusal = & $script:DeclarationRefusal -Header $header -Record $unreadable
        throw [GpoHammerException]::new($refusal, 'Schema', $script:DeclarationSetCertificateAdr)
    }

    & $script:DeclarationErrorAdr -Record $unreadable.ToArray() -Adr $script:DeclarationSetCertificateAdr
    $collected.AddRange($unreadable)

    # PRD-0014: each script file's bytes, whatever they hold.
    $scriptFiles = [System.Collections.Generic.Dictionary[string, byte[]]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $scriptPaths = @{}

    foreach ($file in $layout.Scripts) {
        $leaf = Split-Path -Path $file -Leaf
        $scriptFiles[$leaf] = [System.IO.File]::ReadAllBytes($file)
        $scriptPaths[$leaf] = $file
    }

    # Decision 616: each folder directly in scripts/ holding a file at any depth, by its name, to its tree
    # (relative path with \, ignoring case, to bytes). An empty folder is ignored: git cannot hold one.
    $scriptFolders = [System.Collections.Specialized.OrderedDictionary]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $scriptFolderPaths = @{}
    $scriptRoot = Join-Path -Path $Path -ChildPath $script:DeclarationSetScripts
    $folderNames = [string[]]@($layout.ScriptFolders | ForEach-Object -Process { Split-Path -Path $_ -Leaf })
    [array]::Sort($folderNames, [System.StringComparer]::OrdinalIgnoreCase)

    foreach ($folderName in $folderNames) {
        $folderPath = Join-Path -Path $scriptRoot -ChildPath $folderName
        $folderRoot = (Get-Item -LiteralPath $folderPath -Force).FullName
        $tree = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
        $treeFile = @(Get-ChildItem -LiteralPath $folderPath -Recurse -File -Force)
        $relatives = [string[]]@($treeFile | ForEach-Object -Process {
                [System.IO.Path]::GetRelativePath($folderRoot, $_.FullName).Replace('/', '\')
            })
        [array]::Sort($relatives, [System.StringComparer]::OrdinalIgnoreCase)

        foreach ($relative in $relatives) {
            $tree[$relative] = [System.IO.File]::ReadAllBytes((Join-Path -Path $folderRoot -ChildPath $relative))
        }

        if ($tree.Count -gt 0) {
            $scriptFolders[$folderName] = $tree
            $scriptFolderPaths[$folderName] = $folderPath
        }
    }

    $scriptFoldersUsed = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $scriptsUsed = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $scriptFolder = Join-Path -Path $Path -ChildPath $script:DeclarationSetScripts
    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $certificateFolder = Join-Path -Path $Path -ChildPath $script:DeclarationSetCertificates
    $bindingsPath = Join-Path -Path $Path -ChildPath $script:DeclarationSetBindings
    $bindingsRead = & $script:BindingsFileReadAll -Path $bindingsPath -Collect $Collect

    if ($bindingsRead.Errors.Count -gt 0 -and -not $Collect) {
        $sorted = @($bindingsRead.Errors | Sort-Object -Property Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:BindingsFileReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:BindingsFileReader.Adr)
    }

    $collected.AddRange([object[]]$bindingsRead.Errors)
    $bindingsEntry = $bindingsRead.Entry

    # Each kind's declarations by name, exactly (names are lower case), in the order read. A file
    # is indexed by its folder: one in the wrong folder is refused below, and is not also
    # reported as missing from its own.
    $ordinal = [System.StringComparer]::Ordinal
    $found = @{}

    foreach ($kind in $script:DeclarationSetKind.Keys) {
        $found[$kind] = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    }

    $folderKind = @{}

    foreach ($kind in $script:DeclarationSetKind.Keys) {
        $folderKind[$script:DeclarationSetKind[$kind].Folder] = $kind
    }

    $errors = [System.Collections.Generic.List[object]]::new()

    foreach ($entry in $entries) {
        $folder = Split-Path -Path (Split-Path -Path $entry.Path -Parent) -Leaf
        $found[$folderKind[$folder]].Add([System.IO.Path]::GetFileNameWithoutExtension($entry.Path), $entry)
    }

    foreach ($entry in $checked) {
        $folder = Split-Path -Path (Split-Path -Path $entry.Path -Parent) -Leaf
        $kind = [string]$entry.Content['kind']
        $referenceArgs = @{
            Entry  = $entry
            Policy = $Path
            Found  = $found
        }

        if ($kind -cne $folderKind[$folder]) {
            $position = & $script:DeclarationPosition -Root $entry.Root -Segment @('kind') -Key $false
            $to = $script:DeclarationSetKind[$kind].Folder
            $errorArgs = @{
                File    = $entry.File
                Path    = $entry.Path
                Line    = $position.Line
                Column  = $position.Column
                Message = "kind: a $kind declaration belongs in $to/, not $folder/"
            }
            $errors.Add((& $script:DeclarationError @errorArgs))
        } elseif ($kind -ceq 'wmi-filter') {
            # Project decision 113 item 3: each query's namespace's and query's syntax, by the codec's
            # grammars, each at its field, in the order the definition reads (decision 474).
            $queryList = @($entry.Content['queries'])

            for ($index = 0; $index -lt $queryList.Count; $index++) {
                $filterQuery = $queryList[$index]
                $namespaceText = [string]$filterQuery['namespace']
                $checks = [ordered]@{
                    namespace = @{
                        Problem = & $script:WmiFilterNamespaceProblem -Namespace $namespaceText
                        Says    = 'not a WMI namespace'
                    }
                    query     = @{
                        Problem = & $script:WmiFilterWqlProblem -Query ([string]$filterQuery['query'])
                        Says    = 'not valid WQL'
                    }
                }

                foreach ($field in $checks.Keys) {
                    if ($null -ne $checks[$field].Problem) {
                        $segment = @('queries', [string]$index, $field)
                        $position = & $script:DeclarationPosition -Root $entry.Root -Segment $segment -Key $false
                        $location = & $script:DeclarationLocation -Content $entry.Content -Segment $segment
                        $check = $checks[$field]
                        $errorArgs = @{
                            File    = $entry.File
                            Path    = $entry.Path
                            Line    = $position.Line
                            Column  = $position.Column
                            Message = "${location}: $($check.Says): $($check.Problem)"
                        }
                        $errors.Add((& $script:DeclarationError @errorArgs))
                    }
                }
            }
        } elseif ($kind -ceq 'gpo') {
            if ($entry.Content.Contains('wmiFilter')) {
                $referenceArgs.Segment = @('wmiFilter')
                $referenceArgs.Name = [string]$entry.Content['wmiFilter']
                $referenceArgs.Kind = 'wmi-filter'
                $errors.AddRange([object[]]@(& $script:DeclarationSetReference @referenceArgs))
            }

            # A reference GPO names the WMI filter it pointed at the same way (decision 572 item 2).
            $held = $entry.Content['reference']

            if ($held -is [System.Collections.IDictionary] -and $held.Contains('wmiFilter')) {
                $referenceArgs.Segment = @('reference', 'wmiFilter')
                $referenceArgs.Name = [string]$held['wmiFilter']
                $referenceArgs.Kind = 'wmi-filter'
                $errors.AddRange([object[]]@(& $script:DeclarationSetReference @referenceArgs))
            }

            # Project decision 118 build choices 7 and 11: each certificate's file exists and
            # holds the certificate its thumbprint names.
            foreach ($use in @(& $script:DeclarationSetCertificateUse -Content $entry.Content)) {
                $der = $null
                $field = 'file'
                $message = $null

                if ($certificateFiles.TryGetValue($use.File, [ref]$der)) {
                    $null = $used.Add($use.File)
                    $hash = [System.Security.Cryptography.SHA1]::HashData($der)
                    $actual = [System.Convert]::ToHexString($hash)

                    if ($actual -cne $use.Thumbprint) {
                        $field = 'thumbprint'
                        $message = "the certificate file '$($use.File)' holds the certificate $actual"
                    }
                } else {
                    $wanted = Join-Path -Path $certificateFolder -ChildPath $use.File
                    $message = "names no certificate file: '$wanted' does not exist"
                }

                if ($null -ne $message) {
                    $segment = [string[]](@($use.Segment) + @($field))
                    $location = & $script:DeclarationLocation -Content $entry.Content -Segment $segment
                    $position = & $script:DeclarationPosition -Root $entry.Root -Segment $segment -Key $false
                    $errorArgs = @{
                        File    = $entry.File
                        Path    = $entry.Path
                        Line    = $position.Line
                        Column  = $position.Column
                        Message = "${location}: $message"
                    }
                    $errors.Add((& $script:DeclarationError @errorArgs))
                }
            }

            # PRD-0014: each script entry's file exists.
            foreach ($use in @(& $script:DeclarationSetScriptUse -Content $entry.Content)) {
                # Decision 616: a folder entry uses its whole repo folder.
                if ($null -ne $use.Folder) {
                    if ($scriptFolders.Contains($use.Folder)) {
                        $null = $scriptFoldersUsed.Add($use.Folder)
                        continue
                    }

                    $segment = [string[]](@($use.Segment) + @('folder'))
                    $location = & $script:DeclarationLocation -Content $entry.Content -Segment $segment
                    $position = & $script:DeclarationPosition -Root $entry.Root -Segment $segment -Key $false
                    $wanted = Join-Path -Path $scriptFolder -ChildPath $use.Folder
                    $errorArgs = @{
                        File    = $entry.File
                        Path    = $entry.Path
                        Line    = $position.Line
                        Column  = $position.Column
                        Message = "${location}: names no script folder: '$wanted' does not exist"
                    }
                    $errors.Add((& $script:DeclarationError @errorArgs))
                    continue
                }

                if ($scriptFiles.ContainsKey($use.File)) {
                    $null = $scriptsUsed.Add($use.File)
                    continue
                }

                $segment = [string[]](@($use.Segment) + @('file'))
                $location = & $script:DeclarationLocation -Content $entry.Content -Segment $segment
                $position = & $script:DeclarationPosition -Root $entry.Root -Segment $segment -Key $false
                $wanted = Join-Path -Path $scriptFolder -ChildPath $use.File
                $errorArgs = @{
                    File    = $entry.File
                    Path    = $entry.Path
                    Line    = $position.Line
                    Column  = $position.Column
                    Message = "${location}: names no script file: '$wanted' does not exist"
                }
                $errors.Add((& $script:DeclarationError @errorArgs))
            }
        } elseif ($kind -ceq 'link-order') {
            $links = @($entry.Content['links'])

            for ($index = 0; $index -lt $links.Count; $index++) {
                # Another domain's GPO names no definition (project decision 439).
                if ($links[$index].Contains('domain')) {
                    continue
                }

                $referenceArgs.Segment = @('links', [string]$index, 'gpo')
                $referenceArgs.Name = [string]$links[$index]['gpo']
                $referenceArgs.Kind = 'gpo'
                $errors.AddRange([object[]]@(& $script:DeclarationSetReference @referenceArgs))
            }
        }
    }

    $isChecked = [System.Collections.Generic.HashSet[int]]::new()

    foreach ($entry in $checked) {
        $null = $isChecked.Add($entry.File)
    }

    $gpoEntries = @($found['gpo'].Values | Where-Object -FilterScript { $isChecked.Contains($_.File) })
    $linkEntries = @($found['link-order'].Values | Where-Object -FilterScript { $isChecked.Contains($_.File) })
    $errors.AddRange([object[]]@(& $script:DeclarationSetClash -Entry $gpoEntries))
    $errors.AddRange([object[]]@(& $script:DeclarationSetScopeClash -Entry $linkEntries))
    # A file that failed its own checks may name a certificate or script file: none is unused then.
    $isWhole = $all.Errors.Count -eq 0
    $unused = [string[]]@($certificateFiles.Keys | Where-Object -FilterScript {
            $isWhole -and -not $used.Contains($_)
        })
    [array]::Sort($unused, [System.StringComparer]::Ordinal)

    foreach ($leaf in $unused) {
        $message = 'is named by no GPO definition''s certificates; delete it, or name it (project decision ' +
        '118)'
        $errorArgs = @{
            File    = [int]::MaxValue
            Path    = $certificatePaths[$leaf]
            Line    = 0
            Column  = 0
            Message = $message
        }
        $errors.Add((& $script:DeclarationError @errorArgs))
    }

    $unusedScripts = [string[]]@($scriptFiles.Keys | Where-Object -FilterScript {
            $isWhole -and -not $scriptsUsed.Contains($_)
        })
    [array]::Sort($unusedScripts, [System.StringComparer]::Ordinal)

    foreach ($leaf in $unusedScripts) {
        $errorArgs = @{
            File    = [int]::MaxValue
            Path    = $scriptPaths[$leaf]
            Line    = 0
            Column  = 0
            Message = 'is named by no GPO definition''s scripts; delete it, or name it'
        }
        $errors.Add((& $script:DeclarationError @errorArgs))
    }

    $unusedFolders = [string[]]@($scriptFolders.Keys | Where-Object -FilterScript {
            $isWhole -and -not $scriptFoldersUsed.Contains($_)
        })
    [array]::Sort($unusedFolders, [System.StringComparer]::Ordinal)

    foreach ($folderName in $unusedFolders) {
        $errorArgs = @{
            File    = [int]::MaxValue
            Path    = $scriptFolderPaths[$folderName]
            Line    = 0
            Column  = 0
            Message = 'is named by no GPO definition''s scripts; delete it, or name it'
        }
        $errors.Add((& $script:DeclarationError @errorArgs))
    }

    # Decision 512: with a teams file, the ownership rules hold over the declarations that passed their
    # own checks. A scopes file with errors is reported by its own reader, and its scopes are not read here.
    # Collecting (validate), a teams file's own errors join the others and its rules wait for it to read.
    $teamsPath = Join-Path -Path $Path -ChildPath $script:DeclarationSetTeams
    $teamsFile = $null

    if ($Collect) {
        $teamsRead = & $script:TeamsFileReadAll -Path $teamsPath -Collect $true
        $errors.AddRange([object[]]$teamsRead.Errors)

        if ($null -ne $teamsRead.Entry) {
            $teamsFile = & $script:TeamsFileObject -Path $teamsPath -Entry $teamsRead.Entry
        }
    } else {
        $teamsFile = Get-TeamsFile -Path $teamsPath
    }

    if ($null -ne $teamsFile) {
        $scopesPath = Join-Path -Path $Path -ChildPath $script:DeclarationSetScopes
        $scopesRead = & $script:ScopesFileReadAll -Path $scopesPath -Collect $Collect

        if ($scopesRead.Errors.Count -eq 0) {
            $isRecorded = $null -ne $scopesRead.Entry
            $scopesArgs = @{ Path = $scopesPath; Exists = $isRecorded; Entry = $scopesRead.Entry }
            $scopesObject = & $script:ScopesFileObject @scopesArgs
            $ownership = @(Test-TeamOwnership -TeamsFile $teamsFile -ScopesFile $scopesObject -Entry $checked)
            & $script:DeclarationErrorAdr -Record $ownership -Adr $script:DeclarationSetLayoutAdr
            $errors.AddRange([object[]]$ownership)
        } elseif (-not $Collect) {
            $scopesHeader = $script:ScopesFileReader.Header
            $refusal = & $script:DeclarationRefusal -Header $scopesHeader -Record $scopesRead.Errors
            throw [GpoHammerException]::new($refusal, 'Schema', $script:ScopesFileReader.Adr)
        }
    }

    if ($errors.Count -gt 0 -and -not $Collect) {
        $sorted = @($errors | Sort-Object -Property File, Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:DeclarationReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:DeclarationSetAdr)
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:DeclarationSetAdr
    $collected.AddRange($errors)

    $set = [ordered]@{
        PSTypeName = 'GpoHammer.DeclarationSet'
        Path       = $Path
    }

    foreach ($kind in $script:DeclarationSetKind.Keys) {
        $byName = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)

        foreach ($name in @($found[$kind].Keys)) {
            if ($isChecked.Contains($found[$kind][$name].File)) {
                $byName.Add($name, (& $script:DeclarationObject -Entry $found[$kind][$name]))
            }
        }

        $set[$script:DeclarationSetKind[$kind].Property] = $byName
    }

    $set['Bindings'] = & $script:BindingsFileObject -Path $bindingsPath -Entry $bindingsEntry
    $set['CertificateFile'] = $certificateFiles
    $set['ScriptFile'] = $scriptFiles
    $set['ScriptFolder'] = $scriptFolders
    [pscustomobject]@{
        Errors = $collected.ToArray()
        Set    = [pscustomobject]$set
        Entry  = $entries
    }
}


function Get-DeclarationSet {
    <#
        .SYNOPSIS
            Reads one policy/ folder whole, and refuses what no single file in it can show.

        .DESCRIPTION
            Emits one GpoHammer.DeclarationSet: its Path; Gpo, WmiFilter and LinkOrder, each a
            dictionary from a declaration's name (its file name without .yaml) to its
            GpoHammer.Declaration, ordered by name ordinally; and Bindings, the GpoHammer.BindingsFile
            for bindings.yaml (no bindings when the file does not exist, project decision 67);
            and CertificateFile, each *.cer file directly in certificates/ by its file name
            (ignoring case) to its certificate in DER, read from PEM or DER (project decision 118);
            and ScriptFile, each file directly in scripts/ but a .yaml one by its file name (ignoring
            case) to its bytes (PRD-0014); and ScriptFolder, each folder directly in scripts/ holding a
            file by its name (ignoring case) to its tree, each file at any depth by its path from the
            folder, with \ (ignoring case), to its bytes (project decision 616; an empty folder is
            ignored). A missing folder holds no declarations or files of its
            kind.

            Refused with one GpoHammerException, Category Schema, at the first stage that finds an
            error, listing every error that stage finds:
              1. citing ADR-0003 rule 10: a file named *.yaml anywhere under the folder but
                 bindings.yaml, scopes.yaml, gpohammer.yaml and directly inside gpos/, wmi-filters/ or
                 links/, each as 'path  message'. Anything that is not a *.yaml file is ignored. Names compare
                 ignoring case, as Windows compares them.
              2. a file's own errors, as Get-Declaration or Get-BindingsFile refuses them;
              3. citing ADR-0004 rules 1 and 11, each as 'file:line:column  message', by file
                 (gpos/, wmi-filters/, then links/) and position: a declaration whose
                 kind is not its folder's; a link's gpo: naming no GPO definition and a wmiFilter:
                 naming no WMI filter definition (UnknownDefinitionName); a GPO definition whose
                 name: makes the definition name an earlier one's makes, at its name: (ADR-0004
                 rule 7, project decision 111 item 1); a link order whose scope: is, compared
                 canonically, an earlier one's, at its scope: (ADR-0003 rule 8, project decision
                 308); a WMI filter definition whose query is not
                 WQL, at its query: (project decision 113 item 3, the codec's grammar); a GPO
                 definition's certificate naming no certificate file, at its file:, or a thumbprint
                 its file does not hold, at its thumbprint:; a script entry's file: naming no script
                 file (PRD-0014); and, after the rest, a certificate file no GPO definition names
                 (project decision 118), then a script file or folder none names; and, with a teams file
                 (teams.yaml, project decision 512), each team ownership rule it breaks, at its
                 value, as Test-TeamOwnership finds them. A binding naming no definition
                 of its kind is an orphan (ADR-0004 rule 8), not an error.
            Between stages 2 and 3, a certificate file that is not one X.509 certificate, one DER
            element or one PEM CERTIFICATE block, is refused, citing ADR-0008.
            A path that is not a folder is refused alone, citing ADR-0003.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12 (ADR-0002 rule 5a).

        .PARAMETER Path
            The policy/ folder. Errors name its files under it as given.

        .EXAMPLE
            $set = Get-DeclarationSet -Path './policy'

            Returns the declarations and bindings, or refuses with every error found.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DeclarationSet')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        (& $script:DeclarationSetReadAll -Path $Path).Set
    }
}


# Writes Content's declarations, definitions before the link orders that name them, then the
# bindings file, under Root. Emits each file's path relative to Root.
$script:DeclarationSetWrite = {
    [CmdletBinding()]
    param ([string]$Root, [object]$Content, [bool]$Force)

    foreach ($kind in $script:DeclarationSetKind.Values) {
        $byName = $Content.($kind.Property)

        foreach ($name in @($byName.Keys)) {
            $relative = Join-Path -Path $kind.Folder -ChildPath "$name.yaml"
            $file = Join-Path -Path $Root -ChildPath $relative
            $null = Set-Declaration -Path $file -Content $byName[$name] -Force:$Force
            $relative
        }
    }

    foreach ($name in @($Content.CertificateFile.Keys)) {
        $relative = Join-Path -Path $script:DeclarationSetCertificates -ChildPath $name
        $file = Join-Path -Path $Root -ChildPath $relative

        if (-not $Force -and (Test-Path -LiteralPath $file)) {
            throw [GpoHammerException]::new("'$file' already exists", 'Precondition', $script:DeclarationSetAdr)
        }

        $null = New-Item -ItemType Directory -Path (Split-Path -Path $file -Parent) -Force
        $pem = & $script:DeclarationSetCertificatePem -Der ([byte[]]$Content.CertificateFile[$name])
        [System.IO.File]::WriteAllBytes($file, $pem)
        $relative
    }

    foreach ($name in @($Content.ScriptFile.Keys)) {
        $relative = Join-Path -Path $script:DeclarationSetScripts -ChildPath $name
        $file = Join-Path -Path $Root -ChildPath $relative

        if (-not $Force -and (Test-Path -LiteralPath $file)) {
            throw [GpoHammerException]::new("'$file' already exists", 'Precondition', $script:DeclarationSetAdr)
        }

        $null = New-Item -ItemType Directory -Path (Split-Path -Path $file -Parent) -Force
        [System.IO.File]::WriteAllBytes($file, [byte[]]$Content.ScriptFile[$name])
        $relative
    }

    # Decision 616: each owned script folder's tree, byte for byte, one relative path per file.
    $folders = if ($Content.PSObject.Properties['ScriptFolder']) { $Content.ScriptFolder } else { $null }

    if ($null -ne $folders) {
        foreach ($folderName in @($folders.Keys)) {
            foreach ($inner in @($folders[$folderName].Keys)) {
                $relative = [System.IO.Path]::Combine($script:DeclarationSetScripts, $folderName, $inner)
                $file = Join-Path -Path $Root -ChildPath $relative

                if (-not $Force -and (Test-Path -LiteralPath $file)) {
                    throw [GpoHammerException]::new("'$file' already exists", 'Precondition',
                        $script:DeclarationSetAdr)
                }

                $null = New-Item -ItemType Directory -Path (Split-Path -Path $file -Parent) -Force
                [System.IO.File]::WriteAllBytes($file, [byte[]]$folders[$folderName][$inner])
                $relative
            }
        }
    }

    $bindingsArgs = @{
        Path      = Join-Path -Path $Root -ChildPath $script:DeclarationSetBindings
        Gpo       = $Content.GpoBinding
        WmiFilter = $Content.WmiFilterBinding
    }
    $null = Set-BindingsFile @bindingsArgs
    $script:DeclarationSetBindings
}

# Writes Content into the staging copy and reads the whole copy back. A refusal names policy/,
# not the copy, as the files it names are the ones the user would have had.
$script:DeclarationSetStaged = {
    [CmdletBinding()]
    param ([string]$Stage, [string]$Path, [object]$Content)

    try {
        & $script:DeclarationSetWrite -Root $Stage -Content $Content -Force $true
        # Project decision 118: a certificate file no definition names any longer goes with it; and
        # a script file likewise (PRD-0014).
        $layout = & $script:DeclarationSetLayout -Path $Stage
        $named = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $namedScripts = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)

        foreach ($entry in @(& $script:DeclarationRead -Path $layout.Files)) {
            foreach ($use in @(& $script:DeclarationSetCertificateUse -Content $entry.Content)) {
                $null = $named.Add($use.File)
            }

            foreach ($use in @(& $script:DeclarationSetScriptUse -Content $entry.Content)) {
                $null = $namedScripts.Add([string]$use.File + [string]$use.Folder)
            }
        }

        foreach ($file in $layout.Certificates) {
            if (-not $named.Contains((Split-Path -Path $file -Leaf))) {
                Remove-Item -LiteralPath $file -Force
            }
        }

        foreach ($file in $layout.Scripts) {
            if (-not $namedScripts.Contains((Split-Path -Path $file -Leaf))) {
                Remove-Item -LiteralPath $file -Force
            }
        }

        # Decision 616: an owned script folder no definition names any longer goes with it, whole.
        foreach ($folderPath in $layout.ScriptFolders) {
            if (-not $namedScripts.Contains((Split-Path -Path $folderPath -Leaf))) {
                Remove-Item -LiteralPath $folderPath -Recurse -Force
            }
        }

        $null = Get-DeclarationSet -Path $Stage
    } catch [GpoHammerException] {
        $refused = $_.Exception
        $text = $refused.Message
        throw [GpoHammerException]::new($text.Replace($Stage, $Path), $refused.Category, $refused.Adr, $refused)
    }
}

# Copies a file, or a folder whole, refusing as a write that cannot be made.
$script:DeclarationSetCopy = {
    [CmdletBinding()]
    param ([string]$From, [string]$To, [bool]$Recurse)

    try {
        $folder = Split-Path -Path $To -Parent
        $null = New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop
        Copy-Item -LiteralPath $From -Destination $To -Recurse:$Recurse -Force -ErrorAction Stop
    } catch {
        $text = "Cannot copy '$From' to '$To': $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationSetAdr, $_.Exception)
    }
}


function Set-DeclarationSet {
    <#
        .SYNOPSIS
            Writes import's declaration set into a new policy/ folder, and reads it back.

        .DESCRIPTION
            Writes each GPO definition to gpos/, each WMI filter definition to wmi-filters/ and each
            link order to links/, as <name>.yaml, with Set-Declaration, which reads each file back;
            each certificate file to certificates/ as PEM with LF line ends (project decision 118);
            each script file to scripts/, its bytes as given (PRD-0014); then the bindings with
            Set-BindingsFile; then reads the whole folder with Get-DeclarationSet and emits what it
            read, one GpoHammer.DeclarationSet. With -Existing, a certificate or script file no
            definition names after the write is removed.

            Import writes only into a new folder (project decision 72): a folder that does not
            exist, or exists holding no file, hidden ones included, but for gpohammer.yaml at its root
            (decision 504: setup writes the apply group there first). Anything else is refused, Category
            Precondition, before anything is written.

            With -Existing, one GPO's import (project decision 81): the folder must exist (refused,
            Category Schema, citing ADR-0003, when it is not a folder). Only the files Content
            holds are written, each replacing one there; every other file is left as it is; the
            bindings file is rewritten whole. The writes are staged (project decision 100 item 5):
            the folder is copied to a temporary one, Content is written there and the whole copy is
            read back with Get-DeclarationSet; a refusal there names the files under policy/ and
            leaves policy/ untouched. Only then are the changed files copied in, and the copy is
            removed. A copy that fails is refused, Precondition; files copied before it stay.

            What the writers and Get-DeclarationSet refuse passes through.

        .PARAMETER Path
            The policy/ folder to write.

        .PARAMETER Content
            What to write, from ConvertTo-DeclarationSet.

        .PARAMETER Existing
            Write one GPO's import into the existing policy/.

        .EXAMPLE
            $set = Set-DeclarationSet -Path './scratch/policy' -Content $content

            Writes the files and returns them as read back.

        .EXAMPLE
            $set = Set-DeclarationSet -Path './policy' -Content $oneGpo -Existing

            Writes one GPO's definition and the link orders it edits, and returns the set as read
            back.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.DeclarationSet')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # What to write.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.DeclarationSetContent')]
        [object]$Content,

        # Write into the existing policy/.
        [Parameter()]
        [switch]$Existing
    )

    process {
        $exists = Test-Path -LiteralPath $Path

        if ($Existing -and -not (Test-Path -LiteralPath $Path -PathType Container)) {
            throw [GpoHammerException]::new("'$Path' is not a folder", 'Schema', $script:DeclarationSetLayoutAdr)
        }

        # Decision 504: the settings file alone, at the root, does not count; setup writes it first.
        $heldFile = @(if ($exists -and -not $Existing) {
                $settingsAt = Join-Path -Path $Path -ChildPath $script:SettingsFileLeaf
                Get-ChildItem -LiteralPath $Path -Recurse -File -Force |
                    Where-Object -FilterScript { $_.FullName -ne $settingsAt }
            })

        if ($heldFile.Count -gt 0) {
            $text = "'$Path' already holds files; import writes only into a new or empty folder"
            throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationSetAdr)
        }

        if ($PSCmdlet.ShouldProcess($Path, 'Write declaration set')) {
            if (-not $Existing) {
                $null = & $script:DeclarationSetWrite -Root $Path -Content $Content -Force $false
            } else {
                # Project decision 100 item 5: written and read back in a copy first, so a refusal
                # leaves policy/ untouched; then only the changed files are copied in.
                $stageName = "gpohammer-$([guid]::NewGuid())"
                $stage = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath $stageName

                try {
                    & $script:DeclarationSetCopy -From $Path -To $stage -Recurse $true
                    $written = @(& $script:DeclarationSetStaged -Stage $stage -Path $Path -Content $Content)

                    foreach ($relative in $written) {
                        $copyArgs = @{
                            From    = Join-Path -Path $stage -ChildPath $relative
                            To      = Join-Path -Path $Path -ChildPath $relative
                            Recurse = $false
                        }
                        & $script:DeclarationSetCopy @copyArgs
                    }

                    # A certificate or script file the staged read-back removed is removed here too.
                    $before = & $script:DeclarationSetLayout -Path $Path

                    foreach ($file in @($before.Certificates) + @($before.Scripts)) {
                        $kept = Join-Path -Path $stage -ChildPath ([System.IO.Path]::GetRelativePath($Path, $file))

                        if (-not (Test-Path -LiteralPath $kept)) {
                            Remove-Item -LiteralPath $file -Force
                        }
                    }

                    # Decision 616: a script folder the staged read-back removed, or a file of one it no
                    # longer holds, is removed here too.
                    foreach ($folderPath in $before.ScriptFolders) {
                        $folderKept = Join-Path -Path $stage -ChildPath (
                            [System.IO.Path]::GetRelativePath($Path, $folderPath))

                        if (-not (Test-Path -LiteralPath $folderKept)) {
                            Remove-Item -LiteralPath $folderPath -Recurse -Force
                            continue
                        }

                        foreach ($inner in @(Get-ChildItem -LiteralPath $folderPath -Recurse -File -Force)) {
                            $innerKept = Join-Path -Path $stage -ChildPath (
                                [System.IO.Path]::GetRelativePath($Path, $inner.FullName))

                            if (-not (Test-Path -LiteralPath $innerKept)) {
                                Remove-Item -LiteralPath $inner.FullName -Force
                            }
                        }
                    }
                } finally {
                    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
                }
            }

            Get-DeclarationSet -Path $Path
        }
    }
}
