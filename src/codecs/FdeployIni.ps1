# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fdeploy ini codec - PRD-0016, ADR-0005 rule 4, decision 237.
#
# Folder Redirection's file, User\Documents & Settings\fdeploy1.ini, and its stub fdeploy.ini. The
# codec is pure, bytes in and typed objects out, and reads the file's syntax and order: which flags
# a folder may hold, and what its path means, is the engine's to judge (RedirectedFolder.ps1).
#
# Layout, from the Folder Redirection probe (docs/reference/live-probes.md, tests/fixtures/fdeploy/):
# FF FE, then UTF-16LE text, every line ending CRLF, including the last. The text starts with an
# empty line and a line of five spaces. Then [version] with version=100; then [Folder_Redirection],
# one line per folder, {KNOWNFOLDERID}=sid;sid;...; with the GUID upper-case, the SIDs lower-case
# and each followed by ';'; then one [{KNOWNFOLDERID}_sid] section per folder and SID, in the order
# of the lines and of each line's SIDs. A section holds Flags=<hex>, lower-case and with no leading
# zero, alone, or then FullPath=, or then RelativePath= and ParentFolder=. fdeploy.ini is always the
# 20-byte stub: FF FE, CRLF, five spaces, CRLF; a GPO in another domain held the stub and then an
# empty [FolderStatus] line (decision 524). Either file holding no setting, in any layout (no
# bytes, FF FE alone, or only blank lines and section headers, in UTF-16LE or ASCII), reads as
# GPMC's empty file; a stub in another layout is read as one GPMC did not write, and apply writes
# GPMC's over it (decision 525). Anything else is refused: loosening the layout needs a capture
# (decision 236).

$script:FdeployIniAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:FdeployIniBom = [byte[]]@(0xFF, 0xFE)
$script:FdeployIniLineEnd = "`r`n"
$script:FdeployIniPreamble = "`r`n     `r`n"
$script:FdeployIniStub = [byte[]]@(
    0xFF, 0xFE, 0x0D, 0x00, 0x0A, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x0D, 0x00,
    0x0A, 0x00
)

# Whether an ini's bytes hold no setting (decision 525): no bytes, FF FE alone, or only blank lines
# and section headers, as UTF-16LE after FF FE or as single-byte text without it.
$script:FdeployIniNoSetting = {
    param ([byte[]]$Byte)

    $text = if ($Byte.Length -ge 2 -and $Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) {
        [System.Text.Encoding]::Unicode.GetString($Byte, 2, $Byte.Length - 2)
    } else {
        [System.Text.Encoding]::Latin1.GetString($Byte)
    }

    $text -cmatch '^(?:[ \t\r\n]*\[[\x20-\x5C\x5E-\x7E]*\])*[ \t\r\n]*$'
}

$script:FdeployIniVersion = @('[version]', 'version=100', '[Folder_Redirection]')
$script:FdeployIniIdPattern = '\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}'
$script:FdeployIniSidPattern = 's-1-\d+(-\d+)+'
$script:FdeployIniFolderLine = "^(?<id>$script:FdeployIniIdPattern)=(?<sids>($script:FdeployIniSidPattern;)+)$"
$script:FdeployIniFlagsPattern = '^(0|[1-9a-f][0-9a-f]{0,7})$'

# The stub fdeploy.ini at a path, as a GpoHammer.FdeployStub: Path, and Gpmc, true for the 20-byte
# stub GPMC writes and false for any other file that holds no setting (decisions 524, 525). Any
# other bytes are refused.
$script:FdeployIniStubRead = {
    param ([string]$Path)

    $stubPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $bytes = [System.IO.File]::ReadAllBytes($stubPath)
    $gpmc = [System.Linq.Enumerable]::SequenceEqual($bytes, $script:FdeployIniStub)

    if (-not $gpmc -and -not (& $script:FdeployIniNoSetting -Byte $bytes)) {
        $failure = "fdeploy.ini holds $($bytes.Length) bytes, not the 20-byte stub GPMC writes; the" +
        ' Windows 2000 redirection policy it would hold is refused for good'
        throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
    }

    [pscustomobject]@{ PSTypeName = 'GpoHammer.FdeployStub'; Path = $stubPath; Gpmc = $gpmc }
}


function Get-FdeployIni {
    <#
        .SYNOPSIS
            Decodes a Folder Redirection fdeploy1.ini into its folders and their sections.

        .DESCRIPTION
            Returns one GpoHammer.FdeployIni: Path, and Folder, the [Folder_Redirection] lines in
            file order, each a GpoHammer.FdeployIniFolder with Id (the KNOWNFOLDERID as written)
            and Section, the folder's sections in its line's SID order. Each section is a
            GpoHammer.FdeployIniSection: Sid (lower-case, as written), Flags (an integer), and
            FullPath, RelativePath and ParentFolder, each null when the section has no such key.
            A file that holds no setting reads as no folder, whatever its layout: no bytes, the
            byte order mark alone, or only blank lines and section headers.

            Malformed input throws a GpoHammerException with Category Codec: no FF FE byte order
            mark, an odd number of text bytes, a last line with no CRLF, a text that does not
            start with an empty line and five spaces, a [version] other than version=100, a
            [Folder_Redirection] line or a section header GPMC does not write, a folder listed
            twice, a SID listed twice for one folder, a section out of the lines' order or
            missing, a Flags value that is not lower-case hex, the key ExcludeFolders (decision
            236), and any other key or key order.

        .PARAMETER Byte
            The file's bytes. The engine reads a GPT file from SYSVOL and passes them here.

        .PARAMETER Path
            Path to an fdeploy1.ini file. Read only; nothing is written.

        .EXAMPLE
            $ini = Get-FdeployIni -Path $iniPath

            $ini.Folder | ForEach-Object -Process { $_.Id; $_.Section.Flags }

            Lists each folder's KNOWNFOLDERID and its sections' flags.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.FdeployIni')]
    param (
        # The fdeploy1.ini as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the fdeploy1.ini to read.
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $bytes = $Byte
        $sourcePath = ''

        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            # Resolved first: a .NET call resolves a relative path against the process directory,
            # which is not $PWD (ADR-0001 rule 14).
            $sourcePath = (Resolve-Path -LiteralPath $Path).ProviderPath
            $bytes = [System.IO.File]::ReadAllBytes($sourcePath)
        }

        if (& $script:FdeployIniNoSetting -Byte $bytes) {
            $bytes = $script:FdeployIniStub
        }

        $bomLength = $script:FdeployIniBom.Length

        if ($bytes.Length -lt $bomLength -or
            $bytes[0] -ne $script:FdeployIniBom[0] -or
            $bytes[1] -ne $script:FdeployIniBom[1]) {
            $failure = 'fdeploy1.ini does not start with the UTF-16LE byte order mark FF FE'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        if ((($bytes.Length - $bomLength) % 2) -ne 0) {
            $failure = 'fdeploy1.ini has an odd number of text bytes; it is cut off mid-character'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        $content = [System.Text.Encoding]::Unicode.GetString($bytes, $bomLength, $bytes.Length - $bomLength)

        if (-not $content.EndsWith($script:FdeployIniLineEnd, [StringComparison]::Ordinal)) {
            $failure = 'fdeploy1.ini does not end with CRLF'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        if (-not $content.StartsWith($script:FdeployIniPreamble, [StringComparison]::Ordinal)) {
            $failure = 'fdeploy1.ini does not start with an empty line and a line of five spaces, as GPMC' +
            ' writes it'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        $folders = [System.Collections.Generic.List[object]]::new()
        $body = $content.Substring($script:FdeployIniPreamble.Length)
        $fileLines = @()

        if ($body.Length -gt 0) {
            $body = $body.Substring(0, $body.Length - $script:FdeployIniLineEnd.Length)
            $fileLines = $body.Split([string[]]@($script:FdeployIniLineEnd), [StringSplitOptions]::None)
        }

        # Lines are numbered as in the file: the two preamble lines come first.
        $first = 3

        for ($index = 0; $index -lt [Math]::Min($fileLines.Count, $script:FdeployIniVersion.Count); $index++) {
            if ($fileLines[$index] -cne $script:FdeployIniVersion[$index]) {
                $failure = "fdeploy1.ini line $($first + $index) is '$($fileLines[$index])', not" +
                " '$($script:FdeployIniVersion[$index])'; GPMC writes [version] version=100, then" +
                ' [Folder_Redirection]'
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }
        }

        if ($fileLines.Count -gt 0 -and $fileLines.Count -lt $script:FdeployIniVersion.Count) {
            $failure = 'fdeploy1.ini ends before its [Folder_Redirection] header'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        $index = $script:FdeployIniVersion.Count
        $expected = [System.Collections.Generic.List[object]]::new()
        $seenId = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

        while ($index -lt $fileLines.Count -and -not $fileLines[$index].StartsWith('[')) {
            $lineNumber = $first + $index
            $found = [regex]::Match($fileLines[$index], $script:FdeployIniFolderLine)

            if (-not $found.Success) {
                $failure = "fdeploy1.ini line $lineNumber in [Folder_Redirection] is not" +
                ' {KNOWNFOLDERID}=sid;...; with the GUID upper-case and each SID lower-case'
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }

            $id = $found.Groups['id'].Value

            if (-not $seenId.Add($id)) {
                $failure = "fdeploy1.ini lists folder $id twice in [Folder_Redirection]"
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }

            $sids = $found.Groups['sids'].Value.TrimEnd(';').Split(';')
            $seenSid = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

            foreach ($sid in $sids) {
                if (-not $seenSid.Add($sid)) {
                    $failure = "fdeploy1.ini lists $sid twice for folder $id"
                    throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
                }

                $expected.Add([pscustomobject]@{ Id = $id; Sid = $sid })
            }

            $folders.Add([pscustomobject]@{ Id = $id; Section = [System.Collections.Generic.List[object]]::new() })
            $index++
        }

        $byId = @{}

        foreach ($folder in $folders) {
            $byId[$folder.Id] = $folder
        }

        foreach ($want in $expected) {
            $header = "[$($want.Id)_$($want.Sid)]"
            $lineNumber = $first + $index

            if ($index -ge $fileLines.Count -or $fileLines[$index] -cne $header) {
                $held = 'the end of the file'

                if ($index -lt $fileLines.Count) {
                    $held = "'$($fileLines[$index])'"
                }

                $failure = "fdeploy1.ini line $lineNumber is $held where section $header comes; each folder" +
                ' and SID has one section, in the [Folder_Redirection] order'
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }

            $index++
            $keys = [System.Collections.Generic.List[object]]::new()

            while ($index -lt $fileLines.Count -and -not $fileLines[$index].StartsWith('[')) {
                $fileLine = $fileLines[$index]
                $equals = $fileLine.IndexOf('=')
                $key = if ($equals -gt 0) { $fileLine.Substring(0, $equals) } else { $fileLine }
                $value = if ($equals -gt 0) { $fileLine.Substring($equals + 1) } else { '' }

                if ($key -ceq 'ExcludeFolders') {
                    $failure = "fdeploy1.ini section $header holds ExcludeFolders, which no probe produced"
                    throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
                }

                if ($equals -le 0 -or $value.Length -eq 0) {
                    $failure = "fdeploy1.ini line $($first + $index) in $header is not a key and a value"
                    throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
                }

                $keys.Add([pscustomobject]@{ Key = $key; Value = $value })
                $index++
            }

            $shape = ($keys | ForEach-Object -MemberName Key) -join ','
            $shapes = @('Flags', 'Flags,FullPath', 'Flags,RelativePath,ParentFolder')

            if ($shapes -cnotcontains $shape) {
                $failure = "fdeploy1.ini section $header holds the keys [$shape]; GPMC writes Flags alone, or" +
                ' then FullPath, or then RelativePath and ParentFolder'
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }

            if ($keys[0].Value -cnotmatch $script:FdeployIniFlagsPattern) {
                $failure = "fdeploy1.ini section $header has Flags=$($keys[0].Value), not lower-case hex"
                throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
            }

            $values = @{}

            foreach ($pair in $keys) {
                $values[$pair.Key] = $pair.Value
            }

            $byId[$want.Id].Section.Add([pscustomobject]@{
                    PSTypeName   = 'GpoHammer.FdeployIniSection'
                    Sid          = $want.Sid
                    Flags        = [Convert]::ToInt32($keys[0].Value, 16)
                    FullPath     = $values['FullPath']
                    RelativePath = $values['RelativePath']
                    ParentFolder = $values['ParentFolder']
                })
        }

        if ($index -lt $fileLines.Count) {
            $failure = "fdeploy1.ini line $($first + $index) is '$($fileLines[$index])', after the last" +
            ' section [Folder_Redirection] lists'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.FdeployIni'
            Path       = $sourcePath
            Folder     = @(foreach ($folder in $folders) {
                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.FdeployIniFolder'
                        Id         = $folder.Id
                        Section    = @($folder.Section.ToArray())
                    }
                })
        }
    }
}


function Set-FdeployIni {
    <#
        .SYNOPSIS
            Encodes Folder Redirection folders into an fdeploy1.ini's bytes.

        .DESCRIPTION
            The encoder half of the codec. Emits FF FE, the empty line and the line of five
            spaces, [version] with version=100, [Folder_Redirection] with one line per folder in
            the order given, then each folder's sections in its order. Flags are written as
            lower-case hex. The bytes are decoded again through Get-FdeployIni before they are
            emitted, so the encoder enforces exactly what the decoder enforces.

            Round-trip is asserted over the captures in tests/fixtures/fdeploy/.

        .PARAMETER Folder
            GpoHammer.FdeployIniFolder objects, each with at least one section.

        .EXAMPLE
            $bytes = Set-FdeployIni -Folder $ini.Folder

            Re-encodes a decoded file.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # The folders to encode.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Folder
    )

    process {
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.Append($script:FdeployIniPreamble)

        foreach ($line in $script:FdeployIniVersion) {
            [void]$builder.Append($line + $script:FdeployIniLineEnd)
        }

        foreach ($item in $Folder) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.FdeployIniFolder') {
                $text = 'Set-FdeployIni takes fdeploy ini folders, not the type it received'
                throw [GpoHammerException]::new($text, 'Codec', $script:FdeployIniAdr)
            }

            if (@($item.Section).Count -eq 0) {
                $text = "Set-FdeployIni was given folder $($item.Id) with no section"
                throw [GpoHammerException]::new($text, 'Codec', $script:FdeployIniAdr)
            }

            $sids = -join @(foreach ($section in $item.Section) { "$($section.Sid);" })
            [void]$builder.Append("$($item.Id)=$sids" + $script:FdeployIniLineEnd)
        }

        foreach ($item in $Folder) {
            foreach ($section in $item.Section) {
                if ($section.PSObject.TypeNames -notcontains 'GpoHammer.FdeployIniSection') {
                    $text = "Set-FdeployIni was given folder $($item.Id) with a section of another type"
                    throw [GpoHammerException]::new($text, 'Codec', $script:FdeployIniAdr)
                }

                [void]$builder.Append("[$($item.Id)_$($section.Sid)]" + $script:FdeployIniLineEnd)
                [void]$builder.Append('Flags=' + ([int]$section.Flags).ToString('x') + $script:FdeployIniLineEnd)

                foreach ($key in 'FullPath', 'RelativePath', 'ParentFolder') {
                    if ($null -ne $section.$key) {
                        [void]$builder.Append("$key=$($section.$key)" + $script:FdeployIniLineEnd)
                    }
                }
            }
        }

        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.AddRange($script:FdeployIniBom)
        $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($builder.ToString()))
        $encoded = $bytes.ToArray()
        $null = Get-FdeployIni -Byte $encoded
        Write-Output -InputObject $encoded -NoEnumerate
    }
}
