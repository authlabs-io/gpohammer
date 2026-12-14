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
# zero, alone, or then FullPath= (and, with AppData's 0x8000, ExcludeFolders=, upper-case GUIDs each
# followed by ';': a downlevel leftover, decision 526), or then RelativePath= and ParentFolder=, or
# ParentFolder= alone (a Not configured follower). fdeploy.ini is usually the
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
    [CmdletBinding()]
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
$script:FdeployIniExcludePattern = "^($script:FdeployIniIdPattern;)+$"
$script:FdeployIniFolderData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\redirected-folders.json'
) | ConvertFrom-Json

# The names a version zero fdeploy.ini holds (decision 526): the five folders that data file names, and
# Programs and Startup, which are part of Start Menu and are dropped on conversion.
$script:FdeployIniZeroName = [System.Collections.Generic.HashSet[string]]::new(
    [string[]](@($script:FdeployIniFolderData.folders | Where-Object -FilterScript {
                $null -ne $_.PSObject.Properties['versionZero']
            } | ForEach-Object -MemberName versionZero) + @('Programs', 'Startup')),
    [StringComparer]::Ordinal
)
$script:FdeployIniZeroSidPath = '^(?<sid>s-1-\d+(-\d+)+)=(?<path>.+)$'
$script:FdeployIniZeroHome = '\\%HOMESHARE%%HOMEPATH%'

# The stub fdeploy.ini at a path, as a GpoHammer.FdeployStub: Path, Gpmc, true for the 20-byte
# stub GPMC writes and false for any other file that holds no setting (decisions 524, 525), and
# VersionZero, false here (the adapter sets it for a GPO that holds fdeploy.ini alone, decision 526).
# With VersionOneHeld true (an fdeploy1.ini is held, so no client reads fdeploy.ini), any bytes
# read as Gpmc false; with false, other bytes are refused.
$script:FdeployIniStubRead = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$VersionOneHeld)

    $stubPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $bytes = [System.IO.File]::ReadAllBytes($stubPath)
    $gpmc = [System.Linq.Enumerable]::SequenceEqual($bytes, $script:FdeployIniStub)

    if (-not $gpmc -and -not $VersionOneHeld -and -not (& $script:FdeployIniNoSetting -Byte $bytes)) {
        $failure = "fdeploy.ini holds $($bytes.Length) bytes, not the 20-byte stub GPMC writes; the" +
        ' Windows 2000 redirection policy it would hold is refused for good'
        throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.win2000-stub', $null)
    }

    [pscustomobject]@{ PSTypeName = 'GpoHammer.FdeployStub'; Path = $stubPath; Gpmc = $gpmc; VersionZero = $false }
}

# Reads a version zero fdeploy.ini's lines (the two preamble lines already checked) and adds the
# GpoHammer.FdeployIniFolder objects GPMC writes when it converts that file (decision 526 items 2 and 6).
# The lines are [FolderStatus], one name=flags line per folder, then one [name] section per line, each
# line sid=path. Section order is free. Output folders follow redirected-folders.json's order.
$script:FdeployIniVersionZero = {
    [CmdletBinding()]
    param (
        [string[]]$FileLine,
        [int]$FirstLine,
        [System.Collections.Generic.List[object]]$Folder
    )

    $zeroRefuse = {
        param ([string]$Text, [Parameter(Mandatory)][string]$Code)

        throw [GpoHammerException]::new("fdeploy.ini $Text", 'Codec', $script:FdeployIniAdr, $Code, $null)
    }
    $zeroNames = 'Desktop, My Documents, My Pictures, Start Menu, Programs, Startup and Application Data'

    if ($FileLine[0] -cne '[FolderStatus]') {
        & $zeroRefuse ("line $FirstLine is '$($FileLine[0])', not [FolderStatus]; GPMC writes [FolderStatus]," +
            ' then one name=flags line per folder') -Code 'fdeploy.zero-file-shape'
    }

    # The folder lines: Kind is path (a folder with a path), follow (2) or none (4, Not configured).
    $zeroStatus = [ordered]@{}
    $zeroAt = 1

    while ($zeroAt -lt $FileLine.Count -and -not $FileLine[$zeroAt].StartsWith('[')) {
        $zeroLine = $FileLine[$zeroAt]
        $zeroNumber = $FirstLine + $zeroAt
        $zeroEquals = $zeroLine.IndexOf('=')

        if ($zeroEquals -le 0) {
            & $zeroRefuse -Code 'fdeploy.zero-file-shape' (
                "line $zeroNumber in [FolderStatus] is '$zeroLine', not name=flags")
        }

        $zeroName = $zeroLine.Substring(0, $zeroEquals)
        $zeroHeld = $zeroLine.Substring($zeroEquals + 1)

        if (-not $script:FdeployIniZeroName.Contains($zeroName)) {
            & $zeroRefuse -Code 'fdeploy.zero-folder-name' (
                "line $zeroNumber names folder '$zeroName'; GPMC writes $zeroNames")
        }

        if ($zeroStatus.Contains($zeroName)) {
            & $zeroRefuse "lists folder '$zeroName' twice in [FolderStatus]" -Code 'fdeploy.zero-folder-name'
        }

        if ($zeroHeld -cnotmatch $script:FdeployIniFlagsPattern) {
            & $zeroRefuse -Code 'fdeploy.zero-file-shape' (
                "folder '$zeroName' has flags '$zeroHeld' on line $zeroNumber, not lower-case hex")
        }

        $zeroFlags = [Convert]::ToInt32($zeroHeld, 16)
        $zeroKind = 'path'

        if ($zeroFlags -eq 2) {
            $zeroKind = 'follow'
        } elseif ($zeroFlags -eq 4) {
            $zeroKind = 'none'
        }

        $zeroOther = $zeroFlags -band -bnot 0x39

        if ($zeroKind -eq 'path' -and $zeroOther -ne 0) {
            & $zeroRefuse -Code 'fdeploy.zero-flags' ("folder '$zeroName' has flags $zeroHeld; the bits 0x" +
                "$($zeroOther.ToString('x')) are ones GPMC was not seen to write (it writes 0x1, 0x8, 0x10 and" +
                ' 0x20, or 2, or 4 alone)')
        }

        if ($zeroKind -eq 'follow' -and $zeroName -cnotin 'My Pictures', 'Programs', 'Startup') {
            & $zeroRefuse ("folder '$zeroName' is 2, which follows another folder; only My Pictures, Programs" +
                ' and Startup do') -Code 'fdeploy.zero-flags'
        }

        if ($zeroName -cin 'Programs', 'Startup' -and $zeroKind -ne 'follow') {
            & $zeroRefuse -Code 'fdeploy.zero-flags' (
                "folder '$zeroName' has flags $zeroHeld; GPMC writes it as 2, part of Start Menu")
        }

        if ($zeroName -ceq 'My Pictures' -and $zeroKind -eq 'path') {
            & $zeroRefuse -Code 'fdeploy.zero-flags' (
                "folder 'My Pictures' has flags $zeroHeld, a path; GPMC writes it as 2 only")
        }

        $zeroStatus.Add($zeroName, [pscustomobject]@{ Flags = $zeroFlags; Kind = $zeroKind })
        $zeroAt++
    }

    foreach ($zeroName in 'Programs', 'Startup') {
        if ($zeroStatus.Contains($zeroName) -and -not $zeroStatus.Contains('Start Menu')) {
            & $zeroRefuse -Code 'fdeploy.zero-flags' (
                "folder '$zeroName' is held without Start Menu; GPMC writes it as part of Start Menu")
        }
    }

    # The sections: each name once, each line sid=path.
    $zeroSection = @{}

    while ($zeroAt -lt $FileLine.Count) {
        $zeroHeader = $FileLine[$zeroAt]
        $zeroNumber = $FirstLine + $zeroAt
        $zeroFound = [regex]::Match($zeroHeader, '^\[(?<name>[^\]]+)\]$')

        if (-not $zeroFound.Success) {
            & $zeroRefuse -Code 'fdeploy.zero-file-shape' (
                "line $zeroNumber is '$zeroHeader' where a section [name] comes")
        }

        $zeroName = $zeroFound.Groups['name'].Value

        if (-not $zeroStatus.Contains($zeroName)) {
            & $zeroRefuse -Code 'fdeploy.zero-folder-name' (
                "line $zeroNumber has section [$zeroName], which no line of [FolderStatus] names")
        }

        if ($zeroSection.ContainsKey($zeroName)) {
            & $zeroRefuse "holds section [$zeroName] twice" -Code 'fdeploy.zero-folder-name'
        }

        $zeroEntry = [System.Collections.Generic.List[object]]::new()
        $zeroSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $zeroAt++

        while ($zeroAt -lt $FileLine.Count -and -not $FileLine[$zeroAt].StartsWith('[')) {
            $zeroPair = [regex]::Match($FileLine[$zeroAt], $script:FdeployIniZeroSidPath)

            if (-not $zeroPair.Success) {
                & $zeroRefuse ("line $($FirstLine + $zeroAt) in [$zeroName] is not sid=path with a lower-case" +
                    ' SID and a path') -Code 'fdeploy.zero-file-shape'
            }

            if (-not $zeroSeen.Add($zeroPair.Groups['sid'].Value)) {
                & $zeroRefuse -Code 'fdeploy.zero-folder-name' (
                    "lists $($zeroPair.Groups['sid'].Value) twice in [$zeroName]")
            }

            $zeroEntry.Add([pscustomobject]@{
                    Sid  = $zeroPair.Groups['sid'].Value
                    Path = $zeroPair.Groups['path'].Value
                })
            $zeroAt++
        }

        $zeroSection[$zeroName] = $zeroEntry
    }

    foreach ($zeroName in $zeroStatus.Keys) {
        $zeroKind = $zeroStatus[$zeroName].Kind

        if (-not $zeroSection.ContainsKey($zeroName)) {
            & $zeroRefuse -Code 'fdeploy.zero-folder-name' (
                "names folder '$zeroName' in [FolderStatus] but has no section [$zeroName]")
        }

        if ($zeroKind -ne 'path' -and $zeroSection[$zeroName].Count -gt 0) {
            & $zeroRefuse ("section [$zeroName] holds lines, but the folder is $($zeroStatus[$zeroName].Flags);" +
                ' GPMC writes the section of a 2 or 4 folder empty') -Code 'fdeploy.zero-section'
        }

        if ($zeroKind -eq 'path' -and $zeroSection[$zeroName].Count -eq 0) {
            & $zeroRefuse -Code 'fdeploy.zero-section' (
                "section [$zeroName] holds no sid=path line for a folder with a path")
        }
    }

    # The conversion GPMC makes: a folder with a path becomes f + 0x1000 (and 0x200 when f holds 0x10); the
    # home directory loses its leading \\; Pictures, Music and Videos follow a Documents with a path.
    $zeroEveryone = 's-1-1-0'
    $zeroParent = @($script:FdeployIniFolderData.folders | Where-Object -FilterScript {
            $_.key -ceq $script:FdeployIniFolderData.documents
        })[0].id
    $zeroDocuments = $zeroStatus.Contains('My Documents') -and $zeroStatus['My Documents'].Kind -eq 'path'

    foreach ($zeroRow in $script:FdeployIniFolderData.folders) {
        $zeroState = $null
        $zeroTitle = $null

        if ($null -ne $zeroRow.PSObject.Properties['versionZero']) {
            $zeroTitle = $zeroRow.versionZero
        }

        if ($null -ne $zeroTitle -and $zeroStatus.Contains($zeroTitle)) {
            $zeroState = $zeroStatus[$zeroTitle]
        }

        $zeroOut = [System.Collections.Generic.List[object]]::new()
        $zeroIsFollower = $null -ne $zeroRow.PSObject.Properties['followLeaf']

        if ($null -ne $zeroState -and $zeroState.Kind -eq 'path') {
            foreach ($zeroPair in $zeroSection[$zeroTitle]) {
                $zeroFlags = $zeroState.Flags + 0x1000

                if (($zeroState.Flags -band 0x10) -ne 0) {
                    $zeroFlags += 0x200
                }

                $zeroPath = $zeroPair.Path

                if ($zeroPath.StartsWith($script:FdeployIniZeroHome, [StringComparison]::Ordinal)) {
                    $zeroPath = $zeroPath.Substring(2)
                }

                $zeroOut.Add([pscustomobject]@{
                        PSTypeName     = 'GpoHammer.FdeployIniSection'
                        Sid            = $zeroPair.Sid
                        Flags          = $zeroFlags
                        FullPath       = $zeroPath
                        RelativePath   = $null
                        ParentFolder   = $null
                        ExcludeFolders = $null
                    })
            }
        } elseif ($null -ne $zeroState -and $zeroState.Kind -eq 'none') {
            $zeroOut.Add([pscustomobject]@{
                    PSTypeName     = 'GpoHammer.FdeployIniSection'
                    Sid            = $zeroEveryone
                    Flags          = 4
                    FullPath       = $null
                    RelativePath   = $null
                    ParentFolder   = $null
                    ExcludeFolders = $null
                })
        } elseif ($zeroIsFollower -and ($null -ne $zeroState -or $zeroDocuments)) {
            $zeroOut.Add([pscustomobject]@{
                    PSTypeName     = 'GpoHammer.FdeployIniSection'
                    Sid            = $zeroEveryone
                    Flags          = 2
                    FullPath       = $null
                    RelativePath   = $zeroRow.followLeaf
                    ParentFolder   = $zeroParent
                    ExcludeFolders = $null
                })
        }

        if ($zeroOut.Count -gt 0) {
            $Folder.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.FdeployIniFolder'
                    Id         = $zeroRow.id
                    Section    = $zeroOut
                })
        }
    }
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
            FullPath, RelativePath and ParentFolder, each null when the section has no such key,
            and ExcludeFolders, a string[] of the GUIDs as written (decision 526), null when
            the section has none. GPMC writes ExcludeFolders after FullPath, with AppData's 0x8000;
            a section may also hold Flags and ParentFolder alone, for a Not configured follower.
            A file that holds no setting reads as no folder, whatever its layout: no bytes, the
            byte order mark alone, or only blank lines and section headers.

            Malformed input throws a GpoHammerException with Category Codec: no FF FE byte order
            mark, an odd number of text bytes, a last line with no CRLF, a text that does not
            start with an empty line and five spaces, a [version] other than version=100, a
            [Folder_Redirection] line or a section header GPMC does not write, a folder listed
            twice, a SID listed twice for one folder, a section out of the lines' order or
            missing, a Flags value that is not lower-case hex, an ExcludeFolders that is not
            upper-case GUIDs each followed by a semicolon, and any other key or key order.

            With -VersionZero the bytes are a Windows 2000 fdeploy.ini (decision 526), and the
            output is what GPMC writes into fdeploy1.ini when it converts that file, with
            VersionZero true (false without the switch). The file is [FolderStatus], one
            name=flags line per folder, then one [name] section per folder, each line sid=path;
            the order of the sections is free. A folder with a path and flags f becomes f +
            0x1000, plus 0x200 when f holds 0x10, one section per SID in the order held. The
            path is kept as written, except the home directory \%HOMESHARE%%HOMEPATH%, which
            loses its leading \. Names map to folders through src/data/redirected-folders.json:
            My Documents is Documents, My Pictures is Pictures, Application Data is
            AppData(Roaming). A 2 on My Pictures is Pictures following Documents; a Documents
            with a path also makes Pictures (when not held), Music and Videos follow it. A 4 is
            Not configured: one Everyone section with Flags 4. Programs and Startup, always 2,
            are part of Start Menu and are dropped. The folders come out in the data file's order.
            It refuses, with Category Codec: a folder name other than Desktop, My Documents,
            My Pictures, Start Menu, Programs, Startup and Application Data; a flag bit other
            than 0x1, 0x8, 0x10 and 0x20 on a folder with a path; a 2 on a folder other than My
            Pictures, Programs and Startup; Programs or Startup with anything but 2, or without
            Start Menu; My Pictures with a path; a section with lines for a 2 or 4 folder, or
            none for a folder with a path; a folder line with no section or the reverse, a name
            or a SID held twice; and a line that is not sid=path (a lower-case SID, then =, then
            a path).

        .PARAMETER Byte
            The file's bytes. The engine reads a GPT file from SYSVOL and passes them here.

        .PARAMETER Path
            Path to an fdeploy1.ini file (an fdeploy.ini with -VersionZero). Read only; nothing is
            written.

        .PARAMETER VersionZero
            Reads the bytes as a Windows 2000 fdeploy.ini and converts them, as described above.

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
        [string]$Path,

        # The bytes are a Windows 2000 fdeploy.ini, converted as GPMC converts it.
        [switch]$VersionZero
    )

    process {
        $bytes = $Byte
        $sourcePath = ''
        $fileName = 'fdeploy1.ini'

        if ($VersionZero) {
            $fileName = 'fdeploy.ini'
        }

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
            $failure = "$fileName does not start with the UTF-16LE byte order mark FF FE"
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
        }

        if ((($bytes.Length - $bomLength) % 2) -ne 0) {
            $failure = "$fileName has an odd number of text bytes; it is cut off mid-character"
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
        }

        $content = [System.Text.Encoding]::Unicode.GetString($bytes, $bomLength, $bytes.Length - $bomLength)

        if (-not $content.EndsWith($script:FdeployIniLineEnd, [StringComparison]::Ordinal)) {
            $failure = "$fileName does not end with CRLF"
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
        }

        if (-not $content.StartsWith($script:FdeployIniPreamble, [StringComparison]::Ordinal)) {
            $failure = "$fileName does not start with an empty line and a line of five spaces, as GPMC" +
            ' writes it'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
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

        if ($VersionZero) {
            # The old format's lines are converted into $folders; $fileLines is then left empty, so the
            # version one reading below finds nothing more to read.
            if ($fileLines.Count -gt 0) {
                & $script:FdeployIniVersionZero -FileLine $fileLines -FirstLine $first -Folder $folders
            }

            $fileLines = @()
        }

        for ($index = 0; $index -lt [Math]::Min($fileLines.Count, $script:FdeployIniVersion.Count); $index++) {
            if ($fileLines[$index] -cne $script:FdeployIniVersion[$index]) {
                $failure = "fdeploy1.ini line $($first + $index) is '$($fileLines[$index])', not" +
                " '$($script:FdeployIniVersion[$index])'; GPMC writes [version] version=100, then" +
                ' [Folder_Redirection]'
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
            }
        }

        if ($fileLines.Count -gt 0 -and $fileLines.Count -lt $script:FdeployIniVersion.Count) {
            $failure = 'fdeploy1.ini ends before its [Folder_Redirection] header'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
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
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
            }

            $id = $found.Groups['id'].Value

            if (-not $seenId.Add($id)) {
                $failure = "fdeploy1.ini lists folder $id twice in [Folder_Redirection]"
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
            }

            $sids = $found.Groups['sids'].Value.TrimEnd(';').Split(';')
            $seenSid = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

            foreach ($sid in $sids) {
                if (-not $seenSid.Add($sid)) {
                    $failure = "fdeploy1.ini lists $sid twice for folder $id"
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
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
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
            }

            $index++
            $keys = [System.Collections.Generic.List[object]]::new()

            while ($index -lt $fileLines.Count -and -not $fileLines[$index].StartsWith('[')) {
                $fileLine = $fileLines[$index]
                $equals = $fileLine.IndexOf('=')
                $key = if ($equals -gt 0) { $fileLine.Substring(0, $equals) } else { $fileLine }
                $value = if ($equals -gt 0) { $fileLine.Substring($equals + 1) } else { '' }

                if ($equals -le 0 -or $value.Length -eq 0) {
                    $failure = "fdeploy1.ini line $($first + $index) in $header is not a key and a value"
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
                }

                $keys.Add([pscustomobject]@{ Key = $key; Value = $value })
                $index++
            }

            $shape = ($keys | ForEach-Object -MemberName Key) -join ','
            $shapes = @('Flags', 'Flags,FullPath', 'Flags,RelativePath,ParentFolder', 'Flags,ParentFolder',
                'Flags,FullPath,ExcludeFolders')

            if ($shapes -cnotcontains $shape) {
                $failure = "fdeploy1.ini section $header holds the keys [$shape]; GPMC writes Flags alone, or" +
                ' then FullPath (and ExcludeFolders), or then RelativePath and ParentFolder, or ParentFolder'
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.key-shape', $null)
            }

            if ($keys[0].Value -cnotmatch $script:FdeployIniFlagsPattern) {
                $failure = "fdeploy1.ini section $header has Flags=$($keys[0].Value), not lower-case hex"
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
            }

            $excluded = $null

            if ($shape -ceq 'Flags,FullPath,ExcludeFolders') {
                $list = $keys[2].Value

                if ($list -cnotmatch $script:FdeployIniExcludePattern) {
                    $failure = "fdeploy1.ini section $header has ExcludeFolders=$list, not upper-case" +
                    ' {GUID}; items, each followed by a semicolon'
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.entry-shape', $null)
                }

                $excluded = [string[]]$list.TrimEnd(';').Split(';')
            }

            $values = @{}

            foreach ($pair in $keys) {
                $values[$pair.Key] = $pair.Value
            }

            $byId[$want.Id].Section.Add([pscustomobject]@{
                    PSTypeName     = 'GpoHammer.FdeployIniSection'
                    Sid            = $want.Sid
                    Flags          = [Convert]::ToInt32($keys[0].Value, 16)
                    FullPath       = $values['FullPath']
                    RelativePath   = $values['RelativePath']
                    ParentFolder   = $values['ParentFolder']
                    ExcludeFolders = $excluded
                })
        }

        if ($index -lt $fileLines.Count) {
            $failure = "fdeploy1.ini line $($first + $index) is '$($fileLines[$index])', after the last" +
            ' section [Folder_Redirection] lists'
            throw [GpoHammerException]::new($failure, 'Codec', $script:FdeployIniAdr, 'fdeploy.file-format', $null)
        }

        [pscustomobject]@{
            PSTypeName  = 'GpoHammer.FdeployIni'
            Path        = $sourcePath
            VersionZero = $VersionZero.IsPresent
            Folder      = @(foreach ($folder in $folders) {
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
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:FdeployIniAdr, 'fdeploy.guard-write', $null)
            }

            if (@($item.Section).Count -eq 0) {
                $text = "Set-FdeployIni was given folder $($item.Id) with no section"
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:FdeployIniAdr, 'fdeploy.guard-write', $null)
            }

            $sids = -join @(foreach ($section in $item.Section) { "$($section.Sid);" })
            [void]$builder.Append("$($item.Id)=$sids" + $script:FdeployIniLineEnd)
        }

        foreach ($item in $Folder) {
            foreach ($section in $item.Section) {
                if ($section.PSObject.TypeNames -notcontains 'GpoHammer.FdeployIniSection') {
                    $text = "Set-FdeployIni was given folder $($item.Id) with a section of another type"
                    throw [GpoHammerException]::new(
                        $text, 'Codec', $script:FdeployIniAdr, 'fdeploy.guard-write', $null)
                }

                [void]$builder.Append("[$($item.Id)_$($section.Sid)]" + $script:FdeployIniLineEnd)
                [void]$builder.Append('Flags=' + ([int]$section.Flags).ToString('x') + $script:FdeployIniLineEnd)

                foreach ($key in 'FullPath', 'RelativePath', 'ParentFolder') {
                    if ($null -ne $section.$key) {
                        [void]$builder.Append("$key=$($section.$key)" + $script:FdeployIniLineEnd)
                    }
                }

                $excludeList = $section.PSObject.Properties['ExcludeFolders']

                if ($null -ne $excludeList -and $null -ne $excludeList.Value) {
                    $joined = -join @(foreach ($guid in $excludeList.Value) { "$guid;" })
                    [void]$builder.Append("ExcludeFolders=$joined" + $script:FdeployIniLineEnd)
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
