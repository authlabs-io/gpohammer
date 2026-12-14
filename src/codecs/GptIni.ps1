# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# gpt.ini codec - PRD-0003, ADR-0005 rules 2 and 11.
#
# Decoder and encoder share this file, as the other codecs do. Pure: bytes in, typed objects out.
# Raw-preserving: each line keeps its exact text, and Key and Value are derived from it by
# Get-GptIniLine. The whole-file rules - a [General] section, exactly one Version under it, Version a
# 32-bit unsigned number, section and key names unique ignoring case (MS-GPOL 2.2.4) - live in
# Get-GptIni's Line parameter set, which decode and encode both go through.
#
# Bytes are Latin-1: every byte 0-255 maps to exactly one character and back. MS-GPOL says "ANSI",
# meaning the writing machine's code page, which this codec cannot know; Latin-1 round-trips any byte
# without claiming one. All 42 gpt.ini files captured from the user's domain are pure ASCII.

$script:GptIniAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:GptIniLineEnd = "`r`n"
$script:GptIniHeaderPattern = '^\[(?<name>[^\[\]\r\n]+)\]$'


function Get-GptIni {
    <#
        .SYNOPSIS
            Decodes a gpt.ini, or validates a list of gpt.ini lines, into one gpt.ini object.

        .DESCRIPTION
            Returns one GpoHammer.GptIni: the lines in file order and the Version they carry.

            Byte and Path decode a file. Line validates lines the engine has built, and is what
            Set-GptIni calls before it encodes, so decode and encode enforce the same rules.

            Refused with a GpoHammerException, Category Codec: a byte order mark, a bare CR or LF,
            a missing final CRLF, a blank line, a line before the first section header, a line
            without '=', no [General] section, no Version under it, a Version that is not a 32-bit
            unsigned decimal, and a section or key name that repeats ignoring case.

        .PARAMETER Byte
            The file's bytes.

        .PARAMETER Path
            Path to a gpt.ini file. Read only; nothing is written.

        .PARAMETER Line
            GpoHammer.GptIniLine objects, in file order, to validate as a whole file.

        .EXAMPLE
            $ini = Get-GptIni -Path $gptIniPath

            $ini.Version

            Returns the GPT version the file carries.

        .EXAMPLE
            $ini = Get-GptIni -Line $lines

            Validates lines built by the engine and returns the gpt.ini they make.

        .LINK
            docs/prd/0003-gpt-ini-codec.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.GptIni')]
    param (
        # The gpt.ini as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the gpt.ini file to read.
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Lines to validate as a whole file.
        [Parameter(Mandatory, ParameterSetName = 'Line')]
        [AllowEmptyCollection()]
        [object[]]$Line
    )

    process {
        $sourcePath = ''
        $lines = [System.Collections.Generic.List[object]]::new()

        if ($PSCmdlet.ParameterSetName -eq 'Line') {
            foreach ($item in $Line) {
                if ($item.PSObject.TypeNames -notcontains 'GpoHammer.GptIniLine') {
                    $text = 'gpt.ini takes gpt.ini lines, not the type it received'
                    throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.guard-ini-type', $null)
                }

                $lines.Add((Get-GptIniLine -Position ($lines.Count + 1) -Raw $item.Raw))
            }
        } else {
            $bytes = $Byte

            if ($PSCmdlet.ParameterSetName -eq 'Path') {
                # Resolved first: a .NET call resolves a relative path against the process
                # directory, which is not $PWD (ADR-0001 rule 14).
                $sourcePath = (Resolve-Path -LiteralPath $Path).ProviderPath
                $bytes = [System.IO.File]::ReadAllBytes($sourcePath)
            }

            # UTF-8 (EF BB BF) and both UTF-16 marks (FF FE, FE FF) are refused.
            $lead = ''

            if ($bytes.Length -ge 2) {
                $lead = '{0:X2}{1:X2}' -f $bytes[0], $bytes[1]
            }

            $hasUtf8Bom = $lead -eq 'EFBB' -and $bytes.Length -ge 3 -and $bytes[2] -eq 0xBF

            if ($hasUtf8Bom -or $lead -eq 'FFFE' -or $lead -eq 'FEFF') {
                $text = 'gpt.ini starts with a byte order mark; it must be ANSI'
                throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-bom', $null)
            }

            $content = [System.Text.Encoding]::Latin1.GetString($bytes)

            if (-not $content.EndsWith($script:GptIniLineEnd, [StringComparison]::Ordinal)) {
                $text = 'gpt.ini is empty or does not end with CRLF'
                throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-crlf', $null)
            }

            $body = $content.Substring(0, $content.Length - $script:GptIniLineEnd.Length)

            foreach ($fileLine in $body.Split([string[]]@($script:GptIniLineEnd), [StringSplitOptions]::None)) {
                $lines.Add((Get-GptIniLine -Position ($lines.Count + 1) -Raw $fileLine))
            }
        }

        $sectionNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $keyNames = $null
        $currentSection = $null
        $versionText = $null

        foreach ($built in $lines) {
            if ($built.Kind -eq 'Header') {
                if (-not $sectionNames.Add($built.Name)) {
                    $text = "gpt.ini section '$($built.Name)' appears more than once"
                    throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-structure', $null)
                }

                $currentSection = $built.Name
                $keyNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                continue
            }

            if ($null -eq $currentSection) {
                $text = "gpt.ini line $($built.Position) comes before the first section header"
                throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-structure', $null)
            }

            if (-not $keyNames.Add($built.Key)) {
                $text = "gpt.ini key '$($built.Key)' appears more than once in [$currentSection]"
                throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-structure', $null)
            }

            if ($currentSection -eq 'General' -and $built.Key -eq 'Version') {
                $versionText = $built.Value
            }
        }

        if (-not $sectionNames.Contains('General')) {
            $text = 'gpt.ini has no [General] section; the client treats it as corrupt'
            throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-general', $null)
        }

        $version = [uint32]0
        $isNumber = $null -ne $versionText -and $versionText -match '^[0-9]+$' -and
        [uint32]::TryParse($versionText, [ref]$version)

        if (-not $isNumber) {
            $text = 'gpt.ini [General] has no Version that is a 32-bit unsigned decimal number'
            throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-general', $null)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GptIni'
            Path       = $sourcePath
            Version    = $version
            Line       = @($lines.ToArray())
        }
    }
}


function Set-GptIni {
    <#
        .SYNOPSIS
            Encodes gpt.ini lines into the file's bytes.

        .DESCRIPTION
            The encoder half of the codec. Validates the lines as a whole file through
            Get-GptIni -Line, then writes each line's Raw text as one byte per character, every line
            ending CRLF, in the order supplied. It never sorts or rewrites a line.

        .PARAMETER Line
            GpoHammer.GptIniLine objects, in the order they must appear in the file.

        .EXAMPLE
            $bytes = Set-GptIni -Line $ini.Line

            Re-encodes a decoded gpt.ini. Compare $bytes to the capture to prove the round-trip.

        .LINK
            docs/prd/0003-gpt-ini-codec.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # Lines to encode, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Line
    )

    process {
        $ini = Get-GptIni -Line $Line
        $bytes = [System.Collections.Generic.List[byte]]::new()

        foreach ($built in $ini.Line) {
            $bytes.AddRange([System.Text.Encoding]::Latin1.GetBytes($built.Raw + $script:GptIniLineEnd))
        }

        Write-Output -InputObject $bytes.ToArray() -NoEnumerate
    }
}


function Get-GptIniLine {
    <#
        .SYNOPSIS
            Builds one validated gpt.ini line from its exact text.

        .DESCRIPTION
            The line half of the one validator. Kind, Name, Key and Value are derived from Raw here
            and nowhere else:

            Header  - Raw is '[Name]'. Name is the section name; Key and Value are null.
            Setting - Raw contains '='. Key is the text before the first '=', trimmed, and must not
                      be empty; Value is the text after it, trimmed.

            Refused: a line break inside Raw, a character above U+00FF (not writable as one byte), a
            blank line, and a line that is neither a header nor a setting.

        .PARAMETER Position
            The line's 1-based position in the file.

        .PARAMETER Raw
            The exact text of the line, without its line ending.

        .EXAMPLE
            $line = Get-GptIniLine -Position 2 -Raw 'Version=65537'

            Returns a Setting with Key 'Version' and Value '65537'.

        .LINK
            docs/prd/0003-gpt-ini-codec.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.GptIniLine')]
    param (
        # 1-based position of the line in the file.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # Exact text of the line, without its line ending.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Raw
    )

    process {
        if ($Raw.Contains("`r") -or $Raw.Contains("`n")) {
            $text = "gpt.ini line $Position contains a line break; only CRLF ends a line"
            throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-line', $null)
        }

        foreach ($character in $Raw.ToCharArray()) {
            if ([int]$character -gt 0xFF) {
                $text = "gpt.ini line $Position has a character that cannot be written as one ANSI byte"
                throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-line', $null)
            }
        }

        $kind = 'Setting'
        $name = $null
        $key = $null
        $value = $null
        $equals = $Raw.IndexOf('=')

        if ($Raw -match $script:GptIniHeaderPattern) {
            $kind = 'Header'
            $name = $Matches['name']
        } elseif ($equals -gt 0 -and $Raw.Substring(0, $equals).Trim().Length -gt 0) {
            $key = $Raw.Substring(0, $equals).Trim()
            $value = $Raw.Substring($equals + 1).Trim()
        } else {
            $text = "gpt.ini line $Position is neither a section header nor a key=value setting"
            throw [GpoHammerException]::new($text, 'Codec', $script:GptIniAdr, 'gpt.ini-line', $null)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GptIniLine'
            Position   = $Position
            Kind       = $kind
            Name       = $name
            Key        = $key
            Value      = $value
            Raw        = $Raw
        }
    }
}
