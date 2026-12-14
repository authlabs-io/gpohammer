# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Security template codec - PRD-0002, ADR-0005 rule 4.
#
# Decoder and encoder share this file deliberately, as the Registry.pol codec does: they are one
# contract. The codec is pure - bytes in, typed objects out - and structure-only: it knows sections,
# lines, keys and values as text, and interprets none of them (no SID lists, no registry types).
#
# Raw-preserving: every line keeps its exact text, and Key and Value are derived from that text by
# Get-SecurityTemplateLine, never carried independently. GPMC's own output is not uniform -
# 'Key = value' in some sections, 'Key=value' in others, 'Key =' for an empty value - and real files
# carry ',,*S-1-5-114', trailing blank lines and empty sections. A codec that normalised any of it
# would report drift nobody made.
#
# Layout, verified against the 28 captures in the user's domain (tests/fixtures/inf/ holds six):
# FF FE, then UTF-16LE text, every line ending CRLF, including the last. A section header is a
# whole line '[Name]'. A file that holds no setting, in any layout, reads as no section (decision
# 525): no bytes, FF FE alone, or only blank lines and section headers, in UTF-16LE or ASCII.
# Anything else is refused: loosening the layout needs a capture that shows it.

$script:SecurityTemplateAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:SecurityTemplateBom = [byte[]]@(0xFF, 0xFE)

# Whether an inf's bytes hold no setting (decision 525): no bytes, FF FE alone, or only blank lines
# and section headers, as UTF-16LE after FF FE or as single-byte text without it.
$script:SecurityTemplateNoSetting = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $text = if ($Byte.Length -ge 2 -and $Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) {
        [System.Text.Encoding]::Unicode.GetString($Byte, 2, $Byte.Length - 2)
    } else {
        [System.Text.Encoding]::Latin1.GetString($Byte)
    }

    $text -cmatch '^(?:[ \t\r\n]*\[[\x20-\x5C\x5E-\x7E]*\])*[ \t\r\n]*$'
}
$script:SecurityTemplateLineEnd = "`r`n"
$script:SecurityTemplateHeaderPattern = '^\[(?<name>[^\[\]\r\n]+)\]$'


function Get-SecurityTemplate {
    <#
        .SYNOPSIS
            Decodes a security template into its ordered sections and lines.

        .DESCRIPTION
            Returns one GpoHammer.SecurityTemplate: its sections in file order, each with its lines
            in file order. Nothing is sorted, merged or normalised. A file that holds no setting
            reads as no section, whatever its layout: no bytes, the byte order mark alone, or only
            blank lines and section headers.

            Malformed input throws a GpoHammerException with Category Codec: no FF FE byte order
            mark, an odd number of text bytes, a bare CR or LF, a last line with no CRLF, or a line
            before the first section header.

        .PARAMETER Byte
            The file's bytes. The engine reads a GPT file from SYSVOL and passes them here.

        .PARAMETER Path
            Path to a GptTmpl.inf file. Read only; nothing is written.

        .EXAMPLE
            $template = Get-SecurityTemplate -Path $infPath

            $template.Section | ForEach-Object -Process { $_.Name; $_.Line.Raw }

            Lists every section and the exact text of every line.

        .EXAMPLE
            $template = Get-SecurityTemplate -Byte $bytes

            Decodes bytes that came from elsewhere, so the codec never touches the filesystem.

        .LINK
            docs/prd/0002-security-template-codec.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.SecurityTemplate')]
    param (
        # The security template as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the GptTmpl.inf file to read.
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

        if (& $script:SecurityTemplateNoSetting -Byte $bytes) {
            $bytes = $script:SecurityTemplateBom
        }

        $bomLength = $script:SecurityTemplateBom.Length

        if ($bytes.Length -lt $bomLength -or
            $bytes[0] -ne $script:SecurityTemplateBom[0] -or
            $bytes[1] -ne $script:SecurityTemplateBom[1]) {
            $failure = 'Security template does not start with the UTF-16LE byte order mark FF FE'
            throw [GpoHammerException]::new(
                $failure, 'Codec', $script:SecurityTemplateAdr, 'sec.file-format', $null)
        }

        if ((($bytes.Length - $bomLength) % 2) -ne 0) {
            $failure = 'Security template has an odd number of text bytes; it is cut off mid-character'
            throw [GpoHammerException]::new(
                $failure, 'Codec', $script:SecurityTemplateAdr, 'sec.file-format', $null)
        }

        $content = [System.Text.Encoding]::Unicode.GetString($bytes, $bomLength, $bytes.Length - $bomLength)
        $sections = [System.Collections.Generic.List[object]]::new()

        if ($content.Length -gt 0) {
            if (-not $content.EndsWith($script:SecurityTemplateLineEnd, [StringComparison]::Ordinal)) {
                $failure = 'Security template does not end with CRLF'
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:SecurityTemplateAdr, 'sec.file-format', $null)
            }

            $body = $content.Substring(0, $content.Length - $script:SecurityTemplateLineEnd.Length)
            $fileLines = $body.Split([string[]]@($script:SecurityTemplateLineEnd), [StringSplitOptions]::None)

            $name = $null
            $lines = $null
            $lineNumber = 0

            foreach ($fileLine in $fileLines) {
                $lineNumber++

                if ($fileLine -match $script:SecurityTemplateHeaderPattern) {
                    if ($null -ne $name) {
                        $sectionArgs = @{
                            Position = $sections.Count + 1
                            Name     = $name
                            Line     = @($lines.ToArray())
                        }
                        $sections.Add((Get-SecurityTemplateSection @sectionArgs))
                    }

                    $name = $Matches['name']
                    $lines = [System.Collections.Generic.List[object]]::new()
                    continue
                }

                if ($null -eq $name) {
                    $failure = "Security template line $lineNumber comes before the first section header"
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:SecurityTemplateAdr, 'sec.line-shape', $null)
                }

                # A bare CR or LF survives the CRLF split and is refused here by the line validator.
                $lines.Add((Get-SecurityTemplateLine -Position ($lines.Count + 1) -Raw $fileLine))
            }

            if ($null -ne $name) {
                $sectionArgs = @{
                    Position = $sections.Count + 1
                    Name     = $name
                    Line     = @($lines.ToArray())
                }
                $sections.Add((Get-SecurityTemplateSection @sectionArgs))
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SecurityTemplate'
            Path       = $sourcePath
            Section    = @($sections.ToArray())
        }
    }
}


function Set-SecurityTemplate {
    <#
        .SYNOPSIS
            Encodes security template sections into the file's bytes.

        .DESCRIPTION
            The encoder half of the codec. Emits FF FE, then each section's header and lines as
            UTF-16LE, every line ending CRLF, in the order supplied. It never sorts, merges or
            rewrites a line: each line is written as its Raw text. Every section and line is
            re-validated through Get-SecurityTemplateSection and Get-SecurityTemplateLine first, so
            the encoder enforces exactly what the decoder enforces.

            Round-trip is asserted over the captures in tests/fixtures/inf/.

        .PARAMETER Section
            GpoHammer.SecurityTemplateSection objects, in the order they must appear in the file.

        .EXAMPLE
            $bytes = Set-SecurityTemplate -Section $template.Section

            Re-encodes a decoded template. Compare $bytes to the capture to prove the round-trip.

        .LINK
            docs/prd/0002-security-template-codec.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # Sections to encode, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Section
    )

    process {
        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.AddRange($script:SecurityTemplateBom)
        $position = 0

        foreach ($item in $Section) {
            $position++

            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.SecurityTemplateSection') {
                $text = 'Set-SecurityTemplate takes security template sections, not the type it received'
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:SecurityTemplateAdr, 'sec.guard-write', $null)
            }

            # $built, never $section: variable names are case-insensitive, so $section is this
            # command's -Section parameter, and assigning it mid-loop would replace the input.
            $built = Get-SecurityTemplateSection -Position $position -Name $item.Name -Line @($item.Line)

            $header = '[' + $built.Name + ']' + $script:SecurityTemplateLineEnd
            $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($header))

            foreach ($builtLine in $built.Line) {
                $lineText = $builtLine.Raw + $script:SecurityTemplateLineEnd
                $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($lineText))
            }
        }

        Write-Output -InputObject $bytes.ToArray() -NoEnumerate
    }
}


function Get-SecurityTemplateSection {
    <#
        .SYNOPSIS
            Builds one validated security template section.

        .DESCRIPTION
            The section half of the one validator. The name must be writable as a header: not
            empty, and free of brackets and line breaks. Every line is rebuilt through
            Get-SecurityTemplateLine, so a section built by the engine and a section read from a
            file are judged by the same rules.

        .PARAMETER Position
            The section's 1-based position in the file.

        .PARAMETER Name
            The section name, without brackets.

        .PARAMETER Line
            The section's GpoHammer.SecurityTemplateLine objects, in file order.

        .EXAMPLE
            $section = Get-SecurityTemplateSection -Position 1 -Name 'Unicode' -Line @($line)

            Returns one GpoHammer.SecurityTemplateSection.

        .LINK
            docs/prd/0002-security-template-codec.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.SecurityTemplateSection')]
    param (
        # 1-based position of the section in the file.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # Section name, without brackets.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Name,

        # The section's lines, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Line
    )

    process {
        if (('[' + $Name + ']') -notmatch $script:SecurityTemplateHeaderPattern) {
            $text = "Security template section $Position has a name that cannot be written as a header"
            throw [GpoHammerException]::new($text, 'Codec', $script:SecurityTemplateAdr, 'sec.guard-write', $null)
        }

        $lines = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $Line) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.SecurityTemplateLine') {
                $text = "Security template section '$Name' holds something that is not a line"
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:SecurityTemplateAdr, 'sec.guard-write', $null)
            }

            $lines.Add((Get-SecurityTemplateLine -Position ($lines.Count + 1) -Raw $item.Raw))
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SecurityTemplateSection'
            Position   = $Position
            Name       = $Name
            Line       = @($lines.ToArray())
        }
    }
}


function Get-SecurityTemplateLine {
    <#
        .SYNOPSIS
            Builds one validated security template line from its exact text.

        .DESCRIPTION
            The line half of the one validator. Kind, Key and Value are derived from Raw here and
            nowhere else, so they cannot disagree with the text that is written:

            Setting - Raw contains '='. Key is the text before the first '=', trimmed; Value is the
                      text after it, trimmed.
            Entry   - Raw is not blank and has no '=' (for example '"Spooler",4,""'). Value is the
                      trimmed text; Key is null.
            Blank   - Raw is empty or whitespace. Key and Value are null.

            Refused: a line containing CR or LF, and a line that would read back as a section header.

        .PARAMETER Position
            The line's 1-based position within its section.

        .PARAMETER Raw
            The exact text of the line, without its line ending.

        .EXAMPLE
            $line = Get-SecurityTemplateLine -Position 1 -Raw 'MinimumPasswordAge = 0'

            Returns a Setting with Key 'MinimumPasswordAge' and Value '0'.

        .LINK
            docs/prd/0002-security-template-codec.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.SecurityTemplateLine')]
    param (
        # 1-based position of the line within its section.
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
            $text = "Security template line $Position contains a line break; only CRLF ends a line"
            throw [GpoHammerException]::new($text, 'Codec', $script:SecurityTemplateAdr, 'sec.line-shape', $null)
        }

        if ($Raw -match $script:SecurityTemplateHeaderPattern) {
            $text = "Security template line $Position would read back as a section header"
            throw [GpoHammerException]::new($text, 'Codec', $script:SecurityTemplateAdr, 'sec.line-shape', $null)
        }

        $kind = 'Entry'
        $key = $null
        $value = $Raw.Trim()
        $equals = $Raw.IndexOf('=')

        if ($value.Length -eq 0) {
            $kind = 'Blank'
            $value = $null
        } elseif ($equals -ge 0) {
            $kind = 'Setting'
            $key = $Raw.Substring(0, $equals).Trim()
            $value = $Raw.Substring($equals + 1).Trim()
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SecurityTemplateLine'
            Position   = $Position
            Kind       = $kind
            Key        = $key
            Value      = $value
            Raw        = $Raw
        }
    }
}
