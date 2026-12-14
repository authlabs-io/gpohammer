# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO comment codec - decisions 300 and 301, ADR-0005 rule 4.
#
# GPO.cmt at the GPT root holds the text GPMC shows on a GPO's Comment tab. Layout, from the GPO
# comment probe (docs/reference/live-probes.md, tests/fixtures/gpocomment/): UTF-16LE with no BOM
# and nothing after the text, every line break CRLF; a cleared comment is an empty file. The text
# maps to a declaration with each CRLF a plain line break (decision 301), so anything that mapping
# would lose is refused: a lone CR or LF, a BOM before text, an odd number of bytes. A file of the
# BOM alone holds no comment and reads as empty text (decision 525).

$script:GpoCommentAdr = 'docs/adr/0005-sysvol-write-model.md'


function Get-GpoComment {
    <#
        .SYNOPSIS
            Decodes a GPO.cmt into the comment's text.

        .DESCRIPTION
            Returns one GpoHammer.GpoComment: Path, and Text, the comment with each CRLF read as a
            plain line break (project decision 301); an empty file, or one of the byte-order mark
            alone, is empty text.

            Refused (Category Codec): a byte-order mark before text, an odd number of bytes, and a CR or LF that
            is not part of a CRLF pair. GPMC writes none of them (project decisions 300, 301).

        .PARAMETER Path
            The GPO.cmt file.

        .EXAMPLE
            $comment = Get-GpoComment -Path '\\DC01\SYSVOL\example.com\Policies\{...}\GPO.cmt'

            Returns the comment's text in $comment.Text.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoComment')]
    param (
        # The GPO.cmt file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $commentPath = (Resolve-Path -LiteralPath $Path).ProviderPath
        $bytes = [System.IO.File]::ReadAllBytes($commentPath)

        if ($bytes.Length -eq 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            $bytes = [byte[]]@()
        }

        if ($bytes.Length % 2 -ne 0) {
            $text = "GPO.cmt holds $($bytes.Length) bytes, an odd number, so it is not UTF-16 text"
            throw [GpoHammerException]::new($text, 'Codec', $script:GpoCommentAdr, 'gpt.comment-odd-bytes', $null)
        }

        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            $text = 'GPO.cmt starts with a byte-order mark, which GPMC does not write'
            throw [GpoHammerException]::new($text, 'Codec', $script:GpoCommentAdr, 'gpt.comment-format', $null)
        }

        $held = [System.Text.Encoding]::Unicode.GetString($bytes)
        $lines = $held.Replace("`r`n", "`n")

        if ($lines.Contains("`r") -or $held.Replace("`r`n", '').Contains("`n")) {
            $text = 'GPO.cmt holds a line break that is not CRLF (a lone CR or LF), which GPMC does not write'
            throw [GpoHammerException]::new($text, 'Codec', $script:GpoCommentAdr, 'gpt.comment-format', $null)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GpoComment'
            Path       = $commentPath
            Text       = $lines
        }
    }
}


function Set-GpoComment {
    <#
        .SYNOPSIS
            Encodes a GPO comment's text as GPO.cmt's bytes.

        .DESCRIPTION
            Emits the bytes as one array: the text as UTF-16LE with no BOM, each line break written
            as CRLF (project decision 301). Empty text is an empty array, as GPMC leaves a cleared
            comment (project decision 300).

            Refused (Category Codec): a carriage return in the text, which a declaration's plain
            line breaks cannot hold.

        .PARAMETER Text
            The comment, with plain line breaks.

        .EXAMPLE
            $bytes = Set-GpoComment -Text "First line`nSecond line"

            Returns the 46 bytes GPMC writes for the two lines.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: the codec only encodes; the adapter writes (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # The comment, with plain line breaks.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text
    )

    process {
        if ($Text.Contains("`r")) {
            $failure = 'A GPO comment holds a carriage return; its line breaks are plain line breaks'
            throw [GpoHammerException]::new($failure, 'Codec', $script:GpoCommentAdr,
                'gpt.guard-comment-cr', $null)
        }

        $encoded = [System.Text.Encoding]::Unicode.GetBytes($Text.Replace("`n", "`r`n"))
        Write-Output -InputObject $encoded -NoEnumerate
    }
}
