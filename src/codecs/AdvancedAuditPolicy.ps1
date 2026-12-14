# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Advanced audit policy codec - PRD-0020 build choice 1, ADR-0005.
#
# audit.csv, Machine\Microsoft\Windows NT\Audit\audit.csv. Decoder and encoder share this file, as
# the other codecs do: they are one contract. The codec is pure and structure-only: it knows the
# header and each row's seven fields as text, and interprets none of them (no subcategory names, no
# SDDL); the engine's Get-AuditSubcategory and Get-GlobalAuditEntry do.
#
# Layout, from the five captures in tests/fixtures/audit/ (docs/reference/live-probes.md):
# ASCII, no byte order mark, GPMC's header, then one row per line, every line ending CRLF, the last
# included. A row is seven fields split on commas; GPMC never quotes one. A file that holds no row
# (no bytes, or the header alone in any line ending, BOM or not) reads as none (decision 525).
# Anything else is refused:
# loosening the layout needs a capture that shows it.

$script:AdvancedAuditPolicyAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:AdvancedAuditPolicyLineEnd = "`r`n"
$script:AdvancedAuditPolicyHeader = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,' +
'Exclusion Setting,Setting Value'
# The row's fields, in file order.
$script:AdvancedAuditPolicyField = @(
    'MachineName', 'PolicyTarget', 'Subcategory', 'SubcategoryGuid', 'InclusionSetting', 'ExclusionSetting',
    'SettingValue'
)

# Whether a file's bytes hold no setting (decision 525): no bytes, or GPMC's header alone, either
# one after an optional UTF-8 byte order mark and among any blank space and line endings.
$script:AdvancedAuditPolicyNoSetting = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $start = 0

    if ($Byte.Length -ge 3 -and $Byte[0] -eq 0xEF -and $Byte[1] -eq 0xBB -and $Byte[2] -eq 0xBF) {
        $start = 3
    }

    $text = [System.Text.Encoding]::Latin1.GetString($Byte, $start, $Byte.Length - $start).Trim()
    $text -ceq '' -or $text -ceq $script:AdvancedAuditPolicyHeader
}

# One validated row from its seven field texts.
$script:AdvancedAuditPolicyRow = {
    [CmdletBinding()]
    param ([int]$Position, [string[]]$Field)

    if ($Field.Count -ne $script:AdvancedAuditPolicyField.Count) {
        $text = "Advanced audit policy row $Position has $($Field.Count) fields, not seven"
        throw [GpoHammerException]::new($text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.row-fields', $null)
    }

    $row = [ordered]@{ PSTypeName = 'GpoHammer.AdvancedAuditPolicyRow'; Position = $Position }

    for ($index = 0; $index -lt $Field.Count; $index++) {
        $value = $Field[$index]

        if ($value.Contains(',') -or $value.Contains("`r") -or $value.Contains("`n")) {
            $text = "Advanced audit policy row $Position would not read back as seven fields: a field holds" +
            ' a comma or a line break'
            throw [GpoHammerException]::new(
                $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.row-fields', $null)
        }

        if ($value.Contains('"')) {
            $text = "Advanced audit policy row $Position has a quote; GPMC never quotes a field"
            throw [GpoHammerException]::new(
                $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.row-fields', $null)
        }

        foreach ($character in $value.ToCharArray()) {
            if ([int]$character -gt 0x7E -or [int]$character -lt 0x20) {
                $text = "Advanced audit policy row $Position holds a character that is not ASCII text"
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.row-fields', $null)
            }
        }

        $row[$script:AdvancedAuditPolicyField[$index]] = $value
    }

    [pscustomobject]$row
}


function Get-AdvancedAuditPolicy {
    <#
        .SYNOPSIS
            Decodes an audit.csv into its rows.

        .DESCRIPTION
            Returns one GpoHammer.AdvancedAuditPolicy: Path (the file read, or empty for bytes) and
            Row, a GpoHammer.AdvancedAuditPolicyRow per line after the header, in file order: its
            Position and the seven fields as written, MachineName, PolicyTarget, Subcategory,
            SubcategoryGuid, InclusionSetting, ExclusionSetting and SettingValue. A file that holds
            no setting has no rows, whatever its layout: no bytes, or the header alone, with or
            without a byte order mark and whatever its line ending.

            Refused with a GpoHammerException, Category Codec: a byte that is not ASCII text (a
            byte order mark among them), a first line that is not GPMC's header, a bare CR or LF, a
            last line with no CRLF, a row that is not seven fields, and a quote.

        .PARAMETER Byte
            The file's bytes. The engine reads a GPT file from SYSVOL and passes them here.

        .PARAMETER Path
            Path to an audit.csv file. Read only; nothing is written.

        .EXAMPLE
            $policy = Get-AdvancedAuditPolicy -Path $csvPath

            $policy.Row | ForEach-Object -Process { $_.Subcategory }

            Lists every row's subcategory as written.

        .LINK
            docs/prd/0020-advanced-audit-policy.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.AdvancedAuditPolicy')]
    param (
        # The file as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the audit.csv file to read.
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

        if (& $script:AdvancedAuditPolicyNoSetting -Byte $bytes) {
            $empty = $script:AdvancedAuditPolicyHeader + $script:AdvancedAuditPolicyLineEnd
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($empty)
        }

        foreach ($one in $bytes) {
            if ($one -gt 0x7E -or ($one -lt 0x20 -and $one -notin 0x0D, 0x0A)) {
                $text = 'Advanced audit policy holds a byte that is not ASCII text (a byte order mark is one)'
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.file-format', $null)
            }
        }

        $content = [System.Text.Encoding]::ASCII.GetString($bytes)

        if (-not $content.StartsWith($script:AdvancedAuditPolicyHeader + $script:AdvancedAuditPolicyLineEnd,
                [StringComparison]::Ordinal)) {
            $text = 'Advanced audit policy does not start with GPMC''s header line, ' +
            "'$script:AdvancedAuditPolicyHeader'"
            throw [GpoHammerException]::new(
                $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.file-format', $null)
        }

        if (-not $content.EndsWith($script:AdvancedAuditPolicyLineEnd, [StringComparison]::Ordinal)) {
            $text = 'Advanced audit policy does not end with CRLF'
            throw [GpoHammerException]::new(
                $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.file-format', $null)
        }

        $body = $content.Substring(0, $content.Length - $script:AdvancedAuditPolicyLineEnd.Length)
        $lines = $body.Split([string[]]@($script:AdvancedAuditPolicyLineEnd), [StringSplitOptions]::None)
        $rows = [System.Collections.Generic.List[object]]::new()

        foreach ($line in @($lines | Select-Object -Skip 1)) {
            if ($line.Contains("`r") -or $line.Contains("`n")) {
                $text = 'Advanced audit policy has a bare CR or LF; only CRLF ends a line'
                throw [GpoHammerException]::new(
                    $text, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.file-format', $null)
            }

            $rows.Add((& $script:AdvancedAuditPolicyRow -Position ($rows.Count + 1) -Field $line.Split(',')))
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdvancedAuditPolicy'
            Path       = $sourcePath
            Row        = @($rows.ToArray())
        }
    }
}


function Set-AdvancedAuditPolicy {
    <#
        .SYNOPSIS
            Encodes advanced audit policy rows into audit.csv's bytes.

        .DESCRIPTION
            The encoder half of the codec. Emits GPMC's header, then each row's seven fields joined
            by commas, in the order supplied, as ASCII, every line ending CRLF. Each row is
            re-validated as the decoder validates it, so a field holding a comma, a line break, a
            quote or a character that is not ASCII text is refused, Category Codec.

            Round-trip is asserted over the captures in tests/fixtures/audit/.

        .PARAMETER Row
            GpoHammer.AdvancedAuditPolicyRow objects, in file order.

        .EXAMPLE
            $bytes = Set-AdvancedAuditPolicy -Row $policy.Row

            Re-encodes a decoded file.

        .LINK
            docs/prd/0020-advanced-audit-policy.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # The rows to encode, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Row
    )

    process {
        $text = [System.Text.StringBuilder]::new()
        $null = $text.Append($script:AdvancedAuditPolicyHeader + $script:AdvancedAuditPolicyLineEnd)
        $position = 0

        foreach ($item in $Row) {
            $position++

            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.AdvancedAuditPolicyRow') {
                $failure = 'Set-AdvancedAuditPolicy takes advanced audit policy rows, not the type it received'
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:AdvancedAuditPolicyAdr, 'audit.guard-write', $null)
            }

            $fields = [string[]]@(foreach ($name in $script:AdvancedAuditPolicyField) { [string]$item.$name })
            $joined = $fields -join ','
            $null = & $script:AdvancedAuditPolicyRow -Position $position -Field $joined.Split(',')
            $null = $text.Append($joined + $script:AdvancedAuditPolicyLineEnd)
        }

        Write-Output -InputObject ([System.Text.Encoding]::ASCII.GetBytes($text.ToString())) -NoEnumerate
    }
}
