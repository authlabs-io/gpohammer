# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Scripts ini codec - PRD-0014, ADR-0005 rule 4.
#
# One codec for both files, scripts.ini (the Scripts tab) and psscripts.ini (the PowerShell
# Scripts tab): their layout is the same. Decoder and encoder share this file, as every codec here
# does: they are one contract. The codec is pure, bytes in and typed objects out, and reads by
# meaning: the PowerShell order of each half, and each script event's entries in run order. Which
# file and side may hold which event is the engine's to judge.
#
# Layout, from the Scripts probe (docs/reference/live-probes.md, tests/fixtures/scripts/): FF FE,
# then UTF-16LE text, every line ending CRLF, including the last. The first line is empty. Then
# [ScriptsConfig] with StartExecutePSFirst before EndExecutePSFirst, each true or false or left
# out; then each event's section, Startup, Shutdown, Logon, Logoff, with <n>CmdLine and
# <n>Parameters from 0, Parameters written even when empty. A value is everything after the key's
# first '=', verbatim: nothing is quoted, escaped or a comment. GPMC empties a file to FF FE CRLF
# and leaves [ScriptsConfig] as a bare header when the last order goes; both read as none, and the
# encoder writes neither. A file that holds no setting, in any layout, reads as none too (decision
# 525): no bytes, the byte order mark alone, or only blank lines and section headers, in UTF-16LE or
# ASCII. Anything else is refused: loosening the layout needs a capture.

$script:ScriptsIniAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:ScriptsIniBom = [byte[]]@(0xFF, 0xFE)
$script:ScriptsIniLineEnd = "`r`n"
$script:ScriptsIniHeaderPattern = '^\[(?<name>[^\[\]\r\n]+)\]$'
$script:ScriptsIniConfigSection = 'ScriptsConfig'
$script:ScriptsIniEventOrder = @('Startup', 'Shutdown', 'Logon', 'Logoff')
$script:ScriptsIniOrderValue = [ordered]@{ First = 'true'; Last = 'false' }
$script:ScriptsIniOrderKey = [ordered]@{
    StartPowerShellOrder = 'StartExecutePSFirst'
    EndPowerShellOrder   = 'EndExecutePSFirst'
}
# GPMC's empty file, FF FE CRLF, read in place of a file that holds no setting (decision 525).
$script:ScriptsIniEmpty = [byte[]]@(0xFF, 0xFE, 0x0D, 0x00, 0x0A, 0x00)

# Whether an ini's bytes hold no setting (decision 525): no bytes, FF FE alone, or only blank lines
# and section headers, as UTF-16LE after FF FE or as single-byte text without it.
$script:ScriptsIniNoSetting = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $text = if ($Byte.Length -ge 2 -and $Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) {
        [System.Text.Encoding]::Unicode.GetString($Byte, 2, $Byte.Length - 2)
    } else {
        [System.Text.Encoding]::Latin1.GetString($Byte)
    }

    $text -cmatch '^(?:[ \t\r\n]*\[[\x20-\x5C\x5E-\x7E]*\])*[ \t\r\n]*$'
}


function Get-ScriptsIni {
    <#
        .SYNOPSIS
            Decodes a scripts ini into its PowerShell order and script events.

        .DESCRIPTION
            Returns one GpoHammer.ScriptsIni: StartPowerShellOrder and EndPowerShellOrder, each
            NotConfigured, First or Last, and ScriptEvent, the file's event sections in file order,
            each with its script entries in run order. A file that holds no setting reads as none,
            whatever its layout: no bytes, the byte order mark alone, or only blank lines and
            section headers.

            Malformed input throws a GpoHammerException with Category Codec: no FF FE byte order
            mark, an odd number of text bytes, a last line with no CRLF, a first line that is not
            empty, a blank line after it, a line before the first section header, a section or
            ScriptsConfig key GPMC does not write or one written twice, and an entry line out of
            its numbered CmdLine-then-Parameters sequence.

        .PARAMETER Byte
            The file's bytes. The engine reads a GPT file from SYSVOL and passes them here.

        .PARAMETER Path
            Path to a scripts.ini or psscripts.ini file. Read only; nothing is written.

        .EXAMPLE
            $ini = Get-ScriptsIni -Path $iniPath

            $ini.ScriptEvent | ForEach-Object -Process { $_.Name; $_.ScriptEntry.CommandLine }

            Lists each event and the command line of each of its entries.

        .LINK
            docs/prd/0014-scripts.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.ScriptsIni')]
    param (
        # The scripts ini as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the scripts ini to read.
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

        if (& $script:ScriptsIniNoSetting -Byte $bytes) {
            $bytes = $script:ScriptsIniEmpty
        }

        $bomLength = $script:ScriptsIniBom.Length

        if ($bytes.Length -lt $bomLength -or
            $bytes[0] -ne $script:ScriptsIniBom[0] -or
            $bytes[1] -ne $script:ScriptsIniBom[1]) {
            $failure = 'Scripts ini does not start with the UTF-16LE byte order mark FF FE'
            throw [GpoHammerException]::new($failure, 'Codec', $script:ScriptsIniAdr, 'script.file-format', $null)
        }

        if ((($bytes.Length - $bomLength) % 2) -ne 0) {
            $failure = 'Scripts ini has an odd number of text bytes; it is cut off mid-character'
            throw [GpoHammerException]::new($failure, 'Codec', $script:ScriptsIniAdr, 'script.file-format', $null)
        }

        $content = [System.Text.Encoding]::Unicode.GetString($bytes, $bomLength, $bytes.Length - $bomLength)

        if (-not $content.EndsWith($script:ScriptsIniLineEnd, [StringComparison]::Ordinal)) {
            $failure = 'Scripts ini does not end with CRLF'
            throw [GpoHammerException]::new($failure, 'Codec', $script:ScriptsIniAdr, 'script.file-format', $null)
        }

        if (-not $content.StartsWith($script:ScriptsIniLineEnd, [StringComparison]::Ordinal)) {
            $failure = 'Scripts ini does not start with an empty line, as GPMC writes it'
            throw [GpoHammerException]::new($failure, 'Codec', $script:ScriptsIniAdr, 'script.file-format', $null)
        }

        $body = $content.Substring(0, $content.Length - $script:ScriptsIniLineEnd.Length)
        $fileLines = $body.Split([string[]]@($script:ScriptsIniLineEnd), [StringSplitOptions]::None)

        $order = [ordered]@{ StartPowerShellOrder = 'NotConfigured'; EndPowerShellOrder = 'NotConfigured' }
        $seenKey = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $seenSection = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $events = [System.Collections.Generic.List[object]]::new()
        $section = $null
        $entries = $null
        $pending = $null

        # Closes the section being read: an entry still waiting for its Parameters line is refused,
        # and an event section becomes a script event.
        $closeSection = {
            if ($null -ne $pending) {
                $failure = "Scripts ini [$section] entry $($entries.Count) has no Parameters line"
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:ScriptsIniAdr, 'script.entry-shape', $null)
            }

            if ($null -ne $section -and $section -ne $script:ScriptsIniConfigSection) {
                $events.Add((Get-ScriptEvent -Name $section -ScriptEntry @($entries.ToArray())))
            }
        }

        for ($index = 1; $index -lt $fileLines.Count; $index++) {
            $lineNumber = $index + 1
            $fileLine = $fileLines[$index]

            if ($fileLine.Length -eq 0) {
                $failure = "Scripts ini line $lineNumber is blank; GPMC writes only the first line blank"
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:ScriptsIniAdr, 'script.file-format', $null)
            }

            if ($fileLine -match $script:ScriptsIniHeaderPattern) {
                $name = $Matches['name']
                . $closeSection

                $known = @($script:ScriptsIniConfigSection) + $script:ScriptsIniEventOrder
                if ($known -cnotcontains $name) {
                    $failure = "Scripts ini section '$name' is not one GPMC writes: ScriptsConfig, Startup," +
                    ' Shutdown, Logon or Logoff'
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:ScriptsIniAdr, 'script.section', $null)
                }

                if (-not $seenSection.Add($name)) {
                    $failure = "Scripts ini section '$name' appears twice"
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:ScriptsIniAdr, 'script.section', $null)
                }

                $section = $name
                $entries = [System.Collections.Generic.List[object]]::new()
                continue
            }

            if ($null -eq $section) {
                $failure = "Scripts ini line $lineNumber comes before the first section header"
                throw [GpoHammerException]::new($failure, 'Codec', $script:ScriptsIniAdr, 'script.section', $null)
            }

            $equals = $fileLine.IndexOf('=')
            $key = ''
            $value = ''

            if ($equals -ge 0) {
                $key = $fileLine.Substring(0, $equals)
                $value = $fileLine.Substring($equals + 1)
            }

            if ($section -eq $script:ScriptsIniConfigSection) {
                $property = $null

                foreach ($pair in $script:ScriptsIniOrderKey.GetEnumerator()) {
                    if ($pair.Value -ceq $key) {
                        $property = $pair.Key
                    }
                }

                $setting = $null

                foreach ($pair in $script:ScriptsIniOrderValue.GetEnumerator()) {
                    if ($pair.Value -ceq $value) {
                        $setting = $pair.Key
                    }
                }

                if ($null -eq $property -or $null -eq $setting) {
                    $failure = "Scripts ini line $lineNumber in [ScriptsConfig] is not StartExecutePSFirst or" +
                    ' EndExecutePSFirst set to true or false'
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:ScriptsIniAdr, 'script.entry-shape', $null)
                }

                if (-not $seenKey.Add($key)) {
                    $failure = "Scripts ini key '$key' appears twice"
                    throw [GpoHammerException]::new(
                        $failure, 'Codec', $script:ScriptsIniAdr, 'script.entry-shape', $null)
                }

                $order[$property] = $setting
                continue
            }

            $expected = if ($null -eq $pending) {
                "$($entries.Count)CmdLine"
            } else {
                "$($entries.Count)Parameters"
            }

            if ($key -cne $expected) {
                $failure = "Scripts ini line $lineNumber in [$section] should be $expected=; entries are" +
                ' numbered from 0, CmdLine then Parameters'
                throw [GpoHammerException]::new(
                    $failure, 'Codec', $script:ScriptsIniAdr, 'script.entry-shape', $null)
            }

            if ($null -eq $pending) {
                $pending = $value
            } else {
                $entries.Add((Get-ScriptEntry -CommandLine $pending -Parameters $value))
                $pending = $null
            }
        }

        . $closeSection

        [pscustomobject]@{
            PSTypeName           = 'GpoHammer.ScriptsIni'
            Path                 = $sourcePath
            StartPowerShellOrder = $order.StartPowerShellOrder
            EndPowerShellOrder   = $order.EndPowerShellOrder
            ScriptEvent          = @($events.ToArray())
        }
    }
}


function Set-ScriptsIni {
    <#
        .SYNOPSIS
            Encodes script events and the PowerShell order into a scripts ini's bytes.

        .DESCRIPTION
            The encoder half of the codec. Emits FF FE and an empty first line; then, when either
            order is First or Last, [ScriptsConfig] with StartExecutePSFirst before
            EndExecutePSFirst; then each event that has entries, in the order Startup, Shutdown,
            Logon, Logoff, its entries numbered from 0 in the order given. Every event and entry
            is re-validated through Get-ScriptEvent and Get-ScriptEntry first, so the encoder
            enforces exactly what the decoder enforces.

            Round-trip is asserted over the captures in tests/fixtures/scripts/.

        .PARAMETER ScriptEvent
            GpoHammer.ScriptEvent objects, each name at most once, in any order.

        .PARAMETER StartPowerShellOrder
            Startup's or Logon's order: NotConfigured, First or Last.

        .PARAMETER EndPowerShellOrder
            Shutdown's or Logoff's order: NotConfigured, First or Last.

        .EXAMPLE
            $setArgs = @{
                ScriptEvent          = $ini.ScriptEvent
                StartPowerShellOrder = 'First'
                EndPowerShellOrder   = 'NotConfigured'
            }
            $bytes = Set-ScriptsIni @setArgs

            Re-encodes a decoded file with Startup's PowerShell scripts set to run first.

        .LINK
            docs/prd/0014-scripts.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # The script events to encode.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$ScriptEvent,

        # Startup's or Logon's PowerShell order.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$StartPowerShellOrder,

        # Shutdown's or Logoff's PowerShell order.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$EndPowerShellOrder
    )

    process {
        $orders = [ordered]@{
            StartPowerShellOrder = $StartPowerShellOrder
            EndPowerShellOrder   = $EndPowerShellOrder
        }
        $configLines = [System.Collections.Generic.List[string]]::new()

        foreach ($pair in $orders.GetEnumerator()) {
            $offered = @('NotConfigured') + @($script:ScriptsIniOrderValue.Keys)

            if ($offered -cnotcontains $pair.Value) {
                $text = 'Set-ScriptsIni takes a PowerShell order of NotConfigured, First or Last, not' +
                " '$($pair.Value)'"
                throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
            }

            if ($pair.Value -cne 'NotConfigured') {
                $orderKey = $script:ScriptsIniOrderKey[$pair.Key]
                $configLines.Add($orderKey + '=' + $script:ScriptsIniOrderValue[$pair.Value])
            }
        }

        $byName = @{}

        foreach ($item in $ScriptEvent) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.ScriptEvent') {
                $text = 'Set-ScriptsIni takes script events, not the type it received'
                throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
            }

            if ($byName.ContainsKey($item.Name)) {
                $text = "Set-ScriptsIni was given script event '$($item.Name)' twice"
                throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
            }

            $byName[$item.Name] = Get-ScriptEvent -Name $item.Name -ScriptEntry @($item.ScriptEntry)
        }

        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.Append($script:ScriptsIniLineEnd)

        if ($configLines.Count -gt 0) {
            [void]$builder.Append('[' + $script:ScriptsIniConfigSection + ']' + $script:ScriptsIniLineEnd)

            foreach ($configLine in $configLines) {
                [void]$builder.Append($configLine + $script:ScriptsIniLineEnd)
            }
        }

        foreach ($name in $script:ScriptsIniEventOrder) {
            if (-not $byName.ContainsKey($name) -or @($byName[$name].ScriptEntry).Count -eq 0) {
                continue
            }

            [void]$builder.Append('[' + $name + ']' + $script:ScriptsIniLineEnd)
            $number = 0

            foreach ($entry in $byName[$name].ScriptEntry) {
                [void]$builder.Append("$($number)CmdLine=" + $entry.CommandLine + $script:ScriptsIniLineEnd)
                [void]$builder.Append("$($number)Parameters=" + $entry.Parameters + $script:ScriptsIniLineEnd)
                $number++
            }
        }

        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.AddRange($script:ScriptsIniBom)
        $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($builder.ToString()))
        Write-Output -InputObject $bytes.ToArray() -NoEnumerate
    }
}


function Get-ScriptEvent {
    <#
        .SYNOPSIS
            Builds one validated script event and its entries.

        .DESCRIPTION
            The event half of the one validator. The name must be one GPMC writes, spelled as it
            writes it: Startup, Shutdown, Logon or Logoff. Every entry is rebuilt through
            Get-ScriptEntry, so an event built by the engine and one read from a file are judged by
            the same rules.

        .PARAMETER Name
            The event's name, as its section header spells it.

        .PARAMETER ScriptEntry
            The event's GpoHammer.ScriptEntry objects, in run order.

        .EXAMPLE
            $logon = Get-ScriptEvent -Name Logon -ScriptEntry @($entry)

            Returns one GpoHammer.ScriptEvent.

        .LINK
            docs/prd/0014-scripts.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.ScriptEvent')]
    param (
        # The event's name.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Name,

        # The event's entries, in run order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$ScriptEntry
    )

    process {
        if ($script:ScriptsIniEventOrder -cnotcontains $Name) {
            $text = "'$Name' is not a script event: Startup, Shutdown, Logon or Logoff"
            throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
        }

        $entries = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $ScriptEntry) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.ScriptEntry') {
                $text = "Script event '$Name' holds something that is not a script entry"
                throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
            }

            $entries.Add((Get-ScriptEntry -CommandLine $item.CommandLine -Parameters $item.Parameters))
        }

        [pscustomobject]@{
            PSTypeName  = 'GpoHammer.ScriptEvent'
            Name        = $Name
            ScriptEntry = @($entries.ToArray())
        }
    }
}


function Get-ScriptEntry {
    <#
        .SYNOPSIS
            Builds one validated script entry.

        .DESCRIPTION
            The entry half of the one validator. The command line is stored verbatim and must not
            be empty; neither it nor the parameters may hold a line break, the only thing that
            would not read back. Parameters may be empty.

        .PARAMETER CommandLine
            The entry's CmdLine value: a stored script's name, a path or a program.

        .PARAMETER Parameters
            The entry's Parameters value, verbatim.

        .EXAMPLE
            $entry = Get-ScriptEntry -CommandLine 'cmd.exe' -Parameters '/c exit 0'

            Returns one GpoHammer.ScriptEntry.

        .LINK
            docs/prd/0014-scripts.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.ScriptEntry')]
    param (
        # The entry's command line.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$CommandLine,

        # The entry's parameters.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Parameters
    )

    process {
        if ($CommandLine.Length -eq 0) {
            $text = 'A script entry has an empty command line'
            throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.entry-shape', $null)
        }

        $fields = [ordered]@{ 'command line' = $CommandLine; 'parameters' = $Parameters }

        foreach ($pair in $fields.GetEnumerator()) {
            if ($pair.Value.Contains("`r") -or $pair.Value.Contains("`n")) {
                $text = "A script entry's $($pair.Key) holds a line break"
                throw [GpoHammerException]::new($text, 'Codec', $script:ScriptsIniAdr, 'script.guard-write', $null)
            }
        }

        [pscustomobject]@{
            PSTypeName  = 'GpoHammer.ScriptEntry'
            CommandLine = $CommandLine
            Parameters  = $Parameters
        }
    }
}
