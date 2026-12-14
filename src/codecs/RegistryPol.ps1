# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Registry.pol codec - PRD-0001, ADR-0005 rule 4.
#
# Decoder and encoder share this file deliberately: they are one contract, and split across two
# files they drift. The codec is pure - bytes in, typed objects out. No directory access, no
# filesystem write, no AD call, no cmdlet with a side effect.
#
# Raw-preserving (ADR-0005 rule 4): Type is the raw 32-bit little-endian value, Data is the exact
# octets, and record order is file order. The friendly type name is derived and never authoritative.
# decode -> encode is byte-identical for every capture in tests/fixtures/pol/. A file of no bytes
# holds no setting and reads as the 8-byte header alone (decision 525).
#
# Byte layout, verified against those captures (docs/reference/gpo-data-sources.md):
#
#   5B 00
#   keypath   UTF-16LE, null-terminated
#   3B 00
#   valuename UTF-16LE, null-terminated
#   3B 00
#   type      4 bytes, 32-bit LE
#   3B 00
#   size      4 bytes, 32-bit LE
#   3B 00
#   data      'size' bytes, verbatim
#   5D 00
#
# Four 3B 00 separators per record, the last one sitting between Size and Data. MS-GPREG 2.2.1
# states it as Instruction = "[" KeyPath ";" Value ";" Type ";" Size ";" Data "]".

# MS-GPREG 2.2.1 declares Type as 01/02/03/04/05/07/0B. Type 00 is outside that set, is emitted by
# Windows for key-only creation records - "If value, type, size, or data are missing or zero, only
# the registry key is created" - and appears in the real corpus, so it is accepted here. A codec
# that maps types lossily cannot be byte-identical, so the raw value is what is stored.
$script:RegistryPolSignature = [byte[]]@(0x50, 0x52, 0x65, 0x67)
$script:RegistryPolHeaderLength = 8
$script:RegistryPolFileVersion = [uint32]1
$script:RegistryPolOpenByte = [byte]0x5B
$script:RegistryPolCloseByte = [byte]0x5D
$script:RegistryPolSeparatorByte = [byte]0x3B
$script:RegistryPolNullByte = [byte]0x00
$script:RegistryPolMaxDataLength = [uint32]65535
$script:RegistryPolMaxValueLength = 259
$script:RegistryPolTypeNames = @{
    0  = 'REG_NONE'
    1  = 'REG_SZ'
    2  = 'REG_EXPAND_SZ'
    3  = 'REG_BINARY'
    4  = 'REG_DWORD'
    5  = 'REG_DWORD_BIG_ENDIAN'
    7  = 'REG_MULTI_SZ'
    11 = 'REG_QWORD'
}
$script:RegistryPolAdr = 'docs/adr/0005-sysvol-write-model.md'


function Get-RegistryPol {
    <#
        .SYNOPSIS
            Decodes a Registry.pol file into its header and its ordered records.

        .DESCRIPTION
            Returns one GpoHammer.RegistryPolFile: the signature, the file version, and the records
            in file order. Record order is meaning (MS-GPREG 2.2.1), so the list is ordered by
            position and never keyed, sorted or grouped.

            A file with no bytes holds no setting and reads as a header with no record.

            Malformed input throws a GpoHammerException with Category Codec: a file shorter than
            the header, a bad signature, a version other than 1, a missing bracket, a missing
            separator, a declared size running past the end of the file, an unterminated name, or a
            type value outside the accepted set.

        .PARAMETER Byte
            The file's bytes. Use it when the bytes are already in hand, which is how the engine
            reads a GPT file it fetched from SYSVOL.

        .PARAMETER Path
            Path to a Registry.pol file. Read with -AsByteStream; nothing is written.

        .EXAMPLE
            $file = Get-RegistryPol -Path $polPath

            $file.Record | Format-Table Position, Key, Value, TypeName, Size

            Decodes one captured file and lists its records in the order the client applies them.

        .EXAMPLE
            $file = Get-RegistryPol -Byte $bytes

            Decodes bytes that came from somewhere else, so the codec never touches the filesystem.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Byte')]
    [OutputType('GpoHammer.RegistryPolFile')]
    param (
        # The Registry.pol file as a byte array.
        [Parameter(Mandatory, ParameterSetName = 'Byte')]
        [AllowEmptyCollection()]
        [byte[]]$Byte,

        # Path of the Registry.pol file to read.
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $bytes = $Byte
        $sourcePath = ''

        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $bytes = @(Get-Content -LiteralPath $Path -AsByteStream)
            $sourcePath = (Resolve-Path -LiteralPath $Path).ProviderPath
        }

        if ($bytes.Length -eq 0) {
            $bytes = [byte[]]($script:RegistryPolSignature + [byte[]]@(1, 0, 0, 0))
        }

        $version = Get-RegistryPolHeader -Byte $bytes
        $records = [System.Collections.Generic.List[object]]::new()
        $cursor = $script:RegistryPolHeaderLength
        $position = 0

        while ($cursor -lt $bytes.Length) {
            $position++
            $record = Get-RegistryPolRecord -Position $position -Byte $bytes -Cursor ([ref]$cursor)
            $null = $records.Add($record)
        }

        Get-RegistryPolFile -Version $version -Record @($records.ToArray()) -Path $sourcePath
    }
}


function Set-RegistryPol {
    <#
        .SYNOPSIS
            Encodes Registry.pol records into the file's bytes.

        .DESCRIPTION
            The encoder half of the codec. Emits the header, then one record per input record, in
            the order supplied - it never sorts, never dedupes and never renumbers. Each record is
            re-validated through Get-RegistryPolRecord, so the encoder enforces exactly what the
            decoder enforces. Size is written from the length of Data, which is why a record whose
            declared Size disagrees with its Data is a typed failure rather than a corrupt file.

            Before any byte is built, every record's data is checked against its type (decision
            543 item 6), and the first bad record throws a Codec failure that names its position,
            key, value and type, never its data: REG_NONE carries no data; REG_SZ and REG_EXPAND_SZ
            an even length of at least 2 bytes ending in a null character; REG_BINARY anything;
            REG_DWORD exactly 4 bytes; REG_DWORD_BIG_ENDIAN is refused; REG_MULTI_SZ an even length
            of at least 4 bytes ending in two null characters; REG_QWORD exactly 8 bytes; any other
            type is refused; and no record carries more than 65,535 bytes.

            Round-trip is asserted over the captures in tests/fixtures/pol/: decoding a capture and
            encoding it again reproduces its bytes exactly.

        .PARAMETER Record
            GpoHammer.RegistryPolRecord objects, in the order they must appear in the file.

        .PARAMETER Version
            The 32-bit file version written into the header. MS-GPREG 2.2.1 defines 1, and no
            captured file carries anything else.

        .EXAMPLE
            $bytes = Set-RegistryPol -Record $file.Record

            Re-encodes a decoded file. Compare $bytes to the capture's bytes to prove the round-trip.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: a pure encoder changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        # Records to encode, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # File version for the header.
        [Parameter()]
        [ValidateRange(1, 1)]
        [uint32]$Version = $script:RegistryPolFileVersion
    )

    begin {
        $bytes = [System.Collections.Generic.List[byte]]::new()
    }

    process {
        # Every record is judged before the first byte is built, so a bad record late in the list
        # returns nothing at all (decision 543 item 6).
        foreach ($item in $Record) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.RegistryPolRecord') {
                continue
            }

            Test-RegistryPolRecord -Record $item
        }

        $bytes.AddRange($script:RegistryPolSignature)
        $bytes.AddRange([System.BitConverter]::GetBytes($Version))

        foreach ($item in $Record) {
            if ($item.PSObject.TypeNames -notcontains 'GpoHammer.RegistryPolRecord') {
                $text = 'Set-RegistryPol takes Registry.pol records, not the type it received'
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.guard-write', $null)
            }

            if ($item.Size -ne [uint32]$item.Data.Length) {
                $declared = $item.Size
                $carried = $item.Data.Length
                $text = "Registry.pol record $($item.Position) declares $declared bytes and carries $carried"
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.guard-write', $null)
            }

            $position = $item.Position
            $key = $item.Key
            $value = $item.Value
            $type = $item.Type
            $data = $item.Data

            # $built, never $record: PowerShell variable names are case-insensitive, so $record is
            # this command's -Record parameter, and assigning it mid-loop replaces the input.
            $built = Get-RegistryPolRecord -Position $position -Key $key -Value $value -Type $type -Data $data

            $bytes.Add($script:RegistryPolOpenByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($built.Key))
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($built.Value))
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)

            # BitConverter emits little-endian on every platform this project targets (ADR-0002).
            $bytes.AddRange([System.BitConverter]::GetBytes([uint32]$built.Type))
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.BitConverter]::GetBytes([uint32]$built.Data.Length))
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange($built.Data)
            $bytes.Add($script:RegistryPolCloseByte)
            $bytes.Add($script:RegistryPolNullByte)
        }

        $bytes.ToArray()
    }
}


function Test-RegistryPolRecord {
    <#
        .SYNOPSIS
            Throws when a Registry.pol record's data does not fit its type.

        .DESCRIPTION
            The client stops reading the file at a REG_DWORD with no data and crashes the Group
            Policy service on an unknown type (docs/reference/live-probes.md), so the encoder checks
            the shape of each record's data before it writes. The failure names the record's
            position, key, value and type, never its data. Returns nothing for a sound record.

        .PARAMETER Record
            A GpoHammer.RegistryPolRecord.

        .EXAMPLE
            Test-RegistryPolRecord -Record $file.Record[0]

            Throws a Codec failure when the first record's data is the wrong size for its type.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType()]
    param (
        # The record to check.
        [Parameter(Mandatory)]
        [object]$Record
    )

    process {
        $type = [uint32]$Record.Type
        $data = [byte[]]@($Record.Data)
        $length = $data.Length
        $last = $length - 1
        $problem = ''

        if ($length -gt $script:RegistryPolMaxDataLength) {
            $problem = "it carries $length bytes and the most Registry.pol holds is 65535"
        } elseif ($type -eq 0) {
            if ($length -ne 0) {
                $problem = "it carries $length bytes and a key-only record carries none"
            }
        } elseif ($type -eq 1 -or $type -eq 2) {
            if ($length -lt 2 -or $length % 2 -ne 0) {
                $problem = "it carries $length bytes and a string is an even number of at least 2"
            } elseif ($data[$last] -ne 0 -or $data[$last - 1] -ne 0) {
                $problem = 'its string does not end with a null character'
            }
        } elseif ($type -eq 4) {
            if ($length -ne 4) {
                $problem = "it carries $length bytes and a REG_DWORD is 4"
            }
        } elseif ($type -eq 5) {
            $problem = 'big-endian numbers are not supported until a GPO has one'
        } elseif ($type -eq 7) {
            if ($length -eq 2) {
                # GPMC writes an empty list as one null character (decision 565 item 7).
                if ($data[0] -ne 0 -or $data[1] -ne 0) {
                    $problem = 'it carries 2 bytes and a multi-string of 2 bytes is one null character'
                }
            } elseif ($length -lt 4 -or $length % 2 -ne 0) {
                $problem = "it carries $length bytes and a multi-string is 2 null bytes, or an even number of " +
                'at least 4'
            } elseif ($data[$last] -ne 0 -or $data[$last - 1] -ne 0 -or $data[$last - 2] -ne 0 -or
                $data[$last - 3] -ne 0) {
                $problem = 'its list does not end with two null characters'
            }
        } elseif ($type -eq 11) {
            if ($length -ne 8) {
                $problem = "it carries $length bytes and a REG_QWORD is 8"
            }
        } elseif ($type -ne 3) {
            $problem = 'the client does not know that type'
        }
        if ($problem) {
            $typeName = $script:RegistryPolTypeNames[[int]$type]
            $label = "type $type"
            if ($typeName) {
                $label = $typeName
            }

            $name = "'$($Record.Key)\$($Record.Value)'"
            $text = "Registry.pol record $($Record.Position) $name is $label but $problem"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.data-size', $null)
        }
    }
}


function Get-RegistryPolHeader {
    <#
        .SYNOPSIS
            Validates a Registry.pol header and returns the file version.

        .DESCRIPTION
            Checks the eight-byte header: length, the PReg signature, and a version of 1. Every
            failure is a GpoHammerException with Category Codec.

        .PARAMETER Byte
            The file's bytes.

        .EXAMPLE
            $version = Get-RegistryPolHeader -Byte $bytes

            Returns 1 for a real capture; throws for anything that is not a Registry.pol file.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType([uint32])]
    param (
        # The Registry.pol file's bytes.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]]$Byte
    )

    process {
        if ($Byte.Length -lt $script:RegistryPolHeaderLength) {
            $text = 'Registry.pol is shorter than its 8-byte header'
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.header', $null)
        }

        for ($offset = 0; $offset -lt 4; $offset++) {
            if ($Byte[$offset] -ne $script:RegistryPolSignature[$offset]) {
                $text = 'Registry.pol signature is not PReg'
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.header', $null)
            }
        }

        $version = [System.BitConverter]::ToUInt32($Byte, 4)

        if ($version -ne $script:RegistryPolFileVersion) {
            $text = "Registry.pol version $version is not 1"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.header', $null)
        }

        $version
    }
}


function Get-RegistryPolRecord {
    <#
        .SYNOPSIS
            Reads one Registry.pol record from bytes, or builds one from its parts.

        .DESCRIPTION
            One record contract, one validation, two entry points. Decode parses the bracket framing,
            the UTF-16LE names, the raw type, the declared size and the verbatim data, then rebuilds
            the record through the Build parameter set, so a record read from a file and a record
            stated by the engine are judged by the same rules in one place.

            Failures: an empty key, a value name longer than 259 characters, a key path rooted at
            HKLM or HKCU, a type value outside the accepted set, data longer than 65535 bytes, a
            missing bracket, a missing separator, an unterminated name, and a declared size running
            past the end of the file.

        .PARAMETER Position
            The record's 1-based position in the file. Order is meaning, so it is carried, not
            inferred.

        .PARAMETER Byte
            The file's bytes, for the Decode parameter set.

        .PARAMETER Cursor
            Byte offset into Byte. Advanced past the record on return.

        .PARAMETER Key
            Key path, without HKLM or HKCU. The file's location - Machine or User - supplies the root.

        .PARAMETER Value
            Value name. Empty, with Type 0 and no data, is a key-only creation record.

        .PARAMETER Type
            The raw 32-bit type value. Stored raw; the friendly name is derived from it.

        .PARAMETER Data
            The exact data bytes.

        .EXAMPLE
            $record = Get-RegistryPolRecord -Position 1 -Byte $bytes -Cursor ([ref]$cursor)

            Decodes the first record of a file and leaves $cursor on the next one.

        .EXAMPLE
            $parts = Get-RegistryPolRecord -Position 1 -Key 'Software\Policies' -Value '' -Type 0 -Data @()

            Builds a key-only creation record - Type 0, Size 0, a shape Windows really emits.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Decode')]
    [OutputType('GpoHammer.RegistryPolRecord')]
    param (
        # 1-based position of the record in the file.
        [Parameter(Mandatory, ParameterSetName = 'Decode')]
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # The Registry.pol file's bytes.
        [Parameter(Mandatory, ParameterSetName = 'Decode')]
        [byte[]]$Byte,

        # Offset into Byte; advanced past the decoded record.
        [Parameter(Mandatory, ParameterSetName = 'Decode')]
        [ref]$Cursor,

        # Key path of the record.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyString()]
        [string]$Key,

        # Value name of the record.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyString()]
        [string]$Value,

        # Raw 32-bit registry type value.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [uint32]$Type,

        # Exact data bytes.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyCollection()]
        [byte[]]$Data
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Build') {
            $typeName = $script:RegistryPolTypeNames[[int]$Type]

            if ($null -eq $typeName) {
                $text = "Registry.pol record $Position ('$Key\$Value') has unknown type ${Type}: " +
                'the Group Policy service on Windows 11 stops with an error when it reads it'
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.record-type', $null)
            }

            if ($Key.Length -eq 0) {
                $text = "Registry.pol record $Position has an empty key path"
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.key-path', $null)
            }

            if ($Key -match '^(HKLM|HKCU)\\') {
                $text = "Registry.pol record $Position roots its key at HKLM or HKCU; the file location does that"
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.key-path', $null)
            }

            if ($Value.Length -gt $script:RegistryPolMaxValueLength) {
                $bound = $script:RegistryPolMaxValueLength
                $length = $Value.Length
                $text = "Registry.pol record $Position has a value name of $length characters; the bound is $bound"
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.bound', $null)
            }

            if ($Data.Length -gt $script:RegistryPolMaxDataLength) {
                $text = "Registry.pol record $Position declares $($Data.Length) data bytes; the bound is 65535"
                throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.bound', $null)
            }

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.RegistryPolRecord'
                Position   = $Position
                Key        = $Key
                Value      = $Value
                Type       = $Type
                TypeName   = $typeName
                Size       = [uint32]$Data.Length
                Data       = $Data
            }
            return
        }

        $offset = $Cursor.Value

        # $keyPath, $valueName, $typeValue, $sizeValue, $dataBytes: the parameter names $Key, $Value,
        # $Type and $Data differ from the short forms only in case, and PowerShell binds names
        # case-insensitively.
        if (-not (Test-RegistryPolBracket -Byte $Byte -Offset $offset -Opening)) {
            $text = "Registry.pol record $Position does not open with ["
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2
        $keyPath = Get-RegistryPolText -Byte $Byte -Offset ([ref]$offset) -Context "record $Position key"

        if (-not (Test-RegistryPolSeparator -Byte $Byte -Offset $offset)) {
            $text = "Registry.pol record $Position has no separator after its key"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2
        $valueName = Get-RegistryPolText -Byte $Byte -Offset ([ref]$offset) -Context "record $Position value"

        if (-not (Test-RegistryPolSeparator -Byte $Byte -Offset $offset)) {
            $text = "Registry.pol record $Position has no separator after its value"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2

        if ($offset + 4 -gt $Byte.Length) {
            $text = "Registry.pol record $Position is truncated before its type"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $typeValue = [System.BitConverter]::ToUInt32($Byte, $offset)
        $offset += 4

        if (-not (Test-RegistryPolSeparator -Byte $Byte -Offset $offset)) {
            $text = "Registry.pol record $Position has no separator after its type"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2

        if ($offset + 4 -gt $Byte.Length) {
            $text = "Registry.pol record $Position is truncated before its size"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $sizeValue = [System.BitConverter]::ToUInt32($Byte, $offset)
        $offset += 4

        if (-not (Test-RegistryPolSeparator -Byte $Byte -Offset $offset)) {
            $text = "Registry.pol record $Position has no separator after its size"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2

        if ($offset + $sizeValue -gt $Byte.Length) {
            $text = "Registry.pol record $Position declares $sizeValue bytes past the end of the file"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $dataBytes = [byte[]]::new($sizeValue)

        if ($sizeValue -gt 0) {
            [System.Array]::Copy($Byte, $offset, $dataBytes, 0, $sizeValue)
        }

        $offset += $sizeValue

        if (-not (Test-RegistryPolBracket -Byte $Byte -Offset $offset)) {
            $text = "Registry.pol record $Position does not close with ]"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
        }

        $offset += 2
        $Cursor.Value = $offset

        Get-RegistryPolRecord -Position $Position -Key $keyPath -Value $valueName -Type $typeValue -Data $dataBytes
    }
}


function Get-RegistryPolFile {
    <#
        .SYNOPSIS
            Builds the decoded Registry.pol file object.

        .DESCRIPTION
            One output shape for Get-RegistryPol: signature, version, source path and the ordered
            records. Records are stored as given, in the order decoded.

        .PARAMETER Version
            The file version from the header.

        .PARAMETER Record
            The decoded records, in file order.

        .PARAMETER Path
            The file the bytes came from, or empty when they came from memory.

        .EXAMPLE
            $file = Get-RegistryPolFile -Version 1 -Record @($records) -Path ''

            Returns one GpoHammer.RegistryPolFile.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.RegistryPolFile')]
    param (
        # The Registry.pol file version.
        [Parameter(Mandatory)]
        [uint32]$Version,

        # The decoded records, in file order.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record,

        # Where the bytes came from, when they came from a file.
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Path
    )

    process {
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.RegistryPolFile'
            Signature  = [System.Text.Encoding]::ASCII.GetString($script:RegistryPolSignature)
            Version    = $Version
            Path       = $Path
            Record     = $Record
        }
    }
}


function Get-RegistryPolText {
    <#
        .SYNOPSIS
            Reads one null-terminated UTF-16LE name out of a Registry.pol record.

        .DESCRIPTION
            Decodes UTF-16LE pair by pair and stops at the null terminator. The reference parser
            this codec replaces dropped the 00 bytes and re-read the rest as UTF-8, which is correct
            for ASCII names and corrupt for every other name (ADR-0005 rule 4).

        .PARAMETER Byte
            The Registry.pol file's bytes.

        .PARAMETER Offset
            Byte offset of the name's first character. Advanced past the null terminator.

        .PARAMETER Context
            Where the name sits, used in the failure message.

        .EXAMPLE
            $key = Get-RegistryPolText -Byte $bytes -Offset ([ref]$offset) -Context 'record 1 key'

            Returns the key path and leaves $offset on the separator that follows it.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The Registry.pol file's bytes.
        [Parameter(Mandatory)]
        [byte[]]$Byte,

        # Offset of the name; advanced past its null terminator.
        [Parameter(Mandatory)]
        [ref]$Offset,

        # Human description of the name being read.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Context
    )

    begin {
        $characters = [System.Collections.Generic.List[char]]::new()
    }

    process {
        $position = $Offset.Value

        while ($position + 1 -lt $Byte.Length) {
            $low = $Byte[$position]
            $high = $Byte[$position + 1]
            $position += 2

            if ($low -eq $script:RegistryPolNullByte -and $high -eq $script:RegistryPolNullByte) {
                $Offset.Value = $position
                [string]::new($characters.ToArray())
                return
            }

            $characters.Add([char]([int]$low -bor ([int]$high -shl 8)))
        }

        $text = "Registry.pol $Context has an unterminated name"
        throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr, 'pol.framing', $null)
    }
}


function Test-RegistryPolSeparator {
    <#
        .SYNOPSIS
            Reports whether a 3B 00 separator sits at an offset.

        .PARAMETER Byte
            The Registry.pol file's bytes.

        .PARAMETER Offset
            Byte offset to inspect.

        .EXAMPLE
            if (Test-RegistryPolSeparator -Byte $bytes -Offset $offset) { $offset += 2 }

            True when the two bytes at $offset are the field separator.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The Registry.pol file's bytes.
        [Parameter(Mandatory)]
        [byte[]]$Byte,

        # Byte offset of the candidate separator.
        [Parameter(Mandatory)]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$Offset
    )

    process {
        $Offset + 1 -lt $Byte.Length -and
        $Byte[$Offset] -eq $script:RegistryPolSeparatorByte -and
        $Byte[$Offset + 1] -eq $script:RegistryPolNullByte
    }
}


function Test-RegistryPolBracket {
    <#
        .SYNOPSIS
            Reports whether a record bracket sits at an offset.

        .PARAMETER Byte
            The Registry.pol file's bytes.

        .PARAMETER Offset
            Byte offset to inspect.

        .PARAMETER Opening
            Present tests for the opening bracket, absent tests for the closing one.

        .EXAMPLE
            Test-RegistryPolBracket -Byte $bytes -Offset $offset -Opening

            True when the two bytes at $offset open a record.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The Registry.pol file's bytes.
        [Parameter(Mandatory)]
        [byte[]]$Byte,

        # Byte offset of the candidate bracket.
        [Parameter(Mandatory)]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$Offset,

        # Test the opening bracket instead of the closing one.
        [Parameter()]
        [switch]$Opening
    )

    process {
        if ($Offset + 1 -ge $Byte.Length) {
            $false
            return
        }

        $expected = $script:RegistryPolCloseByte

        if ($Opening) {
            $expected = $script:RegistryPolOpenByte
        }

        $Byte[$Offset] -eq $expected -and $Byte[$Offset + 1] -eq $script:RegistryPolNullByte
    }
}
