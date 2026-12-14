# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The seed record - project decisions 582 and 584.
#
# policy/blueprint-seed.yaml is written by a seed beside the definitions it wrote, and read by the Seed and
# Requirements modes. It is tool state, not a declaration, so it has its own schema
# (src/schema/seed-record.schema.json), but it is parsed and checked by the declaration reader's own blocks
# (src/adapters/Declaration.ps1, which shares this module's script scope), as the bindings file is.

$script:SeedRecordAdr = 'docs/adr/0003-declaration-model.md'
$script:SeedRecordSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/seed-record.schema.json'

$script:SeedRecordReader = [pscustomobject]@{
    Header = 'Seed record failed validation'
    Adr    = $script:SeedRecordAdr
    Noun   = 'the seed record'
}

# The seed record read, collecting instead of refusing: Errors, its error records, and Entry, its parse,
# null for no file or one with an error.
$script:SeedRecordReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect)

    $errors = [System.Collections.Generic.List[object]]::new()
    $entry = $null

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $parseArgs = @{ File = 0; Path = $Path; Reader = $script:SeedRecordReader; Collect = $Collect }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)
        $entry = $one.Read

        if ($null -ne $entry) {
            $loaded = & $script:DeclarationSchemaLoad -Path $script:SeedRecordSchemaPath

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
                $errors.Add($record)
            }
        }
    }

    if ($errors.Count -gt 0) {
        $entry = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:SeedRecordReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Entry = $entry }
}

# A time as the file spells it: UTC, to the second, ISO 8601.
$script:SeedRecordStamp = {
    [CmdletBinding()]
    param ([datetime]$Time)

    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $Time.ToUniversalTime().ToString('yyyy-MM-dd"T"HH:mm:ss"Z"', $culture)
}

# The GpoHammer.SeedRecord for a parse that passed the schema.
$script:SeedRecordObject = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $content = $Entry.Content
    $held = [System.Collections.Generic.List[object]]::new()
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $style = [System.Globalization.DateTimeStyles]::RoundtripKind

    foreach ($one in @($content['gpos'])) {
        $held.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.SeedRecordGpo'
                Blueprint  = [string]$one['blueprint']
                Definition = [string]$one['definition']
            })
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.SeedRecord'
        Path       = $Path
        DomainSid  = [string]$content['domainSid']
        Seeded     = [datetime]::Parse([string]$content['seeded'], $culture, $style)
        Version    = [string]$content['version']
        Gpo        = $held.ToArray()
    }
}


function Get-SeedRecord {
    <#
        .SYNOPSIS
            Reads policy/blueprint-seed.yaml and validates it against src/schema/seed-record.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.SeedRecord: Path, DomainSid, Seeded (a UTC [datetime]), Version and
            Gpo, one object per blueprint seeded (Blueprint, Definition), in the order written. Emits
            nothing when the file does not exist: a folder without a seed record was not seeded.

            Any error refuses the read with one GpoHammerException, Category Schema, that lists each
            error as 'file:line:column  message'. Refused with Category Precondition when the loaded
            powershell-yaml is not exactly 0.4.12.

        .PARAMETER Path
            The seed record, policy/blueprint-seed.yaml. Errors name it as given.

        .EXAMPLE
            $record = Get-SeedRecord -Path 'policy/blueprint-seed.yaml'

            Returns the seed record, nothing when there is none, or refuses with every error in it.

        .LINK
            docs/decisions/0582-seed-once.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SeedRecord')]
    param (
        # The seed record.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $all = & $script:SeedRecordReadAll -Path $Path -Collect $false

        if ($all.Errors.Count -gt 0) {
            $sorted = @($all.Errors | Sort-Object -Property Line, Column -Stable)
            $refusal = & $script:DeclarationRefusal -Header $script:SeedRecordReader.Header -Record $sorted
            throw [GpoHammerException]::new($refusal, 'Schema', $script:SeedRecordReader.Adr)
        }

        if ($null -ne $all.Entry) {
            & $script:SeedRecordObject -Path $Path -Entry $all.Entry
        }
    }
}


function Set-SeedRecord {
    <#
        .SYNOPSIS
            Writes a new policy/blueprint-seed.yaml, and checks it reads back.

        .DESCRIPTION
            Writes the record as declaration text (LF, UTF-8 without a BOM, keys in the schema's
            order): kind, domainSid, seeded, version, gpos. Then reads it back with Get-SeedRecord
            and emits what it read, one GpoHammer.SeedRecord. A seed record is written once: a
            file that exists is never replaced.

            Refused with a GpoHammerException:
              - Precondition: the file already exists, or cannot be written;
              - Schema: a value the schema refuses, such as a SID that is not a domain SID;
              - Codec: a file that reads back differently from the record written.

        .PARAMETER Path
            The seed record, policy/blueprint-seed.yaml.

        .PARAMETER DomainSid
            The SID of the domain the folder is seeded for.

        .PARAMETER Version
            The GPOHammer version.

        .PARAMETER Gpo
            One object per blueprint seeded, each with Blueprint (the file) and Definition (the
            definition name it became).

        .PARAMETER Seeded
            When the seed ran. Defaults to now.

        .EXAMPLE
            $seedArgs = @{ Path = 'policy/blueprint-seed.yaml'; DomainSid = $sid; Version = '0.9.12'; Gpo = $made }
            $record = Set-SeedRecord @seedArgs

            Writes the record and returns it as read back.

        .LINK
            docs/decisions/0582-seed-once.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.SeedRecord')]
    param (
        # The seed record.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain's SID.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-5-21(-[0-9]+){3}$')]
        [string]$DomainSid,

        # The GPOHammer version.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Version,

        # The blueprints seeded.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Gpo,

        # When the seed ran.
        [datetime]$Seeded = [datetime]::UtcNow
    )

    process {
        & $script:DeclarationYamlCheck

        $made = [System.Collections.Generic.List[object]]::new()

        foreach ($one in $Gpo) {
            $made.Add([ordered]@{
                    blueprint  = [string]$one.Blueprint
                    definition = [string]$one.Definition
                })
        }

        $stamp = & $script:SeedRecordStamp -Time $Seeded
        $content = [ordered]@{
            kind      = 'seed-record'
            domainSid = $DomainSid
            seeded    = $stamp
            version   = $Version
            gpos      = $made.ToArray()
        }
        $text = (Set-DeclarationText -Content $content).Text

        if ($PSCmdlet.ShouldProcess($Path, 'Write seed record')) {
            $writeArgs = @{
                Cmdlet = $PSCmdlet
                Path   = $Path
                Text   = $text
                New    = $true
                Adr    = $script:SeedRecordAdr
            }
            & $script:DeclarationWrite @writeArgs

            $read = Get-SeedRecord -Path $Path
            $sameGpo = $read.Gpo.Count -eq $made.Count

            for ($index = 0; $sameGpo -and $index -lt $made.Count; $index++) {
                $sameGpo = $read.Gpo[$index].Blueprint -ceq $made[$index]['blueprint'] -and
                $read.Gpo[$index].Definition -ceq $made[$index]['definition']
            }

            $readStamp = & $script:SeedRecordStamp -Time $read.Seeded
            $isSame = $read.DomainSid -ceq $DomainSid -and $read.Version -ceq $Version -and $sameGpo -and
            $readStamp -ceq $stamp

            if (-not $isSame) {
                $message = "'$Path' reads back differently from the seed record written"
                throw [GpoHammerException]::new($message, 'Codec', $script:SeedRecordAdr)
            }

            $read
        }
    }
}


function Test-SeedRecord {
    <#
        .SYNOPSIS
            Says whether a policy folder was seeded for this domain.

        .DESCRIPTION
            Reads <policy folder>/blueprint-seed.yaml and the SID of the domain of the given domain
            controller (Get-ADDomain -Server), and emits one GpoHammer.SeedRecordState:
              - State: None (no seed record), ThisDomain (the record's SID is this domain's) or
                OtherDomain (a folder that outlived its domain);
              - DomainSid: this domain's SID;
              - Record: the GpoHammer.SeedRecord, or $null for None.

            A seed record Get-SeedRecord refuses refuses here, as it does there.

        .PARAMETER Path
            The policy folder.

        .PARAMETER Server
            A domain controller of the domain the folder is for.

        .EXAMPLE
            $seeded = Test-SeedRecord -Path 'policy' -Server 'dc1.corp.example'

            Returns the state: None, ThisDomain or OtherDomain.

        .LINK
            docs/decisions/0582-seed-once.md
    #>

    # No SupportsShouldProcess: testing changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SeedRecordState')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # A domain controller of the domain.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server
    )

    process {
        $recordPath = Join-Path -Path $Path -ChildPath 'blueprint-seed.yaml'
        $record = Get-SeedRecord -Path $recordPath
        $domain = Get-ADDomain -Server $Server -ErrorAction Stop
        $thisSid = $domain.DomainSID.Value
        $state = 'None'

        if ($null -ne $record) {
            $state = 'OtherDomain'

            if ($record.DomainSid -ceq $thisSid) {
                $state = 'ThisDomain'
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SeedRecordState'
            State      = $state
            DomainSid  = $thisSid
            Record     = $record
        }
    }
}
