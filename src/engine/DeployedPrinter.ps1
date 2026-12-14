# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Deployed printers - PRD-0025, ADR-0022, decisions 312 to 315.
#
# GPMC holds each printer connection a GPO deploys as one msPrint-ConnectionPolicy object in the GPO's
# CN=PushedPrinterConnections under CN=Machine or CN=User, named by a GUID GPMC mints; the connection
# is its path, uNCName, with serverName and printerName split from it (live-probes, Deployed printers
# probe 1). A definition declares each side's paths as <side>.deployedPrinters, a set: compared
# ignoring case and order, written sorted by import. GPMC leaves the container empty after a side's
# last connection goes; that is a cleanup apply deletes (decision 313).

$script:DeployedPrinterAdr = 'docs/adr/0022-gpo-content-as-ad-objects.md'
# The area's class and its container's name under either side (ADR-0022 rule 2).
$script:DeployedPrinterClass = 'msPrint-ConnectionPolicy'
$script:DeployedPrinterContainer = 'PushedPrinterConnections'
# Each GPT side, the definition's block for it.
$script:DeployedPrinterBlock = [ordered]@{ Machine = 'computer'; User = 'user' }
# The drift Parts, one per side.
$script:DeployedPrinterWhere = @('computer.deployedPrinters', 'user.deployedPrinters')
# A path GPMC writes (decision 315 item 4): \\server\share, both parts non-empty.
$script:DeployedPrinterPathPattern = '^\\\\(?<server>[^\\]+)\\(?<share>[^\\]+)$'
$script:DeployedPrinterLeftoverReason = 'holds the empty PushedPrinterConnections container and extension ' +
'pair GPMC leaves after a side''s last deployed printer; apply deletes the container and drops the pair'

$script:DeployedPrinterRefuse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Category, [Parameter(Mandatory)][string]$Code)

    throw [GpoHammerException]::new($Text, $Category, $script:DeployedPrinterAdr, $Code, $null)
}

# A side's paths as import writes them (decision 314): ordinal, ignoring case.
$script:DeployedPrinterSorted = {
    [CmdletBinding()]
    param ([object[]]$Printer)

    $paths = [List[string]]::new()

    foreach ($one in $Printer) {
        $paths.Add($one.Path)
    }

    $paths.Sort([StringComparer]::OrdinalIgnoreCase)
    $paths.ToArray()
}


function Get-DeployedPrinter {
    <#
        .SYNOPSIS
            Reads one held deployed printer connection (PRD-0025).

        .DESCRIPTION
            Returns one GpoHammer.DeployedPrinter: Side, Path (the object's uNCName) and
            DistinguishedName.

            Refused, Category Precondition, naming the GPO and the connection: a uNCName that is not
            \\server\share (decision 315 item 4); a printAttributes other than 0, or none (decision
            312); a serverName or printerName that is not the path's server or share, ignoring case,
            as GPMC derives them.

        .PARAMETER Gpo
            The GPO, as refusals name it.

        .PARAMETER Side
            The side whose PushedPrinterConnections holds it: Machine or User.

        .PARAMETER UncName
            The object's uNCName.

        .PARAMETER ServerName
            The object's serverName.

        .PARAMETER PrinterName
            The object's printerName.

        .PARAMETER PrintAttributes
            The object's printAttributes, or $null when it has none.

        .PARAMETER DistinguishedName
            The object's distinguished name.

        .EXAMPLE
            $held = Get-DeployedPrinter @connectionArgs

            Returns the connection.

        .LINK
            docs/prd/0025-deployed-printers.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DeployedPrinter')]
    param (
        # The GPO, as refusals name it.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The object's uNCName.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$UncName,

        # The object's serverName.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$ServerName,

        # The object's printerName.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$PrinterName,

        # The object's printAttributes.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$PrintAttributes,

        # The object's distinguished name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        $parts = [regex]::Match($UncName, $script:DeployedPrinterPathPattern)

        if (-not $parts.Success) {
            $text = "GPO $Gpo deployed printer '$DistinguishedName' has uNCName '$UncName', not a path " +
            '\\server\share'
            & $script:DeployedPrinterRefuse -Code 'printer.ad-object' -Text $text -Category 'Precondition'
        }

        $printerWhere = "GPO $Gpo deployed printer '$UncName'"

        if ($null -eq $PrintAttributes) {
            $text = "$printerWhere has no printAttributes, which GPMC writes as 0"
            & $script:DeployedPrinterRefuse -Code 'printer.print-attributes' -Text $text -Category 'Precondition'
        }

        if ("$PrintAttributes" -cne '0') {
            $text = "$printerWhere has printAttributes $PrintAttributes, which no probe captured"
            & $script:DeployedPrinterRefuse -Code 'printer.print-attributes' -Text $text -Category 'Precondition'
        }

        $derivedServer = '\\' + $parts.Groups['server'].Value

        if ($ServerName -ne $derivedServer -or $PrinterName -ne $parts.Groups['share'].Value) {
            $text = "$printerWhere has serverName '$ServerName' and printerName '$PrinterName', which disagree " +
            'with its uNCName'
            & $script:DeployedPrinterRefuse -Code 'printer.ad-object' -Text $text -Category 'Precondition'
        }

        [pscustomobject]@{
            PSTypeName        = 'GpoHammer.DeployedPrinter'
            Side              = $Side
            Path              = $UncName
            DistinguishedName = $DistinguishedName
        }
    }
}


function New-DeployedPrinter {
    <#
        .SYNOPSIS
            Builds a side's declared deployed printers (PRD-0025).

        .DESCRIPTION
            Emits one GpoHammer.DeployedPrinter (see Get-DeployedPrinter) per declared path, in
            declared order, with no DistinguishedName.

            Refused, Category Schema, naming the side's list: a declaration that is not a list, or is
            empty (a side with none leaves it out); an entry that is not text, or not \\server\share
            (decision 315 item 4); a path twice, ignoring case (decision 314).

        .PARAMETER Side
            The side declaring them: Machine (computer.deployedPrinters) or User.

        .PARAMETER Declaration
            The side's deployedPrinters, a list of paths.

        .EXAMPLE
            $declared = @(New-DeployedPrinter -Side 'Machine' -Declaration $content.computer.deployedPrinters)

            Returns the computer side's declared connections.

        .LINK
            docs/prd/0025-deployed-printers.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DeployedPrinter')]
    param (
        # The side declaring them.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's deployedPrinters.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object]$Declaration
    )

    process {
        $listWhere = "$($script:DeployedPrinterBlock[$Side]).deployedPrinters"

        if ($Declaration -isnot [System.Collections.IList]) {
            $text = "$listWhere is not a list of printer paths \\server\share"
            & $script:DeployedPrinterRefuse -Code 'printer.declared' -Text $text -Category 'Schema'
        }

        if ($Declaration.Count -eq 0) {
            $text = "$listWhere is empty; leave it out for a side with no deployed printer"
            & $script:DeployedPrinterRefuse -Code 'printer.declared' -Text $text -Category 'Schema'
        }

        $seen = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $Declaration) {
            if ($one -isnot [string]) {
                $text = "$listWhere has an entry that is not text; each is a path \\server\share"
                & $script:DeployedPrinterRefuse -Code 'printer.declared' -Text $text -Category 'Schema'
            }

            if ($one -notmatch $script:DeployedPrinterPathPattern) {
                $text = "$listWhere has '$one', not a path \\server\share"
                & $script:DeployedPrinterRefuse -Code 'printer.declared' -Text $text -Category 'Schema'
            }

            if ($seen.ContainsKey($one)) {
                $text = "$listWhere has '$($seen[$one])' and '$one', the same path"
                & $script:DeployedPrinterRefuse -Code 'printer.declared' -Text $text -Category 'Schema'
            }

            $seen[$one] = $one
            [pscustomobject]@{
                PSTypeName        = 'GpoHammer.DeployedPrinter'
                Side              = $Side
                Path              = $one
                DistinguishedName = $null
            }
        }
    }
}


function Compare-DeployedPrinter {
    <#
        .SYNOPSIS
            Compares a side's deployed printers, held and declared (PRD-0025).

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part <side>.deployedPrinters, paths compared ignoring
            case and order (decisions 314, 315 item 5): an Add per declared path the side does not
            hold, in declared order, then a Remove per held path not declared, in held order; Subject
            the path. A changed path is one of each (decision 315 item 2). When the side holds its
            PushedPrinterConnections container with no connection in it and declares none, one
            Remove, Subject PushedPrinterConnections, a cleanup (decision 313).

        .PARAMETER Gpo
            The GPO, by definition name.

        .PARAMETER Side
            The side: Machine or User.

        .PARAMETER Current
            The side as held: Container (its PushedPrinterConnections, by distinguished name, or
            $null) and Printer (its connections, from Get-DeployedPrinter); $null when the side holds
            neither.

        .PARAMETER Desired
            The side's declared connections, from New-DeployedPrinter; none when it declares none.

        .EXAMPLE
            $drift = Compare-DeployedPrinter -Gpo 'print-floor-1' -Side 'Machine' -Current $held -Desired $declared

            Returns one item per path added or removed.

        .LINK
            docs/prd/0025-deployed-printers.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side as held.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Current,

        # The side's declared connections.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.DeployedPrinter')]
        [object[]]$Desired
    )

    process {
        $part = "$($script:DeployedPrinterBlock[$Side]).deployedPrinters"
        $itemArgs = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
        $heldPrinter = @(if ($null -ne $Current) { $Current.Printer })
        $heldPath = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $declaredPath = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $heldPrinter) {
            $null = $heldPath.Add($one.Path)
        }

        foreach ($one in $Desired) {
            $null = $declaredPath.Add($one.Path)

            if (-not $heldPath.Contains($one.Path)) {
                New-DriftItem @itemArgs -Subject $one.Path -Action 'Add' -Current $null -Desired $one.Path
            }
        }

        foreach ($one in $heldPrinter) {
            if (-not $declaredPath.Contains($one.Path)) {
                New-DriftItem @itemArgs -Subject $one.Path -Action 'Remove' -Current $one.Path -Desired $null
            }
        }

        if ($null -ne $Current -and $null -ne $Current.Container -and $heldPrinter.Count -eq 0 -and
            $Desired.Count -eq 0) {
            $leftoverArgs = @{
                Subject = $script:DeployedPrinterContainer
                Action  = 'Remove'
                Current = 'empty container'
            }
            New-DriftItem @itemArgs @leftoverArgs -Desired $null -Cleanup $script:DeployedPrinterLeftoverReason
        }
    }
}
