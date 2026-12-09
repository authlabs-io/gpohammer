# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Deployed printer writes - ADR-0022, PRD-0025. A GPO's deployed printer is one
# msPrint-ConnectionPolicy object at CN=<GUID>,CN=PushedPrinterConnections,CN=Machine|User,<GPC>,
# written as GPMC does (live-probes, Deployed printers probe 1): created with its container when
# that is missing, deleted alone, and the container deleted once a side holds none (decision 313).
# Every write is on the server given, which is the PDC emulator (ADR-0005 rule 1). The read is in
# DomainSnapshot.ps1 (PRD-0025 build choice 7). The engine in src/engine/DeployedPrinter.ps1 owns
# the $script:DeployedPrinter* names, hence the DeployedPrinterWrite prefix.

$script:DeployedPrinterWriteAdr = 'docs/adr/0022-gpo-content-as-ad-objects.md'

# Runs one AD call; a failure is refused, Category Write, with the cause as the inner exception.
$script:DeployedPrinterWriteCall = {
    [CmdletBinding()]
    param ([scriptblock]$Call, [string]$What)

    try {
        & $Call
    } catch {
        $text = 'Cannot ' + $What + ': ' + $_.Exception.Message
        throw [GpoHammerException]::new($text, 'Write', $script:DeployedPrinterWriteAdr, $_.Exception)
    }
}


function Set-DeployedPrinter {
    <#
        .SYNOPSIS
            Creates one deployed printer connection in a GPO, as GPMC does, on the server given.

        .DESCRIPTION
            Creates the side's CN=PushedPrinterConnections under the GPO's CN=Machine or CN=User
            when it is missing, as a container with showInAdvancedViewOnly TRUE, then the
            msPrint-ConnectionPolicy in one New-ADObject call: named by a new GUID in GPMC's form
            (upper case, braced; ADR-0022 rule 5), with uNCName the path, serverName its \\server,
            printerName its share, printAttributes 0 and showInAdvancedViewOnly TRUE. No security
            descriptor is written (ADR-0022 rule 9).

            Emits the connection's distinguished name after the writes. A failed write is refused,
            Category Write, with the cause as the inner exception; the writes made before it stay.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER Container
            The GPO's Group Policy container, by distinguished name.

        .PARAMETER Side
            The side to deploy to: Machine or User.

        .PARAMETER Path
            The printer's path, \\server\share, as the engine has checked it (decision 315 item 4).

        .EXAMPLE
            $setArgs = @{ Server = $pdc; Container = $gpc.DistinguishedName; Side = 'User' }
            $dn = Set-DeployedPrinter @setArgs -Path '\\print01\floor-1' -Confirm:$false

            Deploys the printer to the GPO's users and returns its distinguished name.

        .LINK
            docs/adr/0022-gpo-content-as-ad-objects.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The GPO's container.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Container,

        # The side.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The printer's path.
        [Parameter(Mandatory)]
        [ValidatePattern('^\\\\[^\\]+\\[^\\]+$')]
        [string]$Path
    )

    process {
        $sideDn = "CN=$Side,$Container"
        $parent = "CN=$script:DeployedPrinterContainer,$sideDn"
        $rdn = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
        $made = "CN=$rdn,$parent"

        if ($PSCmdlet.ShouldProcess($made, "Create deployed printer '$Path'")) {
            $findArgs = @{
                Server      = $Server
                SearchBase  = $sideDn
                SearchScope = 'OneLevel'
                LDAPFilter  = "(cn=$script:DeployedPrinterContainer)"
                ErrorAction = 'Stop'
            }
            $held = @(& $script:DeployedPrinterWriteCall -What "read '$sideDn' at '$Server'" -Call {
                    Get-ADObject @findArgs
                })

            if ($held.Count -eq 0) {
                $containerArgs = @{
                    Server          = $Server
                    Name            = $script:DeployedPrinterContainer
                    Type            = 'container'
                    Path            = $sideDn
                    OtherAttributes = @{ showInAdvancedViewOnly = 'TRUE' }
                    ErrorAction     = 'Stop'
                }
                & $script:DeployedPrinterWriteCall -What "create '$parent' at '$Server'" -Call {
                    New-ADObject @containerArgs
                }
            }

            $parts = $Path.Substring(2).Split('\')
            $newArgs = @{
                Server          = $Server
                Name            = $rdn
                Type            = $script:DeployedPrinterClass
                Path            = $parent
                OtherAttributes = @{
                    uNCName                = $Path
                    serverName             = '\\' + $parts[0]
                    printerName            = $parts[1]
                    printAttributes        = 0
                    showInAdvancedViewOnly = 'TRUE'
                }
                ErrorAction     = 'Stop'
            }
            & $script:DeployedPrinterWriteCall -What "create deployed printer '$made' at '$Server'" -Call {
                New-ADObject @newArgs
            }

            $made
        }
    }
}


function Remove-DeployedPrinter {
    <#
        .SYNOPSIS
            Deletes one deployed printer connection, or a side's empty container, on the server given.

        .DESCRIPTION
            Deletes the object alone, in one Remove-ADObject call on the server: a connection GPMC
            would delete, or the empty CN=PushedPrinterConnections GPMC leaves after a side's last
            one (decision 313), deleted after the side's connections. A failed delete is refused,
            Category Write, with the cause as the inner exception. Emits the distinguished name.

        .PARAMETER Server
            The DC to write to: the PDC emulator.

        .PARAMETER DistinguishedName
            The connection or container, from the domain snapshot.

        .EXAMPLE
            $null = Remove-DeployedPrinter -Server $pdc -DistinguishedName $held.DistinguishedName

            Deletes the connection.

        .LINK
            docs/adr/0022-gpo-content-as-ad-objects.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The DC to write to.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The connection or container.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        if ($PSCmdlet.ShouldProcess($DistinguishedName, 'Delete')) {
            $removeArgs = @{
                Server      = $Server
                Identity    = $DistinguishedName
                ErrorAction = 'Stop'
                Confirm     = $false
            }
            & $script:DeployedPrinterWriteCall -What "delete '$DistinguishedName' at '$Server'" -Call {
                Remove-ADObject @removeArgs
            }

            $DistinguishedName
        }
    }
}
