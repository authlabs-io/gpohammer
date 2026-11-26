# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The refusal record - ADR-0006 rule 3b, project decision 89.
#
# A refusal as data: the two exported commands catch a GpoHammerException and return it on their
# result, so a caller running under $ErrorActionPreference = 'Stop' still gets the result. The
# record copies what the exception already has; no throw site names a gate or anything more.


function New-RefusalRecord {
    <#
        .SYNOPSIS
            Builds the refusal record for a GpoHammerException.

        .DESCRIPTION
            Emits one GpoHammer.RefusalRecord with Category and Message, from the exception,
            and Exception, the exception itself, for its InnerException. A refusal listing several
            errors keeps them as lines of Message.

        .PARAMETER Exception
            The GpoHammerException that stopped the command. Any other exception is a bug, not a
            refusal, and does not bind.

        .EXAMPLE
            $refusal = New-RefusalRecord -Exception $_.Exception

            Returns the refusal record, inside catch [GpoHammerException].

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RefusalRecord')]
    param (
        # The refusal's exception.
        [Parameter(Mandatory)]
        [GpoHammerException]$Exception
    )

    process {
        $record = [pscustomobject]@{
            PSTypeName = 'GpoHammer.RefusalRecord'
            Category   = $Exception.Category
            Message    = $Exception.Message
            Exception  = $Exception
        }
        # Formatting a record inside another object calls ToString: show the message, not @{...}.
        Add-Member -InputObject $record -MemberType ScriptMethod -Name ToString -Force -Value { $this.Message }
        $record
    }
}
