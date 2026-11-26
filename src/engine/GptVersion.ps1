# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPT version arithmetic - ADR-0005 rules 2 and 11.
#
# The GPT version is one 32-bit number with two independent 16-bit counters: the user version in
# the UPPER 16 bits and the computer version in the LOWER 16 bits (MS-GPOL glossary). A computer
# change adds 1; a user change adds 65536. Getting the halves backwards is silent: clients skip the
# half that really changed. The user's earlier Step-MSGPOVersion.ps1 had them reversed.
#
# Each half wraps on its own and never carries into the other. MS-GPOL 3.3.4.5: "If, after the
# increment, the user GPO version or machine GPO version is 0, the value MUST be set to 1."
#
# Pure: numbers in, one object out. Reading versionNumber from the directory and writing gpt.ini are
# adapter and codec work, and the bump happens last (ADR-0005 rule 2).


function New-GptVersion {
    <#
        .SYNOPSIS
            Computes the next GPT version from the directory and file versions and the kind of change.

        .DESCRIPTION
            Starts each half from the larger of the directory version (versionNumber) and the file
            version (gpt.ini Version), taken per half: a whole-number maximum can move one half
            backwards when the two sources disagree. Then bumps the half or halves that changed,
            wrapping 0xFFFF to 1. The result is written to both places, so they agree again.

        .PARAMETER Directory
            The GPO container version: the versionNumber attribute in the directory.

        .PARAMETER File
            The GPO file system version: Version in the GPT's gpt.ini.

        .PARAMETER Change
            Which policy half changed: Computer, User, Both, or None (no bump, halves reported).

        .EXAMPLE
            $next = New-GptVersion -Directory 393228 -File 393228 -Change Computer

            Returns Value 393229: user 6, computer 13.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: pure arithmetic changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GptVersion')]
    param (
        # The directory's versionNumber.
        [Parameter(Mandatory)]
        [uint32]$Directory,

        # The gpt.ini Version.
        [Parameter(Mandatory)]
        [uint32]$File,

        # Which half of policy changed.
        [Parameter(Mandatory)]
        [ValidateSet('Computer', 'User', 'Both', 'None')]
        [string]$Change
    )

    process {
        $user = [math]::Max(($Directory -shr 16), ($File -shr 16))
        $computer = [math]::Max(($Directory -band 0xFFFF), ($File -band 0xFFFF))

        if ($Change -eq 'User' -or $Change -eq 'Both') {
            $user = ($user + 1) -band 0xFFFF

            if ($user -eq 0) {
                $user = 1
            }
        }

        if ($Change -eq 'Computer' -or $Change -eq 'Both') {
            $computer = ($computer + 1) -band 0xFFFF

            if ($computer -eq 0) {
                $computer = 1
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GptVersion'
            Value      = [uint32](([uint32]$user -shl 16) -bor [uint32]$computer)
            User       = [int]$user
            Computer   = [int]$computer
        }
    }
}
