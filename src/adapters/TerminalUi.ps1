# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The terminal UI loader - project decision 496 items 4 and 5, ADR-0002 rule 5c.
#
# The only file that loads Terminal.Gui and NStack, from src/lib/terminal-gui/. It says whether a
# terminal UI can be drawn here; the caller falls back to plain text when it cannot.

# The folder holding the checked-in assemblies; a spec points it elsewhere.
$script:TerminalUiFolder = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'lib/terminal-gui'

$script:TerminalUiAdr = 'docs/adr/0002-runtime-and-stack.md'

# The version of Terminal.Gui this build ships.
$script:TerminalUiVersion = [version]'1.19.0'

# What the console is: redirection and window size. A spec replaces it. Size is read only when neither
# stream is redirected, because a redirected console has no window to ask.
$script:TerminalUiConsole = {
    [CmdletBinding()]
    param ()
    $facts = @{
        OutputRedirected = [Console]::IsOutputRedirected
        InputRedirected  = [Console]::IsInputRedirected
        Width            = 0
        Height           = 0
    }

    if (-not $facts.OutputRedirected -and -not $facts.InputRedirected) {
        $facts.Width = [Console]::WindowWidth
        $facts.Height = [Console]::WindowHeight
    }

    $facts
}

# The version of the Terminal.Gui already loaded in this process, or $null when none is. Its assembly
# version is 1.0.0.0 in every release, so the product version (1.19.0+Sha...) is read instead.
$script:TerminalUiLoaded = {
    [CmdletBinding()]
    param ()
    $type = 'Terminal.Gui.Application' -as [type]

    if ($null -ne $type) {
        $product = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($type.Assembly.Location).ProductVersion

        if ($product -match '^\d+\.\d+(\.\d+)?') {
            [version]$Matches[0]
        } else {
            [version]'0.0'
        }
    }
}

# Loads NStack, then Terminal.Gui, from the folder given.
$script:TerminalUiLoad = {
    [CmdletBinding()]
    param ([string]$Folder)

    $null = [System.Reflection.Assembly]::LoadFrom((Join-Path -Path $Folder -ChildPath 'NStack.dll'))
    $null = [System.Reflection.Assembly]::LoadFrom((Join-Path -Path $Folder -ChildPath 'Terminal.Gui.dll'))
}


function Import-TerminalUi {
    <#
        .SYNOPSIS
            Loads the terminal UI library and says whether a terminal UI can be drawn here.

        .DESCRIPTION
            Emits one GPOHammer.TerminalUi object: Usable, and Reason, empty when usable. Not usable,
            checked in this order: output or input redirected; a window under 80 x 24; the assemblies
            fail to load (the exception's message is the reason); a different Terminal.Gui already
            loaded in this process. Loads nothing while the console cannot show a terminal UI.

        .EXAMPLE
            $ui = Import-TerminalUi

            $ui.Usable is True when the checked-in Terminal.Gui is loaded and the window is big enough.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param ()

    process {
        $reason = ''
        $console = & $script:TerminalUiConsole

        if ($console.OutputRedirected -or $console.InputRedirected) {
            $reason = 'Output or input is redirected, so there is no console to draw in.'
        } elseif ($console.Width -lt 80 -or $console.Height -lt 24) {
            $reason = "The window is $($console.Width) x $($console.Height); a terminal UI needs 80 x 24."
        } else {
            $loaded = & $script:TerminalUiLoaded

            if ($null -eq $loaded) {
                if ($PSCmdlet.ShouldProcess('Terminal.Gui', 'Load into this session')) {
                    try {
                        & $script:TerminalUiLoad -Folder $script:TerminalUiFolder
                    } catch {
                        $cause = $_.Exception.GetBaseException()
                        $refused = $cause -is [System.IO.IOException] -or
                        $cause -is [System.BadImageFormatException] -or
                        $cause -is [System.NotSupportedException] -or
                        $cause -is [System.Security.SecurityException] -or
                        $cause -is [System.UnauthorizedAccessException]

                        if (-not $refused) {
                            $text = "Loading Terminal.Gui failed unexpectedly: $($cause.Message)"
                            throw [GpoHammerException]::new($text, 'Precondition', $script:TerminalUiAdr, $cause)
                        }

                        $reason = "Terminal.Gui could not be loaded: $($cause.Message)"
                    }
                } else {
                    $reason = 'Loading was skipped by -WhatIf.'
                }
            } elseif ($loaded.Major -ne $script:TerminalUiVersion.Major -or
                $loaded.Minor -ne $script:TerminalUiVersion.Minor) {
                $reason = "Terminal.Gui $loaded is already loaded in this session; this build needs " +
                "$($script:TerminalUiVersion). Start a new pwsh."
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GPOHammer.TerminalUi'
            Usable     = ($reason -eq '')
            Reason     = $reason
        }
    }
}
