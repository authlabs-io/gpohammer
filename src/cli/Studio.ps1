# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The Studio's way in from a prompt - decisions 444 and 458 item 4. Opens the Studio's single HTML file in an
# Edge app window, as the Start menu shortcut does. It starts Edge and does not wait for it.

$script:StudioAdr = 'docs/adr/0006-output-and-errors.md'
$script:StudioEdgeLeaf = 'Microsoft\Edge\Application\msedge.exe'

# Where the installer puts the Studio (decision 458 item 2).
$script:StudioDefaultFile = {
    [CmdletBinding()]
    param ()
    Join-Path -Path $env:ProgramFiles -ChildPath 'GPOHammer\Studio\gpohammer-studio.html'
}

# Where Edge may be, in the order to look: the 32-bit Program Files folder first, where Edge installs.
$script:StudioEdgeCandidate = {
    [CmdletBinding()]
    param ()
    @(
        (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath $script:StudioEdgeLeaf)
        (Join-Path -Path $env:ProgramFiles -ChildPath $script:StudioEdgeLeaf)
    )
}

# Starts a program and returns at once.
$script:StudioStart = {
    [CmdletBinding()]
    param ([string]$Edge, [string[]]$Argument)

    $null = Start-Process -FilePath $Edge -ArgumentList $Argument
}

function Invoke-Studio {
    <#
        .SYNOPSIS
            Opens the Studio in an Edge app window.

        .DESCRIPTION
            Starts Microsoft Edge in app mode (--app=) on the Studio's single HTML file: its own window,
            no address bar, the same as the Start menu shortcut. The file is
            C:\Program Files\GPOHammer\Studio\gpohammer-studio.html, which install.ps1 puts there, unless
            -Path names another. Edge is found under the Program Files folders; it is not waited for.

            Refuses, as a Precondition, when the file is not there (the Studio is not installed) or Edge
            is not installed. The Studio edits a policy folder the admin picks in Edge's folder picker;
            it reads and writes no domain.

            Emits one GpoHammer.Studio: the file, the Edge used and the address given to it.

        .PARAMETER Path
            The Studio's HTML file. Left out, the installed one.

        .EXAMPLE
            Invoke-Studio

            Opens the installed Studio in its own window.

        .EXAMPLE
            Invoke-Studio -Path 'C:\github\GPOHammer\studio\dist-single\gpohammer-studio.html'

            Opens a build from the repo instead.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.Studio')]
    param (
        # The Studio's HTML file.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $file = $Path
        if (-not $PSBoundParameters.ContainsKey('Path')) {
            $file = & $script:StudioDefaultFile
        }

        if (-not [System.IO.File]::Exists($file)) {
            $text = "The Studio is not installed: '$file' does not exist. Run install.ps1 from the release, " +
            'or name the Studio file with -Path.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:StudioAdr)
        }

        $edge = $null
        foreach ($candidate in @(& $script:StudioEdgeCandidate)) {
            if ($null -eq $edge -and [System.IO.File]::Exists($candidate)) {
                $edge = $candidate
            }
        }

        if ($null -eq $edge) {
            $text = 'Microsoft Edge is not installed: msedge.exe is under neither Program Files folder. ' +
            'The Studio opens in Edge.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:StudioAdr)
        }

        $full = [System.IO.Path]::GetFullPath($file)
        $uri = [System.Uri]::new($full).AbsoluteUri

        if ($PSCmdlet.ShouldProcess($full, 'Open in Microsoft Edge')) {
            & $script:StudioStart -Edge $edge -Argument @("--app=$uri")
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.Studio'
            Path       = $full
            Edge       = $edge
            Uri        = $uri
        }
    }
}
