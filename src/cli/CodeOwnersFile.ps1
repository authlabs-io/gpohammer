# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Export-CodeOwnersFile (PRD-0039, project decision 512 item 20): writes .github/CODEOWNERS from
# policy/teams.yaml. A module command, no CLI mode; validate refuses a file that differs from it.

$script:CodeOwnersFileWriteAdr = 'docs/adr/0003-declaration-model.md'


function Export-CodeOwnersFile {
    <#
        .SYNOPSIS
            Writes a policy repo's .github/CODEOWNERS from its teams file.

        .DESCRIPTION
            Reads <repo>/policy/teams.yaml (Get-TeamsFile), makes the code owners file's text
            (ConvertTo-CodeOwnersFile) and writes it to <repo>/.github/CODEOWNERS, creating
            the folder when it is not there. The file is ASCII with LF line ends and no byte order
            mark. Run it again after teams.yaml changes: validate refuses a CODEOWNERS that differs
            from the text this command makes.

            Emits one GpoHammer.CodeOwnersFile: Path, the file; Text, what it holds or would hold;
            Written, true when the file was written. Under -WhatIf nothing is written and Text shows
            what would be.

            Refused with a GpoHammerException, Category Precondition, when the repo has no
            policy/teams.yaml. What Get-TeamsFile refuses passes through.

        .PARAMETER Path
            The repo's root folder, the one holding policy/. A relative path is taken from the
            current location.

        .EXAMPLE
            $file = Export-CodeOwnersFile -Path 'C:\repos\gpo'

            Writes C:\repos\gpo\.github\CODEOWNERS.

        .EXAMPLE
            (Export-CodeOwnersFile -Path . -WhatIf).Text

            Shows the text without writing it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.CodeOwnersFile')]
    param (
        # The repo's root folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $teamsPath = [System.IO.Path]::Combine($full, 'policy', 'teams.yaml')
        $teamsFile = Get-TeamsFile -Path $teamsPath

        if ($null -eq $teamsFile) {
            $text = "'$teamsPath' does not exist; the code owners file is generated from it"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CodeOwnersFileWriteAdr)
        }

        $body = ConvertTo-CodeOwnersFile -TeamsFile $teamsFile
        $target = [System.IO.Path]::Combine($full, '.github', 'CODEOWNERS')
        $isWritten = $false

        if ($PSCmdlet.ShouldProcess($target, 'Write the code owners file from policy/teams.yaml')) {
            $null = New-Item -ItemType Directory -Force -Path ([System.IO.Path]::GetDirectoryName($target))
            [System.IO.File]::WriteAllText($target, $body, [System.Text.UTF8Encoding]::new($false))
            $isWritten = $true
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.CodeOwnersFile'
            Path       = $target
            Text       = $body
            Written    = $isWritten
        }
    }
}
