# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The staging folder - project decision 342 items 1 and 12.
#
# A blueprint command given -DirectDomainRead or -DirectDomainWrite works through a one-GPO policy/
# in a folder of its own under the user's temp directory, and removes it in a finally. Removal is
# held to such a folder, so a wrong path can never delete anything else.

# The folder staging folders are made in; a spec points it at TestDrive.
$script:StagingFolderRoot = {
    [CmdletBinding()]
    param ()
    [System.IO.Path]::GetTempPath()
}


function New-StagingFolder {
    <#
        .SYNOPSIS
            Creates a new, empty staging folder under the user's temp directory.

        .DESCRIPTION
            Creates gpohammer-<GUID> in the user's temp directory and emits it, one
            System.IO.DirectoryInfo. Under -WhatIf it creates and emits nothing.

        .EXAMPLE
            $stage = New-StagingFolder -Confirm:$false

            Creates the folder; remove it with Remove-StagingFolder in a finally.

        .LINK
            docs/decisions/0342-blueprint-straight-from-and-into-a-domain.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.IO.DirectoryInfo])]
    param ()

    process {
        $root = & $script:StagingFolderRoot
        $folder = Join-Path -Path $root -ChildPath "gpohammer-$([guid]::NewGuid().ToString('N'))"

        if ($PSCmdlet.ShouldProcess($folder, 'Create staging folder')) {
            New-Item -ItemType Directory -Path $folder
        }
    }
}


function Remove-StagingFolder {
    <#
        .SYNOPSIS
            Removes a staging folder and everything in it.

        .DESCRIPTION
            Removes the folder recursively and emits nothing. A folder already gone is no error.
            Throws ArgumentException, a bug, for any path that is not a gpohammer-<GUID> folder
            directly under the user's temp directory, and removes nothing then.

        .PARAMETER Path
            The staging folder, as New-StagingFolder made it.

        .EXAMPLE
            Remove-StagingFolder -Path $stage.FullName -Confirm:$false

            Removes the folder and the policy/ staged in it.

        .LINK
            docs/decisions/0342-blueprint-straight-from-and-into-a-domain.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([void])]
    param (
        # The staging folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $root = [System.IO.Path]::TrimEndingDirectorySeparator((& $script:StagingFolderRoot))
        $full = [System.IO.Path]::GetFullPath($Path)
        $parent = [System.IO.Path]::GetDirectoryName($full)
        $leaf = [System.IO.Path]::GetFileName($full)
        $under = [string]::Equals($parent, $root, [System.StringComparison]::OrdinalIgnoreCase)

        if (-not $under -or $leaf -cnotmatch '^gpohammer-[0-9a-f]{32}$') {
            throw [System.ArgumentException]::new("'$Path' is not a staging folder", 'Path')
        }

        if ((Test-Path -LiteralPath $full) -and $PSCmdlet.ShouldProcess($full, 'Remove staging folder')) {
            Remove-Item -LiteralPath $full -Recurse -Force
        }
    }
}
