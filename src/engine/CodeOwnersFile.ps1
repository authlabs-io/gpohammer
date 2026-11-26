# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The code owners file's text from the teams file (PRD-0039, project decision 512 items 3, 4 and 20).
#
# GitHub uses the last line that matches a path, so the order is the rule: the AD team for everything,
# then each team's own paths (each line also naming the AD team, so it can approve any change), then each
# carve-out (a team's excluded scope) naming only the AD team, then the paths only the AD team changes.
# Shared GPOs need no line: no team prefix starts a shared name.

$script:CodeOwnersFileHeader = @(
    '# Generated from policy/teams.yaml by Export-CodeOwnersFile. Do not edit it: change policy/teams.yaml,'
    '# then run Export-CodeOwnersFile -Path <repo root> again.'
    '#'
    '# GitHub uses the last line that matches a path, so the order of the lines below matters.'
)

$script:CodeOwnersFileAdOnly = [string[]]@(
    '/.github/', '/policy/bindings.yaml', '/policy/scopes.yaml', '/policy/teams.yaml', '/policy/gpohammer.yaml'
)


function ConvertTo-CodeOwnersFile {
    <#
        .SYNOPSIS
            Makes the code owners file's text from the teams file.

        .DESCRIPTION
            Returns the text of .github/CODEOWNERS: a header comment; the AD team for every path; per
            team, in name order (ordinal), its definition and WMI filter paths by prefix and its link
            order paths by scope, each line naming the team and the AD team; per excluded scope of each
            team, the link order paths naming only the AD team; last, the paths only the AD team
            changes. Link order file names are the ones import gives (New-LinkOrderFileName). The text
            is ASCII with LF line ends and one trailing LF, the same for the same teams file.

        .PARAMETER TeamsFile
            The teams file, as Get-TeamsFile reads it.

        .EXAMPLE
            $text = ConvertTo-CodeOwnersFile -TeamsFile (Get-TeamsFile -Path 'policy/teams.yaml')

            Returns the text Export-CodeOwnersFile writes.
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The teams file.
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('GpoHammer.TeamsFile')]
        [object]$TeamsFile
    )

    process {
        $adTeam = [string]$TeamsFile.AdTeam.Value
        $line = [System.Collections.Generic.List[string]]::new()
        $line.AddRange([string[]]$script:CodeOwnersFileHeader)
        $line.Add("* $adTeam")
        $ordered = [System.Collections.Generic.List[object]]::new()
        $ordered.AddRange([object[]]@($TeamsFile.Teams))
        $ordered.Sort([System.Comparison[object]] {
                param ($Left, $Right)

                [string]::CompareOrdinal([string]$Left.Name.Value, [string]$Right.Name.Value)
            })

        foreach ($team in $ordered) {
            $owner = "$([string]$team.GitHub.Value) $adTeam"
            $prefix = [string]$team.Prefix.Value
            $line.Add("/policy/gpos/$prefix*.yaml $owner")
            $line.Add("/policy/wmi-filters/$prefix*.yaml $owner")

            foreach ($scope in @($team.Scopes)) {
                $fileName = New-LinkOrderFileName -DistinguishedName ([string]$scope.Value)
                $line.Add("/policy/links/$fileName.yaml $owner")
                $line.Add("/policy/links/$fileName.*.yaml $owner")
            }
        }

        foreach ($team in $ordered) {
            foreach ($scope in @($team.Exclude)) {
                $fileName = New-LinkOrderFileName -DistinguishedName ([string]$scope.Value)
                $line.Add("/policy/links/$fileName.yaml $adTeam")
                $line.Add("/policy/links/$fileName.*.yaml $adTeam")
            }
        }

        foreach ($path in $script:CodeOwnersFileAdOnly) {
            $line.Add("$path $adTeam")
        }

        ($line -join "`n") + "`n"
    }
}
