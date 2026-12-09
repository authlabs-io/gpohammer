# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings report's Markdown - PRD-0027; decision 359.
#
# Settings report rows in, a page out, one line per string: the definition as the title, each GPMC path
# as a section in the order it first came, each item heading below it as GPMC heads the item, and a
# Setting | Value table under each. A left-out field's words are in italics, marked (default). It
# changes no row; what a row says is the engine's.

# Markdown reads these as markup in a table cell: each is written escaped.
$script:SettingsReportMarkdownSpecial = '([\\`*_|<>\[\]])'

# The deepest heading Markdown has.
$script:SettingsReportMarkdownDeepest = 6

$script:SettingsReportMarkdownCell = {
    [CmdletBinding()]
    param ([string]$Text)

    ($Text -creplace '\r?\n', ' ') -creplace $script:SettingsReportMarkdownSpecial, '\$1'
}

# A path's rows as a tree: those headed only to this depth first, then each next heading's, in the
# order it first came. Under a nested item's table, its parent's rows would read as the nested item's.
$script:SettingsReportMarkdownOrder = {
    [CmdletBinding()]
    param ([object[]]$Rows, [int]$Depth)

    $deeper = [ordered]@{}

    foreach ($one in $Rows) {
        $heading = @($one.Heading)

        if ($heading.Count -eq $Depth) {
            $one
        } else {
            if (-not $deeper.Contains($heading[$Depth])) {
                $deeper[$heading[$Depth]] = [System.Collections.Generic.List[object]]::new()
            }

            $deeper[$heading[$Depth]].Add($one)
        }
    }

    foreach ($under in $deeper.Values) {
        & $script:SettingsReportMarkdownOrder -Rows $under.ToArray() -Depth ($Depth + 1)
    }
}


function ConvertTo-SettingsReportMarkdown {
    <#
        .SYNOPSIS
            Renders settings report rows as a Markdown page that reads like GPMC's Settings tab.

        .DESCRIPTION
            Collects the GpoHammer.SettingsReportRow rows piped in and emits the page as lines
: '# Settings report: <definition>', then a '##' section per
            GPMC path in the order the path first came; under it a heading per item heading line,
            one level deeper each (to level six), written when it changes; and a 'Setting | Value'
            table under each. Rows keep their order, except that a heading's own rows come before
            those of the items under it, so none reads as a nested item's. A left-out field's Display is in
            italics, followed by '(default)'. Markdown's markup characters in a cell are escaped,
            and a line break becomes a space. No rows, no lines.

        .PARAMETER Row
            The settings report rows, from Get-SettingsReport.

        .EXAMPLE
            Get-SettingsReport -Path './policy/gpos/prd_user_drivemap.yaml' | ConvertTo-SettingsReportMarkdown

            Renders the drive map GPO's settings as a page.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The settings report rows.
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.SettingsReportRow')]
        [object[]]$Row
    )

    begin {
        $sections = [ordered]@{}
        $title = $null
    }

    process {
        foreach ($one in $Row) {
            if ($null -eq $title) {
                $title = $one.Definition
            }

            if (-not $sections.Contains($one.Gpmc)) {
                $sections[$one.Gpmc] = [System.Collections.Generic.List[object]]::new()
            }

            $sections[$one.Gpmc].Add($one)
        }
    }

    end {
        if ($null -ne $title) {
            "# Settings report: $title"

            foreach ($gpmc in $sections.Keys) {
                ''
                "## $gpmc"
                $shown = [string[]]@()
                $inTable = $false
                $tree = @(& $script:SettingsReportMarkdownOrder -Rows $sections[$gpmc].ToArray() -Depth 0)

                # In tree order no heading is the start of the one before it, so one that matches as
                # far as it goes is the same.
                foreach ($one in $tree) {
                    $heading = [string[]]@($one.Heading)
                    $same = 0

                    while ($same -lt $heading.Count -and $same -lt $shown.Count -and
                        $heading[$same] -ceq $shown[$same]) {
                        $same++
                    }

                    if ($same -lt $heading.Count -or -not $inTable) {
                        for ($level = $same; $level -lt $heading.Count; $level++) {
                            $depth = [System.Math]::Min($level + 3, $script:SettingsReportMarkdownDeepest)
                            ''
                            ('#' * $depth) + ' ' + $heading[$level]
                        }

                        ''
                        '| Setting | Value |'
                        '| --- | --- |'
                        $shown = $heading
                        $inTable = $true
                    }

                    $value = & $script:SettingsReportMarkdownCell -Text $one.Display

                    if ($one.IsDefault) {
                        $value = "*$value* (default)"
                    }

                    '| {0} | {1} |' -f (& $script:SettingsReportMarkdownCell -Text $one.Label), $value
                }
            }
        }
    }
}
