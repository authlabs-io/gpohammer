# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The result Markdown - PRD-0031; project decisions 398 and 399.
#
# A run result in, one comment for a pull request out, one line per string: the changes grouped by
# definition, a table under each, and each changed GPO's settings report collapsed. Its values are the
# result JSON's texts, so the comment and the JSON agree. It is for people, not a contract, and it
# changes no result. It reads only the definition files the settings reports are made from.

# GitHub's limit on a comment's length, in characters.
$script:ResultMarkdownLimit = 65536

# Each kind as a section heading names it.
$script:ResultMarkdownKind = @{
    'gpo'        = 'GPO'
    'wmi-filter' = 'WMI filter'
    'link-order' = 'link order'
}

# The deepest heading Markdown has, and how far the settings report's headings move down under a
# section's.
$script:ResultMarkdownDeepest = 6
$script:ResultMarkdownReportShift = 2

$script:ResultMarkdownTableHead = @(
    '| Action | Part | Setting | Current | Desired | Note |'
    '|---|---|---|---|---|---|'
)

# A table cell: a pipe escaped, a < as an entity, a line break as <br>, so no value breaks the table or
# adds HTML.
$script:ResultMarkdownCell = {
    [CmdletBinding()]
    param ([object]$Value)

    $cellText = if ($null -eq $Value) { '' } else { [string]$Value }
    $cellText = $cellText.Replace('|', '\|').Replace('<', '&lt;').Replace("`r", '')
    $cellText.Replace("`n", '<br>')
}

# A drift item's setting: an ADMX policy's GPMC path and name, else its subject.
$script:ResultMarkdownSetting = {
    [CmdletBinding()]
    param ([object]$Item)

    if ($Item.Part -like '*.policies' -and ($null -ne $Item.Current -or $null -ne $Item.Desired)) {
        $admx = & $script:ResultTablePolicy -Current $Item.Current -Desired $Item.Desired
        @($admx.Subject) -join $script:ResultTableAdmxSeparator
    } elseif ($Item.Subject -is [System.Collections.IEnumerable] -and $Item.Subject -isnot [string]) {
        @($Item.Subject) -join ', '
    } else {
        $Item.Subject
    }
}

# One drift item as a table row.
$script:ResultMarkdownRow = {
    [CmdletBinding()]
    param ([object]$Item)

    $cells = @(
        $Item.Action
        $Item.Part
        & $script:ResultMarkdownSetting -Item $Item
        & $script:ResultJsonText -Part $Item.Part -Value $Item.Current
        & $script:ResultJsonText -Part $Item.Part -Value $Item.Desired
        $Item.Note
    ) | ForEach-Object -Process { & $script:ResultMarkdownCell -Value $_ }

    '| ' + ($cells -join ' | ') + ' |'
}

# A definition's settings report, collapsed, its headings moved under the section's (to level six).
$script:ResultMarkdownReport = {
    [CmdletBinding()]
    param ([string]$PolicyPath, [string]$Definition, [string]$When)

    $file = Join-Path -Path (Join-Path -Path $PolicyPath -ChildPath 'gpos') -ChildPath "$Definition.yaml"
    $page = @(Get-SettingsReport -Path $file | ConvertTo-SettingsReportMarkdown)
    $summary = & $script:ResultMarkdownCell -Value "$Definition $When`: settings report"

    ''
    "<details><summary>$summary</summary>"
    ''

    foreach ($line in $page) {
        if ($line -match '^(#+) (.*)$') {
            $depth = [System.Math]::Min($Matches[1].Length + $script:ResultMarkdownReportShift,
                $script:ResultMarkdownDeepest)
            ('#' * $depth) + ' ' + $Matches[2]
        } else {
            $line
        }
    }

    ''
    '</details>'
}

# The sections of a list of drift items: one per definition, in the run's order, each with its head
# lines, its rows, and the GPO's settings report when Report names its moment.
$script:ResultMarkdownSection = {
    [CmdletBinding()]
    param ([object[]]$Item, [string]$PolicyPath, [string]$Report, [string]$Suffix)

    foreach ($group in (& $script:ResultTableGroup -Item $Item).Values) {
        $first = $group[0]
        $whole = @($group | Where-Object -FilterScript { $_.Part -ceq '(gpo)' })
        $isNew = @($whole | Where-Object -Property Action -CEQ -Value 'Add').Count -gt 0
        $isGone = @($whole | Where-Object -Property Action -CEQ -Value 'Remove').Count -gt 0
        $isUnbound = @($whole | Where-Object -Property Action -CEQ -Value 'Unbind').Count -gt 0
        $filterGone = @($group | Where-Object -FilterScript {
                $_.Part -ceq '(wmi-filter)' -and $_.Action -ceq 'Remove'
            }).Count -gt 0
        $what = if ($isNew) {
            'new GPO'
        } elseif ($isGone) {
            'GPO to delete'
        } elseif ($isUnbound) {
            'reference GPO to unbind'
        } elseif ($filterGone) {
            'WMI filter to delete'
        } elseif ($script:ResultMarkdownKind.ContainsKey($first.Kind)) {
            $script:ResultMarkdownKind[$first.Kind]
        } else {
            $first.Kind
        }

        $reportLines = [string[]]@()

        if (-not [string]::IsNullOrEmpty($Report) -and $first.Kind -ceq 'gpo' -and -not $isGone -and
            -not $isUnbound) {
            $reportArgs = @{ PolicyPath = $PolicyPath; Definition = $first.Definition; When = $Report }
            $reportLines = [string[]]@(& $script:ResultMarkdownReport @reportArgs)
        }

        # Decision 512 item 21: the owning team in brackets after the name, when plan set one.
        $team = $first.PSObject.Properties['Team']
        $owner = if ($null -ne $team -and -not [string]::IsNullOrEmpty([string]$team.Value)) {
            " ($($team.Value))"
        } else {
            ''
        }
        $heading = & $script:ResultMarkdownCell -Value "#### $($first.Definition)$owner ($what)$Suffix"

        [pscustomobject]@{
            Head   = [string[]]@(@('', $heading, '') + $script:ResultMarkdownTableHead)
            Row    = [string[]]@(foreach ($one in $group) { & $script:ResultMarkdownRow -Item $one })
            Report = $reportLines
        }
    }
}

# Lines' length as one comment: each line and the line break after all but the last.
$script:ResultMarkdownLength = {
    [CmdletBinding()]
    param ([string[]]$Line)

    if ($Line.Count -eq 0) {
        0
    } else {
        ($Line | Measure-Object -Property Length -Sum).Sum + $Line.Count - 1
    }
}

# A refusal's message in a fenced text block, the fence longer than any backtick run in it.
$script:ResultMarkdownRefusal = {
    [CmdletBinding()]
    param ([object]$Refusal)

    $longest = 2

    foreach ($run in [regex]::Matches([string]$Refusal.Message, '`+')) {
        $longest = [System.Math]::Max($longest, $run.Length)
    }

    $fence = '`' * ($longest + 1)
    ''
    "${fence}text"
    ([string]$Refusal.Message).Replace("`r", '') -split "`n"
    $fence
}

# The first lines: the mode, the outcome and the counts.
$script:ResultMarkdownLead = {
    [CmdletBinding()]
    param ([object]$Result, [object[]]$Change)

    $definitionCount = @($Change | ForEach-Object -Process { "$($_.Kind) $($_.Definition)" } |
            Select-Object -Unique).Count
    $changeText = & $script:ResultTableCount -Count $Change.Count -Noun 'change'
    $inText = "$changeText in $(& $script:ResultTableCount -Count $definitionCount -Noun 'definition')"
    $where = "``$($Result.Server)``"
    $writeText = & $script:ResultTableCount -Count @($Result.Write).Count -Noun 'write'

    switch ($Result.Outcome) {
        'Refused' {
            "**Refused** ($($Result.Refusal.Category)), exit $($Result.ExitCode):"
        }
        'NoDrift' {
            "**No drift** against ${where}: merging changes nothing in the domain."
        }
        'Drift' {
            $them = if ($Change.Count -eq 1) { 'it' } else { 'them' }
            "**$changeText** in $(& $script:ResultTableCount -Count $definitionCount -Noun 'definition') " +
            "against $where; merging applies $them."
        }
        'Applied' {
            if ($Change.Count -eq 0) {
                "**Applied:** nothing differed on $where."
            } else {
                "**Applied** $inText to $where, in $writeText."
            }
        }
        'PartialApply' {
            $left = @($Result.Remaining | Where-Object -Property Action -CNE -Value 'Import')
            "**Partly applied** to $where, exit $($Result.ExitCode): $writeText; " +
            "$(& $script:ResultTableCount -Count $left.Count -Noun 'change') left after."
        }
        default {
            "**$($Result.Outcome)** against $where, exit $($Result.ExitCode)."
        }
    }
}

# The lines before the sections: notes, bindings matched by name, empty content files.
$script:ResultMarkdownContext = {
    [CmdletBinding()]
    param ([object]$Result)

    $notes = @($Result.Note | Where-Object -FilterScript { -not [string]::IsNullOrEmpty($_) })

    if ($notes.Count -gt 0) {
        ''
        '**Check before apply:**'

        foreach ($one in $notes) {
            "- $(& $script:ResultMarkdownCell -Value $one)"
        }
    }

    $matched = @($Result.Binding | Where-Object -Property Source -EQ -Value 'Name')

    if ($matched.Count -gt 0) {
        ''
        "**$(& $script:ResultTableCount -Count $matched.Count -Noun 'binding') matched by name:** apply takes " +
        'over these existing GPOs and records them in bindings.yaml.'

        foreach ($one in $matched) {
            $braced = & $script:ResultTableBraced -Id $one.Id
            "- $(& $script:ResultMarkdownCell -Value "$($one.Definition) to '$($one.Name)' $braced")"
        }
    }

    $empty = @($Result.EmptyContentFile)

    if ($empty.Count -gt 0) {
        $holding = @($empty | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)
        ''
        "$(& $script:ResultTableCount -Count $empty.Count -Noun 'empty content file') in " +
        "$(& $script:ResultTableCount -Count $holding.Count -Noun 'GPO'), which apply deletes; not drift."
    }

    $referenceRow = @(& $script:ResultTableReferenceRow -Result $Result)
    ''
    & $script:ResultTableReferenceSummary -Row $referenceRow

    foreach ($one in $referenceRow) {
        $lines = @(& $script:ResultTableReferenceLine -Row $one)
        "- $(& $script:ResultMarkdownCell -Value $lines[0])"

        foreach ($line in $lines[1..($lines.Count - 1)]) {
            "  - $(& $script:ResultMarkdownCell -Value $line)"
        }
    }
}

# The sections within the limit: rows from the start while they fit, then how many more there are.
$script:ResultMarkdownCut = {
    [CmdletBinding()]
    param ([string[]]$Top, [object[]]$Sections, [string[]]$Bottom, [int]$Limit)

    $total = @($Sections | ForEach-Object -Process { $_.Row.Count } | Measure-Object -Sum).Sum
    $last = "$total more changes are in the result JSON."
    $reserve = (& $script:ResultMarkdownLength -Line $Bottom) + $last.Length + 4
    $length = & $script:ResultMarkdownLength -Line $Top
    $shown = 0
    $isFull = $false

    $Top

    foreach ($section in $Sections) {
        $headLength = (& $script:ResultMarkdownLength -Line $section.Head) + 1

        if ($isFull -or $section.Row.Count -eq 0 -or
            $length + $headLength + $section.Row[0].Length + 1 + $reserve -gt $Limit) {
            $isFull = $true
            continue
        }

        $section.Head
        $length += $headLength

        foreach ($row in $section.Row) {
            if ($length + $row.Length + 1 + $reserve -gt $Limit) {
                $isFull = $true
                break
            }

            $row
            $length += $row.Length + 1
            $shown++
        }
    }

    $Bottom
    ''
    $last.Replace("$total more", "$($total - $shown) more")
}


function ConvertTo-ResultMarkdown {
    <#
        .SYNOPSIS
            Renders a run result as one Markdown comment for a pull request.

        .DESCRIPTION
            Emits the comment as strings, one per line:
              1. '### GPOHammer plan' or '### GPOHammer apply', then the outcome and the counts of
                 changes and definitions. A refusal is its category, exit code and message in a text
                 block, never its ADR; a refused run stops there;
              2. the run's notes to check before apply, the bindings matched by name, and the empty
                 content files, when there are any;
              3. one section per definition with changes, in the run's order, headed by its name and
                 its kind, or "new GPO", "GPO to delete" or "WMI filter to delete", with a table of
                 Action, Part, Setting, Current, Desired and Note. A setting is an ADMX policy's GPMC
                 path and name, or the item's subject; the values are the result JSON's texts;
              4. under each GPO's section but one to delete, the settings report of its definition
                 under the result's Path, collapsed in <details>, "after merge" for a plan and "as
                 applied" for an apply. A report that fails throws: the run read that file already;
              5. for an apply, what the re-compare still found, under "left after apply";
              6. the count of GPOs in the domain no definition binds, in one line.
            Within a cell a pipe is escaped, a < is written &lt; and a line break <br>. Over GitHub's
            65,536 characters the settings reports are left out, with a line saying so; still over,
            rows are cut from the end, with a last line counting those left out.

        .PARAMETER RunResult
            A GpoHammer.RunResult, from Invoke-GpoHammer -Mode Plan or Apply.

        .EXAMPLE
            $run = Invoke-GpoHammer -Mode Plan -Path $policy
            ConvertTo-ResultMarkdown -RunResult $run | Set-Content -Path plan.md

            Writes the plan's comment to plan.md.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # A run result.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.RunResult')]
        [object]$RunResult
    )

    process {
        $heading = "### GPOHammer $($RunResult.Mode.ToLowerInvariant())"

        if ($RunResult.Outcome -ceq 'Refused') {
            $heading
            ''
            & $script:ResultMarkdownLead -Result $RunResult -Change @()
            & $script:ResultMarkdownRefusal -Refusal $RunResult.Refusal
        } else {
            $isApply = $RunResult.Mode -ceq 'Apply'
            $unbound = @($RunResult.Drift | Where-Object -Property Action -CEQ -Value 'Import')
            $change = @($RunResult.Drift | Where-Object -Property Action -CNE -Value 'Import')
            $when = if ($isApply) { 'as applied' } else { 'after merge' }

            $top = [System.Collections.Generic.List[string]]::new()
            $top.Add($heading)
            $top.Add('')
            $top.Add((& $script:ResultMarkdownLead -Result $RunResult -Change $change))

            if ($null -ne $RunResult.Refusal) {
                $top.Add('')
                $top.Add("Stopped by a refusal ($($RunResult.Refusal.Category)):")

                foreach ($line in (& $script:ResultMarkdownRefusal -Refusal $RunResult.Refusal)) {
                    $top.Add($line)
                }
            }

            foreach ($line in (& $script:ResultMarkdownContext -Result $RunResult)) {
                $top.Add($line)
            }

            $sectionArgs = @{ PolicyPath = $RunResult.Path; Report = $when; Suffix = '' }
            $sections = [System.Collections.Generic.List[object]]::new()

            foreach ($section in (& $script:ResultMarkdownSection -Item $change @sectionArgs)) {
                $sections.Add($section)
            }

            if ($isApply) {
                $left = @($RunResult.Remaining | Where-Object -Property Action -CNE -Value 'Import')

                $leftArgs = @{
                    Item       = $left
                    PolicyPath = $RunResult.Path
                    Report     = ''
                    Suffix     = ', left after apply'
                }

                foreach ($section in (& $script:ResultMarkdownSection @leftArgs)) {
                    $sections.Add($section)
                }
            }

            $bottom = [string[]]@(
                if ($unbound.Count -gt 0) {
                    $verb = if ($unbound.Count -eq 1) { 'is' } else { 'are' }
                    $them = if ($unbound.Count -eq 1) { 'it' } else { 'them' }
                    $gpoCount = & $script:ResultTableCount -Count $unbound.Count -Noun 'GPO'
                    ''
                    "$gpoCount in the domain $verb not in this repo; apply leaves $them alone."
                }
            )

            $full = [string[]]@(
                $top
                foreach ($section in $sections) { $section.Head; $section.Row; $section.Report }
                $bottom
            )

            if ((& $script:ResultMarkdownLength -Line $full) -le $script:ResultMarkdownLimit) {
                foreach ($line in $full) { $line }
            } else {
                $hasReport = @($sections | Where-Object -FilterScript { $_.Report.Count -gt 0 }).Count -gt 0

                if ($hasReport) {
                    $top.Add('')
                    $top.Add('Settings reports left out: with them this comment would pass GitHub''s limit of ' +
                        "$($script:ResultMarkdownLimit) characters.")
                }

                $lean = [string[]]@(
                    $top
                    foreach ($section in $sections) { $section.Head; $section.Row }
                    $bottom
                )

                if ((& $script:ResultMarkdownLength -Line $lean) -le $script:ResultMarkdownLimit) {
                    foreach ($line in $lean) { $line }
                } else {
                    $cutArgs = @{ Top = $top.ToArray(); Sections = $sections.ToArray(); Bottom = $bottom }
                    & $script:ResultMarkdownCut @cutArgs -Limit $script:ResultMarkdownLimit
                }
            }
        }
    }
}
