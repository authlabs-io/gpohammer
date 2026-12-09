# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modeling report's Markdown - PRD-0037; decision 469 item 7.
#
# One modeling report in, one page out, for pasting into a ticket or a pull request by hand: the
# subjects, the notes, then per side the GPOs in precedence, the dropped ones with their reason in
# plain words, the winning settings, and where the repo differs from the domain now. It changes
# nothing in the report; what it says is the engine's.

# Markdown reads these as markup in a table cell or a line: each is written escaped.
$script:ModelingReportMarkdownSpecial = '([\\`*_|<>\[\]])'

$script:ModelingReportMarkdownCell = {
    [CmdletBinding()]
    param ([string]$Text)

    ($Text -creplace '\r?\n', ' ') -creplace $script:ModelingReportMarkdownSpecial, '\$1'
}

# A GPO as the admin names it: a foreign GPO has no definition name here.
$script:ModelingReportMarkdownGpoName = {
    [CmdletBinding()]
    param ([object]$Gpo)

    if ($Gpo.Foreign) {
        '{0} from {1}' -f $Gpo.GpoId, $Gpo.Domain
    } else {
        [string]$Gpo.Name
    }
}

$script:ModelingReportMarkdownReason = {
    [CmdletBinding()]
    param ([object]$Gpo)

    switch ($Gpo.Reason) {
        'LinkDisabled' { 'link disabled' }
        'Blocked' { 'blocked by Block Inheritance' }
        'NotFiltered' { 'not in Security Filtering' }
        'Denied' { 'denied to {0}' -f $Gpo.Group }
        'SideDisabled' { '{0} settings disabled' -f $Gpo.Side.ToLowerInvariant() }
        'AllDisabled' { 'all settings disabled' }
        'LinkedAgain' { 'linked again higher up' }
        default { [string]$Gpo.Reason }
    }
}

# A scope as the admin reads it in GPMC: an OU by its name, the domain by its DNS name, a site as
# 'site <name>'; anything else is left as the DN.
$script:ModelingReportMarkdownScope = {
    [CmdletBinding()]
    param ([string]$Scope)

    if ($Scope -cmatch '^OU=(?:\\.|[^,\\])+') {
        $Matches[0]
    } elseif ($Scope -cmatch '^DC=[^,]+(?:,DC=[^,]+)*$') {
        ($Scope -csplit ',' | ForEach-Object -Process { $_.Substring(3) }) -join '.'
    } elseif ($Scope -cmatch '^CN=([^,]+),CN=Sites,CN=Configuration,') {
        'site ' + $Matches[1]
    } else {
        $Scope
    }
}

# The deepest heading Markdown has.
$script:ModelingReportMarkdownDeepest = 6

# The first heading level an item heading takes: the path above it is a level-four heading.
$script:ModelingReportMarkdownItemLevel = 5

# A path's entries as a tree: those headed only to this depth first, then each next heading's, in the
# order it first came (the settings report's order; a nested item's table must not hold its parent's).
$script:ModelingReportMarkdownOrder = {
    [CmdletBinding()]
    param ([object[]]$Entry, [int]$Depth)

    $deeper = [ordered]@{}

    foreach ($one in $Entry) {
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
        & $script:ModelingReportMarkdownOrder -Entry $under.ToArray() -Depth ($Depth + 1)
    }
}

# One winning setting as table entries (Path, Heading, Setting, Value, Gpo): a policy is one entry, its
# state and options joined in the value; a Security Options value is one entry from its data row; any
# other row is one entry; a row left out as the default is not shown.
$script:ModelingReportMarkdownEntry = {
    [CmdletBinding()]
    param ([object]$Setting, [string]$Gpo)

    $sidePrefix = '^(?:Computer|User) Configuration > '
    $rows = @(@($Setting.Row) | Where-Object -FilterScript { -not $_.IsDefault })

    if ($Setting.Kind -ceq 'Policy' -and $rows.Count -gt 0) {
        $state = @($rows | Where-Object -FilterScript { $_.Pointer -clike '*/state' })
        $first = if ($state.Count -gt 0) { $state[0] } else { $rows[0] }
        $heading = @($first.Heading)
        $path = $first.Gpmc -creplace ' > All Settings$', ''

        if ($heading.Count -gt 1) {
            $path += ' > ' + ($heading[0] -creplace '/', ' > ')
        }

        $value = if ($state.Count -gt 0) { [string]$state[0].Display } else { '' }

        foreach ($option in @($rows | Where-Object -FilterScript { $_.Pointer -clike '*/elements/*' })) {
            $join = if ($option.Label.EndsWith(':')) { ' ' } else { ': ' }
            $value += '; ' + $option.Label + $join + $option.Display
        }

        $value = $value.TrimEnd()

        $name = if ($heading.Count -gt 0) { $heading[$heading.Count - 1] } else { [string]$first.Label }

        [pscustomobject]@{
            Path    = $path -creplace $sidePrefix, ''
            Heading = [string[]]@()
            Setting = $name
            Value   = $value
            Gpo     = $Gpo
        }
    }

    foreach ($row in @($rows | Where-Object -FilterScript { $Setting.Kind -cne 'Policy' })) {
        $path = $row.Gpmc -creplace $sidePrefix, ''
        $heading = [string[]]@($row.Heading)

        if ($row.Pointer -clike '*/securityTemplate/registryValues/*') {
            if ($row.Pointer -cnotlike '*/data') {
                continue
            }

            [pscustomobject]@{
                Path    = $path
                Heading = [string[]]@()
                Setting = $heading[$heading.Count - 1]
                Value   = [string]$row.Display
                Gpo     = $Gpo
            }
        } else {
            [pscustomobject]@{
                Path    = $path
                Heading = $heading
                Setting = [string]$row.Label
                Value   = [string]$row.Display
                Gpo     = $Gpo
            }
        }
    }
}

# The winning settings of one side as lines: a heading per path, item headings below it, then tables.
$script:ModelingReportMarkdownSettingLine = {
    [CmdletBinding()]
    param ([object[]]$Winning)

    $cell = $script:ModelingReportMarkdownCell
    $paths = [ordered]@{}
    $itemCount = @{}

    foreach ($setting in $Winning) {
        $gpoCell = & $cell -Text $setting.Gpo

        if ($null -ne $setting.Condition) {
            $gpoCell += ' (if WMI filter "{0}" is true)' -f (& $cell -Text $setting.Condition)
        }

        $entries = @(& $script:ModelingReportMarkdownEntry -Setting $setting -Gpo $gpoCell)

        # A list item is numbered in the order it runs among its path's items, across every GPO
        # (decision 471), so items of different GPOs never share one '(Order: n)' heading.
        if ($setting.Kind -ceq 'List' -and $entries.Count -gt 0) {
            $itemPath = [string]$entries[0].Path
            if (-not $itemCount.ContainsKey($itemPath)) {
                $itemCount[$itemPath] = 0
            }

            $itemCount[$itemPath]++
            $orderText = ' (Order: {0})' -f $itemCount[$itemPath]

            foreach ($entry in $entries) {
                $entry.Heading = [string[]]@(foreach ($part in @($entry.Heading)) {
                        $part -creplace ' \(Order: \d+\)$', $orderText
                    })
            }
        }

        foreach ($entry in $entries) {
            if (-not $paths.Contains($entry.Path)) {
                $paths[$entry.Path] = [System.Collections.Generic.List[object]]::new()
            }

            $paths[$entry.Path].Add($entry)
        }
    }

    foreach ($path in $paths.Keys) {
        if ($path.Length -gt 0) {
            ''
            "#### $path"
        }

        $shown = [string[]]@()
        $inTable = $false

        # In tree order no heading is the start of the one before it, so one that matches as far as it
        # goes is the same.
        foreach ($entry in @(& $script:ModelingReportMarkdownOrder -Entry $paths[$path].ToArray() -Depth 0)) {
            $heading = [string[]]@($entry.Heading)
            $same = 0

            while ($same -lt $heading.Count -and $same -lt $shown.Count -and
                $heading[$same] -ceq $shown[$same]) {
                $same++
            }

            if ($same -lt $heading.Count -or -not $inTable) {
                for ($level = $same; $level -lt $heading.Count; $level++) {
                    $depth = [System.Math]::Min($level + $script:ModelingReportMarkdownItemLevel,
                        $script:ModelingReportMarkdownDeepest)
                    ''
                    ('#' * $depth) + ' ' + $heading[$level]
                }

                ''
                '| Setting | Value | GPO |'
                '| --- | --- | --- |'
                $shown = $heading
                $inTable = $true
            }

            '| {0} | {1} | {2} |' -f (& $cell -Text $entry.Setting), (& $cell -Text $entry.Value), $entry.Gpo
        }
    }
}

$script:ModelingReportMarkdownSubject = {
    [CmdletBinding()]
    param ([string]$Label, [object]$Subject)

    '- {0}: {1} ({2}), domain {3}' -f $Label,
    (& $script:ModelingReportMarkdownCell -Text $Subject.Name),
    (& $script:ModelingReportMarkdownCell -Text $Subject.DistinguishedName),
    (& $script:ModelingReportMarkdownCell -Text $Subject.Domain)
}

function ConvertTo-ModelingReportMarkdown {
    <#
        .SYNOPSIS
            Renders a modeling report as one Markdown page.

        .DESCRIPTION
            Emits one string, lines joined by line feeds: the
            subjects, the site and loopback, the notes, then for each side that has a subject the
            GPOs that apply in precedence (a WMI filter condition, enforced and foreign GPOs
            marked), the dropped GPOs with their reason in plain words, and the winning settings:
            a '####' heading per GPMC path (without its side), item headings below it as the settings
            report has them, and a 'Setting | Value | GPO' table. A policy is one row, its options
            in the value; a Security Options value is one row; a left-out default is not shown. A
            scope is named as GPMC does: an OU by its name, the domain by its DNS name, a site as
            'site <name>'. Differences are listed under 'Differs from
            the domain now', a heading left out when there are none. A refused report is the
            refusal's message and nothing else. Markdown's markup characters in a cell are escaped.

        .PARAMETER Report
            The modeling report, from Get-ModelingReport.

        .EXAMPLE
            Get-ModelingReport -Path ./policy -Computer PC01 | ConvertTo-ModelingReportMarkdown

            Renders what would apply to PC01 as a page.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The modeling report.
        [Parameter(Mandatory, ValueFromPipeline)]
        [PSTypeName('GpoHammer.ModelingReport')]
        [object]$Report
    )

    process {
        $cell = $script:ModelingReportMarkdownCell
        $line = [System.Collections.Generic.List[string]]::new()
        $line.Add('# Modeling report')

        if ($null -ne $Report.Refusal) {
            $line.Add('')
            $line.Add('Refused: ' + (& $cell -Text $Report.Refusal.Message))
            $line -join "`n"

            return
        }

        $line.Add('')

        if ($null -ne $Report.Computer) {
            $line.Add((& $script:ModelingReportMarkdownSubject -Label 'Computer' -Subject $Report.Computer))
        }

        if ($null -ne $Report.User) {
            $line.Add((& $script:ModelingReportMarkdownSubject -Label 'User' -Subject $Report.User))
        }

        if ($null -ne $Report.Site) {
            $line.Add('- Site: ' + (& $cell -Text $Report.Site))
        }

        if ($null -ne $Report.Loopback) {
            $mode = '- Loopback: {0}, from {1}' -f $Report.Loopback.Mode,
            (& $cell -Text $Report.Loopback.Gpo)

            if ($null -ne $Report.Loopback.Condition) {
                $mode += ', if WMI filter "{0}" is true' -f (& $cell -Text $Report.Loopback.Condition)
            }

            $line.Add($mode)
        }

        $notes = @($Report.Note)

        if ($notes.Count -gt 0) {
            $line.Add('')

            foreach ($note in $notes) {
                $line.Add('> ' + (& $cell -Text $note))
            }
        }

        $sides = @()

        if ($null -ne $Report.Computer) {
            $sides += 'Computer'
        }

        if ($null -ne $Report.User) {
            $sides += 'User'
        }

        foreach ($side in $sides) {
            $gpos = @($Report.Gpo | Where-Object -FilterScript { $_.Side -ceq $side })
            $applied = @($gpos | Where-Object -FilterScript { $_.Applies } | Sort-Object -Property Precedence)
            $dropped = @($gpos | Where-Object -FilterScript { -not $_.Applies })

            $line.Add('')
            $line.Add("## $side")
            $line.Add('')
            $line.Add('### GPOs in precedence')
            $line.Add('')

            if ($applied.Count -eq 0) {
                $line.Add('None apply.')
            }

            foreach ($gpo in $applied) {
                $gpoName = & $script:ModelingReportMarkdownGpoName -Gpo $gpo
                $text = '{0}. {1}' -f $gpo.Precedence, (& $cell -Text $gpoName)
                $scopeName = & $cell -Text (& $script:ModelingReportMarkdownScope -Scope $gpo.Scope)
                $text += ' (linked at {0})' -f $scopeName

                if ($gpo.Enforced) {
                    $text += ' (enforced)'
                }

                if ($gpo.Foreign) {
                    $text += ' (foreign: from another domain)'
                }

                if ($null -ne $gpo.Condition) {
                    $text += ' (applies if WMI filter "{0}" is true on the machine)' -f
                    (& $cell -Text $gpo.Condition)
                }

                $line.Add($text)
            }

            if ($dropped.Count -gt 0) {
                $line.Add('')
                $line.Add('### Dropped')
                $line.Add('')

                foreach ($gpo in $dropped) {
                    $gpoName = & $cell -Text (& $script:ModelingReportMarkdownGpoName -Gpo $gpo)
                    $scopeName = & $cell -Text (& $script:ModelingReportMarkdownScope -Scope $gpo.Scope)
                    $why = & $script:ModelingReportMarkdownReason -Gpo $gpo
                    $line.Add(('- {0} (linked at {1}): {2}' -f $gpoName, $scopeName, $why))
                }
            }

            $settings = @($Report.Setting | Where-Object -FilterScript { $_.Side -ceq $side })

            if ($settings.Count -gt 0) {
                $line.Add('')
                $line.Add('### Settings that apply')

                foreach ($one in @(& $script:ModelingReportMarkdownSettingLine -Winning $settings)) {
                    $line.Add($one)
                }
            }
        }

        $difference = @($Report.Difference)

        if ($difference.Count -gt 0) {
            $line.Add('')
            $line.Add('## Differs from the domain now')
            $line.Add('')

            foreach ($one in $difference) {
                $scopeName = & $cell -Text (& $script:ModelingReportMarkdownScope -Scope $one.Scope)
                $line.Add(('- {0}: {1}' -f $scopeName, (& $cell -Text $one.Text)))
            }
        }

        $line -join "`n"
    }
}
