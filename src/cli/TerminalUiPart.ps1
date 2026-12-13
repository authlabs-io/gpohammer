# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The terminal UI parts every view shares - project decision 497 item 4, decision 496 items 4 and 8,
# ADR-0002 rule 5c.
#
# Scriptblocks, not functions: a view keeps them in one hashtable, $View, which every part takes, because a
# Terminal.Gui handler is a closure and a closure cannot see this file's $script: values. The library must
# already be loaded (Import-TerminalUi); nothing here loads it.
#
# What a new view needs (src/cli/ProposalView.ps1 is a complete one):
# - Pages: a list of @{ Title; Render }, Render taking -View and -Page (the frame to fill). A page may add
#   Leave (-View; returns a problem to show, or nothing, and the page stays), NoBack, NextText (text, or a
#   scriptblock taking -View) and OwnFocus (the page sets its own focus).
# - $View, a hashtable holding: Headless, Heading (the frame title's first word), Pages, Theme and Tones (from
#   $script:TerminalUiPartTheme), Mark ($script:TerminalUiPartMark), Index, Token, Ready, Busy, Blocked,
#   Stopped, NextText, Controls, Problems (a List[string]), CheckMs; Window, PageFrame, StepLabels (one label a
#   page), BackButton and NextButton; Leaving (-View; the question Quit asks); the view's own Collect (keeps
#   what the page's controls hold) and Update (enables and names the buttons), each taking -View; and the parts
#   below under the names they call each other by: NewText, Field, Box, List, Ticker, CheckList, Show,
#   Problem, Stop, GoNext, GoBack, GoQuit, Pump; and ListRow ($script:TerminalUiPartRow), which every row a view
#   adds to a list goes through.
# - Start with & $script:TerminalUiPartStart (-Headless for a spec: the fake driver on an 80 x 24 console, which
#   needs the SmokeMainLoop type a spec compiles), call & $View.Show -View $View -Index 0, then run
#   [Terminal.Gui.Application]::Run(), or headless a drive like $script:TerminalUiPartHeadless; Shutdown() in a
#   finally. A spec replaces the view's drive to edit controls and call GoNext, as the buttons do.

$script:TerminalUiPartAdr = 'docs/adr/0006-output-and-errors.md'

# Whether the terminal UI library is loaded in this process.
$script:TerminalUiPartLoaded = {
    [CmdletBinding()]
    param ()
    $null -ne ('Terminal.Gui.Application' -as [type])
}

# The marks and rules the pages draw, built from code points so this file stays ASCII.
$script:TerminalUiPartMark = @{
    Pass   = [string][char]0x2713
    Note   = [string][char]0x25CF
    Fail   = [string][char]0x2717
    Dot    = [string][char]0xB7
    Dash   = [string][char]0x2014
    Doing  = [string][char]0xBB
    Here   = [string][char]0x25B6
    Hammer = ([string][char]0x2580) + ([string][char]0x2588) + ([string][char]0x2580)
    Dots   = [string][char]0x2026
}

# The size of the fake console a headless view is drawn on: the smallest one Import-TerminalUi accepts.
$script:TerminalUiPartHeadlessSize = @(80, 24)

# The headless drive: walks every page on the fake driver, the timers running, no keys.
$script:TerminalUiPartHeadless = {
    [CmdletBinding()]
    param ([hashtable]$View)

    for ($step = 0; $step -lt $View.Pages.Count -and -not $View.Stopped; $step++) {
        & $View.Pump -View $View

        if ($View.Ready) {
            & $View.GoNext -View $View
        }
    }

    & $View.Pump -View $View
}

# Starts Terminal.Gui: on the console, or headless on the fake driver at the headless size.
$script:TerminalUiPartStart = {
    [CmdletBinding()]
    param ([switch]$Headless)

    if ($Headless) {
        $fake = 'SmokeMainLoop' -as [type]

        if ($null -eq $fake) {
            throw [GpoHammerException]::new('A headless view needs the SmokeMainLoop type.', 'Precondition',
                $script:TerminalUiPartAdr)
        }

        [Terminal.Gui.Application]::Init([Terminal.Gui.FakeDriver]::new(), $fake::new())
        $columns, $lines = $script:TerminalUiPartHeadlessSize
        [Terminal.Gui.Application]::Driver.SetBufferSize($columns, $lines)
        [Terminal.Gui.Application]::Top.Frame = [Terminal.Gui.Rect]::new(0, 0, $columns, $lines)
    } else {
        [Terminal.Gui.Application]::Init()
    }
}

# An attribute pair for a colour scheme.
$script:TerminalUiPartScheme = {
    [CmdletBinding()]
    param ($Driver, $Normal, $Focus, $Hot, $HotFocus, $Disabled)

    $scheme = [Terminal.Gui.ColorScheme]::new()
    $scheme.Normal = $Driver.MakeAttribute($Normal[0], $Normal[1])
    $scheme.Focus = $Driver.MakeAttribute($Focus[0], $Focus[1])
    $scheme.HotNormal = $Driver.MakeAttribute($Hot[0], $Hot[1])
    $scheme.HotFocus = $Driver.MakeAttribute($HotFocus[0], $HotFocus[1])
    $scheme.Disabled = $Driver.MakeAttribute($Disabled[0], $Disabled[1])
    $scheme
}

# The theme: yellow on black, and the one-colour text schemes. Sets Terminal.Gui's own scheme tables too.
$script:TerminalUiPartTheme = {
    [CmdletBinding()]
    param ($Driver)

    $scheme = $script:TerminalUiPartScheme
    $colour = [Terminal.Gui.Color]
    $yellow = $colour::BrightYellow
    $black = $colour::Black

    # Windows, frames, buttons: yellow on black, the focused item black on bright yellow.
    $baseSet = @{
        Driver = $Driver; Normal = ($yellow, $black); Focus = ($black, $yellow); Hot = ($colour::White, $black)
        HotFocus = ($black, $yellow); Disabled = ($colour::DarkGray, $black)
    }
    # Text fields: black on dark yellow, bright yellow when they have the cursor.
    $fieldSet = @{
        Driver = $Driver; Normal = ($black, $colour::Brown); Focus = ($black, $yellow)
        Hot = ($black, $colour::Brown); HotFocus = ($black, $yellow); Disabled = ($colour::DarkGray, $black)
    }
    # Dialogs: inverted, black on yellow.
    $dialogSet = @{
        Driver = $Driver; Normal = ($black, $yellow); Focus = ($yellow, $black); Hot = ($black, $yellow)
        HotFocus = ($yellow, $black); Disabled = ($colour::DarkGray, $yellow)
    }
    $theme = @{
        Base   = & $scheme @baseSet
        Field  = & $scheme @fieldSet
        Dialog = & $scheme @dialogSet
    }

    $tone = {
        param ($Fore)

        $oneSet = @{
            Driver = $Driver; Normal = ($Fore, $black); Focus = ($Fore, $black); Hot = ($Fore, $black)
            HotFocus = ($Fore, $black); Disabled = ($Fore, $black)
        }
        & $scheme @oneSet
    }

    $tones = @{
        Plain  = & $tone -Fore $colour::BrightYellow
        Dim    = & $tone -Fore $colour::Brown
        Strong = & $tone -Fore $colour::White
        Grey   = & $tone -Fore $colour::DarkGray
        Bad    = & $tone -Fore $colour::BrightRed
    }

    [Terminal.Gui.Colors]::Base = $theme.Base
    [Terminal.Gui.Colors]::Dialog = $theme.Dialog
    [Terminal.Gui.Colors]::Menu = $theme.Dialog
    [Terminal.Gui.Colors]::Error = $theme.Dialog

    @{ Theme = $theme; Tones = $tones }
}

# A label. Y is an object because it may be a Pos.
$script:TerminalUiPartText = {
    [CmdletBinding()]
    param ([hashtable]$View, [string]$Value, [int]$X = 1, [object]$Y = 0, [string]$Tone = 'Plain')

    $label = [Terminal.Gui.Label]::new($Value)
    $label.X = $X
    $label.Y = $Y
    $label.ColorScheme = $View.Tones[$Tone]
    $label
}

# A one-line text field.
$script:TerminalUiPartField = {
    [CmdletBinding()]
    param ([hashtable]$View, [string]$Value, [int]$X, [int]$Y)

    $field = [Terminal.Gui.TextField]::new($Value)
    $field.X = $X
    $field.Y = $Y
    $field.Width = [Terminal.Gui.Dim]::Fill(1)
    $field.ColorScheme = $View.Theme.Field
    $field
}

# A multi-line text box.
$script:TerminalUiPartBox = {
    [CmdletBinding()]
    param ([hashtable]$View, [string]$Value, [int]$Y, [object]$Height, [switch]$ReadOnly)

    $box = [Terminal.Gui.TextView]::new()
    $box.X = 1
    $box.Y = $Y
    $box.Width = [Terminal.Gui.Dim]::Fill(1)
    $box.Height = $Height
    $box.ColorScheme = $View.Theme.Field
    $box.Text = $Value

    if ($ReadOnly) {
        $box.ReadOnly = $true
        $box.WordWrap = $true
        $box.ColorScheme = $View.Theme.Base
    }

    $box
}

# A list row as Terminal.Gui can draw it: a blank line becomes one space, since ListView throws "start" drawing an
# empty string (Terminal.Gui 1.19, ListWrapper.Render). Every row added to a list goes through it.
$script:TerminalUiPartRow = {
    [CmdletBinding()]
    param ([string]$Line)

    if ($Line.Length -eq 0) { ' ' } else { $Line }
}

# A run log's line as the rows a list $Width wide shows: wrapped at words, each further row indented two past
# the line's own indent, so no end is cut off (a refusal lost its reason at the frame, 2026-11-18). A width too
# narrow to wrap in (a headless view's is 0) leaves the line whole.
$script:TerminalUiPartLogRow = {
    [CmdletBinding()]
    param ([string]$Line, [int]$Width)

    $parts = @($Line)

    if ($Width -ge 20 -and $Line.Length -gt $Width) {
        $lead = $Line.Length - $Line.TrimStart(' ').Length
        $parts = @(& $script:TerminalUiPartWrap -Line $Line -Width $Width -Indent (' ' * ($lead + 2)))
    }

    foreach ($part in $parts) {
        & $script:TerminalUiPartRow -Line $part
    }
}

# A scrolling list of rows, as @{ List; Rows }: change a row in Rows (through Row), then call
# List.SetNeedsDisplay().
$script:TerminalUiPartList = {
    [CmdletBinding()]
    param ([hashtable]$View, [string[]]$Row, [object]$Y, [object]$Height)

    $rows = [System.Collections.ArrayList]::new()

    foreach ($line in $Row) {
        $null = $rows.Add((& $script:TerminalUiPartRow -Line $line))
    }

    $list = [Terminal.Gui.ListView]::new()
    $list.X = 1
    $list.Y = $Y
    $list.Width = [Terminal.Gui.Dim]::Fill(1)
    $list.Height = $Height
    $list.ColorScheme = $View.Theme.Base
    $list.SetSource($rows)
    @{ List = $list; Rows = $rows }
}

# Runs $Each every $Milliseconds until it returns $false or the page changes.
$script:TerminalUiPartTicker = {
    [CmdletBinding()]
    param ([hashtable]$View, [int]$Milliseconds, [scriptblock]$Each)

    $pageToken = $View.Token
    $eachStep = $Each
    $holdKeys = $script:TerminalUiPartHold
    $slowMs = $script:TerminalUiPartSlowMs
    $callback = {
        if ($View.Token -ne $pageToken) {
            $false
        } else {
            $wasBusy = [bool]$View.Busy
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            $again = [bool](& $eachStep)

            # Keys pressed while a slow step held the screen, or while the page was busy, are not for what
            # the page shows now.
            if ($clock.ElapsedMilliseconds -ge $slowMs -or ($wasBusy -and -not $View.Busy)) {
                & $holdKeys -View $View
            }

            $again
        }
    }.GetNewClosure()
    $null = [Terminal.Gui.Application]::MainLoop.AddTimeout(
        [TimeSpan]::FromMilliseconds($Milliseconds), [Func[Terminal.Gui.MainLoop, bool]]$callback)
}

# Keys typed ahead: while a step runs on the screen's thread (a page's Leave, a check, a slow tick), the
# console keeps the keys pressed, and Terminal.Gui handles them once the step ends, on whatever page is then
# shown. A second Enter pressed while setup checked a page went on to the next page, or past the plan into
# the run. So for HoldMs after such a step every key is dropped; a person reading the new page does not
# press a key that soon. SlowMs is how long a timer step must take to count.
$script:TerminalUiPartHoldMs = 300
$script:TerminalUiPartSlowMs = 100

# Drops every key for HoldMs from now (see above).
$script:TerminalUiPartHold = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $View.HoldUntil = [System.DateTime]::UtcNow.AddMilliseconds($script:TerminalUiPartHoldMs).Ticks
}

# Makes Terminal.Gui drop a key while the view holds keys: called once a view's table is built, before its
# first page. A key the guard drops reaches no control, dialogs included.
$script:TerminalUiPartGuard = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $View.HoldUntil = [long]0
    $guard = { [System.DateTime]::UtcNow.Ticks -lt [long]$View.HoldUntil }.GetNewClosure()
    [Terminal.Gui.Application]::RootKeyEvent = [System.Func[Terminal.Gui.KeyEvent, bool]]$guard
}

# Turns the caller's checks into Text, Result and Detail, whether they are objects or hashtables.
$script:TerminalUiPartItem = {
    [CmdletBinding()]
    param ([object[]]$Source)

    foreach ($entry in $Source) {
        $fields = @{ Text = ''; Result = ''; Detail = '' }

        foreach ($name in @($fields.Keys)) {
            if ($entry -is [System.Collections.IDictionary]) {
                if ($entry.Contains($name)) {
                    $fields[$name] = [string]$entry[$name]
                }
            } elseif ($null -ne $entry.PSObject.Properties[$name]) {
                $fields[$name] = [string]$entry.PSObject.Properties[$name].Value
            }
        }

        if ($fields.Result -cnotin 'Pass', 'Note', 'Fail') {
            $text = "The check '$($fields.Text)' has the result '$($fields.Result)', which is not Pass, Note or " +
            'Fail.'
            throw [GpoHammerException]::new($text, 'Binding', $script:TerminalUiPartAdr)
        }

        [pscustomobject]$fields
    }
}

# Breaks a row at spaces into lines no wider than $Width; each line after the first starts with $Indent. A word
# wider than a line is cut.
$script:TerminalUiPartWrap = {
    [CmdletBinding()]
    param ([string]$Line, [int]$Width, [string]$Indent)

    $lines = [System.Collections.Generic.List[string]]::new()
    $current = $null

    foreach ($word in ($Line -split ' ')) {
        if ($null -eq $current) {
            $current = $word
        } elseif ("$current $word".Length -le $Width) {
            $current = "$current $word"
        } elseif ($word.Length -gt 0) {
            $lines.Add($current)
            $current = $Indent + $word
        }

        while ($current.Length -gt $Width -and $Width -gt $Indent.Length) {
            $lines.Add($current.Substring(0, $Width))
            $current = $Indent + $current.Substring($Width)
        }
    }

    $lines.Add([string]$current)
    $lines.ToArray()
}

# A list of checks, shown one by one, each a dot and then its mark. A failed check holds Next back; the
# summary names $Rerun, the command to run again once it is fixed.
$script:TerminalUiPartCheckList = {
    [CmdletBinding()]
    param ([hashtable]$View, $Page, [object[]]$Item, [int]$Top, [string]$Rerun)

    $mark = $script:TerminalUiPartMark
    $wrapRow = $script:TerminalUiPartWrap
    $listRow = $script:TerminalUiPartRow
    $rerunWith = $Rerun
    $waiting = @(foreach ($waits in $Item) { "  $($mark.Doing)  " + $waits.Text })
    $made = & $View.List -View $View -Row $waiting -Y $Top -Height ([Terminal.Gui.Dim]::Fill(1))
    $list = $made.List
    $rows = $made.Rows
    $summary = & $View.NewText -View $View -Value '' -Y ([Terminal.Gui.Pos]::AnchorEnd(1))
    $Page.Add($list, $summary)
    $failed = @($Item | Where-Object -Property Result -CEQ 'Fail')
    $View.Blocked = $failed.Count -gt 0

    $finish = {
        param ($Facts)

        if ($Facts.Failed -gt 0) {
            $summary.Text = "Refused: $($Facts.Failed) check failed. Fix it, then run $rerunWith again."
            $summary.ColorScheme = $View.Tones.Bad
        } else {
            $summary.Text = 'Every check passed. Nothing has been run yet.'
            $View.Ready = $true
        }

        $View.Busy = $false
        & $View.Update -View $View
    }.GetNewClosure()

    $cursor = @{ At = 0 }
    $starts = @(for ($at = 0; $at -lt $Item.Count; $at++) { $at })

    if ($Item.Count -eq 0) {
        $summary.Text = 'There are no checks. Nothing has been run yet.'
    } else {
        $View.Ready = $false
        $View.Busy = $true
        & $View.Update -View $View
        & $View.Ticker -View $View -Milliseconds $View.CheckMs -Each ({
                $one = $Item[$cursor.At]

                $shownMark = $mark[[string]$one.Result]
                $oneRow = "  $shownMark  " + $one.Text

                if ($one.Result -cne 'Pass') {
                    $oneRow += "  $($mark.Dash) " + $one.Detail
                }

                $oneWidth = if ($list.Frame.Width -ge 30) { $list.Frame.Width } else { 76 }
                $oneLines = @(& $wrapRow -Line $oneRow -Width $oneWidth -Indent '     ')
                $rowAt = $starts[$cursor.At]
                $rows[$rowAt] = & $listRow -Line $oneLines[0]

                for ($more = 1; $more -lt $oneLines.Count; $more++) {
                    $rows.Insert($rowAt + $more, (& $listRow -Line $oneLines[$more]))
                }

                for ($later = $cursor.At + 1; $later -lt $starts.Count; $later++) {
                    $starts[$later] += $oneLines.Count - 1
                }

                if ($oneLines.Count -gt 1) {
                    $list.SetSource($rows)
                }

                if ($list.Frame.Height -gt 0) {
                    $list.SelectedItem = $rowAt
                }

                $list.SetNeedsDisplay()
                $cursor.At++

                if ($cursor.At -lt $Item.Count) {
                    $true
                } else {
                    & $finish -Facts @{ Failed = $failed.Count }
                    $false
                }
            }.GetNewClosure())
    }
}

# Draws a page: the steps column, the frame's title (the view's Heading, then the page's Title), the page.
$script:TerminalUiPartShow = {
    [CmdletBinding()]
    param ([hashtable]$View, [int]$Index)

    & $View.Collect -View $View
    $View.Index = $Index
    $View.Token++
    $View.Ready = $true
    $View.Busy = $false
    $View.NextText = ''
    $View.Controls = @{}
    $page = $View.Pages[$Index]
    $mark = $script:TerminalUiPartMark

    for ($at = 0; $at -lt $View.StepLabels.Count; $at++) {
        $label = $View.StepLabels[$at]
        $title = $View.Pages[$at].Title

        if ($at -lt $Index) {
            $label.Text = " $($mark.Pass) $title"
            $label.ColorScheme = $View.Tones.Dim
        } elseif ($at -eq $Index) {
            $label.Text = " $($mark.Here) $title"
            $label.ColorScheme = $View.Tones.Plain
        } else {
            $label.Text = "   $title"
            $label.ColorScheme = $View.Tones.Grey
        }
    }

    $View.PageFrame.Title = " $($View.Heading): $($page.Title) "
    $View.PageFrame.RemoveAll()
    & $page.Render -View $View -Page $View.PageFrame
    & $View.Update -View $View

    if (-not $View.Headless -and -not $page.ContainsKey('OwnFocus')) {
        $View.NextButton.SetFocus()
    }

    if ($View.Headless) {
        # The fake driver draws nothing, so lay the views out here and a spec can read their frames.
        [Terminal.Gui.Application]::Top.LayoutSubviews()
    }

    $View.Window.SetNeedsDisplay()
}

# A message box with buttons; the index of the button pressed, or -1. The default button and the typed
# button array are passed explicitly: given strings, PowerShell picked the overload whose fifth argument
# is an int default button and failed on the first button's name ("Stay"), so every Quit threw.
$script:TerminalUiPartQuery = {
    # $BoxType: Terminal.Gui's MessageBox, or a spec's stand-in with the same overloads.
    [CmdletBinding()]
    param (
        [int]$Width, [int]$Height, [string]$Title, [string]$Message, [string[]]$Button, [switch]$Alarm,
        [type]$BoxType = ('Terminal.Gui.MessageBox' -as [type])
    )

    # Filled by index: a ustring enumerates its bytes, so @(...) over them gives one button a byte.
    $buttons = [NStack.ustring[]]::new($Button.Count)

    for ($buttonIndex = 0; $buttonIndex -lt $Button.Count; $buttonIndex++) {
        $buttons[$buttonIndex] = [NStack.ustring]::Make($Button[$buttonIndex])
    }

    if ($Alarm) {
        $BoxType::ErrorQuery($Width, $Height, [NStack.ustring]$Title, [NStack.ustring]$Message, 0, $buttons)
    } else {
        $BoxType::Query($Width, $Height, [NStack.ustring]$Title, [NStack.ustring]$Message, 0, $buttons)
    }
}

# Shows a refusal to the admin; headless, only records it.
$script:TerminalUiPartProblem = {
    [CmdletBinding()]
    param ([hashtable]$View, [string]$Message)

    $View.Problems.Add($Message)

    if (-not $View.Headless) {
        $refusedBox = @{ Width = 70; Height = 9; Title = 'Refused'; Message = $Message; Button = @('OK') }
        $null = & $script:TerminalUiPartQuery @refusedBox -Alarm
    }
}

# Ends the Terminal.Gui loop; headless, there is none.
$script:TerminalUiPartStop = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $View.Stopped = $true

    if (-not $View.Headless) {
        [Terminal.Gui.Application]::RequestStop()
    }
}

# Next: leaves the page, unless it holds a problem to fix first.
$script:TerminalUiPartNext = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($View.Ready) {
        & $View.Collect -View $View
        $page = $View.Pages[$View.Index]
        $problem = $null

        if ($page.ContainsKey('Leave')) {
            $problem = & $page.Leave -View $View
            # Before the problem box, which a typed-ahead Enter would close unread.
            & $script:TerminalUiPartHold -View $View
        }

        if ($problem) {
            & $View.Problem -View $View -Message ([string]$problem)
        } elseif ($View.Index -eq $View.Pages.Count - 1) {
            & $View.Stop -View $View
        } else {
            & $View.Show -View $View -Index ($View.Index + 1)
        }

        & $script:TerminalUiPartHold -View $View
    }
}

# Back: one page, when the page allows it.
$script:TerminalUiPartBack = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($View.BackButton.Enabled) {
        & $View.Show -View $View -Index ($View.Index - 1)
        & $script:TerminalUiPartHold -View $View
    }
}

# Quit: asks the view's Leaving question, then ends the loop. Not while the view is busy.
$script:TerminalUiPartQuit = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if (-not $View.Busy) {
        $leave = $true

        if (-not $View.Headless) {
            $asked = & $View.Leaving -View $View
            $quitBox = @{ Width = 54; Height = 7; Title = 'Quit'; Message = $asked; Button = @('Stay', 'Quit') }
            $choice = & $script:TerminalUiPartQuery @quitBox
            $leave = $choice -eq 1
        }

        if ($leave) {
            & $View.Stop -View $View
        }
    }
}

# Spins the main loop until the page is idle, so a headless run has seen its timers fire.
$script:TerminalUiPartPump = {
    [CmdletBinding()]
    param ([hashtable]$View)

    for ($spin = 0; $spin -lt 2000 -and $View.Busy; $spin++) {
        Start-Sleep -Milliseconds 10
        [Terminal.Gui.Application]::MainLoop.MainIteration()
    }
}
