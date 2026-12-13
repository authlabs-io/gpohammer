# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The proposal view - project decision 496 item 4, ADR-0002 rule 5c.
#
# A full-screen terminal UI, yellow on black, that shows a proposal, lets the admin edit its branch,
# commit message and pull request text, lists the commands, and runs them through the caller's scriptblock.
# It runs nothing itself: every command goes to the caller, and what the caller says is what the view
# shows. The assemblies are loaded by Import-TerminalUi, which the caller runs first. Four pages (Proposal,
# Details, Review, Run) share one hashtable, $View, that every helper takes: a Terminal.Gui handler is a
# closure, and a closure cannot see this file's $script: values, so each handler only calls a scriptblock
# kept in $View. The widgets and the page flow are the shared parts in TerminalUiPart.ps1 (decision 497
# item 4), which the module loads first.

$script:ProposalViewAdr = 'docs/adr/0006-output-and-errors.md'

# Whether the terminal UI library is loaded in this process. A spec replaces it.
$script:ProposalViewLoaded = $script:TerminalUiPartLoaded

# Who is signed in, for the banner. A spec replaces it.
$script:ProposalViewAccount = {
    [CmdletBinding()]
    param ()
    [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

# A new folder for the commit message and the notes, the files git and gh read. A spec replaces it.
$script:ProposalViewScratch = {
    [CmdletBinding()]
    param ()
    $name = 'gpohammer-proposal-' + [guid]::NewGuid().ToString('N')
    Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath $name
}

# The marks and rules the pages draw: the shared ones, which Proposal.ps1's plain text uses too.
$script:ProposalViewMark = $script:TerminalUiPartMark

# The fields the admin may edit, which are also the names of the controls that hold them.
$script:ProposalViewEditable = @('Branch', 'CommitMessage', 'PullRequestTitle', 'PullRequestNotes')

# What a failed run tells the admin.
$script:ProposalViewKept = 'Fix it and run Invoke-Proposal again; the proposal is kept.'

# What Quit asks before it leaves.
$script:ProposalViewLeaving = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($View.RunDone) {
        'Leave? The commands have run.'
    } else {
        'Leave without running? The proposal is kept.'
    }
}

# The headless drive (a spec's way in): the shared one walks every page on the fake driver, the timers
# running, no keys. A spec replaces it with one that edits the controls and calls the view's own handlers.
$script:ProposalViewHeadless = $script:TerminalUiPartHeadless

# How long ago the Studio wrote the proposal, in words, or nothing when Created cannot be read.
$script:ProposalViewAge = {
    [CmdletBinding()]
    param ([string]$Created)

    $when = [System.DateTimeOffset]::MinValue
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $age = ''

    $style = [System.Globalization.DateTimeStyles]::None

    if ([System.DateTimeOffset]::TryParse($Created, $culture, $style, [ref]$when)) {
        $minutes = [int][Math]::Max(0, ([System.DateTimeOffset]::UtcNow - $when).TotalMinutes)

        if ($minutes -lt 120) {
            $age = ", written $minutes minutes ago"
        } elseif ($minutes -lt 2880) {
            $age = ", written $([int]($minutes / 60)) hours ago"
        } else {
            $age = ", written $([int]($minutes / 1440)) days ago"
        }
    }

    $age
}

# One argument as a person would type it: quoted when it is empty or holds a space or a quote.
$script:ProposalViewQuoted = {
    [CmdletBinding()]
    param ([string]$Argument)

    if ($Argument.Length -eq 0 -or $Argument -match '[\s"]') {
        '"' + $Argument.Replace('"', '\"') + '"'
    } else {
        $Argument
    }
}

# A command as one line.
$script:ProposalViewLine = {
    [CmdletBinding()]
    param ([object]$Command)

    $quote = $script:ProposalViewQuoted
    $words = @(foreach ($word in @($Command.ArgumentList)) { & $quote -Argument $word })
    ($Command.FilePath + ' ' + ($words -join ' ')).TrimEnd()
}

# The first line of a message.
$script:ProposalViewFirstLine = {
    [CmdletBinding()]
    param ([string]$Message)

    @($Message -split "`r?`n")[0]
}

# Writes a file, UTF-8 without a byte order mark, at a full path.
$script:ProposalViewWrite = {
    [CmdletBinding()]
    param ([string]$FilePath, [string]$Content)

    [System.IO.File]::WriteAllText($FilePath, $Content, [System.Text.UTF8Encoding]::new($false))
}

# The proposal with the admin's edits: a copy, so the proposal the caller passed is never changed.
$script:ProposalViewEdited = {
    [CmdletBinding()]
    param ([object]$Original, [hashtable]$Field)

    $fields = [ordered]@{ PSTypeName = 'GPOHammer.Proposal' }

    foreach ($property in $Original.PSObject.Properties) {
        $fields[$property.Name] = $property.Value
    }

    foreach ($name in @($Field.Keys)) {
        $fields[$name] = $Field[$name]
    }

    [pscustomobject]$fields
}

# The four pages. Render draws one into the frame; Leave returns a problem for the admin, or nothing.
$script:ProposalViewPage = @(
    @{
        Title  = 'Proposal'
        Render = {
            param ([hashtable]$View, $Page)

            $source = $View.Proposal
            $mode = [string]$source.WorkingMode
            $text = $View.NewText
            $heading = "Proposal $($source.Id) from the Studio ($mode)"
            $age = & $script:ProposalViewAge -Created ([string]$source.Created)
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value $heading))
            $Page.Add((& $text -View $View -Tone Dim -Y 1 -Value ("$($source.Id).json" + $age)))
            $Page.Add((& $text -View $View -Tone Strong -Y 2 -Value 'Changes'))

            # Every page fits 80 x 24: the changes get up to four rows and scroll, the checks take the rest.
            $changeRows = @(foreach ($change in @($source.Changes)) { "  $($change.Status)  $($change.Path)" })
            $height = [Math]::Max(1, [Math]::Min($changeRows.Count, 4))
            $changeList = & $View.List -View $View -Row $changeRows -Y 3 -Height $height
            $Page.Add($changeList.List)
            $Page.Add((& $text -View $View -Tone Strong -Y (3 + $height) -Value 'Checks'))
            & $View.CheckList -View $View -Page $Page -Item $View.Check -Top (4 + $height) -Rerun 'Invoke-Proposal'
        }
    }
    @{
        Title    = 'Details'
        OwnFocus = $true
        Render   = {
            param ([hashtable]$View, $Page)

            $source = $View.Proposal
            $fields = $View.Fields
            $text = $View.NewText
            $pushing = [string]$source.WorkingMode -ceq 'git-push'
            $Page.Add((& $text -View $View -Tone Dim -Y 0 -Value 'Branch'))

            if ($pushing) {
                $note = "$($fields.Branch)  (git-push: straight to $($fields.Branch))"
                $Page.Add((& $text -View $View -X 21 -Y 0 -Value $note))
            } else {
                $branch = & $View.Field -View $View -Value $fields.Branch -X 21 -Y 0
                $View.Controls['Branch'] = $branch
                $Page.Add($branch)
                $branch.SetFocus()
            }

            $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value 'Commit message'))

            if ($pushing) {
                $rest = [Terminal.Gui.Dim]::Fill(0)
                $message = & $View.Box -View $View -Value $fields.CommitMessage -Y 3 -Height $rest
                $View.Controls['CommitMessage'] = $message
                $Page.Add($message)
                $message.SetFocus()
            } else {
                $message = & $View.Box -View $View -Value $fields.CommitMessage -Y 3 -Height 4
                $View.Controls['CommitMessage'] = $message
                $Page.Add($message)
                $Page.Add((& $text -View $View -Tone Dim -Y 8 -Value 'Pull request title'))
                $title = & $View.Field -View $View -Value $fields.PullRequestTitle -X 21 -Y 8
                $View.Controls['PullRequestTitle'] = $title
                $Page.Add($title)
                $Page.Add((& $text -View $View -Tone Dim -Y 10 -Value 'Pull request notes'))
                $notesHeight = [Terminal.Gui.Dim]::Fill(0)
                $notes = & $View.Box -View $View -Value $fields.PullRequestNotes -Y 11 -Height $notesHeight
                $View.Controls['PullRequestNotes'] = $notes
                $Page.Add($notes)
            }
        }
        Leave    = {
            param ([hashtable]$View)

            $edited = & $script:ProposalViewEdited -Original $View.Proposal -Field $View.Fields

            try {
                $null = Test-Proposal -Proposal $edited
                $named = @{ Proposal = $edited; MessageFile = '<message-file>'; NotesFile = '<notes-file>' }
                $View.Commands = @(ConvertTo-ProposalCommand @named)
            } catch [GpoHammerException] {
                # A terminal UI is where a refusal is shown to the admin (ADR-0006 rule 3b): the page stays.
                $_.Exception.Message
            }
        }
    }
    @{
        Title    = 'Review'
        NextText = {
            param ([hashtable]$View)

            if ([string]$View.Proposal.WorkingMode -ceq 'git-pr') {
                'Open PR'
            } else {
                'Commit and push'
            }
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $lines = @(foreach ($command in $View.Commands) { & $View.Line -Command $command })
            $heading = 'These commands run, in this order, in the clone:'
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value $heading))

            # The commands wrap and scroll; the three lines under them fit 60 columns.
            $commandBox = & $View.Box -View $View -Value ($lines -join "`n") -Y 2 -Height (
                [Terminal.Gui.Dim]::Fill(4)) -ReadOnly
            $Page.Add($commandBox)
            $after = 'The push starts the apply workflow.'

            if ([string]$View.Proposal.WorkingMode -ceq 'git-pr') {
                $after = 'The pull request shows the plan; merge it to apply.'
            }

            $first = & $View.FirstLine -Message $View.Fields.CommitMessage

            if ($first.Length -gt 46) {
                $first = $first.Substring(0, 45) + $script:TerminalUiPartMark.Dots
            }

            $note = "The message and the notes reach git and gh in files.`nCommit: $first`n$after"
            $Page.Add((& $text -View $View -Tone Dim -Y ([Terminal.Gui.Pos]::AnchorEnd(3)) -Value $note))
        }
    }
    @{
        Title    = 'Run'
        NoBack   = $true
        NextText = 'Finish'
        Render   = {
            param ([hashtable]$View, $Page)

            $bar = [Terminal.Gui.ProgressBar]::new()
            $bar.X = 1
            $bar.Y = 1
            $bar.Width = [Terminal.Gui.Dim]::Fill(1)
            $bar.ColorScheme = $View.Theme.Base
            $doing = & $View.NewText -View $View -Value '' -Y 3 -Tone Strong
            $log = [Terminal.Gui.ListView]::new()
            $log.X = 1
            $log.Y = 5
            $log.Width = [Terminal.Gui.Dim]::Fill(1)
            $log.Height = [Terminal.Gui.Dim]::Fill(0)
            $log.CanFocus = $false
            $log.ColorScheme = $View.Tones.Plain
            $shown = [System.Collections.ArrayList]::new()
            $log.SetSource($shown)
            $Page.Add($bar, $doing, $log)
            $View.Bar = $bar
            $View.Doing = $doing

            # The files git and gh read, then the commands with their paths.
            $null = New-Item -Path $View.Scratch -ItemType Directory -Force
            $messageFile = Join-Path -Path $View.Scratch -ChildPath 'message.txt'
            $notesFile = Join-Path -Path $View.Scratch -ChildPath 'notes.txt'
            & $View.Write -FilePath $messageFile -Content $View.Fields.CommitMessage
            & $View.Write -FilePath $notesFile -Content $View.Fields.PullRequestNotes
            $edited = & $View.Edited -Original $View.Proposal -Field $View.Fields
            $built = @{ Proposal = $edited; MessageFile = $messageFile; NotesFile = $notesFile }
            $commands = @(ConvertTo-ProposalCommand @built)

            $View.Ready = $false
            $View.Busy = $true
            & $View.Update -View $View
            $cursor = @{ At = 0; Half = $false }

            $add = {
                param ([string]$Line)

                $View.Log.Add($Line)
                $null = $shown.Add((& $View.ListRow -Line $Line))
                $top = [Math]::Max(0, [Math]::Min($shown.Count - 1, $shown.Count - $log.Frame.Height))
                $log.TopItem = $top
                $log.SetNeedsDisplay()
            }.GetNewClosure()

            & $View.Ticker -View $View -Milliseconds $View.RunMs -Each ({
                    $command = $commands[$cursor.At]

                    if (-not $cursor.Half) {
                        $doing.Text = "$($View.Mark.Doing) $($command.Step) $($View.Mark.Dots)"
                        $cursor.Half = $true
                        $true
                    } else {
                        $outcome = @(& $View.RunBlock $command)
                        $succeeded = $outcome.Count -gt 0 -and [bool]$outcome[-1].Succeeded
                        $said = ''

                        if ($outcome.Count -gt 0) {
                            $said = [string]$outcome[-1].Output
                        }

                        $mark = $View.Mark.Pass
                        if (-not $succeeded) {
                            $mark = $View.Mark.Fail
                        }

                        & $add -Line "$mark $($command.Step)"

                        $printedLines = @($said -split "`r?`n" | Where-Object -FilterScript { $_.Length -gt 0 })

                        foreach ($printed in $printedLines) {
                            & $add -Line "    $printed"

                            if ($command.FilePath -ceq 'gh' -and $printed -match 'https?://\S+/pull/\d+') {
                                $View.PullRequestUrl = $Matches[0]
                            }
                        }

                        $cursor.At++
                        $cursor.Half = $false
                        $bar.Fraction = [float]($cursor.At / $commands.Count)

                        if (-not $succeeded) {
                            $View.RunFailed = $true
                            $doing.Text = $View.Kept
                            $doing.ColorScheme = $View.Tones.Bad
                            & $add -Line $View.Kept
                            $View.NextText = 'Close'
                        } elseif ($cursor.At -ge $commands.Count) {
                            $View.RunDone = $true
                            $doing.Text = 'Done.'
                        }

                        $log.SetNeedsDisplay()
                        $more = -not $View.RunFailed -and -not $View.RunDone

                        if (-not $more) {
                            $View.Busy = $false
                            $View.Ready = $true
                            & $View.Update -View $View
                        }

                        $more
                    }
                }.GetNewClosure())
        }
    }
)

# The proposal as the Show of a page leaves it: what the controls of the page being left held.
$script:ProposalViewCollect = {
    [CmdletBinding()]
    param ([hashtable]$View)

    foreach ($name in $script:ProposalViewEditable) {
        if ($View.Controls.ContainsKey($name)) {
            $View.Fields[$name] = $View.Controls[$name].Text.ToString()
        }
    }
}

# Enables and names the buttons for the page and the state.
$script:ProposalViewUpdate = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $page = $View.Pages[$View.Index]
    $noBack = $page.ContainsKey('NoBack') -and $page.NoBack
    $label = 'Next >'

    if ($View.NextText.Length -gt 0) {
        $label = $View.NextText
    } elseif ($page.ContainsKey('NextText') -and $page.NextText -is [scriptblock]) {
        $label = & $page.NextText -View $View
    } elseif ($page.ContainsKey('NextText')) {
        $label = $page.NextText
    }

    $View.BackButton.Enabled = $View.Index -gt 0 -and -not $noBack -and $View.Ready -and -not $View.Busy
    $View.NextButton.Enabled = $View.Ready
    $View.NextButton.Text = $label
    $View.QuitButton.Enabled = -not $View.Busy
}

# The banner's repository: three folders above the proposal file (<repo>\.gpohammer\proposals\<Id>.json).
$script:ProposalViewRepository = {
    [CmdletBinding()]
    param ([object]$Source)

    $repository = ''

    if ($null -ne $Source.PSObject.Properties['FilePath'] -and -not [string]::IsNullOrEmpty($Source.FilePath)) {
        $repository = [string]$Source.FilePath

        foreach ($level in 1..3) {
            $repository = [string](Split-Path -Path $repository -Parent)
        }
    }

    $repository
}


function Invoke-ProposalView {
    <#
        .SYNOPSIS
            Shows a proposal in a terminal UI, lets the admin edit it, and runs its commands.

        .DESCRIPTION
            Draws a full-screen terminal UI, yellow on black, with four pages: Proposal (what the
            Studio proposed, and the checks the caller computed), Details (the branch, commit
            message, pull request title and notes, each editable), Review (the commands, in order)
            and Run. Runs nothing itself: each command goes to the -Run scriptblock, one at a time on
            the UI's timer, and the run stops at the first one that fails.

            Next is held back while a check failed. Leaving Details checks the edited proposal with
            Test-Proposal and builds its commands; a refusal is shown, and the page stays. The commit
            message and the pull request notes are written to files in a new temporary folder, which
            is removed when the view closes, and the commands name them.

            Emits one GPOHammer.ProposalViewResult: Outcome (Ran, Failed, Cancelled or Refused), the
            Proposal as edited (a copy; the one passed is not changed), Log (the steps and what they
            printed), and PullRequestUrl (the address gh printed, or empty).

            Needs the terminal UI library loaded, which Import-TerminalUi does.

        .PARAMETER Proposal
            The proposal, as Get-ProposalFile emits it.

        .PARAMETER Check
            The checks the caller has run, each with Text, Result (Pass, Note or Fail) and Detail.

        .PARAMETER Run
            Runs one command (a GPOHammer.ProposalCommand) and returns an object with Succeeded and
            Output.

        .PARAMETER Headless
            For specs only: draws on Terminal.Gui's fake driver and reads no keys.

        .EXAMPLE
            $result = Invoke-ProposalView -Proposal $proposal -Check $checks -Run $runner

            Shows the proposal; $result.Outcome says whether the commands ran.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>
    [CmdletBinding()]
    [OutputType('GPOHammer.ProposalViewResult')]
    param (
        # The proposal.
        [Parameter(Mandatory)]
        [PSTypeName('GPOHammer.Proposal')]
        [object]$Proposal,

        # The checks, already run.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Check,

        # Runs one command.
        [Parameter(Mandatory)]
        [scriptblock]$Run,

        # A spec's way in.
        [Parameter(DontShow)]
        [switch]$Headless
    )

    process {
        if (-not (& $script:ProposalViewLoaded)) {
            $text = 'The terminal UI library is not loaded: run Import-TerminalUi first.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:ProposalViewAdr)
        }

        $items = @(& $script:TerminalUiPartItem -Source $Check)
        $mark = $script:TerminalUiPartMark
        & $script:TerminalUiPartStart -Headless:$Headless
        $scratch = & $script:ProposalViewScratch

        try {
            $look = & $script:TerminalUiPartTheme -Driver ([Terminal.Gui.Application]::Driver)

            $view = @{
                Headless       = [bool]$Headless
                Heading        = 'Propose'
                Leaving        = $script:ProposalViewLeaving
                Proposal       = $Proposal
                Check          = $items
                RunBlock       = $Run
                Pages          = $script:ProposalViewPage
                Theme          = $look.Theme
                Tones          = $look.Tones
                Mark           = $mark
                Kept           = $script:ProposalViewKept
                Scratch        = $scratch
                Index          = 0
                Token          = 0
                Ready          = $true
                Busy           = $false
                Blocked        = $false
                Stopped        = $false
                RunDone        = $false
                RunFailed      = $false
                NextText       = ''
                PullRequestUrl = ''
                Commands       = @()
                Controls       = @{}
                Fields         = @{}
                Problems       = [System.Collections.Generic.List[string]]::new()
                Log            = [System.Collections.Generic.List[string]]::new()
                CheckMs        = 150
                RunMs          = 60
                NewText        = $script:TerminalUiPartText
                Field          = $script:TerminalUiPartField
                Box            = $script:TerminalUiPartBox
                Ticker         = $script:TerminalUiPartTicker
                CheckList      = $script:TerminalUiPartCheckList
                Line           = $script:ProposalViewLine
                FirstLine      = $script:ProposalViewFirstLine
                Write          = $script:ProposalViewWrite
                Edited         = $script:ProposalViewEdited
                Collect        = $script:ProposalViewCollect
                Update         = $script:ProposalViewUpdate
                Show           = $script:TerminalUiPartShow
                Problem        = $script:TerminalUiPartProblem
                Stop           = $script:TerminalUiPartStop
                GoNext         = $script:TerminalUiPartNext
                GoBack         = $script:TerminalUiPartBack
                GoQuit         = $script:TerminalUiPartQuit
                Pump           = $script:TerminalUiPartPump
                List           = $script:TerminalUiPartList
                ListRow        = $script:TerminalUiPartRow
            }

            if ($Headless) {
                $view.CheckMs = 5
                $view.RunMs = 5
            }

            foreach ($name in $script:ProposalViewEditable) {
                $view.Fields[$name] = [string]$Proposal.$name
            }

            $top = [Terminal.Gui.Application]::Top
            $window = [Terminal.Gui.Window]::new(' GPOHammer propose ')
            $window.X = 0
            $window.Y = 0
            $window.Width = [Terminal.Gui.Dim]::Fill()
            $window.Height = [Terminal.Gui.Dim]::Fill(1)
            $window.ColorScheme = $view.Theme.Base

            $account = & $script:ProposalViewAccount
            $repository = & $script:ProposalViewRepository -Source $Proposal
            $dot = $mark.Dot
            $banner = & $view.NewText -View $view -X 5 -Y 0 -Tone Dim -Value (
                "$repository  $dot  $($Proposal.WorkingMode)  $dot  $account")
            $hammer = & $view.NewText -View $view -X 1 -Y 0 -Tone Plain -Value $mark.Hammer

            $stepFrame = [Terminal.Gui.FrameView]::new('Steps')
            $stepFrame.X = 0
            $stepFrame.Y = 2
            $stepFrame.Width = 16
            $stepFrame.Height = [Terminal.Gui.Dim]::Fill(2)
            $pageFrame = [Terminal.Gui.FrameView]::new('')
            $pageFrame.X = 16
            $pageFrame.Y = 2
            $pageFrame.Width = [Terminal.Gui.Dim]::Fill()
            $pageFrame.Height = [Terminal.Gui.Dim]::Fill(2)

            $stepFrame.Add((& $view.NewText -View $view -X 0 -Y 0 -Tone Strong -Value 'PROPOSE'))
            $stepLabels = [System.Collections.Generic.List[object]]::new()

            for ($at = 0; $at -lt $view.Pages.Count; $at++) {
                $stepName = '   ' + $view.Pages[$at].Title
                $label = & $view.NewText -View $view -X 0 -Y ($at + 1) -Tone Grey -Value $stepName
                $stepFrame.Add($label)
                $stepLabels.Add($label)
            }

            $backButton = [Terminal.Gui.Button]::new('< Back')
            $nextButton = [Terminal.Gui.Button]::new('Next >')
            $nextButton.IsDefault = $true
            $quitButton = [Terminal.Gui.Button]::new('Quit')
            $backButton.Y = $nextButton.Y = $quitButton.Y = [Terminal.Gui.Pos]::AnchorEnd(1)
            $quitButton.X = 18
            $backButton.X = [Terminal.Gui.Pos]::Percent(45)
            $nextButton.X = [Terminal.Gui.Pos]::Percent(45) + 12

            $view.Window = $window
            $view.PageFrame = $pageFrame
            $view.StepLabels = $stepLabels
            $view.BackButton = $backButton
            $view.NextButton = $nextButton
            $view.QuitButton = $quitButton
            $view.Banner = $banner

            $backButton.add_Clicked({ & $view.GoBack -View $view }.GetNewClosure())
            $nextButton.add_Clicked({ & $view.GoNext -View $view }.GetNewClosure())
            $quitButton.add_Clicked({ & $view.GoQuit -View $view }.GetNewClosure())
            $window.Add($hammer, $banner, $stepFrame, $pageFrame, $quitButton, $backButton, $nextButton)

            # Terminal.Gui.Key has members a and A, which PowerShell refuses to read by name: build the
            # keys from their numbers.
            $keyEsc = [System.Enum]::ToObject([Terminal.Gui.Key], 27)
            $keyNone = [System.Enum]::ToObject([Terminal.Gui.Key], 0)
            $quitAction = [Action]({ & $view.GoQuit -View $view }.GetNewClosure())
            $statusBar = [Terminal.Gui.StatusBar]::new([Terminal.Gui.StatusItem[]]@(
                    [Terminal.Gui.StatusItem]::new($keyEsc, '~Esc~ Quit', $quitAction)
                    [Terminal.Gui.StatusItem]::new($keyNone, '~Tab~ Next field', $null)
                    [Terminal.Gui.StatusItem]::new($keyNone, '~Enter~ Next page', $null)
                ))
            $statusBar.ColorScheme = $view.Theme.Dialog
            $top.Add($window, $statusBar)
            & $script:TerminalUiPartGuard -View $view

            & $view.Show -View $view -Index 0

            if ($Headless) {
                # No Begin or Refresh: the fake driver cannot draw. The drive builds the pages and runs the timers.
                & $script:ProposalViewHeadless -View $view
            } else {
                [Terminal.Gui.Application]::Run()
            }
        } finally {
            [Terminal.Gui.Application]::Shutdown()

            if (Test-Path -LiteralPath $scratch) {
                Remove-Item -LiteralPath $scratch -Recurse -Force
            }
        }

        & $view.Collect -View $view
        $outcome = 'Cancelled'

        if ($view.RunFailed) {
            $outcome = 'Failed'
        } elseif ($view.RunDone) {
            $outcome = 'Ran'
        } elseif ($view.Blocked) {
            $outcome = 'Refused'
        }

        [pscustomobject]@{
            PSTypeName     = 'GPOHammer.ProposalViewResult'
            Outcome        = $outcome
            Proposal       = (& $script:ProposalViewEdited -Original $Proposal -Field $view.Fields)
            Log            = [string[]]$view.Log.ToArray()
            PullRequestUrl = [string]$view.PullRequestUrl
        }
    }
}
