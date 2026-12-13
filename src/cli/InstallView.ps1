# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The install view - project decision 497 items 1, 2 and 4 to 6, ADR-0002 rule 5c.
#
# install.ps1's questions as a full-screen terminal UI, yellow on black, drawn from what install.ps1 -Check prints.
# Pages: Checks (the check rows), RSAT (only when a module is missing), What goes where, Other copies (only when
# other copies exist; decision 499) and Install. The view
# changes nothing itself: Install starts install.ps1 -NonInteractive through the installer script adapter and shows
# each line it prints. It ends with Set up now (the caller starts the setup view; this view never calls setup) or
# Finish. The widgets and the page flow are the shared parts in TerminalUiPart.ps1; the window, steps column,
# buttons and status bar are built here as SetupView.ps1 builds its own.

$script:InstallViewAdr = 'docs/adr/0006-output-and-errors.md'

# Whether the terminal UI library is loaded in this process. A spec replaces it.
$script:InstallViewLoaded = $script:TerminalUiPartLoaded

# Who is signed in, for the banner. A spec replaces it.
$script:InstallViewAccount = {
    [CmdletBinding()]
    param ()
    [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

# The headless drive (a spec's way in): the shared one walks every page, the timers running, no keys.
$script:InstallViewHeadless = $script:TerminalUiPartHeadless

# What Quit asks before it leaves.
$script:InstallViewLeaving = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($View.RunStarted) {
        'Leave? The install has run.'
    } else {
        'Leave the install? Nothing has been changed.'
    }
}

# install.ps1's own words for a missing RSAT module, as its refusal prints them.
$script:InstallViewMissing = {
    [CmdletBinding()]
    param ([string[]]$Name)

    foreach ($one in $Name) {
        "The RSAT module $one is missing; add it, then run install.ps1 again."
    }
}

# What the Install page says once install has ended.
$script:InstallViewEnded = {
    [CmdletBinding()]
    param ([string]$Leaf, [int]$Code)

    switch ($Code) {
        0 { "Done: $Leaf ended with exit code 0." }
        4 { 'Refused: exit code 4. The last lines say why.' }
        default { "Failed: $Leaf ended with exit code $Code." }
    }
}

# install.ps1's parameters for the run, one element each: -NonInteractive, -AddRsat when ticked, -Force when given.
$script:InstallViewArgument = {
    [CmdletBinding()]
    param ([hashtable]$View)

    '-NonInteractive'

    if ($View.Answer.AddRsat) {
        '-AddRsat'
    }

    if ($View.Answer.RemoveOldVersions) {
        '-RemoveOldVersions'
    }

    if ($View.Force) {
        '-Force'
    }
}

# The pages, in order. When decides whether the check's report needs the page.
$script:InstallViewPage = @(
    @{
        Title  = 'Checks'
        Render = {
            param ([hashtable]$View, $Page)

            # A missing RSAT module is a Fail row, but the RSAT page offers to add it, so it does not hold Next,
            # and its words say so: install.ps1's own detail ("add it, then run install.ps1 again") is for the
            # text install, and read as a dead end beside an enabled Continue (the user, 2026-11-21).
            $items = @(& $View.Item -Source @($View.Report.Checks))
            $missing = @($View.Report.MissingRsat)

            foreach ($row in $items) {
                $rowModule = [regex]::Match($row.Text, '^The RSAT module (\S+) is present$')

                $isMissing = $rowModule.Success -and $missing -ccontains $rowModule.Groups[1].Value

                if ($row.Result -ceq 'Fail' -and $isMissing) {
                    $row.Result = 'Note'
                    $row.Text = "The RSAT module $($rowModule.Groups[1].Value) is missing"
                    $row.Detail = 'the next page adds it'
                }
            }

            $heading = 'Checks'

            if ($View.Version.Length -gt 0) {
                $heading = "Checks for GPOHammer $($View.Version)"
            }

            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value $heading))
            & $View.CheckList -View $View -Page $Page -Item $items -Top 2 -Rerun 'install.ps1'
        }
    }
    @{
        Title    = 'RSAT'
        OwnFocus = $true
        When     = {
            param ([object]$Report)

            @($Report.MissingRsat).Count -gt 0
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $names = @($View.Report.MissingRsat) -join ', '
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value "Missing RSAT modules: $names"))

            if ($View.Report.IsServer) {
                $kind = @(
                    'This is a Windows server. Adding them installs Windows'
                    'features (Install-WindowsFeature).'
                )
            } else {
                $kind = @(
                    'This is a Windows client. Adding them installs Windows'
                    'capabilities (Add-WindowsCapability).'
                )
            }

            $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value ($kind -join "`n")))
            $Page.Add((& $text -View $View -Tone Dim -Y 5 -Value 'Install needs them: without them it stops.'))
            $Page.Add((& $text -View $View -Tone Dim -Y 6 -Value 'Adding them can take ten minutes or more.'))
            $tick = [Terminal.Gui.CheckBox]::new('Add them now')
            $tick.X = 1
            $tick.Y = 7
            $tick.Checked = [bool]$View.Answer.AddRsat
            $tick.ColorScheme = $View.Theme.Base
            $View.Controls.AddRsat = $tick
            $Page.Add($tick)
            $tick.SetFocus()
        }
        Ends     = {
            param ([hashtable]$View)

            if (-not $View.Answer.AddRsat) {
                (& $View.MissingText -Name @($View.Report.MissingRsat)) -join "`n"
            }
        }
    }
    @{
        Title  = 'What goes where'
        Render = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $heading = 'GPOHammer'

            if ($View.Version.Length -gt 0) {
                $heading = "GPOHammer $($View.Version)"
            }

            $installed = @($View.Report.Installed)

            if (@($View.Report.OtherCopies).Count -gt 0) {
                $beside = 'Other copies of GPOHammer are listed on the next page.'
            } elseif ($installed.Count -gt 0) {
                $listed = $installed -join ', '
                $beside = "Installed beside $listed."
            } else {
                $beside = 'No version is installed yet.'
            }

            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value $heading))
            $Page.Add((& $text -View $View -Tone Dim -Y 1 -Value $beside))
            $top = 3

            if ($View.Force) {
                $forced = '-Force: a copy of this version is replaced.'
                $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value $forced))
                $top = 4
            }

            $lines = foreach ($target in @($View.Report.Targets)) {
                [string]$target.What
                '  ' + [string]$target.Where
            }

            $fill = [Terminal.Gui.Dim]::Fill(0)
            $box = & $View.Box -View $View -Value ($lines -join "`n") -Y $top -Height $fill -ReadOnly
            $Page.Add($box)
        }
    }
    @{
        Title    = 'Other copies'
        OwnFocus = $true
        When     = {
            param ([object]$Report)

            @($Report.OtherCopies).Count -gt 0
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value 'Other copies of GPOHammer'))
            $shadow = "They would shadow or sit beside the new version.`nInstall can remove them once it succeeds."
            $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value $shadow))
            $tick = [Terminal.Gui.CheckBox]::new('Remove them')
            $tick.X = 1
            $tick.Y = 5
            $tick.Checked = [bool]$View.Answer.RemoveOldVersions
            $tick.ColorScheme = $View.Theme.Base
            $View.Controls.RemoveOldVersions = $tick
            $Page.Add($tick)
            $lines = foreach ($copy in @($View.Report.OtherCopies)) {
                "$($copy.Version)  $($copy.Path)"
            }

            $fill = [Terminal.Gui.Dim]::Fill(0)
            $box = & $View.Box -View $View -Value ($lines -join "`n") -Y 7 -Height $fill -ReadOnly
            $Page.Add($box)
            $tick.SetFocus()
        }
    }
    @{
        Title    = 'Install'
        NoBack   = $true
        NextText = 'Set up now'
        Render   = {
            param ([hashtable]$View, $Page)

            $leaf = Split-Path -Path $View.Script -Leaf
            $doing = & $View.NewText -View $View -Tone Strong -Y 0 -Value "$($View.Mark.Doing) Running $leaf"
            $made = & $View.List -View $View -Row @() -Y 2 -Height ([Terminal.Gui.Dim]::Fill(0))
            $log = $made.List
            $shown = $made.Rows
            $Page.Add($doing, $log)
            $View.Doing = $doing
            $View.LogList = $log
            $runWith = [string[]]@(& $View.ArgumentList -View $View)
            $View.Arguments = $runWith
            $View.RunStarted = $true
            $handle = $null

            try {
                $handle = & $View.Start -Script $View.Script -Argument $runWith
            } catch [GpoHammerException] {
                $View.StartFailed = $true
                $View.Log.Add($_.Exception.Message)
                $doing.Text = $_.Exception.Message
                $doing.ColorScheme = $View.Tones.Bad
            }

            if ($null -ne $handle) {
                $View.Ready = $false
                $View.Busy = $true
                & $View.Update -View $View

                & $View.Ticker -View $View -Milliseconds $View.RunMs -Each ({
                        $got = & $handle.Read

                        foreach ($line in @(@($got.Output) + @($got.Error))) {
                            $View.Log.Add($line)

                            foreach ($logRow in @(& $View.LogRow -Line $line -Width ($log.Frame.Width - 1))) {
                                $null = $shown.Add($logRow)
                            }
                        }

                        $height = [Math]::Max(1, $log.Frame.Height)
                        $log.TopItem = [Math]::Max(0, $shown.Count - $height)
                        $log.SetNeedsDisplay()

                        if ($got.Done) {
                            $View.RunExit = [int]$got.ExitCode
                            $doing.Text = & $View.Ended -Leaf $leaf -Code $View.RunExit

                            if ($View.RunExit -ne 0) {
                                $doing.ColorScheme = $View.Tones.Bad
                            } else {
                                # install.ps1's last lines give setup's command for a text install; the
                                # button does the same here (the user, 2026-11-21). Shown, not logged.
                                $buttonLines = @('', ('Press Set up now below to start setup in this window, or ' +
                                        'Finish to run the command above later.'))

                                $buttonWidth = $log.Frame.Width - 1

                                foreach ($buttonLine in $buttonLines) {
                                    $buttonRows = @(& $View.LogRow -Line $buttonLine -Width $buttonWidth)

                                    foreach ($buttonRow in $buttonRows) {
                                        $null = $shown.Add($buttonRow)
                                    }
                                }

                                $log.TopItem = [Math]::Max(0, $shown.Count - $height)
                            }

                            $View.Busy = $false
                            $View.Ready = $View.RunExit -eq 0
                            & $View.Update -View $View
                        }

                        -not $got.Done
                    }.GetNewClosure())
            } else {
                $View.Ready = $false
                & $View.Update -View $View
            }
        }
    }
)

# Keeps what the page's controls hold: the RSAT tick.
$script:InstallViewCollect = {
    [CmdletBinding()]
    param ([hashtable]$View)

    foreach ($name in @($View.Controls.Keys)) {
        $View.Answer[$name] = [bool]$View.Controls[$name].Checked
    }
}

# Enables and names the buttons for the page and the state; Quit reads Finish once install has ended.
$script:InstallViewUpdate = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $page = $View.Pages[$View.Index]
    $noBack = $page.ContainsKey('NoBack') -and $page.NoBack
    $label = 'Next >'

    if ($page.ContainsKey('NextText')) {
        $label = $page.NextText
    }

    $View.BackButton.Enabled = $View.Index -gt 0 -and -not $noBack -and -not $View.Busy
    $View.NextButton.Enabled = $View.Ready -and -not $View.Busy
    $View.NextButton.Text = $label
    $View.QuitButton.Enabled = -not $View.Busy

    if ($null -ne $View.RunExit) {
        $View.QuitButton.Text = 'Finish'
    } else {
        $View.QuitButton.Text = 'Quit'
    }
}

# Next: a page whose Ends gives a refusal ends the wizard with it, and nothing runs; Set up now (Next after a
# run that ended 0) ends the view; otherwise the shared Next.
$script:InstallViewNext = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $page = $View.Pages[$View.Index]
    $refusal = ''

    if ($View.Ready -and -not $View.Busy -and $page.ContainsKey('Ends')) {
        & $View.Collect -View $View
        $refusal = -join @(& $page.Ends -View $View)
    }

    if ($refusal.Length -gt 0) {
        $View.Refusal = $refusal
        & $View.Problem -View $View -Message $refusal
        & $View.Stop -View $View
    } elseif ($View.Ready -and -not $View.Busy) {
        if ($View.Index -eq $View.Pages.Count - 1 -and $View.RunExit -eq 0) {
            $View.SetUp = $true
        }

        & $View.SharedNext -View $View
    }
}

# Quit: Finish after a run, which asks nothing; otherwise the shared Quit, which does nothing while busy.
$script:InstallViewQuit = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($null -ne $View.RunExit) {
        & $View.Stop -View $View
    } else {
        & $View.SharedQuit -View $View
    }
}


function Invoke-InstallView {
    <#
        .SYNOPSIS
            Shows install.ps1's checks in a terminal UI, runs install, and offers Set up now or Finish.

        .DESCRIPTION
            Runs install.ps1 -Check (with -Force when given) and refuses, before drawing anything, when it
            breaks. Then draws a full-screen terminal UI, yellow on black, from the report it printed: the
            checks, where a failed one holds Next back (a missing RSAT module does not); the RSAT page, only
            when a module is missing, with a tick "Add them now" (cleared, the wizard ends with install's own
            refusal); what goes where, with the version and the versions it is installed beside; and the
            install. The install starts install.ps1 -NonInteractive, with -AddRsat when ticked and -Force
            when given, one argument each, and shows each line it prints.

            When install ends 0 the buttons read Set up now and Finish. Set up now ends this view with
            Outcome SetUp, for the caller to start the setup view; this view never calls setup.

            Emits one GPOHammer.InstallViewResult: Outcome (Installed, SetUp, Refused, Failed or Cancelled),
            ExitCode (install's, 4 for a refusal before the run, empty when cancelled), Arguments (what
            install ran with) and Log (the lines it printed, or the refusal). Quit before the run runs
            nothing.

            Needs the terminal UI library loaded, which Import-TerminalUi does.

        .PARAMETER Script
            The full path of install.ps1.

        .PARAMETER Force
            Replace the module version when it is already installed, passed on as -Force.

        .PARAMETER Headless
            For specs only: draws on Terminal.Gui's fake driver and reads no keys.

        .EXAMPLE
            $result = Invoke-InstallView -Script $installPath

            Shows the wizard; $result.Outcome says whether install ran, and whether the admin chose Set up now.

        .LINK
            docs/decisions/0497-install-and-setup-as-a-terminal-ui-wizard.md
    #>
    [CmdletBinding()]
    [OutputType('GPOHammer.InstallViewResult')]
    param (
        # install.ps1.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Script,

        # Replace an installed version.
        [Parameter()]
        [switch]$Force,

        # A spec's way in.
        [Parameter(DontShow)]
        [switch]$Headless
    )

    process {
        if (-not (& $script:InstallViewLoaded)) {
            $text = 'The terminal UI library is not loaded: run Import-TerminalUi first.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:InstallViewAdr)
        }

        $bareWith = @()

        if ($Force) {
            $bareWith = @('-Force')
        }

        $report = (& $script:InstallerScriptCheck -Script $Script -Argument $bareWith).Report
        $pages = @(foreach ($candidate in $script:InstallViewPage) {
                if (-not $candidate.ContainsKey('When') -or (& $candidate.When -Report $report)) {
                    $candidate
                }
            })
        $versionText = [string]$report.Version
        $mark = $script:TerminalUiPartMark
        & $script:TerminalUiPartStart -Headless:$Headless

        try {
            $look = & $script:TerminalUiPartTheme -Driver ([Terminal.Gui.Application]::Driver)

            $view = @{
                Headless     = [bool]$Headless
                Heading      = 'Install'
                Leaving      = $script:InstallViewLeaving
                Script       = $Script
                Force        = [bool]$Force
                Version      = $versionText
                Report       = $report
                Pages        = $pages
                Theme        = $look.Theme
                Tones        = $look.Tones
                Mark         = $mark
                Answer       = @{
                    AddRsat           = @($report.MissingRsat).Count -gt 0
                    RemoveOldVersions = @($report.OtherCopies).Count -gt 0
                }
                Index        = 0
                Token        = 0
                Ready        = $true
                Busy         = $false
                Blocked      = $false
                Stopped      = $false
                RunStarted   = $false
                StartFailed  = $false
                SetUp        = $false
                RunExit      = $null
                Refusal      = ''
                NextText     = ''
                Arguments    = [string[]]@()
                Controls     = @{}
                Problems     = [System.Collections.Generic.List[string]]::new()
                Log          = [System.Collections.Generic.List[string]]::new()
                CheckMs      = 150
                RunMs        = 50
                Start        = $script:InstallerScriptStart
                ArgumentList = $script:InstallViewArgument
                MissingText  = $script:InstallViewMissing
                Ended        = $script:InstallViewEnded
                Item         = $script:TerminalUiPartItem
                NewText      = $script:TerminalUiPartText
                Field        = $script:TerminalUiPartField
                Box          = $script:TerminalUiPartBox
                List         = $script:TerminalUiPartList
                ListRow      = $script:TerminalUiPartRow
                LogRow       = $script:TerminalUiPartLogRow
                Ticker       = $script:TerminalUiPartTicker
                CheckList    = $script:TerminalUiPartCheckList
                Collect      = $script:InstallViewCollect
                Update       = $script:InstallViewUpdate
                Show         = $script:TerminalUiPartShow
                Problem      = $script:TerminalUiPartProblem
                Stop         = $script:TerminalUiPartStop
                GoNext       = $script:InstallViewNext
                SharedNext   = $script:TerminalUiPartNext
                GoBack       = $script:TerminalUiPartBack
                GoQuit       = $script:InstallViewQuit
                SharedQuit   = $script:TerminalUiPartQuit
                Pump         = $script:TerminalUiPartPump
            }

            if ($Headless) {
                $view.CheckMs = 5
                $view.RunMs = 5
            }

            $top = [Terminal.Gui.Application]::Top
            $window = [Terminal.Gui.Window]::new(' GPOHammer install ')
            $window.X = 0
            $window.Y = 0
            $window.Width = [Terminal.Gui.Dim]::Fill()
            $window.Height = [Terminal.Gui.Dim]::Fill(1)
            $window.ColorScheme = $view.Theme.Base

            $account = & $script:InstallViewAccount
            $dot = $mark.Dot
            $bannerText = 'GPOHammer'

            if ($versionText.Length -gt 0) {
                $bannerText = "GPOHammer $versionText"
            }

            $banner = & $view.NewText -View $view -X 5 -Y 0 -Tone Dim -Value "$bannerText  $dot  $account"
            $hammer = & $view.NewText -View $view -X 1 -Y 0 -Tone Plain -Value $mark.Hammer
            $status = & $view.NewText -View $view -X 1 -Y 1 -Tone Dim -Value ''

            # The steps column is 20 wide: What goes where, with its mark, needs 18 inside the frame.
            $stepFrame = [Terminal.Gui.FrameView]::new('Steps')
            $stepFrame.X = 0
            $stepFrame.Y = 2
            $stepFrame.Width = 20
            $stepFrame.Height = [Terminal.Gui.Dim]::Fill(2)
            $pageFrame = [Terminal.Gui.FrameView]::new('')
            $pageFrame.X = 20
            $pageFrame.Y = 2
            $pageFrame.Width = [Terminal.Gui.Dim]::Fill()
            $pageFrame.Height = [Terminal.Gui.Dim]::Fill(2)

            $stepFrame.Add((& $view.NewText -View $view -X 0 -Y 0 -Tone Strong -Value 'INSTALL'))
            $stepLabels = [System.Collections.Generic.List[object]]::new()

            for ($at = 0; $at -lt $pages.Count; $at++) {
                $stepName = '   ' + $pages[$at].Title
                $label = & $view.NewText -View $view -X 0 -Y ($at + 1) -Tone Grey -Value $stepName
                $stepFrame.Add($label)
                $stepLabels.Add($label)
            }

            $backButton = [Terminal.Gui.Button]::new('< Back')
            $nextButton = [Terminal.Gui.Button]::new('Next >')
            $nextButton.IsDefault = $true
            $quitButton = [Terminal.Gui.Button]::new('Quit')
            $backButton.Y = $nextButton.Y = $quitButton.Y = [Terminal.Gui.Pos]::AnchorEnd(1)
            $quitButton.X = 22
            $backButton.X = [Terminal.Gui.Pos]::Percent(45)
            $nextButton.X = [Terminal.Gui.Pos]::Percent(45) + 12

            $view.Window = $window
            $view.PageFrame = $pageFrame
            $view.StepFrame = $stepFrame
            $view.StepLabels = $stepLabels
            $view.BackButton = $backButton
            $view.NextButton = $nextButton
            $view.QuitButton = $quitButton
            $view.Banner = $banner
            $view.Status = $status

            $backButton.add_Clicked({ & $view.GoBack -View $view }.GetNewClosure())
            $nextButton.add_Clicked({ & $view.GoNext -View $view }.GetNewClosure())
            $quitButton.add_Clicked({ & $view.GoQuit -View $view }.GetNewClosure())
            $window.Add($hammer, $banner, $status, $stepFrame, $pageFrame, $quitButton, $backButton, $nextButton)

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
                & $script:InstallViewHeadless -View $view
            } else {
                [Terminal.Gui.Application]::Run()
            }
        } finally {
            [Terminal.Gui.Application]::Shutdown()
        }

        $outcome = 'Cancelled'
        $exitCode = $null
        $arguments = [string[]]@()
        $log = [string[]]@()

        if ($null -ne $view.RunExit) {
            $exitCode = $view.RunExit
            $arguments = $view.Arguments
            $log = $view.Log.ToArray()
            $outcome = 'Failed'

            if ($exitCode -eq 0 -and $view.SetUp) {
                $outcome = 'SetUp'
            } elseif ($exitCode -eq 0) {
                $outcome = 'Installed'
            } elseif ($exitCode -eq 4) {
                $outcome = 'Refused'
            }
        } elseif ($view.StartFailed) {
            $outcome = 'Failed'
            $arguments = $view.Arguments
            $log = $view.Log.ToArray()
        } elseif ($view.Refusal.Length -gt 0) {
            $outcome = 'Refused'
            $exitCode = 4
            $log = [string[]]@($view.Refusal -split "`n")
        } elseif ($view.Blocked) {
            $outcome = 'Refused'
            $exitCode = 4
            $log = [string[]]@($report.Failures)
        }

        [pscustomobject]@{
            PSTypeName = 'GPOHammer.InstallViewResult'
            Outcome    = $outcome
            ExitCode   = $exitCode
            Arguments  = [string[]]$arguments
            Log        = [string[]]$log
        }
    }
}
