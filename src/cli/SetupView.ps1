# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The setup view - project decision 497 items 1 to 5, ADR-0002 rule 5c.
#
# setup.ps1's questions as a full-screen terminal UI, yellow on black, drawn from what setup.ps1 -Check prints.
# Pages: Checks (the bare check's rows), Domain (only when the forest has several), Folder, Role, Working mode,
# Interval (only for a mirror), GitHub (not for a mirror), ADMX files (only when SYSVOL has no central store),
# gMSA, KDS root key (only when the forest has none), Plan (-Check again with every answer) and Run. A folder
# that already holds a settings file has answered
# Role, Working mode and Interval: leaving Folder reads it, and those pages are passed over. The Plan page offers
# to move a mirror task from another folder (-ReplaceMirrorTask). The view changes nothing itself: Run starts
# setup.ps1
# -NonInteractive with the answers, through the installer script adapter, and shows each line it prints. The
# widgets and the page flow are the shared parts in
# TerminalUiPart.ps1; the window, steps column, buttons and status bar are built here as ProposalView.ps1 builds
# its own.

$script:SetupViewAdr = 'docs/adr/0006-output-and-errors.md'

# Whether the terminal UI library is loaded in this process. A spec replaces it.
$script:SetupViewLoaded = $script:TerminalUiPartLoaded

# Who is signed in, for the banner. A spec replaces it.
$script:SetupViewAccount = {
    [CmdletBinding()]
    param ()
    [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

# The headless drive (a spec's way in): the shared one walks every page, the timers running, no keys.
$script:SetupViewHeadless = $script:TerminalUiPartHeadless

# setup.ps1's own words when the admin creates no KDS root key.
$script:SetupViewNoKey = 'No KDS root key, so no gMSA. Create one (Add-KdsRootKey) and run setup.ps1 again.'

# The values behind each radio button, in the order the buttons are drawn, by the answer they set.
$script:SetupViewChoice = @{
    Role           = @('Manage', 'Mirror')
    MirrorInterval = @('Hourly', 'Daily')
    WorkingMode    = @('folder', 'git-push', 'git-pr')
    GmsaRights     = @('Delegated', 'DomainAdmins')
    KdsRootKey     = @('No', 'Backdate', 'Wait')
}

# The DNS names of the domains of this computer's forest. A spec replaces it.
$script:SetupViewForest = $script:InstallerScriptForest

# The working modes a mirror offers: it never applies, so no pull request.
$script:SetupViewMirrorMode = @('folder', 'git-push')

# An answer at this value is not passed to setup: Manage is what setup does without -Role.
$script:SetupViewUnasked = @{ Role = 'Manage' }

# What each working mode means, under its radio buttons. Every line fits the page at 80 x 24.
$script:SetupViewModeText = @{
    'folder'   = @(
        'A plain folder. A scheduled task, running as the gMSA,'
        'applies it every five minutes. No git, no review.'
        ''
        'Setup registers the task, so it must run elevated.'
    )
    'git-push' = @(
        'A git repository. A commit pushed to main is applied by'
        'a workflow on a self-hosted runner, as the gMSA.'
        'History, but no review step.'
        ''
        'Setup runs git init, copies the workflows and commits.'
    )
    'git-pr'   = @(
        'A git repository with review: a pull request shows the'
        'plan; merged, a workflow applies it as the gMSA.'
        'Every change is read by a second person first.'
        ''
        'Setup runs git init, copies the workflows and commits.'
    )
}

# Asks for a folder with Terminal.Gui's own dialog, starting at $Folder. Emits the folder, or nothing when the
# admin cancels. A spec replaces it.
$script:SetupViewBrowse = {
    [CmdletBinding()]
    param ([string]$Title, [string]$Folder)

    $mode = [Terminal.Gui.OpenDialog+OpenMode]::Directory
    $dialog = [Terminal.Gui.OpenDialog]::new($Title, 'Choose a folder', $null, $mode)
    $dialog.CanChooseDirectories = $true
    $dialog.CanChooseFiles = $false
    $dialog.AllowsMultipleSelection = $false

    if ($Folder.Length -gt 0 -and (Test-Path -LiteralPath $Folder -PathType Container)) {
        $dialog.DirectoryPath = $Folder
    }

    [Terminal.Gui.Application]::Run($dialog)

    if (-not $dialog.Canceled -and $dialog.FilePath.Length -gt 0) {
        [string]$dialog.FilePath
    }
}

# What Quit asks before it leaves.
$script:SetupViewLeaving = {
    [CmdletBinding()]
    param ([hashtable]$View)

    if ($View.RunStarted) {
        'Leave? Setup has run.'
    } else {
        'Leave setup? Nothing has been changed.'
    }
}

# The answers as setup's parameters, one element each, from the pages up to $Through: -Server first when given,
# then each answer a page up to there asked for, in page order.
$script:SetupViewAnswer = {
    [CmdletBinding()]
    param ([hashtable]$View, [int]$Through)

    if ($View.Server.Length -gt 0) {
        '-Server'
        $View.Server
    }

    # With no Domain page (a forest of one domain) a -Domain the view was given still goes on to setup.
    $domainAsked = @($View.Pages | Where-Object -FilterScript { $_.Title -ceq 'Domain' })

    if ($domainAsked.Count -eq 0 -and $View.Domain.Length -gt 0) {
        '-Domain'
        $View.Domain
    }

    for ($at = 0; $at -le $Through; $at++) {
        $page = $View.Pages[$at]

        $skipped = $page.ContainsKey('Skip') -and (& $page.Skip -View $View)

        if ($page.ContainsKey('Answers') -and -not $skipped) {
            foreach ($name in $page.Answers) {
                # No repository in folder mode, and none when it was left blank.
                if ($name -ceq 'Repository' -and
                    ($View.Answer.WorkingMode -ceq 'folder' -or $View.Answer.Repository.Length -eq 0)) {
                    continue
                }

                $unasked = $View.Unasked.ContainsKey($name) -and $View.Unasked[$name] -ceq $View.Answer[$name]

                if (-not $unasked) {
                    '-' + $name
                    [string]$View.Answer[$name]
                }
            }
        }

        # A switch is passed bare, when its answer is true.
        if ($page.ContainsKey('Switches') -and -not $skipped) {
            foreach ($name in $page.Switches) {
                if ($View.Answer[$name] -eq $true) {
                    '-' + $name
                }
            }
        }
    }
}

# A command line as the admin could type it: a word with anything but letters, digits and . : - _ is quoted.
$script:SetupViewLine = {
    [CmdletBinding()]
    param ([string]$Script, [string[]]$Argument)

    $words = foreach ($word in @(@('pwsh', '-NoProfile', '-File', $Script) + @($Argument))) {
        if ($word -cmatch '^[A-Za-z0-9.:_-]+$') {
            $word
        } else {
            "'" + $word.Replace("'", "''") + "'"
        }
    }

    $words -join ' '
}

# Runs setup -Check with these answers. Emits the Detail of the failed row named $Row, the refusal when the
# check itself breaks, or nothing.
$script:SetupViewRow = {
    [CmdletBinding()]
    param ([hashtable]$View, [string[]]$Argument, [string]$Row)

    $problem = ''
    $mark = $View.Mark

    if (-not $View.Headless) {
        $View.Status.Text = "Checking $($mark.Dots)"
        [Terminal.Gui.Application]::Refresh()
    }

    try {
        $checked = & $View.Check -Script $View.Script -Argument $Argument

        foreach ($one in @($checked.Report.Checks)) {
            if ($one.Text -ceq $Row -and $one.Result -ceq 'Fail') {
                $problem = [string]$one.Detail
            }
        }
    } catch [GpoHammerException] {
        $problem = $_.Exception.Message
    } finally {
        $View.Status.Text = ''
    }

    $problem
}

# A field for a folder, with a Browse button beside it, at row $Y. Returns the field.
$script:SetupViewFolder = {
    [CmdletBinding()]
    param ([hashtable]$View, $Page, [string]$Name, [string]$Title, [int]$Y)

    $field = & $View.Field -View $View -Value ([string]$View.Answer[$Name]) -X 1 -Y $Y
    $field.Width = [Terminal.Gui.Dim]::Fill(13)
    $browse = [Terminal.Gui.Button]::new('Browse' + $View.Mark.Dots)
    $browse.X = [Terminal.Gui.Pos]::AnchorEnd(11)
    $browse.Y = $Y
    $browseTitle = $Title
    $browse.add_Clicked({
            $chosen = -join @(& $View.Browse -Title $browseTitle -Folder $field.Text.ToString())

            if ($chosen.Length -gt 0) {
                $field.Text = $chosen
            }
        }.GetNewClosure())
    $View.Controls[$Name] = $field
    $View.BrowseButton = $browse
    $Page.Add($field, $browse)
    $field.SetFocus()
    $field
}

# A radio button group for one answer, at column 1, row $Y.
$script:SetupViewRadio = {
    [CmdletBinding()]
    param ([hashtable]$View, $Page, [string]$Name, [string[]]$Label, [int]$Y)

    $chosen = [Math]::Max(0, [array]::IndexOf($View.Choices[$Name], [string]$View.Answer[$Name]))
    $radio = [Terminal.Gui.RadioGroup]::new(1, $Y, [NStack.ustring[]]$Label, $chosen)
    $radio.ColorScheme = $View.Theme.Base
    $View.Controls[$Name] = $radio
    $Page.Add($radio)
    $radio.SetFocus()
    $radio
}

# The Plan page's text: the failures, the steps and the rights.
$script:SetupViewPlanText = {
    [CmdletBinding()]
    param ([hashtable]$View, [object]$Report, [string]$Refusal)

    $mark = $View.Mark
    $lines = [System.Collections.Generic.List[string]]::new()

    if ($null -ne $View.Held) {
        $heldRole = $View.Held.Role.ToLowerInvariant()
        $lines.Add("This folder already holds a $heldRole in $($View.Held.WorkingMode) mode; setup keeps them.")
        $lines.Add('')
    }

    if ($Refusal.Length -gt 0) {
        $lines.Add("$($mark.Fail) $Refusal")
    } else {
        foreach ($failure in @($Report.Failures)) {
            $lines.Add("$($mark.Fail) $failure")
        }

        if ($lines.Count -gt 0) {
            $lines.Add('')
        }

        $lines.Add('Steps')

        foreach ($step in @($Report.Steps)) {
            $lines.Add("$($mark.Doing) $step")
        }

        $grants = @($Report.Grants)

        if ($grants.Count -gt 0) {
            $lines.Add('')
            $lines.Add('Rights')

            foreach ($grant in $grants) {
                if ($grant.Held) {
                    $lines.Add("  $($mark.Pass) $($grant.Text)  (already granted)")
                } else {
                    $lines.Add("  $($mark.Doing) $($grant.Text)")
                }
            }
        }
    }

    $lines -join "`n"
}

# Runs setup -Check with every answer, for the Plan page: emits @{ Text; Blocked; Move }, Blocked when the check
# found a failure or broke, Move when a failed check says a scheduled task serves another folder.
$script:SetupViewPlanned = {
    [CmdletBinding()]
    param ([hashtable]$View, [string[]]$Argument)

    $refusal = ''
    $report = $null
    $moves = $false

    try {
        $report = (& $View.Check -Script $View.Script -Argument $Argument).Report
    } catch [GpoHammerException] {
        $refusal = $_.Exception.Message
    }

    $failed = $refusal.Length -gt 0

    if (-not $failed) {
        $failed = @($report.Failures).Count -gt 0

        foreach ($one in @($report.Checks)) {
            if ($one.Result -ceq 'Fail' -and $one.Text -cmatch '^The scheduled task .+ serves this folder$') {
                $moves = $true
            }
        }
    }

    $planned = @{ View = $View; Report = $report; Refusal = $refusal }
    @{ Text = (& $View.PlanText @planned); Blocked = $failed; Move = $moves }
}

# What the Run page says once setup has ended.
$script:SetupViewEnded = {
    [CmdletBinding()]
    param ([string]$Leaf, [int]$Code)

    switch ($Code) {
        0 { "Done: $Leaf ended with exit code 0." }
        2 { 'Done: exit code 2, the first plan lists changes; the last lines say what they are.' }
        4 { 'Refused: exit code 4. The last lines say why.' }
        default { "Failed: $Leaf ended with exit code $Code." }
    }
}

# The lines of a run's log the script prints once the wizard has closed, where they can be copied (2026-11-18:
# the GitHub steps could only be read): its Next section, from the last Next heading, then the lines the
# script wrote as errors ("setup.ps1: ..."). A run that failed with neither prints its last ten lines.
$script:SetupViewAfter = {
    [CmdletBinding()]
    param ([string[]]$Log, [string]$Leaf, [bool]$Ran)

    $nextAt = -1

    for ($at = 0; $at -lt $Log.Count; $at++) {
        if ($Log[$at].Trim() -ceq 'Next') {
            $nextAt = $at
        }
    }

    $after = [System.Collections.Generic.List[string]]::new()

    if ($nextAt -ge 0) {
        $after.AddRange([string[]]$Log[$nextAt..($Log.Count - 1)])
    }

    if (-not $Ran) {
        # Those before the Next heading: the section holds the rest already.
        $before = if ($nextAt -ge 0) { $nextAt } else { $Log.Count }
        $errorLine = @($Log | Select-Object -First $before | Where-Object -FilterScript {
                $_.StartsWith("${Leaf}: ")
            })

        if ($errorLine.Count -gt 0) {
            $after.AddRange([string[]]$errorLine)
        } elseif ($nextAt -lt 0) {
            $after.AddRange([string[]]@($Log | Select-Object -Last 10))
        }
    }

    $after.ToArray()
}

# The GitHub page's gh line, from the check's GitHub fact: @{ Gh; Account }.
$script:SetupViewGitHubText = {
    [CmdletBinding()]
    param ([hashtable]$Fact)

    if (-not $Fact.Gh) {
        'gh is not installed: leave the repository blank,' + "`n" + 'or install gh, then Recheck.'
    } elseif ($Fact.Account.Length -gt 0) {
        "gh signed in as $($Fact.Account)"
    } else {
        'gh is not signed in: run gh auth login in another' + "`n" +
        'window, then Recheck. Or leave the repository blank.'
    }
}

# Recheck: runs the bare check again (the view's first check's arguments) and redraws the gh line. A check that
# breaks shows its message on the line.
$script:SetupViewRecheck = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $bare = @()

    if ($View.Server.Length -gt 0) {
        $bare = @('-Server', $View.Server)
    }

    try {
        $report = (& $View.Check -Script $View.Script -Argument $bare).Report
        $fact = @{ Gh = $false; Account = '' }

        if ($null -ne $report.PSObject.Properties['GitHub']) {
            $fact.Gh = [bool]$report.GitHub.Gh
            $fact.Account = [string]$report.GitHub.Account
        }

        $View.GitHub = $fact
        $View.GitHubLine.Text = & $View.GitHubText -Fact $fact
    } catch [GpoHammerException] {
        $View.GitHubLine.Text = $_.Exception.Message
    }
}

# Draws a page, passing over the pages the answers skip (a mirror has no gMSA) in the direction of travel.
$script:SetupViewShow = {
    [CmdletBinding()]
    param ([hashtable]$View, [int]$Index)

    $step = if ($Index -ge $View.Index) { 1 } else { -1 }
    $skipping = {
        param ([int]$At)

        $page = $View.Pages[$At]
        $page.ContainsKey('Skip') -and (& $page.Skip -View $View)
    }

    $pageAt = $Index

    while ($pageAt -gt 0 -and $pageAt -lt $View.Pages.Count - 1 -and (& $skipping -At $pageAt)) {
        $pageAt += $step
    }

    & $script:TerminalUiPartShow -View $View -Index $pageAt

    for ($at = 0; $at -lt $View.StepLabels.Count; $at++) {
        if (& $skipping -At $at) {
            $View.StepLabels[$at].Text = ''
        }
    }
}

# Leaving the Role page: a mirror's working modes are folder and git-push, and a held git-pr goes back to folder.
$script:SetupViewRoleLeft = {
    [CmdletBinding()]
    param ([hashtable]$View)

    # A mirror task is moved only by a mirror: a change of role takes back the tick on the Plan page.
    $View.Answer.ReplaceMirrorTask = $false

    if ($View.Answer.Role -ceq 'Mirror') {
        $View.Choices.WorkingMode = $script:SetupViewMirrorMode

        if ($View.Answer.WorkingMode -ceq 'git-pr') {
            $View.Answer.WorkingMode = 'folder'
        }
    } else {
        $View.Choices.WorkingMode = $script:SetupViewChoice.WorkingMode
    }
}

# The settings file a working folder holds, policy/gpohammer.yaml: emits what Get-SettingsFile reads from it
# (a refusal is the reader's own), or nothing when the folder holds none. A spec replaces it.
$script:SetupViewSettings = {
    [CmdletBinding()]
    param ([string]$Path)

    $settingsFile = Join-Path -Path (Join-Path -Path $Path -ChildPath 'policy') -ChildPath 'gpohammer.yaml'

    if (Test-Path -LiteralPath $settingsFile -PathType Leaf) {
        Get-SettingsFile -Path $settingsFile
    }
}

# The role, working mode and mirror interval a settings file holds, as the view's answers name them.
$script:SetupViewHeld = {
    [CmdletBinding()]
    param ([object]$Settings)

    $heldRole = 'Manage'
    $heldInterval = 'Hourly'

    if ($Settings.Role -ceq 'mirror') {
        $heldRole = 'Mirror'
    }

    if ($Settings.MirrorInterval -ceq 'PT24H' -or $Settings.MirrorInterval -ceq 'P1D') {
        $heldInterval = 'Daily'
    }

    @{ Role = $heldRole; WorkingMode = [string]$Settings.WorkingMode; MirrorInterval = $heldInterval }
}

# Whether the page is passed over: a folder that holds settings has answered Role, Working mode and Interval.
$script:SetupViewHeldSkip = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $null -ne $View.Held
}

# Leaving the Folder page: reads the settings the folder holds, then runs -Check with the answers so far. A file
# that cannot be read is the page's problem. A folder that holds settings takes its role, working mode and
# interval as the answers, so the pages that ask them are passed over (setup takes them from the file).
$script:SetupViewFolderLeft = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $View.Held = $null

    if ($View.Answer.Path.Length -eq 0) {
        'Type the working folder, or choose one with Browse.'
    } else {
        $held = @()
        $unread = ''

        try {
            $held = @(& $View.Settings -Path $View.Answer.Path)
        } catch [GpoHammerException] {
            $unread = $_.Exception.Message
        }

        if ($unread.Length -gt 0) {
            $unread
        } else {
            $through = & $View.AnswerList -View $View -Through $View.Index
            $refused = & $View.Row -View $View -Argument $through -Row 'The working folder can be used'

            if ($refused.Length -gt 0) {
                $refused
            } elseif ($held.Count -gt 0) {
                $View.Held = & $script:SetupViewHeld -Settings $held[0]

                foreach ($name in @('Role', 'WorkingMode', 'MirrorInterval')) {
                    $View.Answer[$name] = $View.Held[$name]
                }

                & $script:SetupViewRoleLeft -View $View
            }
        }
    }
}

# Leaving the Domain page: runs -Check for the chosen domain. A domain other than the one the view has been
# showing takes the report, the banner and the Folder page's default (C:\GPOHammer\<domain>) with it.
$script:SetupViewDomainLeft = {
    [CmdletBinding()]
    param ([hashtable]$View)

    $problem = ''
    $mark = $View.Mark

    if (-not $View.Headless) {
        $View.Status.Text = "Checking $($mark.Dots)"
        [Terminal.Gui.Application]::Refresh()
    }

    try {
        $through = & $View.AnswerList -View $View -Through $View.Index
        $report = (& $View.Check -Script $View.Script -Argument $through).Report

        foreach ($one in @($report.Checks)) {
            if ($one.Text -ceq 'The domain is in this computer''s forest' -and $one.Result -ceq 'Fail') {
                $problem = [string]$one.Detail
            }
        }

        if ($problem.Length -eq 0 -and [string]$report.Domain -cne [string]$View.Report.Domain) {
            $View.Report = $report
            $View.Answer.Path = [string]$report.Path
            $View.Banner.Text = "$($report.Domain)  $($mark.Dot)  PDC $($report.PdcEmulator)  $($mark.Dot)  " +
            $View.Account
        }
    } catch [GpoHammerException] {
        $problem = $_.Exception.Message
    } finally {
        $View.Status.Text = ''
    }

    $problem
}

# The pages, in order. When decides whether the bare check's report needs the page; Answers names what it asks.
$script:SetupViewPage = @(
    @{
        Title  = 'Checks'
        Render = {
            param ([hashtable]$View, $Page)

            $items = @(& $View.Item -Source @($View.Report.Checks))
            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value "Checks on $($View.Report.Domain)"))
            & $View.CheckList -View $View -Page $Page -Item $items -Top 2 -Rerun 'setup.ps1'
        }
    }
    @{
        Title    = 'Domain'
        Answers  = @('Domain')
        OwnFocus = $true
        Render   = {
            param ([hashtable]$View, $Page)

            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'Which domain is this setup for?'))
            $null = & $View.Radio -View $View -Page $Page -Name 'Domain' -Label $View.Choices.Domain -Y 2
            $lower = 3 + $View.Choices.Domain.Count
            $Page.Add((& $View.NewText -View $View -Tone Dim -Y $lower -Value (@(
                            'The domains of this computer''s forest. The folder, the'
                            'gMSA and the rights are made for the one you choose.'
                        ) -join "`n")))
        }
        Leave    = $script:SetupViewDomainLeft
    }
    @{
        Title    = 'Folder'
        Answers  = @('Path')
        OwnFocus = $true
        Render   = {
            param ([hashtable]$View, $Page)

            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'Where should the policy be kept?'))
            $null = & $View.Folder -View $View -Page $Page -Name 'Path' -Title 'Working folder' -Y 2
            $Page.Add((& $View.NewText -View $View -Tone Dim -Y 4 -Value (@(
                            'The module writes into its policy subfolder. The Studio'
                            'opens this folder too, so it cannot be under AppData,'
                            'Program Files or Windows: Edge''s folder picker refuses'
                            'them.'
                        ) -join "`n")))
        }
        Leave    = $script:SetupViewFolderLeft
    }
    @{
        Title    = 'Role'
        Answers  = @('Role')
        OwnFocus = $true
        Skip     = $script:SetupViewHeldSkip
        Render   = {
            param ([hashtable]$View, $Page)

            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'What is this computer for?'))
            $roleLabel = @(
                'Manage: apply the declarations to the domain'
                'Mirror: keep a copy of the domain, never apply'
            )
            $null = & $View.Radio -View $View -Page $Page -Name 'Role' -Label $roleLabel -Y 2
            $Page.Add((& $View.NewText -View $View -Tone Dim -Y 5 -Value (@(
                            'A mirror reads the domain on a schedule and keeps what'
                            'it finds as declarations. It changes nothing in the'
                            'domain and needs no gMSA.'
                        ) -join "`n")))
        }
        Leave    = $script:SetupViewRoleLeft
    }
    @{
        Title    = 'Working mode'
        Answers  = @('WorkingMode')
        OwnFocus = $true
        Skip     = $script:SetupViewHeldSkip
        Render   = {
            param ([hashtable]$View, $Page)

            $about = $View.ModeText
            $modes = $View.Choices.WorkingMode
            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'How does a change reach the domain?'))
            $radio = & $View.Radio -View $View -Page $Page -Name 'WorkingMode' -Label $modes -Y 2
            $detail = & $View.NewText -View $View -Tone Dim -Y 6 -Value (
                $about[$modes[$radio.SelectedItem]] -join "`n")
            $Page.Add($detail)
            $radio.add_SelectedItemChanged({
                    param ($change)

                    $detail.Text = $about[$modes[$change.SelectedItem]] -join "`n"
                }.GetNewClosure())
        }
    }
    @{
        Title    = 'Interval'
        Answers  = @('MirrorInterval')
        OwnFocus = $true
        Skip     = {
            param ([hashtable]$View)

            $null -ne $View.Held -or $View.Answer.Role -cne 'Mirror'
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'How often does the mirror run?'))
            $null = & $View.Radio -View $View -Page $Page -Name 'MirrorInterval' -Label @(
                'Hourly'
                'Daily'
            ) -Y 2
        }
    }
    @{
        # In folder mode the page stays in the list (the pages are chosen before any answer exists) and says
        # there is nothing to ask; it has no field, so its answer is never collected. A mirror passes it over: it
        # pushes with a deploy key and runs no runner, so setup refuses -Repository for one.
        Title    = 'GitHub'
        Answers  = @('Repository')
        OwnFocus = $true
        Skip     = {
            param ([hashtable]$View)

            $View.Answer.Role -ceq 'Mirror'
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText

            if ($View.Answer.WorkingMode -ceq 'folder') {
                $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value 'No GitHub repository in folder mode'))
                $none = 'Folder mode has no repository; nothing to ask here.'
                $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value $none))
            } else {
                $ask = 'Which GitHub repository should setup make and push?'
                $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value $ask))
                $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value 'owner/name'))
                $field = & $View.Field -View $View -Value ([string]$View.Answer.Repository) -X 14 -Y 2
                $View.Controls.Repository = $field
                $Page.Add($field)
                $Page.Add((& $text -View $View -Tone Dim -Y 4 -Value (@(
                                'Setup makes it private when it is missing, pushes,'
                                'then installs this server''s runner. Blank: setup'
                                'ends with the GitHub steps instead. A repository'
                                'that already holds commits is refused: add a'
                                'server with runner.ps1.'
                            ) -join "`n")))
                $line = & $text -View $View -Tone Plain -Y 10 -Value (& $View.GitHubText -Fact $View.GitHub)
                $line.Height = 2
                $View.GitHubLine = $line
                $recheck = [Terminal.Gui.Button]::new('Recheck')
                $recheck.X = 1
                $recheck.Y = 13
                $recheck.add_Clicked({ & $View.RecheckLine -View $View }.GetNewClosure())
                $View.Recheck = $recheck
                $Page.Add($line, $recheck)
                $field.SetFocus()
            }
        }
        Leave    = {
            param ([hashtable]$View)

            $named = $View.Answer.Repository

            if ($View.Answer.WorkingMode -cne 'folder' -and $named.Length -gt 0) {
                if ($named -cnotmatch '^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$') {
                    'Type the repository as owner/name, for example contoso/gpo-policy, or leave it blank.'
                } elseif ($View.GitHub.Account.Length -eq 0) {
                    'gh is not signed in, so setup cannot push. Sign in and Recheck, ' +
                    'or leave the repository blank.'
                }
            }
        }
    }
    @{
        Title    = 'ADMX files'
        Answers  = @('CentralStore')
        OwnFocus = $true
        When     = {
            param ([object]$Report)

            -not $Report.CentralStore.InSysvol
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $heading = "$($View.Report.Domain) has no central store in SYSVOL."
            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value $heading))
            $Page.Add((& $View.NewText -View $View -Tone Dim -Y 1 -Value (@(
                            'The ADMX catalog needs a folder of ADMX files: a Windows'
                            'PolicyDefinitions folder, or any folder of .admx files.'
                        ) -join "`n")))
            $null = & $View.Folder -View $View -Page $Page -Name 'CentralStore' -Title 'ADMX files' -Y 4
            $written = 'Written to the settings file as centralStore.'
            $Page.Add((& $View.NewText -View $View -Tone Dim -Y 6 -Value $written))
        }
        Leave    = {
            param ([hashtable]$View)

            if ($View.Answer.CentralStore.Length -eq 0) {
                'Type the folder of ADMX files, or choose one with Browse.'
            } else {
                $through = & $View.AnswerList -View $View -Through $View.Index
                & $View.Row -View $View -Argument $through -Row 'The folder of ADMX files holds .admx files'
            }
        }
    }
    @{
        Title    = 'gMSA'
        Answers  = @('GmsaName', 'GmsaRights', 'GmsaGroup')
        OwnFocus = $true
        Skip     = {
            param ([hashtable]$View)

            $View.Answer.Role -ceq 'Mirror'
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value 'The account the apply runs as'))
            $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value 'gMSA name'))
            $name = & $View.Field -View $View -Value ([string]$View.Answer.GmsaName) -X 14 -Y 2
            $View.Controls.GmsaName = $name
            $Page.Add($name)
            $Page.Add((& $text -View $View -Tone Dim -Y 4 -Value 'Rights'))
            $rightsLabel = @(
                'delegated: a group holding only the rights apply needs'
                'domain-admins: the gMSA joins Domain Admins'
            )
            $rights = & $View.Radio -View $View -Page $Page -Name 'GmsaRights' -Label $rightsLabel -Y 5
            $Page.Add((& $text -View $View -Tone Dim -Y 8 -Value 'Joins group'))
            $group = & $View.Field -View $View -Value ([string]$View.Answer.GmsaGroup) -X 14 -Y 8
            $View.Controls.GmsaGroup = $group
            $Page.Add($group)
            $name.SetFocus()

            # A group still at the default for the rights it was is swapped to the default for the new rights.
            $values = $View.Choices.GmsaRights
            $usual = $View.GroupDefault
            $rights.add_SelectedItemChanged({
                    param ($change)

                    $was = $values[[Math]::Max(0, $change.PreviousSelectedItem)]
                    $now = $values[$change.SelectedItem]

                    if ($group.Text.ToString() -ceq $usual[$was]) {
                        $group.Text = $usual[$now]
                    }
                }.GetNewClosure())
        }
        Leave    = {
            param ([hashtable]$View)

            if ($View.Answer.GmsaName.Length -eq 0) {
                'Type the gMSA''s name.'
            } elseif ($View.Answer.GmsaGroup.Length -eq 0) {
                'Type the group the gMSA joins.'
            }
        }
    }
    @{
        Title    = 'KDS root key'
        Answers  = @('KdsRootKey')
        OwnFocus = $true
        Skip     = {
            param ([hashtable]$View)

            $View.Answer.Role -ceq 'Mirror'
        }
        When     = {
            param ([object]$Report)

            # Only a key known to be missing: null is a check by an account that cannot read the keys.
            $false -eq $Report.Gmsa.KdsRootKey
        }
        NextText = {
            param ([hashtable]$View)

            if ($View.Controls.KdsRootKey.SelectedItem -eq 0) {
                'Stop'
            } else {
                'Next >'
            }
        }
        Render   = {
            param ([hashtable]$View, $Page)

            $text = $View.NewText
            $heading = 'The forest has no KDS root key, which a gMSA needs.'
            $Page.Add((& $text -View $View -Tone Strong -Y 0 -Value $heading))
            $Page.Add((& $text -View $View -Tone Dim -Y 2 -Value (@(
                            'A new key is usable only after 10 hours, so every domain'
                            'controller has it. Backdating skips the wait, which is'
                            'safe in a lab with one domain controller and risky where'
                            'replication is slow. A root key is forest-wide and'
                            'cannot be undone.'
                        ) -join "`n")))
            $keyLabel = @(
                'Don''t create one: stop here'
                'Create it, backdated'
                'Create it, effective in 10 hours'
            )
            $radio = & $View.Radio -View $View -Page $Page -Name 'KdsRootKey' -Label $keyLabel -Y 8
            $waitText = 'Setup makes the key and stops; run it again in 10 hours.'
            $later = & $text -View $View -Tone Dim -Y 12 -Value ''
            $Page.Add($later)

            $sync = {
                if ($radio.SelectedItem -eq 2) {
                    $later.Text = $waitText
                } else {
                    $later.Text = ''
                }
            }.GetNewClosure()
            & $sync
            $radio.add_SelectedItemChanged({
                    & $sync
                    & $View.Update -View $View
                }.GetNewClosure())
        }
        Ends     = {
            param ([hashtable]$View)

            if ($View.Answer.KdsRootKey -ceq 'No') {
                $View.NoKey
            }
        }
    }
    @{
        Title    = 'Plan'
        NextText = 'Run'
        Switches = @('ReplaceMirrorTask')
        Render   = {
            param ([hashtable]$View, $Page)

            $mark = $View.Mark
            $answers = @(& $View.AnswerList -View $View -Through ($View.Pages.Count - 1))
            $runWith = [string[]](@('-NonInteractive') + $answers)
            $command = & $View.Line -Script $View.Script -Argument $runWith
            $Page.Add((& $View.NewText -View $View -Tone Strong -Y 0 -Value 'What setup will do'))
            $waiting = "Checking with every answer $($mark.Dots)"
            $box = & $View.Box -View $View -Value $waiting -Y 1 -Height ([Terminal.Gui.Dim]::Fill(6)) -ReadOnly

            # The command line keeps four rows of its own at the foot, so it shows however long the steps run;
            # the steps box scrolls (Tab to it, then the arrows).
            $commandLabel = & $View.NewText -View $View -Tone Strong -Value 'The command' -Y (
                [Terminal.Gui.Pos]::AnchorEnd(6))
            $commandBox = & $View.Box -View $View -Value $command -Y 0 -Height 4 -ReadOnly
            $commandBox.Y = [Terminal.Gui.Pos]::AnchorEnd(5)
            $summary = & $View.NewText -View $View -Value '' -Y ([Terminal.Gui.Pos]::AnchorEnd(1))
            $Page.Add($box, $commandLabel, $commandBox, $summary)
            $View.PlanBox = $box
            $View.CommandBox = $commandBox
            $View.MoveBox = $null

            # A check box above the command, shown once a failed check says a task serves another folder (and
            # while it is ticked, when that check no longer fails). It takes one more row from the steps box,
            # and ticking it plans again with -ReplaceMirrorTask.
            $moveShown = @{ Done = $false }
            $ticked = {
                $View.Answer.ReplaceMirrorTask = [bool]$View.MoveBox.Checked
                & $View.Show -View $View -Index $View.Index
            }.GetNewClosure()
            $showMove = {
                if (-not $moveShown.Done) {
                    $moveShown.Done = $true
                    $moveLabel = 'Move the mirror task to this folder'
                    $moveBox = [Terminal.Gui.CheckBox]::new($moveLabel, [bool]$View.Answer.ReplaceMirrorTask)
                    $moveBox.X = 1
                    $moveBox.Y = [Terminal.Gui.Pos]::AnchorEnd(8)
                    $moveBox.ColorScheme = $View.Theme.Base
                    $moveNote = & $View.NewText -View $View -Tone Dim -X 5 -Value (
                        '(the mirror in the other folder stops)') -Y ([Terminal.Gui.Pos]::AnchorEnd(7))
                    $box.Height = [Terminal.Gui.Dim]::Fill(8)
                    $Page.Add($moveBox, $moveNote)
                    $View.MoveBox = $moveBox
                    $moveBox.add_Toggled($ticked)
                    $Page.LayoutSubviews()
                    $Page.SetNeedsDisplay()
                }
            }.GetNewClosure()

            if ($View.Answer.ReplaceMirrorTask -eq $true) {
                & $showMove
            }

            $View.Ready = $false
            $View.Busy = $true
            & $View.Update -View $View

            & $View.Ticker -View $View -Milliseconds $View.PlanMs -Each ({
                    # Checked as the run will be, -NonInteractive included: a run with no -Role manages, and
                    # only a manage needs Domain Admins (decision 517).
                    $planned = & $View.Planned -View $View -Argument $runWith
                    $box.Text = $planned.Text
                    $blocked = $planned.Blocked

                    if ($planned.Move) {
                        & $showMove
                    }

                    if ($blocked) {
                        $summary.Text = 'Refused: fix it on its page, or quit. Nothing has run.'
                        $summary.ColorScheme = $View.Tones.Bad
                    } else {
                        $summary.Text = 'Nothing has been changed yet.'
                        $View.RunWith = $runWith
                    }

                    $View.Ready = -not $blocked
                    $View.Busy = $false
                    & $View.Update -View $View
                    $false
                }.GetNewClosure())
        }
    }
    @{
        Title    = 'Run'
        NoBack   = $true
        NextText = 'Finish'
        Render   = {
            param ([hashtable]$View, $Page)

            $leaf = Split-Path -Path $View.Script -Leaf
            $doingText = "$($View.Mark.Doing) Running $leaf"
            $doing = & $View.NewText -View $View -Tone Strong -Y 0 -Value ($doingText + ' (0:00)')
            # A long step (the domain import) prints nothing for minutes: the bar moves and the clock runs
            # while setup does, so the window is never still.
            $bar = [Terminal.Gui.ProgressBar]::new()
            $bar.X = 1
            $bar.Y = 1
            $bar.Width = [Terminal.Gui.Dim]::Fill(1)
            $bar.ColorScheme = $View.Theme.Base
            $made = & $View.List -View $View -Row @() -Y 3 -Height ([Terminal.Gui.Dim]::Fill(0))
            $log = $made.List
            $shown = $made.Rows
            $Page.Add($doing, $bar, $log)
            $View.Doing = $doing
            $View.RunBar = $bar
            $View.LogList = $log
            $View.Arguments = $View.RunWith
            $View.RunStarted = $true
            $handle = $null

            try {
                $handle = & $View.Start -Script $View.Script -Argument $View.RunWith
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
                $clock = [System.Diagnostics.Stopwatch]::StartNew()
                # A closure's assignment does not outlive one tick, so the last pulse lives in a table.
                $pulse = @{ At = [long]0 }

                & $View.Ticker -View $View -Milliseconds $View.RunMs -Each ({
                        $got = & $handle.Read
                        $elapsed = $clock.Elapsed

                        if ($elapsed.TotalMilliseconds - $pulse.At -ge $View.PulseMs) {
                            $pulse.At = [long]$elapsed.TotalMilliseconds
                            $bar.Pulse()
                        }

                        $minutes = [int][Math]::Floor($elapsed.TotalMinutes)
                        $doing.Text = $doingText + ' (' + $minutes + ':' + $elapsed.Seconds.ToString('00') + ')'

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
                            $bar.Fraction = 1

                            if ($View.RunExit -ne 0 -and $View.RunExit -ne 2) {
                                $doing.ColorScheme = $View.Tones.Bad
                            }

                            $View.Busy = $false
                            $View.Ready = $true
                            & $View.Update -View $View
                        }

                        -not $got.Done
                    }.GetNewClosure())
            }
        }
    }
)

# Keeps what the page's controls hold: a radio group's value, a field's text without its outer spaces.
$script:SetupViewCollect = {
    [CmdletBinding()]
    param ([hashtable]$View)

    foreach ($name in @($View.Controls.Keys)) {
        $control = $View.Controls[$name]

        if ($View.Choices.ContainsKey($name)) {
            $View.Answer[$name] = $View.Choices[$name][$control.SelectedItem]
        } else {
            $View.Answer[$name] = $control.Text.ToString().Trim()
        }
    }
}

# Enables and names the buttons for the page and the state.
$script:SetupViewUpdate = {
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

    $View.BackButton.Enabled = $View.Index -gt 0 -and -not $noBack -and -not $View.Busy
    $View.NextButton.Enabled = $View.Ready -and -not $View.Busy
    $View.NextButton.Text = $label
    $View.QuitButton.Enabled = -not $View.Busy
}

# Next: a page whose Ends gives a refusal ends the wizard with it, and nothing runs; otherwise the shared Next.
$script:SetupViewNext = {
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
    } elseif (-not $View.Busy) {
        & $View.SharedNext -View $View
    }
}


function Invoke-SetupView {
    <#
        .SYNOPSIS
            Asks setup.ps1's questions in a terminal UI, shows the plan, and runs setup with the answers.

        .DESCRIPTION
            Runs setup.ps1 -Check (with -Server when given) and refuses, before drawing anything, when it
            breaks. Then draws a full-screen terminal UI, yellow on black, from the report it printed: the
            checks, where a failed one holds Next back; the folder; the role (manage or mirror); the working
            mode; the mirror's interval, only for a mirror; the GitHub repository, not for a mirror; the folder of
            ADMX files, only when SYSVOL has no central store; the gMSA; the KDS root key, only when the forest
            has none; the plan, from -Check run again with every answer; and the run.

            Leaving the Folder page reads the folder's settings file, when it has one: a folder that already
            holds a role, working mode and interval keeps them, so the pages that ask them are passed over and
            setup is not given them; a settings file that cannot be read is shown as the page's problem.
            Leaving the Folder or ADMX files page runs -Check with the answers so far and shows the run's own
            refusal for that folder. Declining a KDS root key ends the wizard with setup's own refusal. A
            failure on the Plan page holds Run back; when the failure is that a scheduled task serves another
            folder, a check box moves the mirror task here and plans again. Run starts setup.ps1 -NonInteractive
            with every answer given on a page, one argument each, and shows each line it prints.

            Emits one GPOHammer.SetupViewResult: Outcome (Ran, Refused, Failed or Cancelled), ExitCode (setup's,
            4 for a refusal before the run, empty when cancelled), Arguments (what setup ran with), Log (the
            lines it printed, or the refusal) and After (the lines to print once the wizard has closed: the
            Next section, and the refusal or error lines). Quit before the run runs nothing.

            Needs the terminal UI library loaded, which Import-TerminalUi does.

        .PARAMETER Script
            The full path of setup.ps1.

        .PARAMETER Server
            The domain controller setup talks to, passed on as -Server.

        .PARAMETER Domain
            The domain to preselect on the Domain page, passed on to setup as -Domain. This computer's own
            when empty.

        .PARAMETER Headless
            For specs only: draws on Terminal.Gui's fake driver and reads no keys.

        .EXAMPLE
            $result = Invoke-SetupView -Script $setupPath

            Shows the wizard; $result.Outcome says whether setup ran, and $result.ExitCode how it ended.

        .LINK
            docs/decisions/0497-install-and-setup-as-a-terminal-ui-wizard.md
    #>
    [CmdletBinding()]
    [OutputType('GPOHammer.SetupViewResult')]
    param (
        # setup.ps1.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Script,

        # The domain controller.
        [Parameter()]
        [string]$Server = '',

        # The domain to preselect on the Domain page, passed on to setup as -Domain.
        [Parameter()]
        [string]$Domain = '',

        # A spec's way in.
        [Parameter(DontShow)]
        [switch]$Headless
    )

    process {
        if (-not (& $script:SetupViewLoaded)) {
            $text = 'The terminal UI library is not loaded: run Import-TerminalUi first.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:SetupViewAdr)
        }

        $bareWith = @()

        if ($Server.Length -gt 0) {
            $bareWith = @('-Server', $Server)
        }

        if ($Domain.Length -gt 0) {
            $bareWith += @('-Domain', $Domain)
        }

        $report = (& $script:InstallerScriptCheck -Script $Script -Argument $bareWith).Report
        $forest = [string[]]@(& $script:SetupViewForest)
        $chosenDomain = [string]$report.Domain
        $forestKey = @($forest | Where-Object -FilterScript {
                $_.TrimEnd('.').ToLowerInvariant() -ceq $chosenDomain.TrimEnd('.').ToLowerInvariant()
            })

        if ($forestKey.Count -gt 0) {
            $chosenDomain = $forestKey[0]
        }

        $pages = @(foreach ($candidate in $script:SetupViewPage) {
                if ($candidate.Title -ceq 'Domain' -and $forest.Count -lt 2) {
                    continue
                }

                if (-not $candidate.ContainsKey('When') -or (& $candidate.When -Report $report)) {
                    $candidate
                }
            })
        $storeFolder = [string]$report.CentralStore.Folder

        if ($storeFolder.Length -eq 0) {
            $windows = [System.Environment]::GetFolderPath('Windows')
            $storeFolder = Join-Path -Path $windows -ChildPath 'PolicyDefinitions'
        }

        $gitHub = @{ Gh = $false; Account = '' }

        if ($null -ne $report.PSObject.Properties['GitHub']) {
            $gitHub.Gh = [bool]$report.GitHub.Gh
            $gitHub.Account = [string]$report.GitHub.Account
        }

        $groupDefault = @{ Delegated = 'GPOHammer-Apply'; DomainAdmins = 'Domain Admins' }
        $groupDefault[[string]$report.Gmsa.Rights] = [string]$report.Gmsa.Group
        $mark = $script:TerminalUiPartMark
        & $script:TerminalUiPartStart -Headless:$Headless

        try {
            $look = & $script:TerminalUiPartTheme -Driver ([Terminal.Gui.Application]::Driver)

            $view = @{
                Headless     = [bool]$Headless
                Heading      = 'Setup'
                Leaving      = $script:SetupViewLeaving
                Script       = $Script
                Server       = $Server
                Domain       = $Domain
                Report       = $report
                Pages        = $pages
                Theme        = $look.Theme
                Tones        = $look.Tones
                Mark         = $mark
                NoKey        = $script:SetupViewNoKey
                Choices      = $script:SetupViewChoice.Clone()
                Unasked      = $script:SetupViewUnasked
                ModeText     = $script:SetupViewModeText
                GroupDefault = $groupDefault
                Settings     = $script:SetupViewSettings
                Held         = $null
                MoveBox      = $null
                Answer       = @{
                    Role           = 'Manage'
                    MirrorInterval = 'Hourly'
                    WorkingMode    = [string]$report.WorkingMode
                    Domain         = $chosenDomain
                    Path           = [string]$report.Path
                    CentralStore   = $storeFolder
                    GmsaName       = [string]$report.Gmsa.Name
                    GmsaRights     = [string]$report.Gmsa.Rights
                    GmsaGroup      = [string]$report.Gmsa.Group
                    KdsRootKey     = 'No'
                    Repository     = ''
                }
                GitHub       = $gitHub
                GitHubLine   = $null
                Recheck      = $null
                Index        = 0
                Token        = 0
                Ready        = $true
                Busy         = $false
                Blocked      = $false
                Stopped      = $false
                RunStarted   = $false
                StartFailed  = $false
                RunExit      = $null
                Refusal      = ''
                NextText     = ''
                RunWith      = [string[]]@()
                Arguments    = [string[]]@()
                Controls     = @{}
                Problems     = [System.Collections.Generic.List[string]]::new()
                Log          = [System.Collections.Generic.List[string]]::new()
                CheckMs      = 150
                PlanMs       = 50
                RunMs        = 50
                PulseMs      = 200
                Check        = $script:InstallerScriptCheck
                Start        = $script:InstallerScriptStart
                Browse       = $script:SetupViewBrowse
                AnswerList   = $script:SetupViewAnswer
                Line         = $script:SetupViewLine
                Row          = $script:SetupViewRow
                Folder       = $script:SetupViewFolder
                Radio        = $script:SetupViewRadio
                GitHubText   = $script:SetupViewGitHubText
                RecheckLine  = $script:SetupViewRecheck
                PlanText     = $script:SetupViewPlanText
                Planned      = $script:SetupViewPlanned
                Ended        = $script:SetupViewEnded
                Item         = $script:TerminalUiPartItem
                NewText      = $script:TerminalUiPartText
                Field        = $script:TerminalUiPartField
                Box          = $script:TerminalUiPartBox
                List         = $script:TerminalUiPartList
                ListRow      = $script:TerminalUiPartRow
                LogRow       = $script:TerminalUiPartLogRow
                Ticker       = $script:TerminalUiPartTicker
                CheckList    = $script:TerminalUiPartCheckList
                Collect      = $script:SetupViewCollect
                Update       = $script:SetupViewUpdate
                Show         = $script:SetupViewShow
                Problem      = $script:TerminalUiPartProblem
                Stop         = $script:TerminalUiPartStop
                GoNext       = $script:SetupViewNext
                SharedNext   = $script:TerminalUiPartNext
                GoBack       = $script:TerminalUiPartBack
                GoQuit       = $script:TerminalUiPartQuit
                Pump         = $script:TerminalUiPartPump
            }

            $view.Choices.Domain = $forest
            $view.Account = & $script:SetupViewAccount

            # Ticked on the Plan page, when a mirror task serves another folder.
            $view.Answer.ReplaceMirrorTask = $false

            if ($Headless) {
                $view.CheckMs = 5
                $view.PlanMs = 5
                $view.RunMs = 5
                $view.PulseMs = 0
            }

            $top = [Terminal.Gui.Application]::Top
            $window = [Terminal.Gui.Window]::new(' GPOHammer setup ')
            $window.X = 0
            $window.Y = 0
            $window.Width = [Terminal.Gui.Dim]::Fill()
            $window.Height = [Terminal.Gui.Dim]::Fill(1)
            $window.ColorScheme = $view.Theme.Base

            $account = $view.Account
            $dot = $mark.Dot
            $banner = & $view.NewText -View $view -X 5 -Y 0 -Tone Dim -Value (
                "$($report.Domain)  $dot  PDC $($report.PdcEmulator)  $dot  $account")
            $hammer = & $view.NewText -View $view -X 1 -Y 0 -Tone Plain -Value $mark.Hammer
            $status = & $view.NewText -View $view -X 1 -Y 1 -Tone Dim -Value ''

            # The steps column is 18 wide, two more than the proposal view's: KDS root key needs them.
            $stepFrame = [Terminal.Gui.FrameView]::new('Steps')
            $stepFrame.X = 0
            $stepFrame.Y = 2
            $stepFrame.Width = 18
            $stepFrame.Height = [Terminal.Gui.Dim]::Fill(2)
            $pageFrame = [Terminal.Gui.FrameView]::new('')
            $pageFrame.X = 18
            $pageFrame.Y = 2
            $pageFrame.Width = [Terminal.Gui.Dim]::Fill()
            $pageFrame.Height = [Terminal.Gui.Dim]::Fill(2)

            $stepFrame.Add((& $view.NewText -View $view -X 0 -Y 0 -Tone Strong -Value 'SETUP'))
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
            $quitButton.X = 20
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

            & $view.Show -View $view -Index 0

            if ($Headless) {
                # No Begin or Refresh: the fake driver cannot draw. The drive builds the pages and runs the timers.
                & $script:SetupViewHeadless -View $view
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

            if ($exitCode -eq 0 -or $exitCode -eq 2) {
                $outcome = 'Ran'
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
            $log = [string[]]@($view.Refusal)
        } elseif ($view.Blocked) {
            $outcome = 'Refused'
            $exitCode = 4
            $log = [string[]]@($report.Failures)
        }

        [pscustomobject]@{
            PSTypeName = 'GPOHammer.SetupViewResult'
            Outcome    = $outcome
            ExitCode   = $exitCode
            Arguments  = [string[]]$arguments
            Log        = [string[]]$log
            After      = [string[]]@(& $script:SetupViewAfter -Log $log -Leaf (
                    Split-Path -Path $Script -Leaf) -Ran ($outcome -eq 'Ran'))
        }
    }
}
