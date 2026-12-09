# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Invoke-Proposal - project decision 496 items 1-6.
#
# Runs the Studio's Propose from a prompt: finds the proposal file, checks the clone still matches it, shows
# it in the proposal view (or, where no terminal UI can be drawn, as text with a yes or no), runs the git and
# gh commands through Invoke-ProposalGit, and deletes the proposal only when every command succeeded. A
# refusal is the result's, not an error record (ADR-0006 rule 3b). The commit message and notes reach git and
# gh in files beside the proposal on the text path; the view writes its own.

$script:InvokeProposalAdr = 'docs/adr/0006-output-and-errors.md'

# Asks the admin whether to run the commands. A spec replaces it.
$script:InvokeProposalAsk = {
    [CmdletBinding()]
    param ($Cmdlet)

    try {
        $Cmdlet.ShouldContinue('Run these commands?', 'Invoke-Proposal')
    } catch [System.Management.Automation.MethodInvocationException] {
        if ($_.Exception.GetBaseException() -is [System.Management.Automation.PSInvalidOperationException]) {
            $text = 'This session cannot ask before running the commands: pass -Force to run them without asking.'
            throw [GpoHammerException]::new($text, 'Precondition', $script:InvokeProposalAdr, $_.Exception)
        }

        throw
    }
}

# Whether a terminal UI can be drawn here, loading it when it can. A spec replaces it.
$script:InvokeProposalUi = {
    [CmdletBinding()]
    param ()
    Import-TerminalUi
}

# Shows the proposal view. A spec replaces it.
$script:InvokeProposalView = {
    [CmdletBinding()]
    param ([object]$Proposal, [object[]]$Check, [scriptblock]$Run)

    Invoke-ProposalView -Proposal $Proposal -Check $Check -Run $Run
}

# Whether a clone holds the proposal: <Id>.json, or with no Id any proposal file.
$script:InvokeProposalHolds = {
    [CmdletBinding()]
    param ([string]$Top, [string]$ProposalId)

    $folder = [System.IO.Path]::Combine($Top, '.gpohammer', 'proposals')
    $holds = $false

    if ($ProposalId.Length -gt 0) {
        $holds = [System.IO.File]::Exists([System.IO.Path]::Combine($folder, $ProposalId + '.json'))
    } elseif ([System.IO.Directory]::Exists($folder)) {
        $named = @([System.IO.Directory]::GetFiles($folder) | Where-Object -FilterScript {
                $script:ProposalFileName.IsMatch([System.IO.Path]::GetFileName($_))
            })
        $holds = $named.Count -gt 0
    }

    $holds
}

# The clone holding the proposal: the current folder's clone, then the first recorded clone that holds it.
$script:InvokeProposalFind = {
    [CmdletBinding()]
    param ([string]$Here, [string]$ProposalId)

    $found = $null
    $top = & $script:ProposalGitTop -Folder $Here

    if ($null -ne $top -and (& $script:InvokeProposalHolds -Top $top -ProposalId $ProposalId)) {
        $found = $top
    }

    if ($null -eq $found) {
        foreach ($recorded in @(& $script:ProposalGitClones)) {
            if ($null -eq $found -and $recorded.Length -gt 0) {
                $cloneTop = [System.IO.Path]::GetFullPath($recorded)

                if (& $script:InvokeProposalHolds -Top $cloneTop -ProposalId $ProposalId) {
                    $found = $cloneTop
                }
            }
        }
    }

    if ($null -eq $found) {
        $named = 'proposal'

        if ($ProposalId.Length -gt 0) {
            $named = "proposal $ProposalId"
        }

        $text = "There is no $named here or in a recorded clone. Run it inside the clone, or pass -Path."
        throw [GpoHammerException]::new($text, 'Precondition', $script:InvokeProposalAdr)
    }

    $found
}

# A porcelain status code as the Studio's change status: A added, M modified, D deleted, or empty.
$script:InvokeProposalStatus = {
    [CmdletBinding()]
    param ([string]$Code)

    if ($Code -ceq '??') {
        'A'
    } elseif ($Code.Contains('D')) {
        'D'
    } elseif ($Code.Contains('A')) {
        'A'
    } elseif ($Code.Contains('M')) {
        'M'
    } else {
        ''
    }
}

# One check, a row of the view.
$script:InvokeProposalRow = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Result, [string]$Detail = '')

    [pscustomobject]@{
        PSTypeName = 'GPOHammer.ProposalCheck'
        Text       = $Text
        Result     = $Result
        Detail     = $Detail
    }
}

# The first line git printed, for a message.
$script:InvokeProposalFirstSaid = {
    [CmdletBinding()]
    param ([string]$Output)

    $said = @($Output -split "`r?`n" | Where-Object -FilterScript { $_.Trim().Length -gt 0 })
    $first = ''

    if ($said.Count -gt 0) {
        $first = $said[0].Trim()
    }

    $first
}

# What earlier runs of a proposal finished, from <Id>.progress.json beside it (decision 500 item 8): @{ File;
# Done (the steps, in order); Head and Branch (where the clone was after the last of them); Committed (the commit
# step is among them) }. Done is empty when no run has finished a step.
$script:InvokeProposalProgress = {
    [CmdletBinding()]
    param ([string]$ProposalFile)

    $progressFolder = [System.IO.Path]::GetDirectoryName($ProposalFile)
    $progressName = [System.IO.Path]::GetFileNameWithoutExtension($ProposalFile) + '.progress.json'
    $progressFile = [System.IO.Path]::Combine($progressFolder, $progressName)
    $progress = @{ File = $progressFile; Done = [string[]]@(); Head = ''; Branch = ''; Committed = $false }

    if ([System.IO.File]::Exists($progressFile)) {
        $progressText = [System.IO.File]::ReadAllText($progressFile)
        $read = $null

        if (Test-Json -Json $progressText -ErrorAction SilentlyContinue) {
            $read = ConvertFrom-Json -InputObject $progressText -AsHashtable -NoEnumerate
        }

        $fits = $read -is [System.Collections.IDictionary] -and $read['Done'] -is [array] -and
        $read['Head'] -is [string] -and $read['Branch'] -is [string] -and $read['Committed'] -is [bool]

        if ($fits) {
            $fits = @($read['Done'] | Where-Object -FilterScript { $_ -isnot [string] }).Count -eq 0
        }

        if (-not $fits) {
            $unreadable = "The progress file '$progressFile' cannot be read: remove it and propose again."
            throw [GpoHammerException]::new($unreadable, 'Precondition', $script:InvokeProposalAdr)
        }

        $progress.Done = [string[]]$read['Done']
        $progress.Head = $read['Head']
        $progress.Branch = $read['Branch']
        $progress.Committed = $read['Committed']
    }

    $progress
}

# Whether the changed files are still as the Studio saw them: each change with its status, nothing else
# staged. Committed: the changes were committed by an earlier run, so none of their paths may be changed.
$script:InvokeProposalSameFiles = {
    [CmdletBinding()]
    param ([string]$Top, [object]$Proposal, [bool]$Committed = $false)

    $paths = [string[]]@(foreach ($change in @($Proposal.Changes)) { [string]$change.Path })
    $statusWords = [string[]](@('--literal-pathspecs', 'status', '--porcelain=v1', '-z', '--untracked-files=all',
            '--') + $paths)
    $noAsk = $script:ProposalGitNoAsk
    $status = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $statusWords @noAsk
    $stagedWords = @('diff', '--cached', '--name-only', '-z', '--no-renames')
    $staged = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $stagedWords @noAsk
    $same = $status.Succeeded -and $staged.Succeeded
    $listed = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $wanted = [System.Collections.Generic.HashSet[string]]::new($paths, [System.StringComparer]::Ordinal)

    # -z quotes nothing and ends each entry with NUL; a rename or copy carries its old path as the next entry.
    $entries = @($status.Output -split "`0" | Where-Object -FilterScript { $_.Length -gt 0 })
    $at = 0

    while ($at -lt $entries.Count) {
        $entry = $entries[$at]

        if ($entry.Length -lt 4) {
            $same = $false
        } else {
            $code = $entry.Substring(0, 2)
            $listed[$entry.Substring(3)] = $code

            if ($code.Contains('R') -or $code.Contains('C')) {
                $at++
            }
        }

        $at++
    }

    foreach ($change in @($Proposal.Changes)) {
        if ($Committed) {
            if ($listed.ContainsKey([string]$change.Path)) {
                $same = $false
            }
        } elseif (-not $listed.ContainsKey([string]$change.Path)) {
            $same = $false
        } elseif ((& $script:InvokeProposalStatus -Code $listed[[string]$change.Path]) -cne $change.Status) {
            $same = $false
        }
    }

    foreach ($listedPath in $listed.Keys) {
        if (-not $wanted.Contains($listedPath)) {
            $same = $false
        }
    }

    foreach ($stagedPath in @($staged.Output -split "`0" | Where-Object -FilterScript { $_.Length -gt 0 })) {
        if (-not $wanted.Contains($stagedPath)) {
            $same = $false
        }
    }

    $same
}

# The pull request of the branch the clone is on, when the proposal adds to it (decision 500 item 11): @{ State;
# Url } from `gh pr view`, or nothing when the clone is on the default branch or another branch than the
# proposal's, when gh or git is missing, or when the branch has no pull request. A spec replaces it.
$script:InvokeProposalPullRequest = {
    [CmdletBinding()]
    param ([string]$Top, [object]$Proposal)

    $head = [string]$Proposal.HeadBranch
    $found = $null
    $ready = $null -ne (& $script:ProposalGitWhere -Program 'git') -and
    $null -ne (& $script:ProposalGitWhere -Program 'gh')

    if ($ready -and [string]$Proposal.WorkingMode -ceq 'git-pr' -and $head.Length -gt 0 -and
        $head -cne [string]$Proposal.DefaultBranch -and $head -ceq [string]$Proposal.Branch) {
        $viewing = @('pr', 'view', $head, '--json', 'state,url')
        $noAsk = $script:ProposalGitNoAsk
        $viewed = Invoke-ProposalGit -Repository $Top -FilePath 'gh' -ArgumentList $viewing @noAsk
        $read = $null

        if ($viewed.Succeeded) {
            $read = $viewed.Output | ConvertFrom-Json -AsHashtable -ErrorAction Ignore
        }

        if ($read -is [hashtable] -and $read['state'] -is [string] -and $read['url'] -is [string]) {
            $found = [pscustomobject]@{ State = $read['state']; Url = $read['url'] }
        }
    }

    $found
}

# Who owns a file, and whether that is the Windows user running this: @{ Owner; Mine }. An elevated admin's
# files are owned by the Administrators group, which counts as mine when the token holds that group. A spec
# replaces it.
$script:InvokeProposalOwner = {
    [CmdletBinding()]
    param ([string]$File)

    $sid = [System.Security.Principal.SecurityIdentifier]
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $acl = Get-Acl -LiteralPath $File
    $owner = $acl.GetOwner($sid)
    $admins = [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid
    $mine = $owner.Equals($me.User) -or
    ($owner.IsWellKnown($admins) -and $me.Groups.Contains($owner))

    @{ Owner = [string]$acl.Owner; Mine = $mine }
}

# The head row's text when the clone moved because the admin finished a conflicted rebase by hand.
$script:InvokeProposalByHandText = 'Resuming after a rebase you finished by hand'

# Whether the clone moved since the last run only because the admin finished a conflicted rebase by hand (decision
# 500 item 9): that run committed and stopped after the commit or the rebase; the clone is on the branch it left;
# no rebase is under way; the proposal's files are clean and nothing else is staged; HEAD holds origin/<default>;
# and HEAD differs from origin/<default> in the proposal's files only, and in at least one.
$script:InvokeProposalByHand = {
    [CmdletBinding()]
    param ([string]$Top, [object]$Proposal, [hashtable]$Progress)

    $handNoAsk = $script:ProposalGitNoAsk
    $handOrigin = "origin/$($Proposal.DefaultBranch)"
    $lastDone = ''

    if ($Progress.Done.Count -gt 0) {
        $lastDone = $Progress.Done[-1]
    }

    # The commit and rebase steps' text, as ConvertTo-ProposalCommand names them.
    $byHand = $Progress.Committed -and $lastDone -cin @('Commit', "Rebase on $handOrigin")

    if ($byHand) {
        $handBranch = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @(
            'symbolic-ref', '--quiet', '--short', 'HEAD') @handNoAsk
        $byHand = $handBranch.Succeeded -and $handBranch.Output.Trim() -ceq $Progress.Branch
    }

    foreach ($underWay in @('rebase-merge', 'rebase-apply')) {
        if ($byHand -and [System.IO.Directory]::Exists([System.IO.Path]::Combine($Top, '.git', $underWay))) {
            $byHand = $false
        }
    }

    if ($byHand) {
        $byHand = & $script:InvokeProposalSameFiles -Top $Top -Proposal $Proposal -Committed $true
    }

    if ($byHand) {
        $ancestorWords = @('merge-base', '--is-ancestor', $handOrigin, 'HEAD')
        $byHand = (Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $ancestorWords @handNoAsk
        ).Succeeded
    }

    if ($byHand) {
        $handPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

        foreach ($change in @($Proposal.Changes)) {
            $null = $handPaths.Add([string]$change.Path)
        }

        $diffWords = @('diff', '--name-only', '-z', '--no-renames', $handOrigin, 'HEAD')
        $diffed = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $diffWords @handNoAsk
        $differ = @($diffed.Output -split "`0" | Where-Object -FilterScript { $_.Length -gt 0 })
        $byHand = $diffed.Succeeded -and $differ.Count -gt 0

        foreach ($differPath in $differ) {
            if (-not $handPaths.Contains($differPath)) {
                $byHand = $false
            }
        }
    }

    $byHand
}

# The checks, in order, each a GPOHammer.ProposalCheck. Without git the rest cannot run and are left out.
# PullRequest is what InvokeProposalPullRequest found.
$script:InvokeProposalCheck = {
    [CmdletBinding()]
    param ([string]$Top, [object]$Proposal, [object]$PullRequest = $null)

    $row = $script:InvokeProposalRow
    $default = [string]$Proposal.DefaultBranch
    $again = ', then run Invoke-Proposal again.'
    $noAsk = $script:ProposalGitNoAsk
    $progress = & $script:InvokeProposalProgress -ProposalFile ([string]$Proposal.FilePath)
    & $row -Text 'The proposal file reads as a proposal (data only)' -Result 'Pass'

    if ($null -eq (& $script:ProposalGitWhere -Program 'git')) {
        $gitDetail = 'git was not found on PATH: install Git for Windows' + $again
        & $row -Text 'git found' -Result 'Fail' -Detail $gitDetail
    } else {
        & $row -Text 'git found' -Result 'Pass'

        if ([string]$Proposal.WorkingMode -ceq 'git-pr') {
            $ghText = 'gh found and signed in'

            if ($null -eq (& $script:ProposalGitWhere -Program 'gh')) {
                $ghDetail = 'gh was not found on PATH: install the GitHub CLI' + $again
                & $row -Text $ghText -Result 'Fail' -Detail $ghDetail
            } elseif (-not (Invoke-ProposalGit -Repository $Top -FilePath 'gh' -ArgumentList @(
                        'auth', 'status') @noAsk).Succeeded) {
                & $row -Text $ghText -Result 'Fail' -Detail ('gh is not signed in: run gh auth login' + $again)
            } else {
                & $row -Text $ghText -Result 'Pass'
            }
        }

        $rev = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @('rev-parse', 'HEAD') @noAsk
        $symbolic = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @(
            'symbolic-ref', '--quiet', '--short', 'HEAD') @noAsk
        $branchNow = ''

        if ($symbolic.Succeeded) {
            $branchNow = $symbolic.Output.Trim()
        }

        $headWhere = "On $($Proposal.HeadBranch)"

        if (([string]$Proposal.HeadBranch).Length -eq 0) {
            $headWhere = 'On a detached HEAD'
        }

        $headText = "$headWhere at $(([string]$Proposal.Head).Substring(0, 7)), as the Studio saw it"
        $headDetail = 'The clone moved since you pressed Propose: propose again.'
        $sameHead = $rev.Succeeded -and $rev.Output.Trim() -ceq [string]$Proposal.Head -and
        $branchNow -ceq [string]$Proposal.HeadBranch

        # A rerun after a failed step: the clone must be where the last finished step left it.
        if ($progress.Done.Count -gt 0) {
            $headText = "Resuming after: $($progress.Done[-1])"
            $headDetail = 'The clone moved since Invoke-Proposal last ran this proposal: propose again.'
            $sameHead = $rev.Succeeded -and $rev.Output.Trim() -ceq $progress.Head -and
            $branchNow -ceq $progress.Branch

            # Or it moved only because the admin finished a conflicted rebase by hand: carry on at the push.
            $byHandArgs = @{ Top = $Top; Proposal = $Proposal; Progress = $progress }

            if (-not $sameHead -and (& $script:InvokeProposalByHand @byHandArgs)) {
                $headText = $script:InvokeProposalByHandText
                $sameHead = $true
            }
        }

        if ($sameHead) {
            & $row -Text $headText -Result 'Pass'
        } else {
            & $row -Text $headText -Result 'Fail' -Detail $headDetail
        }

        $filesText = 'The files still match what the Studio saved'

        if ($progress.Committed) {
            $filesText = 'The changes are committed, as the last run left them'
        }

        if (& $script:InvokeProposalSameFiles -Top $Top -Proposal $Proposal -Committed $progress.Committed) {
            & $row -Text $filesText -Result 'Pass'
        } else {
            $filesDetail = 'The files changed since you pressed Propose: propose again.'
            & $row -Text $filesText -Result 'Fail' -Detail $filesDetail
        }

        $origin = "origin/$default"
        $fetchWords = @('fetch', 'origin', $default)
        $fetched = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $fetchWords @noAsk

        if (-not $fetched.Succeeded) {
            $said = & $script:InvokeProposalFirstSaid -Output $fetched.Output
            $detail = "git fetch failed ($said): check the network and origin" + $again
            & $row -Text $origin -Result 'Fail' -Detail $detail
        } else {
            $counted = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @(
                'rev-list', '--count', "$($Proposal.Head)..FETCH_HEAD") @noAsk
            $behind = 0

            if (-not $counted.Succeeded -or -not [int]::TryParse($counted.Output.Trim(), [ref]$behind)) {
                & $row -Text $origin -Result 'Note' -Detail 'could not be compared with the commit the Studio saw'
            } elseif ($behind -eq 0) {
                & $row -Text "$origin has not moved" -Result 'Pass'
            } else {
                $commits = 'commits'

                if ($behind -eq 1) {
                    $commits = 'commit'
                }

                $movedDetail = "moved $behind ${commits}: the change is rebased onto it"
                & $row -Text $origin -Result 'Note' -Detail $movedDetail
            }
        }

        # Decision 500 item 11: a pull request that is merged or closed is not added to.
        if ($null -ne $PullRequest) {
            $prText = "The pull request of $($Proposal.HeadBranch)"

            if ($PullRequest.State -cin 'MERGED', 'CLOSED') {
                $prNumber = ([string]$PullRequest.Url -creplace '^.*/pull/(\d+).*$', '$1')
                $prState = $PullRequest.State.ToLowerInvariant()
                $prDetail = "a new branch $($Proposal.Branch) from $origin"
                & $row -Text "PR #$prNumber is $prState" -Result 'Note' -Detail $prDetail
            } else {
                & $row -Text "$prText is $($PullRequest.State.ToLowerInvariant())" -Result 'Pass'
            }
        }

        # Decision 500 item 13: the commit's author is shown, and the proposal is its owner's to run.
        $name = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @('config', 'user.name') @noAsk
        $email = Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList @('config', 'user.email') @noAsk
        $who = "$($name.Output.Trim()) <$($email.Output.Trim())>"

        if ($name.Output.Trim().Length -eq 0 -or $email.Output.Trim().Length -eq 0) {
            $authorDetail = "set git's user.name and user.email" + $again
            & $row -Text 'Commit author' -Result 'Fail' -Detail $authorDetail
        } else {
            & $row -Text 'Commit author' -Result 'Note' -Detail $who
        }

        $owned = & $script:InvokeProposalOwner -File ([string]$Proposal.FilePath)

        if ($owned.Mine) {
            & $row -Text 'The proposal file is yours' -Result 'Pass'
        } else {
            $ownerDetail = "$($owned.Owner) pressed Propose, not you: they run it, or propose again yourself."
            & $row -Text 'The proposal file is yours' -Result 'Fail' -Detail $ownerDetail
        }
    }
}

# The proposal, its checks and its commands as lines of text, for the information stream.
$script:InvokeProposalText = {
    [CmdletBinding()]
    param ([object]$Proposal, [string]$Top, [object[]]$Check, [object[]]$Command)

    $mark = $script:ProposalViewMark
    "Proposal $($Proposal.Id) from the Studio ($($Proposal.WorkingMode)), in $Top"
    "  Branch: $($Proposal.Branch)"
    '  Commit: ' + (& $script:ProposalViewFirstLine -Message ([string]$Proposal.CommitMessage))

    if ([string]$Proposal.WorkingMode -ceq 'git-pr') {
        "  Pull request: $($Proposal.PullRequestTitle)"
    }

    'Changes:'

    foreach ($change in @($Proposal.Changes)) {
        "  $($change.Status)  $($change.Path)"
    }

    'Checks:'

    foreach ($one in $Check) {
        $line = "  $($mark[[string]$one.Result])  $($one.Text)"

        if ($one.Result -cne 'Pass') {
            $line += "  $($mark.Dash) $($one.Detail)"
        }

        $line
    }

    'Commands, in this order, in the clone:'

    foreach ($one in $Command) {
        '  ' + (& $script:ProposalViewLine -Command $one)
    }
}

# Runs one command in the clone for either runner and emits its GPOHammer.ProposalGitResult (decision 500
# items 8, 9). Given the proposal file, a step an earlier run finished is not run again, and each step that
# succeeds is recorded in the progress file with where the clone is after it. A rebase that fails is aborted:
# in git-pr the run goes on and pushes the commit as it is; in git-push the step fails, since the push could
# not succeed. gh saying the pull request already exists, with its link, is success.
$script:InvokeProposalStep = {
    [CmdletBinding()]
    param ([string]$Repository, [object]$Command, [string]$ProposalFile = '', [string]$WorkingMode = '')

    $noAsk = $script:ProposalGitNoAsk
    $stepName = [string]$Command.Step
    $stepProgress = $null
    $onFailure = ''

    if ($null -ne $Command.PSObject.Properties['OnFailure']) {
        $onFailure = [string]$Command.OnFailure
    }

    if ($ProposalFile.Length -gt 0) {
        $stepProgress = & $script:InvokeProposalProgress -ProposalFile $ProposalFile
    }

    if ($null -ne $stepProgress -and $stepProgress.Done -ccontains $stepName) {
        $stepResult = [pscustomobject]@{
            PSTypeName   = 'GPOHammer.ProposalGitResult'
            FilePath     = [string]$Command.FilePath
            ArgumentList = [string[]]$Command.ArgumentList
            ExitCode     = 0
            Succeeded    = $true
            Output       = 'Done in an earlier run.'
        }
    } else {
        $ranArgs = @{
            Repository   = $Repository
            FilePath     = [string]$Command.FilePath
            ArgumentList = [string[]]$Command.ArgumentList
        }
        $stepResult = Invoke-ProposalGit @ranArgs @noAsk
        $stepSaid = [string]$stepResult.Output
        $handled = $false

        if (-not $stepResult.Succeeded -and $onFailure -ceq 'AbortRebase') {
            $abortWords = @('rebase', '--abort')
            $aborted = Invoke-ProposalGit -Repository $Repository -FilePath 'git' -ArgumentList $abortWords @noAsk
            $onto = ([string[]]$Command.ArgumentList)[-1]

            if (-not $aborted.Succeeded) {
                $stepSaid += "`n" + [string]$aborted.Output
            } elseif ($WorkingMode -ceq 'git-pr') {
                $handled = $true
                $stepSaid += "`n$onto has changes that conflict with yours: pushed as it is; GitHub shows the" +
                ' conflict on the pull request'
            } else {
                $again = 'Invoke-Proposal again.'

                if ($ProposalFile.Length -gt 0) {
                    $againId = [System.IO.Path]::GetFileNameWithoutExtension($ProposalFile)
                    $again = "Invoke-Proposal -Id $againId again."
                }

                $stepSaid += "`n$onto has changes that conflict with yours: the rebase was undone and nothing" +
                " was pushed. To finish: git pull --rebase origin $onto, fix the files git names, git add them," +
                " git rebase --continue, then $again"
            }
        } elseif (-not $stepResult.Succeeded -and $onFailure -ceq 'ExistingPullRequest') {
            $handled = $stepSaid -match 'already exists' -and $stepSaid -match 'https?://\S+/pull/\d+'
        }

        if ($stepSaid -cne [string]$stepResult.Output -or $handled) {
            $stepResult = [pscustomobject]@{
                PSTypeName   = 'GPOHammer.ProposalGitResult'
                FilePath     = $stepResult.FilePath
                ArgumentList = $stepResult.ArgumentList
                ExitCode     = $stepResult.ExitCode
                Succeeded    = $handled
                Output       = $stepSaid
            }
        }

        if ($stepResult.Succeeded -and $null -ne $stepProgress) {
            $words = [string[]]$Command.ArgumentList
            $commits = [string]$Command.FilePath -ceq 'git' -and $words.Count -gt 0 -and $words[0] -ceq 'commit'
            $recordArgs = @{
                Repository = $Repository
                File       = $stepProgress.File
                Done       = [string[]]@($stepProgress.Done + $stepName)
                Committed  = $stepProgress.Committed -or $commits
            }
            & $script:InvokeProposalRecord @recordArgs
        }
    }

    $stepResult
}

# Writes the progress file: the steps done, and where the clone is now (HEAD and its branch, read from git).
$script:InvokeProposalRecord = {
    [CmdletBinding()]
    param ([string]$Repository, [string]$File, [string[]]$Done, [bool]$Committed)

    $noAsk = $script:ProposalGitNoAsk
    $revWords = @('rev-parse', 'HEAD')
    $rev = Invoke-ProposalGit -Repository $Repository -FilePath 'git' -ArgumentList $revWords @noAsk
    $symbolic = Invoke-ProposalGit -Repository $Repository -FilePath 'git' -ArgumentList @(
        'symbolic-ref', '--quiet', '--short', 'HEAD') @noAsk
    $headAfter = ''
    $branchAfter = ''

    if ($rev.Succeeded) {
        $headAfter = $rev.Output.Trim()
    }

    if ($symbolic.Succeeded) {
        $branchAfter = $symbolic.Output.Trim()
    }

    $record = [ordered]@{ Done = $Done; Head = $headAfter; Branch = $branchAfter; Committed = $Committed }
    $recordText = (ConvertTo-Json -InputObject $record -Depth 3).Replace("`r`n", "`n") + "`n"
    $noMark = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($File, $recordText, $noMark)
}

# After a rebase the admin finished by hand (InvokeProposalByHand passed, its check row shows), the rebase step
# counts as done: it is recorded in the progress file at the rebased HEAD, so the run carries on at the push.
$script:InvokeProposalTakeByHand = {
    [CmdletBinding()]
    param ([string]$Top, [object[]]$Check, [object[]]$Command, [string]$ProposalFile)

    $byHandRows = @($Check | Where-Object -FilterScript {
            $_.Text -ceq $script:InvokeProposalByHandText -and $_.Result -ceq 'Pass'
        })
    $rebaseSteps = @($Command | Where-Object -FilterScript {
            $null -ne $_.PSObject.Properties['OnFailure'] -and [string]$_.OnFailure -ceq 'AbortRebase'
        })

    if ($byHandRows.Count -gt 0 -and $rebaseSteps.Count -gt 0) {
        $handProgress = & $script:InvokeProposalProgress -ProposalFile $ProposalFile
        $rebaseStep = [string]$rebaseSteps[0].Step
        $handDone = [string[]]$handProgress.Done

        if ($handDone -cnotcontains $rebaseStep) {
            $handDone = [string[]]@($handDone + $rebaseStep)
        }

        & $script:InvokeProposalRecord -Repository $Top -File $handProgress.File -Done $handDone -Committed $true
    }
}

# The runner the proposal view calls for each command: runs it in the clone as a step and keeps its line. A
# closure, because the view calls it from a Terminal.Gui handler; the step's own scriptblock keeps its module.
$script:InvokeProposalRunner = {
    [CmdletBinding()]
    param ([string]$Repository, [System.Collections.Generic.List[string]]$Seen, [string]$ProposalFile = '',
        [string]$WorkingMode = '')

    $runState = @{
        Repository   = $Repository
        Seen         = $Seen
        Step         = $script:InvokeProposalStep
        Line         = $script:ProposalViewLine
        ProposalFile = $ProposalFile
        WorkingMode  = $WorkingMode
    }

    {
        param ([object]$Command)

        $runState.Seen.Add((& $runState.Line -Command $Command))
        $stepArgs = @{
            Repository   = $runState.Repository
            Command      = $Command
            ProposalFile = $runState.ProposalFile
            WorkingMode  = $runState.WorkingMode
        }
        & $runState.Step @stepArgs
    }.GetNewClosure()
}

# Runs the commands one by one as steps, stopping at the first that fails. Emits @{ Ran; Log; PullRequestUrl }.
$script:InvokeProposalRunAll = {
    [CmdletBinding()]
    param ([string]$Top, [object[]]$Command, [string]$ProposalFile = '', [string]$WorkingMode = '')

    $mark = $script:ProposalViewMark
    $runLog = [System.Collections.Generic.List[string]]::new()
    $address = ''
    $allRan = $true

    foreach ($one in $Command) {
        if ($allRan) {
            $stepArgs = @{
                Repository   = $Top
                Command      = $one
                ProposalFile = $ProposalFile
                WorkingMode  = $WorkingMode
            }
            $ran = & $script:InvokeProposalStep @stepArgs
            $lines = [System.Collections.Generic.List[string]]::new()
            $shown = $mark.Pass

            if (-not $ran.Succeeded) {
                $shown = $mark.Fail
            }

            $lines.Add("$shown $($one.Step)")

            foreach ($printed in @($ran.Output -split "`r?`n" | Where-Object -FilterScript { $_.Length -gt 0 })) {
                $lines.Add("    $printed")

                if ($one.FilePath -ceq 'gh' -and $printed -match 'https?://\S+/pull/\d+') {
                    $address = $Matches[0]
                }
            }

            if (-not $ran.Succeeded) {
                $lines.Add($script:ProposalViewKept)
                $allRan = $false
            }

            foreach ($line in $lines) {
                $runLog.Add($line)
                Write-Information -MessageData $line
            }
        }
    }

    @{ Ran = $allRan; Log = $runLog; PullRequestUrl = $address }
}


# The clone -Sync updates: the current folder's clone, then the first clone setup recorded.
$script:InvokeProposalSyncFind = {
    [CmdletBinding()]
    param ([string]$Here)

    $found = & $script:ProposalGitTop -Folder $Here

    if ($null -eq $found) {
        foreach ($recorded in @(& $script:ProposalGitClones)) {
            if ($null -eq $found -and $recorded.Length -gt 0) {
                $found = [System.IO.Path]::GetFullPath($recorded)
            }
        }
    }

    if ($null -eq $found) {
        $text = 'There is no clone here or recorded on this computer. Run it inside the clone, or pass -Path.'
        throw [GpoHammerException]::new($text, 'Precondition', $script:InvokeProposalAdr)
    }

    $found
}

# -Sync (decision 500 items 7 and 12): fetch, switch to the default branch, pull fast-forward only. Refuses while a
# proposal is saved and not run, while the files under policy and requests hold changes, or while the branch has
# commits origin does not. Emits @{ Ran; Commands; Log }; a refusal is thrown.
$script:InvokeProposalSync = {
    [CmdletBinding()]
    param ([string]$Top, [bool]$Go, [bool]$Force, [object]$Cmdlet)

    $noAsk = $script:ProposalGitNoAsk
    $git = {
        param ([string[]]$Words)

        Invoke-ProposalGit -Repository $Top -FilePath 'git' -ArgumentList $Words @noAsk
    }
    $refuse = {
        param ([string]$Text)

        throw [GpoHammerException]::new($Text, 'Precondition', $script:InvokeProposalAdr)
    }
    $folder = [System.IO.Path]::Combine($Top, '.gpohammer', 'proposals')
    $unrun = @()

    if ([System.IO.Directory]::Exists($folder)) {
        $unrun = @([System.IO.Directory]::GetFiles($folder) | Where-Object -FilterScript {
                $script:ProposalFileName.IsMatch([System.IO.Path]::GetFileName($_))
            } | ForEach-Object -Process { [System.IO.Path]::GetFileName($_) })
    }

    if ($unrun.Count -gt 0) {
        $unrunIds = @($unrun | ForEach-Object -Process { $_ -creplace '\.json$', '' }) -join ', '
        & $refuse -Text ("Proposals not run yet in .gpohammer/proposals ($unrunIds): run Invoke-Proposal -Id " +
            '<id> for each, or delete its file - deleting it keeps the changed files.')
    }

    $statusWords = @('--literal-pathspecs', 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--',
        'policy', 'requests')
    $status = & $git -Words $statusWords
    $changed = @($status.Output -split "`0" | Where-Object -FilterScript { $_.Length -gt 3 } |
            ForEach-Object -Process { $_.Substring(3) })

    if (-not $status.Succeeded) {
        $said = & $script:InvokeProposalFirstSaid -Output $status.Output
        & $refuse -Text "git could not list the changes in this clone ($said): check the folder is a clone."
    }

    if ($changed.Count -gt 0) {
        & $refuse -Text ("Saved changes are not proposed yet ($($changed -join ', ')): " +
            'propose them from the Studio, or discard them.')
    }

    $head = & $git -Words @('symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD')
    $default = ''

    if ($head.Succeeded -and $head.Output.Trim().StartsWith('origin/', [System.StringComparison]::Ordinal)) {
        $default = $head.Output.Trim().Substring(7)
    }

    if ($default.Length -eq 0) {
        & $refuse -Text ("This clone does not know origin's default branch: run " +
            'git remote set-head origin --auto, then Invoke-Proposal -Sync again.')
    }

    $ahead = & $git -Words @('rev-list', '--count', '@{u}..HEAD')

    if (-not $ahead.Succeeded) {
        # No upstream: count against the default branch's last known place on origin.
        $ahead = & $git -Words @('rev-list', '--count', "origin/$default..HEAD")
    }

    $unpushed = 0

    if (-not $ahead.Succeeded -or -not [int]::TryParse($ahead.Output.Trim(), [ref]$unpushed)) {
        & $refuse -Text 'git could not count the commits this branch has that origin does not.'
    }

    if ($unpushed -gt 0) {
        $commits = 'commits'

        if ($unpushed -eq 1) {
            $commits = 'commit'
        }

        & $refuse -Text ("This branch has $unpushed $commits not pushed to origin: push them or propose " +
            'them first, then run Invoke-Proposal -Sync again.')
    }

    $steps = @(
        , @('fetch', 'origin')
        , @('switch', $default)
        , @('pull', '--ff-only', 'origin', $default)
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    $commandLines = [System.Collections.Generic.List[string]]::new()
    $ran = $false

    foreach ($step in $steps) {
        $commandLines.Add('git ' + ($step -join ' '))
    }

    if ($Go) {
        foreach ($line in $commandLines) {
            Write-Information -MessageData $line
        }
    }

    if ($Go -and ($Force -or (& $script:InvokeProposalAsk -Cmdlet $Cmdlet))) {
        $ran = $true

        foreach ($step in $steps) {
            $done = & $git -Words ([string[]]$step)
            $mark = [string][char]0x2713

            if (-not $done.Succeeded) {
                $mark = [string][char]0x2717
                $ran = $false
            }

            $stepLines = [System.Collections.Generic.List[string]]::new()
            $stepLines.Add("$mark git $($step -join ' ')")

            $printedLines = @($done.Output -split "`r?`n" | Where-Object -FilterScript { $_.Trim().Length -gt 0 })

            foreach ($printed in $printedLines) {
                $stepLines.Add("    $printed")
            }

            foreach ($line in $stepLines) {
                $lines.Add($line)
                Write-Information -MessageData $line
            }

            if (-not $done.Succeeded) {
                break
            }
        }

        if (-not $ran) {
            $lines.Add('The clone was left as it is: fix what git said, then run Invoke-Proposal -Sync again.')
        }
    }

    @{ Ran = $ran; Attempted = $lines.Count -gt 0; Commands = $commandLines; Log = $lines }
}


function Invoke-Proposal {
    <#
        .SYNOPSIS
            Runs a change proposed in the Studio: checks it, shows it, then commits and pushes it.

        .DESCRIPTION
            The Studio's Propose writes a proposal into the clone (.gpohammer\proposals\<Id>.json):
            the changed files, the branch, the commit message and the pull request's title and
            notes. Invoke-Proposal finds it in the clone of the current folder, then in each clone
            setup recorded on this computer; -Path names the clone instead. With no -Id it takes the
            newest proposal.

            It checks before it runs anything: git is on PATH; in git-pr, gh is on PATH and signed
            in; the clone is still on the commit and branch the Studio saw; the changed files are as
            the Studio saved them and nothing else is staged; and it fetches the default branch from
            origin, noting when origin has moved (the change is rebased onto it).

            In a console of at least 80 x 24 it shows the proposal in a full-screen view, where the
            branch, commit message and pull request text can still be edited, then runs the commands
            there. Otherwise it prints the proposal, the checks and the commands, and asks before it
            runs them; -Force runs them without asking, for a script. A failed check refuses before
            anything runs.

            git-push commits and pushes to the default branch. git-pr makes the branch, commits,
            pushes it and opens a pull request into the default branch. Both rebase onto the default
            branch from origin before they push. The proposal is deleted when every command
            succeeded, and kept when one failed, so it can be run again: the rerun carries on after
            the last step that succeeded, while the clone is still where that step left it. A rebase
            that conflicts is undone; in git-pr the commit is pushed as it is and the pull request
            shows the conflict. In git-push nothing is pushed and the step says how to finish the
            rebase by hand; the rerun then carries on at the push, provided the clone is on the same
            branch, its changed files are clean, and the rebased commit holds the default branch and
            changes only the proposal's files. A pull request that already exists for the branch is
            success.

            With -Sync it brings the clone up to date instead: it fetches origin, switches to the
            default branch and pulls fast-forward only, asking first unless -Force. It refuses while
            a proposal is saved and not run, while the files under policy and requests hold changes,
            or while the branch has commits origin does not, so nothing is lost.

            Emits one GPOHammer.ProposalResult: Id, Repository, WorkingMode, Outcome (Ran, Failed,
            Cancelled or Refused), Commands (as text), PullRequestUrl, Log (each step and what it
            printed) and Refusal (why it was refused, or empty). With -Sync, Id and WorkingMode
            are empty.

        .PARAMETER Id
            The proposal's Id, the six characters the Studio shows. Left out, the newest proposal.

        .PARAMETER Path
            The clone's top folder. Left out, the clone of the current folder, then the clones setup
            recorded.

        .PARAMETER Sync
            Updates the clone from origin instead of running a proposal: fetch, switch to the
            default branch, pull fast-forward only.

        .PARAMETER Force
            Runs the commands without asking, where no full-screen view is shown.

        .EXAMPLE
            Invoke-Proposal -Id 'a1b2c3'

            Finds proposal a1b2c3, checks the clone, and shows it before running its commands.

        .EXAMPLE
            Invoke-Proposal -Path 'C:\GPOHammer\policy-repo' -Force

            Runs the newest proposal in that clone without asking, as a script would.

        .EXAMPLE
            Invoke-Proposal -Sync

            Brings this clone up to date with origin's default branch, after asking.
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Run')]
    [OutputType('GPOHammer.ProposalResult')]
    param (
        # The proposal's Id.
        [Parameter(ParameterSetName = 'Run')]
        [ValidatePattern('^[0-9a-f]{6}$', Options = 'None')]
        [string]$Id,

        # The clone's top folder.
        [Parameter(ParameterSetName = 'Run')]
        [Parameter(ParameterSetName = 'Sync')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Updates the clone from origin instead.
        [Parameter(Mandatory, ParameterSetName = 'Sync')]
        [switch]$Sync,

        # Runs without asking.
        [Parameter(ParameterSetName = 'Run')]
        [Parameter(ParameterSetName = 'Sync')]
        [switch]$Force
    )

    process {
        # The text path is for the admin to read before answering: shown unless the caller says otherwise.
        if (-not $PSBoundParameters.ContainsKey('InformationAction')) {
            $InformationPreference = 'Continue'
        }

        $proposal = $null
        $top = ''
        $outcome = 'Cancelled'
        $refusal = $null
        $runLog = [string[]]@()
        $commandLines = [string[]]@()
        $address = ''
        $written = @()

        try {
            if ($PSBoundParameters.ContainsKey('Path')) {
                $top = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
            } elseif ($PSCmdlet.ParameterSetName -ceq 'Sync') {
                $here = $PSCmdlet.SessionState.Path.CurrentFileSystemLocation.ProviderPath
                $top = & $script:InvokeProposalSyncFind -Here $here
            } else {
                $here = $PSCmdlet.SessionState.Path.CurrentFileSystemLocation.ProviderPath
                $top = & $script:InvokeProposalFind -Here $here -ProposalId $Id
            }

            if ($PSCmdlet.ParameterSetName -ceq 'Sync') {
                $goSync = $PSCmdlet.ShouldProcess($top, 'Fetch origin and pull the default branch')
                $syncArgs = @{ Top = $top; Go = $goSync; Force = $Force.IsPresent; Cmdlet = $PSCmdlet }
                $synced = & $script:InvokeProposalSync @syncArgs
                $commandLines = [string[]]$synced.Commands.ToArray()
                $runLog = [string[]]$synced.Log.ToArray()

                if ($synced.Ran) {
                    $outcome = 'Ran'
                } elseif ($synced.Attempted) {
                    $outcome = 'Failed'
                }
            } else {
                $readArgs = @{ Repository = $top }

                if ($PSBoundParameters.ContainsKey('Id')) {
                    $readArgs['Id'] = $Id
                }

                $proposal = Get-ProposalFile @readArgs
                $null = Test-Proposal -Proposal $proposal
                $folder = Split-Path -Path $proposal.FilePath -Parent
                $messageFile = Join-Path -Path $folder -ChildPath "$($proposal.Id).message.txt"
                $notesFile = Join-Path -Path $folder -ChildPath "$($proposal.Id).notes.txt"
                $built = @{ Proposal = $proposal; MessageFile = $messageFile; NotesFile = $notesFile }
                $pullRequest = & $script:InvokeProposalPullRequest -Top $top -Proposal $proposal

                # Decision 500 item 11: a merged or closed pull request means a new branch from the default.
                if ($null -ne $pullRequest -and $pullRequest.State -cin 'MERGED', 'CLOSED') {
                    $proposal.Branch = "$($proposal.HeadBranch)-$($proposal.Id)"
                    $built['FromDefault'] = $true
                }

                $commands = @(ConvertTo-ProposalCommand @built)
                $checkArgs = @{ Top = $top; Proposal = $proposal; PullRequest = $pullRequest }
                $checks = @(& $script:InvokeProposalCheck @checkArgs)
                $failed = @($checks | Where-Object -Property Result -CEQ -Value 'Fail')
                $goAhead = $PSCmdlet.ShouldProcess($top, "Run the git and gh commands of proposal $($proposal.Id)")
                $ui = $null

                if ($goAhead -and $failed.Count -eq 0) {
                    $takeArgs = @{ Top = $top; Check = $checks; Command = $commands }
                    & $script:InvokeProposalTakeByHand @takeArgs -ProposalFile ([string]$proposal.FilePath)
                }

                if ($goAhead) {
                    $ui = & $script:InvokeProposalUi
                }

                if ($null -ne $ui -and $ui.Usable) {
                    $seen = [System.Collections.Generic.List[string]]::new()
                    $runnerArgs = @{
                        Repository   = $top
                        Seen         = $seen
                        ProposalFile = [string]$proposal.FilePath
                        WorkingMode  = [string]$proposal.WorkingMode
                    }
                    $runner = & $script:InvokeProposalRunner @runnerArgs
                    $viewed = & $script:InvokeProposalView -Proposal $proposal -Check $checks -Run $runner
                    $outcome = [string]$viewed.Outcome
                    $runLog = [string[]]@($viewed.Log)
                    $address = [string]$viewed.PullRequestUrl
                    $commandLines = [string[]]$seen.ToArray()

                    if ($outcome -ceq 'Refused' -and $failed.Count -gt 0) {
                        $heldText = $failed[0].Detail
                        $held = [GpoHammerException]::new($heldText, 'Precondition', $script:InvokeProposalAdr)
                        $refusal = New-RefusalRecord -Exception $held
                    }
                } else {
                    $commandLines = [string[]]@(foreach ($one in $commands) {
                            & $script:ProposalViewLine -Command $one
                        })

                    if ($null -ne $ui) {
                        Write-Information -MessageData "The terminal UI is not shown: $($ui.Reason)"
                    }

                    $textArgs = @{ Proposal = $proposal; Top = $top; Check = $checks; Command = $commands }

                    foreach ($line in @(& $script:InvokeProposalText @textArgs)) {
                        Write-Information -MessageData $line
                    }

                    if ($failed.Count -gt 0) {
                        $failText = $failed[0].Detail
                        throw [GpoHammerException]::new($failText, 'Precondition', $script:InvokeProposalAdr)
                    }

                    if ($goAhead -and ($Force.IsPresent -or (& $script:InvokeProposalAsk -Cmdlet $PSCmdlet))) {
                        $written = @($messageFile, $notesFile)
                        $message = ([string]$proposal.CommitMessage).Replace("`r`n", "`n")
                        $notes = ([string]$proposal.PullRequestNotes).Replace("`r`n", "`n")
                        & $script:ProposalViewWrite -FilePath $messageFile -Content $message
                        & $script:ProposalViewWrite -FilePath $notesFile -Content $notes
                        $runAllArgs = @{
                            Top          = $top
                            Command      = $commands
                            ProposalFile = [string]$proposal.FilePath
                            WorkingMode  = [string]$proposal.WorkingMode
                        }
                        $ranAll = & $script:InvokeProposalRunAll @runAllArgs
                        $runLog = [string[]]$ranAll.Log.ToArray()
                        $address = [string]$ranAll.PullRequestUrl
                        $outcome = 'Failed'

                        if ($ranAll.Ran) {
                            $outcome = 'Ran'
                        }
                    }
                }

                if ($outcome -ceq 'Ran') {
                    $progressLeft = Join-Path -Path $folder -ChildPath "$($proposal.Id).progress.json"

                    if (Test-Path -LiteralPath $progressLeft) {
                        Remove-Item -LiteralPath $progressLeft
                    }

                    Remove-Item -LiteralPath $proposal.FilePath
                }
            }
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $outcome = 'Refused'
        } finally {
            foreach ($file in $written) {
                if (Test-Path -LiteralPath $file) {
                    Remove-Item -LiteralPath $file
                }
            }
        }

        $proposalId = [string]$Id
        $mode = ''

        if ($null -ne $proposal) {
            $proposalId = [string]$proposal.Id
            $mode = [string]$proposal.WorkingMode
        }

        [pscustomobject]@{
            PSTypeName     = 'GPOHammer.ProposalResult'
            Id             = $proposalId
            Repository     = [string]$top
            WorkingMode    = $mode
            Outcome        = $outcome
            Commands       = $commandLines
            PullRequestUrl = $address
            Log            = $runLog
            Refusal        = $refusal
        }
    }
}
