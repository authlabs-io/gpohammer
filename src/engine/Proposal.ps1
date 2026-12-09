# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The proposal's checks and its commands - project decision 496 items 1-3, decisions 482 and 492.
#
# A proposal is data the Studio wrote into the clone, and anyone who can write the clone can edit it, so
# every field that reaches git or gh is checked here and each argument list is built here, one element
# per argument: nothing from the file reaches a shell. A branch name follows git check-ref-format's
# rules, and one starting with '+' is refused as well, because git push reads a leading '+' as a force.
# A changed path stays inside the repository and out of .git and .gpohammer. Pure: no file is read and
# nothing is run.

$script:ProposalAdr = 'docs/adr/0006-output-and-errors.md'

# Characters git refuses anywhere in a ref name (check-ref-format rules 4, 5 and 10), each one named in
# the refusal.
$script:ProposalRefCharacter = [char[]]@('~', '^', ':', '?', '*', '[', '\')

# Throws a refusal of a proposal.
$script:ProposalRefuse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Category)

    throw [GpoHammerException]::new($Text, $Category, $script:ProposalAdr)
}

# What makes a name one git does not accept as a branch, completing "it ...", or nothing when git
# accepts it. The first problem found, in a fixed order.
$script:ProposalRefProblem = {
    [CmdletBinding()]
    param ([string]$RefName)

    $ordinal = [System.StringComparison]::Ordinal
    $refParts = @($RefName -split '/')
    $control = @($RefName.ToCharArray() | Where-Object -FilterScript { [int]$_ -lt 0x20 -or [int]$_ -eq 0x7F })
    $heldAt = $RefName.IndexOfAny($script:ProposalRefCharacter)
    $locked = @($refParts | Where-Object -FilterScript { $_.EndsWith('.lock', $ordinal) })
    $dotted = @($refParts | Where-Object -FilterScript { $_.StartsWith('.', $ordinal) })

    if ($RefName.Length -eq 0) {
        'is empty'
    } elseif ($RefName -ceq '@') {
        "is '@'"
    } elseif ($RefName -ceq 'HEAD') {
        "is 'HEAD'"
    } elseif ($control.Count -gt 0) {
        'holds a control character'
    } elseif ($RefName.Contains(' ')) {
        'holds a space'
    } elseif ($heldAt -ge 0) {
        "holds '$($RefName[$heldAt])'"
    } elseif ($RefName.Contains('..')) {
        "holds '..'"
    } elseif ($RefName.Contains('@{')) {
        "holds '@{'"
    } elseif ($RefName.Contains('//')) {
        "holds '//'"
    } elseif ($RefName.StartsWith('-', $ordinal)) {
        "starts with '-'"
    } elseif ($RefName.StartsWith('+', $ordinal)) {
        "starts with '+'"
    } elseif ($RefName.StartsWith('/', $ordinal)) {
        "starts with '/'"
    } elseif ($RefName.EndsWith('/', $ordinal)) {
        "ends with '/'"
    } elseif ($RefName.EndsWith('.', $ordinal)) {
        "ends with '.'"
    } elseif ($locked.Count -gt 0) {
        "has a part ending '.lock'"
    } elseif ($dotted.Count -gt 0) {
        "has a part starting with '.'"
    }
}

# What takes a changed path outside the repository's own files, completing "it ...", or nothing. A
# rooted Windows path holds ':' or '\' or starts with '/', so those three cover it. Windows drops a
# part's trailing dots and spaces, so '.git.' is .git; the name is compared ignoring case, as NTFS does.
$script:ProposalPathProblem = {
    [CmdletBinding()]
    param ([string]$ChangedPath)

    $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
    $pathParts = @($ChangedPath -split '/')
    $control = @($ChangedPath.ToCharArray() | Where-Object -FilterScript { [int]$_ -lt 0x20 -or [int]$_ -eq 0x7F })
    $trimmed = @($pathParts | ForEach-Object -Process { $_.TrimEnd('.', ' ') })
    $inGit = @($trimmed | Where-Object -FilterScript { [string]::Equals($_, '.git', $ignoreCase) })

    if ($control.Count -gt 0) {
        'holds a control character'
    } elseif ($ChangedPath.Contains('\')) {
        "holds '\'"
    } elseif ($ChangedPath.Contains(':')) {
        "holds ':'"
    } elseif ($ChangedPath.StartsWith('/', [System.StringComparison]::Ordinal)) {
        "starts with '/'"
    } elseif ($pathParts -ccontains '..') {
        "has a '..' part"
    } elseif ($pathParts -ccontains '') {
        'has an empty part'
    } elseif ($pathParts -ccontains '.') {
        "has a '.' part"
    } elseif ($inGit.Count -gt 0) {
        'is inside .git'
    } elseif ([string]::Equals($trimmed[0], '.gpohammer', $ignoreCase)) {
        'is inside .gpohammer'
    }
}

# One command: the program, its arguments, what the step does, and what the runner does when it fails
# ('AbortRebase', 'ExistingPullRequest', or '' for nothing special).
$script:ProposalCommandOf = {
    [CmdletBinding()]
    param ([string]$Program, [string[]]$Argument, [string]$Step, [string]$OnFailure = '')

    [pscustomobject]@{
        PSTypeName   = 'GPOHammer.ProposalCommand'
        FilePath     = $Program
        ArgumentList = [string[]]$Argument
        Step         = $Step
        OnFailure    = $OnFailure
    }
}


function Test-Proposal {
    <#
        .SYNOPSIS
            Refuses a proposal holding any field that is not safe to hand to git or gh.

        .DESCRIPTION
            Emits $true for a proposal whose every field is safe, or refuses at the first that is
            not with a GpoHammerException, Category Schema, each problem with its own message:
              - a working mode that is not git-push or git-pr;
              - a default branch or branch that git check-ref-format refuses, or that starts with
                '+' (git push reads it as a force) or is 'HEAD';
              - in git-pr, a branch that is the default branch, ignoring case; in git-push, a
                branch that is not the default branch;
              - no changed path, an empty one, or one holding a control character, '\' or ':',
                starting with '/', with a '..', '.' or empty part, or inside the .git folder (at
                any depth) or the .gpohammer folder (ignoring case, and a part's trailing dots and
                spaces, as Windows does);
              - an empty commit message, or in git-pr an empty pull request title;
              - a NUL in the commit message, the pull request title or its notes.
            Fields edited after the read (in the terminal UI) are checked by calling it again
            (project decision 496 item 2).

        .PARAMETER Proposal
            The proposal, as Get-ProposalFile emits it.

        .EXAMPLE
            $null = Test-Proposal -Proposal $proposal

            Returns $true, or refuses naming the field.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>

    # No SupportsShouldProcess: it reads the proposal and changes nothing.
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The proposal.
        [Parameter(Mandatory)]
        [PSTypeName('GPOHammer.Proposal')]
        [object]$Proposal
    )

    process {
        $mode = [string]$Proposal.WorkingMode
        $default = [string]$Proposal.DefaultBranch
        $branchName = [string]$Proposal.Branch

        if ($mode -cnotin 'git-push', 'git-pr') {
            & $script:ProposalRefuse -Text "The working mode '$mode' is not git-push or git-pr." -Category 'Schema'
        }

        foreach ($ref in @(@('default branch', $default), @('branch', $branchName))) {
            $problem = & $script:ProposalRefProblem -RefName $ref[1]

            if ($null -ne $problem) {
                $text = "The $($ref[0]) '$($ref[1])' is not a name git accepts: it $problem."
                & $script:ProposalRefuse -Text $text -Category 'Schema'
            }
        }

        $sameBranch = [string]::Equals($branchName, $default, [System.StringComparison]::OrdinalIgnoreCase)

        if ($mode -ceq 'git-pr' -and $sameBranch) {
            $text = "In git-pr the change goes on a branch of its own, not the default branch '$default': name" +
            ' another branch.'
            & $script:ProposalRefuse -Text $text -Category 'Schema'
        }

        if ($mode -ceq 'git-push' -and $branchName -cne $default) {
            $text = "In git-push the change is pushed to the default branch '$default', so the branch must be" +
            " '$default', not '$branchName'."
            & $script:ProposalRefuse -Text $text -Category 'Schema'
        }

        $changes = @($Proposal.Changes)

        if ($changes.Count -eq 0) {
            & $script:ProposalRefuse -Text 'The proposal changes no file.' -Category 'Schema'
        }

        foreach ($change in $changes) {
            $changed = [string]$change.Path

            if ($changed.Length -eq 0) {
                & $script:ProposalRefuse -Text 'A changed path is empty.' -Category 'Schema'
            }

            $problem = & $script:ProposalPathProblem -ChangedPath $changed

            if ($null -ne $problem) {
                & $script:ProposalRefuse -Text "The changed path '$changed' $problem." -Category 'Schema'
            }
        }

        $message = [string]$Proposal.CommitMessage
        $title = [string]$Proposal.PullRequestTitle

        if ([string]::IsNullOrWhiteSpace($message)) {
            & $script:ProposalRefuse -Text 'The commit message is empty.' -Category 'Schema'
        }

        if ($message.Contains([char]0)) {
            & $script:ProposalRefuse -Text 'The commit message holds a NUL character.' -Category 'Schema'
        }

        if ($mode -ceq 'git-pr' -and [string]::IsNullOrWhiteSpace($title)) {
            & $script:ProposalRefuse -Text 'In git-pr the pull request needs a title.' -Category 'Schema'
        }

        if ($title.Contains([char]0)) {
            & $script:ProposalRefuse -Text 'The pull request title holds a NUL character.' -Category 'Schema'
        }

        if (([string]$Proposal.PullRequestNotes).Contains([char]0)) {
            & $script:ProposalRefuse -Text 'The pull request notes hold a NUL character.' -Category 'Schema'
        }

        $true
    }
}


function ConvertTo-ProposalCommand {
    <#
        .SYNOPSIS
            Turns a proposal into the git and gh commands that carry it out, in order.

        .DESCRIPTION
            Checks the proposal with Test-Proposal first, then emits one GPOHammer.ProposalCommand
            per step: FilePath ('git' or 'gh'), ArgumentList (a string array, one element per
            argument, so a path or title with spaces or quotes stays whole) and Step (what it does,
            for the log). The commit message and the pull request notes go through the files named,
            never as arguments.

            git-pr (project decision 482: nothing pushes to the default branch):
              git switch -c <branch>, only when the clone was on the default branch;
              git switch -c <branch> origin/<default branch> instead, when the clone was on another
                branch (the saved changes come along), and with -FromDefault;
              git --literal-pathspecs add -A -- <paths>;
              git commit --file <message file>;
              git pull --rebase origin <default branch> (decision 492);
              git push -u origin <branch>;
              gh pr create --base <default branch> --head <branch> --title <title>
                --body-file <notes file>.
            git-push: the same add, commit and rebase, then git push origin <default branch>.

            --literal-pathspecs keeps git from reading '*', '?', '[' or a leading ':' in a path as a
            pattern. Each command also carries OnFailure: 'AbortRebase' on the rebase,
            'ExistingPullRequest' on gh pr create, '' on the rest, for the runner (decision 500).
            Refused with a GpoHammerException, Category Precondition, when the clone was on a
            detached HEAD in git-pr, or on another branch than the default branch in git-push.

        .PARAMETER Proposal
            The proposal, as Get-ProposalFile emits it.

        .PARAMETER MessageFile
            The file holding the commit message, as a full path.

        .PARAMETER NotesFile
            The file holding the pull request notes, as a full path; read only in git-pr.

        .PARAMETER FromDefault
            The clone is on a branch whose pull request is merged or closed: in git-pr, start the
            branch from origin/<default branch> instead of from where the clone is.

        .EXAMPLE
            $commands = ConvertTo-ProposalCommand -Proposal $proposal -MessageFile $message -NotesFile $notes

            Returns the commands to run, in order, or refuses.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>

    # No SupportsShouldProcess: it builds the commands and runs none.
    [CmdletBinding()]
    [OutputType('GPOHammer.ProposalCommand')]
    param (
        # The proposal.
        [Parameter(Mandatory)]
        [PSTypeName('GPOHammer.Proposal')]
        [object]$Proposal,

        # The commit message's file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$MessageFile,

        # The pull request notes' file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$NotesFile,

        # The clone is on a branch whose pull request is merged or closed: start the branch from the default.
        [switch]$FromDefault
    )

    process {
        $null = Test-Proposal -Proposal $Proposal

        $mode = [string]$Proposal.WorkingMode
        $default = [string]$Proposal.DefaultBranch
        $branchName = [string]$Proposal.Branch
        $head = [string]$Proposal.HeadBranch
        $paths = [string[]]@(foreach ($change in @($Proposal.Changes)) { [string]$change.Path })
        $where = "branch '$head'"

        if ($head.Length -eq 0) {
            $where = 'a detached HEAD'
        }

        if ($mode -ceq 'git-pr') {
            if ($head -ceq $default) {
                & $script:ProposalCommandOf -Program 'git' -Argument @('switch', '-c', $branchName) -Step (
                    "Create the branch $branchName")
            } elseif ($head.Length -eq 0) {
                $text = "The clone is on $where, not the default branch '$default' or the branch '$branchName':" +
                " switch to '$default' and propose again."
                & $script:ProposalRefuse -Text $text -Category 'Precondition'
            } elseif ($head -cne $branchName -or $FromDefault) {
                $from = "origin/$default"
                & $script:ProposalCommandOf -Program 'git' -Argument @('switch', '-c', $branchName, $from) -Step (
                    "Start $branchName from $from, carrying the changes")
            }
        } elseif ($head -cne $default) {
            $text = "In git-push the clone must be on the default branch '$default', and it is on ${where}:" +
            " switch to '$default' and propose again."
            & $script:ProposalRefuse -Text $text -Category 'Precondition'
        }

        $files = 'files'

        if ($paths.Count -eq 1) {
            $files = 'file'
        }

        $staging = [string[]](@('--literal-pathspecs', 'add', '-A', '--') + $paths)
        $stage = "Stage the $($paths.Count) changed $files"
        & $script:ProposalCommandOf -Program 'git' -Argument $staging -Step $stage
        & $script:ProposalCommandOf -Program 'git' -Argument @('commit', '--file', $MessageFile) -Step 'Commit'
        $rebase = @('pull', '--rebase', 'origin', $default)
        & $script:ProposalCommandOf -Program 'git' -Argument $rebase -Step "Rebase on origin/$default" -OnFailure (
            'AbortRebase')

        if ($mode -ceq 'git-pr') {
            $push = @('push', '-u', 'origin', $branchName)
            & $script:ProposalCommandOf -Program 'git' -Argument $push -Step "Push $branchName to origin"
            $opening = @('pr', 'create', '--base', $default, '--head', $branchName, '--title',
                [string]$Proposal.PullRequestTitle, '--body-file', $NotesFile)
            $opens = "Open a pull request into $default"
            $onFailure = 'ExistingPullRequest'
            & $script:ProposalCommandOf -Program 'gh' -Argument $opening -Step $opens -OnFailure $onFailure
        } else {
            $push = @('push', 'origin', $default)
            & $script:ProposalCommandOf -Program 'git' -Argument $push -Step "Push to $default on origin"
        }
    }
}
