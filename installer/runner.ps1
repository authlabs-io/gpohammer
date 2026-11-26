# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

# No #Requires line on purpose, as setup.ps1: under an old pwsh the script must run far enough to
# refuse in words. Keep the syntax here to what 5.1 parses.

<#
.SYNOPSIS
    Installs, registers and checks this server's GitHub Actions runner for GPOHammer.

.DESCRIPTION
    Run it in PowerShell 7.4 or later, elevated, on a server where install.ps1 has run. It refuses, before
    any change, when:

      - the session is not elevated;
      - GPOHammer is not installed for every user on this computer;
      - powershell-yaml 0.4.12 is not installed;
      - the group managed service account (gMSA) cannot be used on this computer yet (it prints the one
        command that allows it, and what to do after);
      - the runner folder already holds a runner registered to another repository (it never removes a
        runner: run config.cmd remove in the folder first).

    Otherwise it downloads the runner, registers it with the label gpohammer and switches its service to run
    as the gMSA, then validates: the service runs as the gMSA, GitHub shows the runner online, and a plan
    workflow run it starts concludes success. It reports whether apply is disabled; it never enables it.
    With gh missing or signed out, the GitHub checks are skipped and the way to run plan by hand is printed.

    A folder whose runner is already registered to the same repository is not installed again; the checks
    run.

    Exit codes: 0 ready, 4 refused (each reason is one error line), 1 an unexpected error.
    Run it with pwsh -File: pwsh -Command reduces the exit code to 0 or 1.

.PARAMETER Repository
    The GitHub repository the runner serves, as owner/name.

.PARAMETER GmsaName
    The gMSA the runner's service will run as, without the trailing dollar sign. gmsa-gpohammer unless named.

.PARAMETER Domain
    The domain the runner serves, as its DNS name. This computer's domain unless named. The domain's
    NetBIOS name goes in the service account, and its DNS name in the runner's name and folder.

.PARAMETER Path
    The runner's folder. %ProgramData%\GPOHammer\runner\<domain> unless named.

.PARAMETER RunnerName
    The name the runner shows on GitHub. gpohammer-<this computer's name, lower case>-<the domain's DNS name,
    lower case, dots as hyphens> unless named.

.PARAMETER Token
    A registration token from the repository's Settings, Actions, Runners, New runner page (valid one hour).
    Without it, the token comes from GitHub's gh tool when it is signed in with admin rights on the
    repository; otherwise runner.ps1 asks for one, or with -NonInteractive refuses. Never printed.

.PARAMETER NonInteractive
    Never ask: the registration token then comes from gh first, then -Token; with neither, it refuses.

.PARAMETER Seam
    For specs only, never for an install. The OS and module calls as scriptblocks keyed by name, to
    replace: ListModule, ListYaml, IsElevated, TestGmsa, ComputerName, ReadRunner, UseColour,
    LatestRelease, DownloadFile, FileHash, ExpandZip, HasRunner, GhToken, Prompt, ConfigRunner,
    ReadServiceName, ComputerDomain, DomainNetbios, GrantFolder, GmsaSid, ServiceLogonSids, GrantServiceLogon,
    SetServiceLogon, RestartService, GetServiceState, Sleep, GhSignedIn, GhRunners, Now, StartPlan,
    PlanRuns, ApplyState.

.EXAMPLE
    pwsh -File .\runner.ps1 -Repository contoso/gpo-policy

    Checks this server, then sets up its runner for contoso/gpo-policy.

.EXAMPLE
    pwsh -File .\runner.ps1 -Repository contoso/gpo-policy -NonInteractive -Token <token>

    The same, unprompted.

.LINK
    https://github.com/authlabs-io/GPOHammer
#>
[CmdletBinding()]
[OutputType('None')]
param (
    # The GitHub repository, owner/name. Checked in the script, so a bad one is a refusal (exit 4).
    [Parameter(Mandatory)]
    [string]$Repository,

    # The gMSA's name.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$GmsaName = 'gmsa-gpohammer',

    # The domain the runner serves.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,

    # The runner's folder.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    # The runner's name on GitHub.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$RunnerName,

    # A registration token.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Token,

    # Never ask.
    [Parameter()]
    [switch]$NonInteractive,

    # The calls, replaceable by a spec. Hidden: not for admins.
    [Parameter(DontShow)]
    [hashtable]$Seam = @{}
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    # A script's information stream is silent by default; the admin should see what happened.
    $InformationPreference = 'Continue'

    $yamlVersion = '0.4.12'

    # The calls. A spec passes -Seam to replace any of them.
    $ops = @{
        # Every installed copy of GPOHammer, on any PSModulePath folder: @{ Version; Path }, Path its manifest.
        ListModule        = {
            Get-Module -ListAvailable -Name 'GPOHammer' | ForEach-Object -Process {
                @{ Version = $_.Version; Path = $_.Path }
            }
        }
        # The installed versions of powershell-yaml.
        ListYaml          = {
            Get-Module -ListAvailable -Name 'powershell-yaml' | ForEach-Object -Process { $_.Version }
        }
        IsElevated        = {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            ([System.Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
                [System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        TestGmsa          = {
            param ([string]$Name)

            [bool](Test-ADServiceAccount -Identity $Name -WarningAction SilentlyContinue)
        }
        ComputerName      = { [System.Environment]::MachineName }
        # The gitHubUrl in the folder's .runner file, or nothing when the folder holds no runner.
        ReadRunner        = {
            param ([string]$Folder)

            $runnerFile = Join-Path -Path $Folder -ChildPath '.runner'

            if (Test-Path -LiteralPath $runnerFile -PathType Leaf) {
                $runnerJson = (Get-Content -LiteralPath $runnerFile -Raw) | ConvertFrom-Json
                $runnerJson.gitHubUrl
            }
        }
        # True when a person sees the console: its output not redirected, NO_COLOR unset.
        UseColour         = {
            (-not [System.Console]::IsOutputRedirected) -and [string]::IsNullOrEmpty($env:NO_COLOR) -and
            $PSStyle.OutputRendering -ne 'PlainText'
        }
        # Download (T2): the newest actions/runner release, as GitHub's API returns it.
        LatestRelease     = {
            Invoke-RestMethod -Uri 'https://api.github.com/repos/actions/runner/releases/latest' -Headers @{
                'User-Agent' = 'GPOHammer'
            }
        }
        DownloadFile      = {
            param ([string]$Uri, [string]$OutFile)

            Invoke-WebRequest -Uri $Uri -OutFile $OutFile -Headers @{ 'User-Agent' = 'GPOHammer' }
        }
        # The file's SHA-256, as hex text.
        FileHash          = {
            param ([string]$FilePath)

            (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
        }
        ExpandZip         = {
            param ([string]$ZipPath, [string]$Destination)

            Expand-Archive -LiteralPath $ZipPath -DestinationPath $Destination -Force
        }
        # True when the folder already holds an unpacked runner.
        HasRunner         = {
            param ([string]$Folder)

            Test-Path -LiteralPath (Join-Path -Path $Folder -ChildPath 'config.cmd') -PathType Leaf
        }
        # Register (T3): a registration token from gh, or '' when gh is missing, not signed in or not an
        # admin of the repository. Never throws.
        GhToken           = {
            param ([string]$Repository)

            $ghCommand = Get-Command -Name 'gh' -CommandType Application -ErrorAction Ignore |
                Select-Object -First 1

            if ($null -eq $ghCommand) {
                ''
            } else {
                $tokenEndpoint = "repos/$Repository/actions/runners/registration-token"
                $ghAnswer = & $ghCommand.Source api -X POST $tokenEndpoint --jq '.token' 2>$null

                if ($LASTEXITCODE -eq 0) {
                    (@($ghAnswer) -join '').Trim()
                } else {
                    ''
                }
            }
        }
        Prompt            = {
            param ([string]$Question, [string]$Default)

            # A blank line first, so each question stands apart from the lines before it.
            $suffix = if ($Default -ne '') { " [$Default]" } else { '' }
            Read-Host -Prompt ("`n" + $Question + $suffix)
        }
        # Runs config.cmd in the folder; its output passes through. Emits its exit code.
        ConfigRunner      = {
            param ([string]$Folder, [string[]]$Arguments)

            & (Join-Path -Path $Folder -ChildPath 'config.cmd') @Arguments 2>&1 | ForEach-Object -Process {
                Write-Information -MessageData ('    ' + $_)
            }
            $LASTEXITCODE
        }
        # The service's name, which config.cmd writes to the folder's .service file, or nothing.
        ReadServiceName   = {
            param ([string]$Folder)

            $serviceFile = Join-Path -Path $Folder -ChildPath '.service'

            if (Test-Path -LiteralPath $serviceFile -PathType Leaf) {
                (@(Get-Content -LiteralPath $serviceFile -TotalCount 1) -join '').Trim()
            }
        }
        # This computer's domain's DNS name.
        ComputerDomain    = { (Get-ADDomain -Current LocalComputer).DNSRoot }
        # The NetBIOS name of the domain given (the target domain, which may be another of the forest).
        DomainNetbios     = {
            param ([string]$Domain)

            (Get-ADDomain -Identity $Domain).NetBIOSName
        }
        # Grants the account Modify on the folder and everything in it. Emits icacls' exit code.
        GrantFolder       = {
            param ([string]$Folder, [string]$Account)

            & icacls.exe $Folder /grant "${Account}:(OI)(CI)M" /T /Q 2>&1 | ForEach-Object -Process {
                Write-Information -MessageData ('    ' + $_)
            }
            $LASTEXITCODE
        }
        GmsaSid           = {
            param ([string]$Account)

            [System.Security.Principal.NTAccount]::new($Account).Translate(
                [System.Security.Principal.SecurityIdentifier]).Value
        }
        # The holders of Log on as a service, as secedit writes them (*S-1-... or a name). Throws when
        # secedit cannot export them: an empty list would be written back over the real one.
        ServiceLogonSids  = {
            $exportFolder = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath (
                'gpohammer-rights-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $exportFolder -Force
            $exportFile = Join-Path -Path $exportFolder -ChildPath 'rights.inf'

            try {
                $null = & secedit.exe /export /areas USER_RIGHTS /cfg $exportFile 2>&1

                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exportFile -PathType Leaf)) {
                    throw [System.InvalidOperationException]::new(
                        "secedit /export failed (exit $LASTEXITCODE), so the holders of Log on as a service " +
                        'cannot be read. See %windir%\security\logs\scesrv.log.')
                }

                foreach ($rightLine in (Get-Content -LiteralPath $exportFile)) {
                    if ($rightLine -match '^\s*SeServiceLogonRight\s*=\s*(?<holders>.*)$') {
                        foreach ($holder in ($Matches['holders'] -split ',')) {
                            if ($holder.Trim() -ne '') {
                                $holder.Trim()
                            }
                        }
                    }
                }
            } finally {
                if (Test-Path -LiteralPath $exportFolder) {
                    Remove-Item -LiteralPath $exportFolder -Recurse -Force
                }
            }
        }
        # Sets the holders of Log on as a service to the entries. Emits secedit's exit code.
        GrantServiceLogon = {
            param ([string[]]$Entries)

            $grantFolder = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath (
                'gpohammer-rights-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $grantFolder -Force
            $grantFile = Join-Path -Path $grantFolder -ChildPath 'grant.inf'
            $grantDatabase = Join-Path -Path $grantFolder -ChildPath 'grant.sdb'
            $grantText = @(
                '[Unicode]'
                'Unicode=yes'
                '[Version]'
                'signature="$CHICAGO$"'
                'Revision=1'
                '[Privilege Rights]'
                ('SeServiceLogonRight = ' + ($Entries -join ','))
                ''
            ) -join "`r`n"

            try {
                [System.IO.File]::WriteAllText($grantFile, $grantText, [System.Text.Encoding]::Unicode)
                $null = & secedit.exe /configure /db $grantDatabase /cfg $grantFile /areas USER_RIGHTS /quiet 2>&1
                $LASTEXITCODE
            } finally {
                if (Test-Path -LiteralPath $grantFolder) {
                    Remove-Item -LiteralPath $grantFolder -Recurse -Force
                }
            }
        }
        # Sets the service's log-on account, with the empty password a gMSA takes ('' reaches sc.exe
        # as ""). Emits sc.exe's exit code.
        SetServiceLogon   = {
            param ([string]$ServiceName, [string]$Account)

            & sc.exe config $ServiceName obj= $Account password= '' 2>&1 | ForEach-Object -Process {
                Write-Information -MessageData ('    ' + $_)
            }
            $LASTEXITCODE
        }
        # A service that fails to start writes its error and is refused by the read-back after it.
        RestartService    = {
            param ([string]$ServiceName)

            Restart-Service -Name $ServiceName -ErrorAction Continue
        }
        GetServiceState   = {
            param ([string]$ServiceName)

            $service = Get-Service -Name $ServiceName
            @{ UserName = [string]$service.UserName; Status = [string]$service.Status }
        }
        Sleep             = {
            param ([int]$Seconds)

            Start-Sleep -Seconds $Seconds
        }
        # Validate (T4): the signed-in gh login, or '' when gh is missing or signed out. Never throws.
        GhSignedIn        = {
            $ghCommand = Get-Command -Name 'gh' -CommandType Application -ErrorAction Ignore |
                Select-Object -First 1

            if ($null -eq $ghCommand) {
                ''
            } else {
                $ghAnswer = & $ghCommand.Source api user --jq '.login' 2>$null

                if ($LASTEXITCODE -eq 0) {
                    (@($ghAnswer) -join '').Trim()
                } else {
                    ''
                }
            }
        }
        # The repository's runners as objects (name, status, labels[].name); nothing on failure.
        GhRunners         = {
            param ([string]$Repository)

            $ghCommand = Get-Command -Name 'gh' -CommandType Application -ErrorAction Ignore |
                Select-Object -First 1

            if ($null -ne $ghCommand) {
                # --jq prints one JSON object per runner, a line each, across every page.
                $runnersArguments = @(
                    'api', "repos/$Repository/actions/runners", '--paginate',
                    '--jq', '.runners[] | {name, status, labels}')
                $ghAnswer = & $ghCommand.Source @runnersArguments 2>$null

                if ($LASTEXITCODE -eq 0) {
                    foreach ($runnerLine in @($ghAnswer)) {
                        if ([string]$runnerLine -ne '') {
                            $runnerLine | ConvertFrom-Json
                        }
                    }
                }
            }
        }
        # The time, UTC.
        Now               = { [datetime]::UtcNow }
        # Starts the plan workflow on main. Emits gh's exit code.
        StartPlan         = {
            param ([string]$Repository)

            & gh.exe workflow run plan.yml -R $Repository --ref main 2>&1 | ForEach-Object -Process {
                Write-Information -MessageData ('    ' + $_)
            }
            $LASTEXITCODE
        }
        # The newest plan.yml runs started by hand, as objects; nothing on failure.
        PlanRuns          = {
            param ([string]$Repository)

            $listArguments = @(
                'run', 'list', '-R', $Repository, '--workflow', 'plan.yml', '--event', 'workflow_dispatch',
                '-L', '10', '--json', 'databaseId,createdAt,status,conclusion,url')
            $ghAnswer = & gh.exe @listArguments 2>$null

            if ($LASTEXITCODE -eq 0) {
                (@($ghAnswer) -join "`n") | ConvertFrom-Json
            }
        }
        # The apply workflow's state (active, disabled_manually), or '' when it is missing. Through the REST
        # API: gh workflow view has no --json.
        ApplyState        = {
            param ([string]$Repository)

            $ghAnswer = & gh.exe api "repos/$Repository/actions/workflows/apply.yml" --jq '.state' 2>$null

            if ($LASTEXITCODE -eq 0) {
                (@($ghAnswer) -join '').Trim()
            } else {
                ''
            }
        }
    }

    foreach ($seamKey in $Seam.Keys) {
        if (-not $ops.ContainsKey($seamKey)) {
            throw [System.ArgumentException]::new("Unknown -Seam entry '$seamKey'.")
        }

        $ops[$seamKey] = $Seam[$seamKey]
    }

    # Refuses: one error line per text, then exit 4 (a refusal is a result, not a bug).
    $refuse = {
        param ([string[]]$RefusalLine)

        $ErrorActionPreference = 'Continue'

        foreach ($refusalText in $RefusalLine) {
            $refusalRecord = [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new($refusalText), 'GPOHammer.Runner.Refused',
                [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $PSCmdlet.WriteError($refusalRecord)
        }

        exit 4
    }

    # Colour only for a person at a console: never with -NonInteractive, a redirect or NO_COLOR.
    $useColour = (-not $NonInteractive.IsPresent) -and [bool](& $ops['UseColour'])

    $paint = {
        param ([string]$PaintText, [string]$PaintStyle)

        if ($useColour) {
            $PaintStyle + $PaintText + $PSStyle.Reset
        } else {
            $PaintText
        }
    }

    # One line, or several, on the information stream. Tone: Heading (a blank line, then the section's
    # name), Step (indented), Skip (indented, dimmed), Done (a blank line, then the line in green).
    $say = {
        param ([string]$SayText, [string]$Tone = 'Step')

        switch ($Tone) {
            'Heading' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Cyan))
            }
            'Done' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Green))
            }
            default {
                foreach ($sayLine in ($SayText -split "`n")) {
                    $shown = $sayLine.TrimEnd()

                    if ($Tone -eq 'Skip') {
                        $shown = & $paint -PaintText $shown -PaintStyle $PSStyle.Dim
                    }

                    Write-Information -MessageData ('  ' + $shown)
                }
            }
        }
    }
}

process {
    if ($Repository -notmatch '^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$') {
        & $refuse -RefusalLine ("The repository '$Repository' is not owner/name " +
            '(for example contoso/gpo-policy). Give -Repository as the GitHub ' +
            'owner, a slash, and the repository name.')
    }

    $computerName = [string](& $ops['ComputerName'])
    # Decision 521: every per-machine name carries the domain, so one computer can serve several domains.
    $domainName = if ($PSBoundParameters.ContainsKey('Domain')) {
        $Domain.TrimEnd('.').ToLowerInvariant()
    } else {
        ([string](& $ops['ComputerDomain'])).TrimEnd('.').ToLowerInvariant()
    }
    $runnerFolder = if ($PSBoundParameters.ContainsKey('Path')) {
        $Path
    } else {
        [System.IO.Path]::Combine($env:ProgramData, 'GPOHammer', 'runner', $domainName)
    }
    $runnerLabel = if ($PSBoundParameters.ContainsKey('RunnerName')) {
        $RunnerName
    } else {
        'gpohammer-' + $computerName.ToLowerInvariant() + '-' + $domainName.Replace('.', '-')
    }

    & $say -SayText 'Checks' -Tone 'Heading'

    if (-not [bool](& $ops['IsElevated'])) {
        & $refuse -RefusalLine ('This PowerShell is not elevated. Start PowerShell as Administrator and run ' +
            'runner.ps1 again.')
    }

    $powerShellRoot = Join-Path -Path $env:ProgramFiles -ChildPath 'PowerShell'
    $machineModules = Join-Path -Path $powerShellRoot -ChildPath 'Modules'
    $installedHere = @(@(& $ops['ListModule']) | Where-Object -FilterScript {
            ([string]$_.Path).StartsWith($machineModules, [System.StringComparison]::OrdinalIgnoreCase)
        })

    if ($installedHere.Count -eq 0) {
        & $refuse -RefusalLine ('GPOHammer is not installed for every user on this computer ' +
            "(under $machineModules). Run install.ps1, then run runner.ps1 again.")
    }

    $yamlFound = @(@(& $ops['ListYaml']) | Where-Object -FilterScript { [version]$_ -eq [version]$yamlVersion })

    if ($yamlFound.Count -eq 0) {
        & $refuse -RefusalLine ("The module powershell-yaml $yamlVersion is not installed. Run install.ps1, or " +
            "Install-Module -Name powershell-yaml -RequiredVersion $yamlVersion -Scope AllUsers, then run " +
            'runner.ps1 again.')
    }

    if (-not [bool](& $ops['TestGmsa'] -Name $GmsaName)) {
        $allowCommand = "Set-ADServiceAccount -Identity $GmsaName -PrincipalsAllowedToRetrieveManagedPassword " +
        "@{Add='$($computerName.ToUpperInvariant())`$'}"
        & $refuse -RefusalLine @(
            "The account $GmsaName cannot be used on $computerName yet. A Domain Admin runs this on a domain " +
            'controller or any computer with the AD tools (Add keeps the accounts already allowed):'
            $allowCommand
            'Then restart this server or run klist -li 0x3e7 purge, and run runner.ps1 again.'
        )
    }

    & $say -SayText ("Elevated; GPOHammer and powershell-yaml $yamlVersion installed; " +
        "$GmsaName usable here.") -Tone 'Step'

    $registeredUrl = [string](& $ops['ReadRunner'] -Folder $runnerFolder)
    $registeredRepo = ''

    if ($registeredUrl -match '^https?://[^/]+/(?<repo>.+?)/?$') {
        $registeredRepo = $Matches['repo']
    }

    if ($registeredRepo -ne '' -and $registeredRepo -ne $Repository) {
        & $refuse -RefusalLine ("The folder $runnerFolder already holds a runner registered to $registeredRepo, " +
            "not $Repository. Run config.cmd remove in that folder first, then run runner.ps1 again.")
    }

    & $say -SayText 'Working in' -Tone 'Heading'
    & $say -SayText "Repository:   $Repository"
    & $say -SayText "Folder:       $runnerFolder"
    & $say -SayText "Runner name:  $runnerLabel"
    & $say -SayText "Runs as:      $GmsaName"

    $alreadyRegistered = $registeredRepo -ne ''

    if ($alreadyRegistered) {
        & $say -SayText "The runner is already registered to $Repository; checking it." -Tone 'Skip'
    }

    # A runner already registered here goes straight to Validate.
    if (-not $alreadyRegistered) {
        # region Download (T2)
        & $say -SayText 'Download the runner' -Tone 'Heading'

        if ([bool](& $ops['HasRunner'] -Folder $runnerFolder)) {
            & $say -SayText "The runner is already in $runnerFolder; not downloaded again." -Tone 'Skip'
        } else {
            $release = & $ops['LatestRelease']
            $releaseTag = [string]$release.tag_name
            $zipName = 'actions-runner-win-x64-' + $releaseTag.TrimStart('v') + '.zip'
            $zipAsset = @(@($release.assets) | Where-Object -FilterScript { $_.name -ceq $zipName }) |
                Select-Object -First 1

            if ($null -eq $zipAsset) {
                & $refuse -RefusalLine (
                    "GitHub's latest runner release $releaseTag has no actions-runner-win-x64 zip")
            }

            $zipDigest = ''

            if ($null -ne $zipAsset.PSObject.Properties['digest']) {
                $zipDigest = [string]$zipAsset.digest
            }

            if ($zipDigest -notmatch '^sha256:(?<hash>[0-9A-Fa-f]{64})$') {
                & $refuse -RefusalLine ("GitHub's latest runner release $releaseTag lists no SHA-256 digest for " +
                    "$zipName, so the download cannot be checked.")
            }

            $publishedHash = $Matches['hash']
            $downloadFolder = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath (
                'gpohammer-runner-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $downloadFolder -Force
            $zipFile = Join-Path -Path $downloadFolder -ChildPath $zipName

            try {
                & $ops['DownloadFile'] -Uri ([string]$zipAsset.browser_download_url) -OutFile $zipFile
                $zipSize = (Get-Item -LiteralPath $zipFile).Length
                $actualHash = [string](& $ops['FileHash'] -FilePath $zipFile)

                if ($actualHash -ine $publishedHash) {
                    Remove-Item -LiteralPath $downloadFolder -Recurse -Force
                    & $refuse -RefusalLine ("The downloaded $zipName does not match the release's SHA-256. " +
                        "Release: $publishedHash. Downloaded: $actualHash. It was deleted; run runner.ps1 again.")
                }

                $null = New-Item -ItemType Directory -Path $runnerFolder -Force
                & $ops['ExpandZip'] -ZipPath $zipFile -Destination $runnerFolder
            } finally {
                if (Test-Path -LiteralPath $downloadFolder) {
                    Remove-Item -LiteralPath $downloadFolder -Recurse -Force
                }
            }

            & $say -SayText "Runner version: $($releaseTag.TrimStart('v'))"
            & $say -SayText ('Size:           ' + [math]::Round($zipSize / 1MB, 1) + ' MB')
            & $say -SayText 'SHA-256 matches the release'
            & $say -SayText "Unpacked into: $runnerFolder"
        }
        # endregion Download (T2)

        # region Register (T3)
        & $say -SayText 'Register the runner' -Tone 'Heading'

        # The token: -Token, else gh, else the admin types it. It is never printed.
        $tokenSource = ''
        $registrationToken = ''

        if ($PSBoundParameters.ContainsKey('Token')) {
            $registrationToken = $Token
            $tokenSource = 'from -Token'
        } else {
            $registrationToken = @(& $ops['GhToken'] -Repository $Repository) -join ''
            $tokenSource = 'from gh'

            if ($registrationToken.Trim() -eq '' -and -not $NonInteractive.IsPresent) {
                $tokenQuestion = ('Registration token (GitHub: Settings, Actions, Runners, New self-hosted ' +
                    'runner; valid one hour)')
                $registrationToken = @(& $ops['Prompt'] -Question $tokenQuestion -Default '') -join ''
                $tokenSource = 'typed'
            }
        }

        $registrationToken = $registrationToken.Trim()

        if ($registrationToken -eq '') {
            & $refuse -RefusalLine ("No registration token: sign gh in with admin rights on $Repository, or " +
                'pass -Token.')
        }

        & $say -SayText "Registration token: $tokenSource."

        # Registers as Network Service, config.cmd's default service account; the gMSA comes last.
        $configArguments = [string[]]@(
            '--unattended', '--url', "https://github.com/$Repository", '--token', $registrationToken,
            '--name', $runnerLabel, '--labels', 'gpohammer', '--work', '_work', '--runasservice', '--replace')
        $configOutput = @(& $ops['ConfigRunner'] -Folder $runnerFolder -Arguments $configArguments)
        $configExit = [int]($configOutput -join '')

        if ($configExit -ne 0) {
            & $refuse -RefusalLine "config.cmd failed (exit $configExit); see its output above."
        }

        $serviceName = (@(& $ops['ReadServiceName'] -Folder $runnerFolder) -join '').Trim()

        if ($serviceName -eq '') {
            & $refuse -RefusalLine ('config.cmd wrote no service name to ' +
                (Join-Path -Path $runnerFolder -ChildPath '.service') + '; see its output above.')
        }

        & $say -SayText "Service: $serviceName"

        $gmsaAccount = (@(& $ops['DomainNetbios'] -Domain $domainName) -join '') + '\' + $GmsaName + '$'
        $folderExit = [int](@(& $ops['GrantFolder'] -Folder $runnerFolder -Account $gmsaAccount) -join '')

        if ($folderExit -ne 0) {
            & $refuse -RefusalLine ("icacls could not grant $gmsaAccount Modify on $runnerFolder " +
                "(exit $folderExit).")
        }

        & $say -SayText "Granted $gmsaAccount Modify on $runnerFolder."

        # Log on as a service (decision 507 item 12): sc.exe sets the account but does not grant the right.
        $gmsaHolder = '*' + (@(& $ops['GmsaSid'] -Account $gmsaAccount) -join '')
        $logonHolders = @(& $ops['ServiceLogonSids'])

        if ($logonHolders -contains $gmsaHolder) {
            & $say -SayText "$gmsaAccount already holds Log on as a service." -Tone 'Skip'
        } else {
            # Added to the holders found, never replacing them.
            $grantEntries = [string[]]@($logonHolders + $gmsaHolder)
            $grantExit = [int](@(& $ops['GrantServiceLogon'] -Entries $grantEntries) -join '')

            if (@(& $ops['ServiceLogonSids']) -notcontains $gmsaHolder) {
                & $refuse -RefusalLine ('Log on as a service (SeServiceLogonRight) was not granted to ' +
                    "$gmsaAccount (secedit exit $grantExit). A GPO that defines the right on this server " +
                    'replaces the local list: add the account to it, then run runner.ps1 again.')
            }

            & $say -SayText "Granted $gmsaAccount Log on as a service."
        }

        $logonOutput = @(& $ops['SetServiceLogon'] -ServiceName $serviceName -Account $gmsaAccount)
        $logonExit = [int]($logonOutput -join '')

        if ($logonExit -ne 0) {
            & $refuse -RefusalLine ("sc.exe could not set the service $serviceName to log on as $gmsaAccount " +
                "(exit $logonExit).")
        }

        & $ops['RestartService'] -ServiceName $serviceName

        # Read back, waiting up to 30 seconds for the service to run.
        $serviceState = & $ops['GetServiceState'] -ServiceName $serviceName
        $waitedSeconds = 0

        while ([string]$serviceState.Status -ne 'Running' -and $waitedSeconds -lt 30) {
            & $ops['Sleep'] -Seconds 1
            $waitedSeconds++
            $serviceState = & $ops['GetServiceState'] -ServiceName $serviceName
        }

        if ([string]$serviceState.UserName -ine $gmsaAccount) {
            & $refuse -RefusalLine "The service $serviceName runs as $($serviceState.UserName), not $gmsaAccount."
        }

        if ([string]$serviceState.Status -ne 'Running') {
            & $refuse -RefusalLine ("The service $serviceName is $($serviceState.Status) after 30 seconds, " +
                'not Running.')
        }

        & $say -SayText "Registered $runnerLabel to $Repository with the label gpohammer"
        & $say -SayText "Service $serviceName runs as $gmsaAccount"
        # endregion Register (T3)
    }

    # region Validate (T4)
    & $say -SayText 'Validate the runner' -Tone 'Heading'

    # Local check: the service runs as the gMSA.
    $checkService = (@(& $ops['ReadServiceName'] -Folder $runnerFolder) -join '').Trim()

    if ($checkService -eq '') {
        & $refuse -RefusalLine ('The runner folder holds no .service file at ' +
            (Join-Path -Path $runnerFolder -ChildPath '.service') + ', so its service cannot be checked.')
    }

    $checkAccount = (@(& $ops['DomainNetbios'] -Domain $domainName) -join '') + '\' + $GmsaName + '$'
    $checkState = & $ops['GetServiceState'] -ServiceName $checkService

    if ([string]$checkState.UserName -ine $checkAccount -or [string]$checkState.Status -ne 'Running') {
        & $refuse -RefusalLine ("The service $checkService is $($checkState.Status) as $($checkState.UserName), " +
            "not Running as $checkAccount.")
    }

    & $say -SayText "Service $checkService runs as $checkAccount"

    $ghLogin = (@(& $ops['GhSignedIn']) -join '').Trim()

    if ($ghLogin -eq '') {
        & $say -SayText 'gh is not signed in: the GitHub checks are skipped.' -Tone 'Skip'
        & $say -SayText 'The runner is ready.' -Tone 'Done'
        & $say -SayText 'Next' -Tone 'Heading'
        & $say -SayText ("1. On GitHub, open https://github.com/$Repository/actions: Actions, plan, " +
            'Run workflow. A run that passes proves the runner.')
        exit 0
    }

    # Online: wait up to 60 seconds for GitHub to show the runner with its label.
    $onlineWaited = 0
    $runnerSeen = $null

    while ($true) {
        $runnerSeen = @(@(& $ops['GhRunners'] -Repository $Repository) | Where-Object -FilterScript {
                [string]$_.name -ieq $runnerLabel
            }) | Select-Object -First 1

        $hasLabel = $false

        if ($null -ne $runnerSeen) {
            $hasLabel = @(@($runnerSeen.labels) | Where-Object -FilterScript {
                    [string]$_.name -ceq 'gpohammer'
                }).Count -gt 0
        }

        if ($null -ne $runnerSeen -and [string]$runnerSeen.status -eq 'online' -and $hasLabel) {
            break
        }

        if ($onlineWaited -ge 60) {
            break
        }

        & $ops['Sleep'] -Seconds 5
        $onlineWaited += 5
    }

    $diagFolder = Join-Path -Path $runnerFolder -ChildPath '_diag'

    if ($null -eq $runnerSeen) {
        & $refuse -RefusalLine ("GitHub does not list a runner named $runnerLabel in $Repository after " +
            "$onlineWaited seconds. The service log is in $diagFolder.")
    }

    if ([string]$runnerSeen.status -ne 'online') {
        & $refuse -RefusalLine ("GitHub shows the runner $runnerLabel as $($runnerSeen.status), not online, " +
            "after $onlineWaited seconds. The service log is in $diagFolder.")
    }

    if (-not $hasLabel) {
        & $refuse -RefusalLine ("The runner $runnerLabel is online but lacks the label gpohammer. " +
            "The service log is in $diagFolder.")
    }

    & $say -SayText "GitHub shows $runnerLabel online with the label gpohammer"

    # Plan run: start the plan workflow and judge its conclusion.
    $planStarted = ([datetime](& $ops['Now'])).ToUniversalTime()
    $startExit = [int](@(& $ops['StartPlan'] -Repository $Repository) -join '')

    if ($startExit -ne 0) {
        & $refuse -RefusalLine ("Could not start the plan workflow; is plan.yml in $Repository's main, and " +
            'enabled?')
    }

    $earliestRun = $planStarted.AddSeconds(-30)
    $planWaited = 0
    $planRun = $null
    $planUrlSaid = $false

    while ($true) {
        $planRun = @(@(& $ops['PlanRuns'] -Repository $Repository) | Where-Object -FilterScript {
                $createdAt = $_.createdAt

                if ($createdAt -isnot [datetime]) {
                    $createdAt = [datetimeoffset]::Parse([string]$createdAt,
                        [System.Globalization.CultureInfo]::InvariantCulture).UtcDateTime
                }

                $createdAt.ToUniversalTime() -ge $earliestRun
            } | Sort-Object -Property { [string]$_.createdAt } -Descending) | Select-Object -First 1

        if ($null -ne $planRun -and -not $planUrlSaid) {
            & $say -SayText "Waiting for plan: $($planRun.url)"
            $planUrlSaid = $true
        }

        if ($null -ne $planRun -and [string]$planRun.status -eq 'completed') {
            break
        }

        if ($null -eq $planRun -and $planWaited -ge 120) {
            & $refuse -RefusalLine ("No plan run started in $Repository within 2 minutes. Open " +
                "https://github.com/$Repository/actions and look.")
        }

        if ($planWaited -ge 900) {
            & $refuse -RefusalLine ("The plan run did not complete in 15 minutes: $($planRun.url)")
        }

        & $ops['Sleep'] -Seconds 10
        $planWaited += 10
    }

    if ([string]$planRun.conclusion -ne 'success') {
        & $refuse -RefusalLine ("plan ended $($planRun.conclusion): $($planRun.url). Read its log; a refusal " +
            "there is the domain's, a failure before the Plan step is the runner's.")
    }

    & $say -SayText "plan passed on this runner: $($planRun.url)"

    # Apply: report only; never enabled here.
    $applyState = (@(& $ops['ApplyState'] -Repository $Repository) -join '').Trim()

    switch ($applyState) {
        'disabled_manually' {
            & $say -SayText ('apply is disabled. When you are ready: ' +
                "gh workflow enable apply.yml -R $Repository")
        }
        'active' {
            & $say -SayText 'apply is enabled: it runs every hour on this runner.'
        }
        default {
            & $say -SayText "$Repository has no apply workflow." -Tone 'Skip'
        }
    }
    # endregion Validate (T4)

    & $say -SayText 'The runner is ready.' -Tone 'Done'
    exit 0
}
