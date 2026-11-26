# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

# No #Requires line on purpose: under Windows PowerShell 5.1 or an old pwsh the script must run far
# enough to say "needs PowerShell 7.4 or later" and exit 4, where #Requires would stop it with a
# parser error and exit 1. Keep the syntax here to what 5.1 parses.

<#
.SYNOPSIS
    Installs GPOHammer for every account on this machine, from an extracted release zip.

.DESCRIPTION
    Run once, elevated, in PowerShell 7.4 or later, from the folder the release zip was extracted to.
    It checks Windows, PowerShell, elevation, Microsoft Edge and the RSAT modules GroupPolicy and
    ActiveDirectory (offering to add what is missing) and the zip's contents, all before any change,
    then installs:
      - the module to Program Files\PowerShell\Modules\GPOHammer\<version>, beside any older version;
      - powershell-yaml 0.4.12 beside it, when that version is absent;
      - Program Files\GPOHammer\GPOHammer.ps1 (the stable entry script), Studio\gpohammer-studio.html,
        Studio\gpohammer.ico, patterns\, setup.ps1 and a copy of this script, each replacing the last
        install's;
      - the all-users Start menu shortcut "GPOHammer Studio", Edge in app mode on the Studio file,
        with the GPOHammer icon.
    It then unblocks what it copied. Every step is one plain line on the information stream.

    Started in Windows PowerShell 5.1 (or a pwsh older than 7.4), elevated, for a plain install, it
    runs itself again in an installed pwsh 7.4 or later (Program Files\PowerShell\7) without asking. With
    none, it offers to install PowerShell 7 for every user: it downloads the MSI of the newest PowerShell release
    that has one from GitHub, refuses it unless its SHA-256 matches the one GitHub lists, installs it
    with msiexec, then runs itself again in pwsh with the same -Force, -AddRsat and -RemoveOldVersions,
    and exits with that run's exit code. Declined, failed (the line says which step), or with -Check or
    -NonInteractive, it refuses as any failed check does.

    In a console that can draw a terminal UI, an install with no -NonInteractive and no -Check shows the
    install wizard instead of the text steps: it imports the zip's module, runs the checks, and
    runs this script again with -NonInteractive as a child; its Set up now starts the installed setup's
    wizard in the same process. Redirected output, a small window or -NonInteractive keep the text steps.
    -StudioOnly, -RemoveVersion and -Uninstall are always text.

    -StudioOnly installs the Studio and nothing else: Studio\gpohammer-studio.html, Studio\gpohammer.ico,
    a copy of this script, the licence and the Start menu shortcut. No module, no powershell-yaml, no
    RSAT. Such a machine edits a folder-mode policy folder; Propose needs the full install.

    -RemoveVersion removes one older module version. -Uninstall removes every module version, the
    Program Files\GPOHammer folder and the shortcut, leaves powershell-yaml, lists (never removes) the
    scheduled tasks that run GPOHammer.ps1, and leaves policy folders, repos and gMSAs as they are. Both
    run from the copy of this script in Program Files\GPOHammer, with no zip.

    Exit codes: 0 done, 4 a refused check (each failure is one error line), 1 an unexpected error.
    Run it with pwsh -File: pwsh -Command reduces the exit code to 0 or 1.

    The shortcut is a .lnk, which needs the WScript.Shell COM object. The module itself uses no COM;
    this script is not the module and does not touch the GPMC.

    RSAT capability names (Windows client, Add-WindowsCapability -Online -Name ...), as an elevated
    Get-WindowsCapability -Online listed them on Windows 11:
      Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0   (the GroupPolicy module)
      Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0   (the ActiveDirectory module)
    On a server: Install-WindowsFeature -Name GPMC, RSAT-AD-PowerShell.

.PARAMETER Force
    Replace the module version when it is already installed.

.PARAMETER Check
    Asks nothing and changes nothing: runs every install check and prints one JSON object (FormatVersion
    1: Version, Installed, Checks, Failures, MissingRsat, IsServer, Targets, OtherCopies) on stdout. Exit 0 with no
    failure, 4 with failures (the JSON is still printed), 1 an unexpected error. A missing RSAT module
    is a failed row but not a failure: the install offers to add it. May run unelevated.

.PARAMETER AddRsat
    Add a missing RSAT module without asking, with or without -NonInteractive. Left out, the install
    asks (or, with -NonInteractive, refuses).

.PARAMETER RemoveOldVersions
    After a successful install, remove every other GPOHammer copy on any PSModulePath folder without
    asking. Left out, the install lists them and asks y/N; with -NonInteractive it leaves
    them and says so. -Check lists them as OtherCopies.

.PARAMETER NonInteractive
    Never ask: a missing RSAT module is refused instead of offered.

.PARAMETER StudioOnly
    Install only the Studio, its icon and its Start menu shortcut, as the description says.

.PARAMETER RemoveVersion
    Remove this installed module version. Refused for the newest one, and for one not installed.

.PARAMETER Uninstall
    Remove GPOHammer from this machine, as the description says.

.PARAMETER Seam
    For specs only, never for an install. The OS calls as scriptblocks keyed by name, to replace:
    IsWindows, PowerShellVersion, IsElevated, EdgePath, MissingRsat, IsServer, AddRsat, Ask,
    PowerShellRelease, DownloadFile, FileHash, InstallMsi, PwshPath, PwshOnPath, PwshVersion, Relaunch,
    ListModule,
    RemoveFolder, NewShortcut, Unblock, FindTask, UseColour, TerminalUi, View.

.EXAMPLE
    pwsh -File .\install.ps1

    Installs from the extracted zip.

.EXAMPLE
    pwsh -File .\install.ps1 -Check

    Prints what an install would check and do, as JSON, and changes nothing.

.EXAMPLE
    pwsh -File .\install.ps1 -StudioOnly

    Installs only the Studio and its Start menu shortcut.

.EXAMPLE
    pwsh -File 'C:\Program Files\GPOHammer\install.ps1' -Uninstall

    Removes GPOHammer.

.LINK
    https://github.com/authlabs-io/GPOHammer
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
[OutputType('None')]
param (
    # Replace the module version when it is already installed.
    [Parameter(ParameterSetName = 'Install')]
    [switch]$Force,

    # Run every check, change nothing, print one JSON object.
    [Parameter(ParameterSetName = 'Install')]
    [switch]$Check,

    # Add a missing RSAT module without asking.
    [Parameter(ParameterSetName = 'Install')]
    [switch]$AddRsat,

    # Remove every other GPOHammer copy after the install, without asking.
    [Parameter(ParameterSetName = 'Install')]
    [switch]$RemoveOldVersions,

    # Never ask.
    [Parameter()]
    [switch]$NonInteractive,

    # Install only the Studio and its shortcut.
    [Parameter(Mandatory, ParameterSetName = 'StudioOnly')]
    [switch]$StudioOnly,

    # Remove this installed module version.
    [Parameter(Mandatory, ParameterSetName = 'RemoveVersion')]
    [ValidateNotNullOrEmpty()]
    [string]$RemoveVersion,

    # Remove GPOHammer from this machine.
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    # The OS calls, replaceable by a spec. Hidden: not for admins.
    [Parameter(DontShow)]
    [hashtable]$Seam = @{}
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    # A script's information stream is silent by default; the admin should see what went where.
    $InformationPreference = 'Continue'

    # -Check prints one JSON object and nothing else: a child pwsh whose output is read writes warnings and
    # information to stdout (2026-11-18).
    if ($Check.IsPresent) {
        $InformationPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
    }

    # The GPOHammer module to call into: the newest loaded copy, as setup.ps1 picks it. A window can hold two
    # copies, and & on both fails "The term 'GPOHammer GPOHammer' is not recognized" (2026-11-18).
    $hammerModule = {
        @(Get-Module -Name 'GPOHammer') | Sort-Object -Stable -Property { [version]$_.Version } |
            Select-Object -Last 1
    }

    $powerShellRoot = Join-Path -Path $env:ProgramFiles -ChildPath 'PowerShell'
    $modulesRoot = Join-Path -Path $powerShellRoot -ChildPath 'Modules'
    $moduleFolder = Join-Path -Path $modulesRoot -ChildPath 'GPOHammer'
    $yamlVersion = '0.4.12'
    $homeFolder = Join-Path -Path $env:ProgramFiles -ChildPath 'GPOHammer'
    $startMenu = Join-Path -Path $env:ProgramData -ChildPath 'Microsoft\Windows\Start Menu\Programs'
    $shortcutFile = Join-Path -Path $startMenu -ChildPath 'GPOHammer Studio.lnk'

    # The OS calls. A spec passes -Seam to replace any of them.
    $ops = @{
        IsWindows         = { [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT }
        PowerShellVersion = { $PSVersionTable.PSVersion }
        IsElevated        = {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            ([System.Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
                [System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        EdgePath          = {
            $edgeFound = $null

            foreach ($edgeRoot in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
                if ($null -ne $edgeRoot -and $null -eq $edgeFound) {
                    $edgeCandidate = Join-Path -Path $edgeRoot -ChildPath 'Microsoft\Edge\Application\msedge.exe'

                    if (Test-Path -LiteralPath $edgeCandidate -PathType Leaf) {
                        $edgeFound = $edgeCandidate
                    }
                }
            }

            $edgeFound
        }
        MissingRsat       = {
            # Without -SkipEditionCheck PowerShell 7 does not list GroupPolicy (ADR-0002 rule 2a). Windows
            # PowerShell 5.1 has no such parameter, and -Check builds this row there too (lab, 2026-11-24).
            foreach ($rsatName in 'GroupPolicy', 'ActiveDirectory') {
                $rsatFound = if ($PSVersionTable.PSEdition -eq 'Core') {
                    Get-Module -ListAvailable -SkipEditionCheck -Name $rsatName
                } else {
                    Get-Module -ListAvailable | Where-Object -Property Name -EQ -Value $rsatName
                }

                if ($null -eq $rsatFound) {
                    $rsatName
                }
            }
        }
        IsServer          = {
            $productKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
            (Get-ItemPropertyValue -LiteralPath $productKey -Name 'ProductType') -ne 'WinNT'
        }
        AddRsat           = {
            param ([bool]$Server, [string[]]$Module)

            if ($Server) {
                $features = @(if ($Module -contains 'GroupPolicy') { 'GPMC' }
                    if ($Module -contains 'ActiveDirectory') { 'RSAT-AD-PowerShell' })
                $null = Install-WindowsFeature -Name $features
            } else {
                $groupPolicyName = 'Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'
                $activeDirectoryName = 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
                $capabilities = @(if ($Module -contains 'GroupPolicy') { $groupPolicyName }
                    if ($Module -contains 'ActiveDirectory') { $activeDirectoryName })

                foreach ($capability in $capabilities) {
                    $null = Add-WindowsCapability -Online -Name $capability
                }
            }
        }
        # True when a person sees the console: its output not redirected, NO_COLOR unset. Windows
        # PowerShell 5.1 has no $PSStyle, which strict mode refuses to read: never colour there.
        UseColour         = {
            (-not [System.Console]::IsOutputRedirected) -and [string]::IsNullOrEmpty($env:NO_COLOR) -and
            $PSVersionTable.PSVersion.Major -ge 7 -and $PSStyle.OutputRendering -ne 'PlainText'
        }
        Ask               = {
            param ([string]$Question)

            # A blank line first, so each question stands apart from the lines before it.
            (Read-Host -Prompt ("`n" + $Question + ' [y/N]')) -match '^\s*y'
        }
        # The next five install PowerShell 7 from its GitHub release's MSI (decision 516). They run under
        # Windows PowerShell 5.1: -UseBasicParsing (5.1 needs Internet Explorer without it) and TLS 1.2.
        # PowerShell's recent releases, as GitHub's API lists them: @{ Release; Error } (Error is the
        # message when the read failed).
        PowerShellRelease = {
            [System.Net.ServicePointManager]::SecurityProtocol = (
                [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12)
            $releaseArgument = @{
                Uri             = 'https://api.github.com/repos/PowerShell/PowerShell/releases?per_page=50'
                UseBasicParsing = $true
                Headers         = @{ 'User-Agent' = 'GPOHammer' }
                ErrorAction     = 'SilentlyContinue'
                ErrorVariable   = 'releaseError'
            }
            $releaseRead = Invoke-RestMethod @releaseArgument
            $firstReleaseError = @($releaseError) | Select-Object -First 1
            # Windows PowerShell 5.1 emits a JSON array as one object; piping it enumerates it.
            @{
                Release = @($releaseRead | ForEach-Object -Process { $_ })
                Error   = if ($null -ne $firstReleaseError) { "$firstReleaseError" } else { '' }
            }
        }
        # Downloads a file; emits the error's message, or nothing.
        DownloadFile      = {
            param ([string]$Uri, [string]$OutFile)

            [System.Net.ServicePointManager]::SecurityProtocol = (
                [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12)
            # 5.1's progress bar slows a download many times over.
            $ProgressPreference = 'SilentlyContinue'
            $downloadArgument = @{
                Uri             = $Uri
                OutFile         = $OutFile
                UseBasicParsing = $true
                Headers         = @{ 'User-Agent' = 'GPOHammer' }
                ErrorAction     = 'SilentlyContinue'
                ErrorVariable   = 'downloadError'
            }
            Invoke-WebRequest @downloadArgument
            $firstDownloadError = @($downloadError) | Select-Object -First 1

            if ($null -ne $firstDownloadError) {
                "$firstDownloadError"
            }
        }
        # The file's SHA-256, as hex text.
        FileHash          = {
            param ([string]$FilePath)

            (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
        }
        # Installs an MSI for every user, silently, logging to LogPath; emits msiexec's exit code.
        InstallMsi        = {
            param ([string]$MsiPath, [string]$LogPath)

            $msiArgument = @('/i', ('"' + $MsiPath + '"'), '/qn', '/norestart', '/l*v', ('"' + $LogPath + '"'))
            (Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgument -Wait -PassThru).ExitCode
        }
        # pwsh.exe's version from its file version (7.6.9.500 is 7.6.9), or nothing. A Store or MSIX
        # pwsh.exe under WindowsApps is an empty app alias with no file version: that one is asked.
        PwshVersion       = {
            param ([string]$PwshPath)

            $pwshFile = Get-Item -LiteralPath $PwshPath -ErrorAction SilentlyContinue
            $pwshFileVersion = if ($pwshFile -and $pwshFile.Length -gt 0) {
                "$($pwshFile.VersionInfo.FileVersion)"
            } else {
                $versionCommand = '$PSVersionTable.PSVersion.ToString()'
                -join @(& $PwshPath -NoProfile -NonInteractive -Command $versionCommand 2>$null)
            }

            if ($pwshFileVersion -match '^(?<release>\d+\.\d+\.\d+)') {
                [version]$Matches['release']
            }
        }
        # Every pwsh.exe on PATH (a Store, MSIX, preview or zip install), in PATH's order.
        PwshOnPath        = {
            Get-Command -Name 'pwsh' -All -CommandType Application -ErrorAction SilentlyContinue |
                ForEach-Object -Process { $_.Source }
        }
        # pwsh.exe's path where the MSI installs it, or nothing.
        PwshPath          = {
            $pwshCandidate = Join-Path -Path $env:ProgramFiles -ChildPath 'PowerShell\7\pwsh.exe'

            if (Test-Path -LiteralPath $pwshCandidate -PathType Leaf) {
                $pwshCandidate
            }
        }
        # Runs this script again in pwsh, in this console, with the given switches; emits its exit code.
        Relaunch          = {
            param ([string]$PwshPath, [string]$ScriptPath, [string[]]$Argument)

            $relaunchArgument = @('-NoProfile', '-File', ('"' + $ScriptPath + '"')) + @($Argument)
            $startArgument = @{
                FilePath     = $PwshPath
                ArgumentList = $relaunchArgument
                NoNewWindow  = $true
                Wait         = $true
                PassThru     = $true
            }
            (Start-Process @startArgument).ExitCode
        }
        # Every GPOHammer copy on any PSModulePath folder, as @{ Version; Path } (Path is the module folder).
        ListModule        = {
            Get-Module -ListAvailable -Name 'GPOHammer' | ForEach-Object -Process {
                @{ Version = $_.Version; Path = $_.ModuleBase }
            }
        }
        # Deletes a folder tree; emits the first error's message, or nothing.
        RemoveFolder      = {
            param ([string]$Path)

            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable removeError
            $firstError = @($removeError) | Select-Object -First 1

            if ($null -ne $firstError) {
                "$firstError"
            }
        }
        NewShortcut       = {
            param ([string]$Path, [string]$Target, [string]$Arguments, [string]$Icon)

            $null = New-Item -ItemType Directory -Force -Path (Split-Path -Path $Path -Parent)
            $shell = New-Object -ComObject 'WScript.Shell'
            $link = $shell.CreateShortcut($Path)
            $link.TargetPath = $Target
            $link.Arguments = $Arguments
            $link.IconLocation = $Icon
            $link.Save()
        }
        Unblock           = {
            param ([string]$Path)

            Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Unblock-File
        }
        FindTask          = {
            foreach ($task in @(Get-ScheduledTask)) {
                foreach ($action in @($task.Actions)) {
                    $actionText = "$($action.Execute) $($action.Arguments)"

                    if ($actionText -like '*GPOHammer.ps1*') {
                        $task.TaskPath + $task.TaskName
                    }
                }
            }
        }
        # True when this console can draw the terminal UI. Imports the module at -ModulePath first, since
        # install runs before the module is installed; a console that cannot draw it imports nothing.
        TerminalUi        = {
            param ([string]$ModulePath)

            $drawable = $false

            if (-not [System.Console]::IsOutputRedirected -and -not [System.Console]::IsInputRedirected) {
                if ($ModulePath -ne '') {
                    $null = Import-Module -Name $ModulePath -Force -ErrorAction SilentlyContinue
                }

                $uiModule = & $hammerModule

                if ($null -ne $uiModule) {
                    $drawable = [bool](& $uiModule {
                            $null -ne (Get-Command -Name Import-TerminalUi -ErrorAction SilentlyContinue) -and
                            (Import-TerminalUi).Usable
                        })
                }
            }

            $drawable
        }
        # Runs the install view or the setup view inside the module's scope; emits its result object.
        View              = {
            param ([string]$Name, [hashtable]$ViewArgument)

            $uiModule = & $hammerModule

            if ($Name -eq 'Install') {
                & $uiModule { param ($viewSplat) Invoke-InstallView @viewSplat } $ViewArgument
            } else {
                & $uiModule { param ($viewSplat) Invoke-SetupView @viewSplat } $ViewArgument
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
                [System.InvalidOperationException]::new($refusalText), 'GPOHammer.Install.Refused',
                [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $PSCmdlet.WriteError($refusalRecord)
        }

        exit 4
    }

    # Colour only for a person at a console (decision 468): never with -NonInteractive, a redirect or NO_COLOR.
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
    # name), Step (indented), Skip (indented, dimmed), Done or Attention (a blank line, then the line
    # in green or yellow), Raw (as given).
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
            'Attention' {
                Write-Information -MessageData ''
                Write-Information -MessageData (& $paint -PaintText $SayText -PaintStyle (
                        $PSStyle.Bold + $PSStyle.Foreground.Yellow))
            }
            'Raw' {
                Write-Information -MessageData $SayText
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

    # What the admin does next, said at the end: each step's text lines (the first numbered), then its
    # commands, in colour, under them.
    $nextStep = [System.Collections.Generic.List[object]]::new()

    $sayNext = {
        & $say -SayText 'Next' -Tone 'Heading'

        for ($stepIndex = 0; $stepIndex -lt $nextStep.Count; $stepIndex++) {
            $stepText = @($nextStep[$stepIndex].Text)
            Write-Information -MessageData ''
            Write-Information -MessageData ("  $($stepIndex + 1). " + $stepText[0])

            foreach ($textLine in @($stepText | Select-Object -Skip 1)) {
                Write-Information -MessageData ('     ' + $textLine)
            }

            foreach ($commandLine in @($nextStep[$stepIndex].Command)) {
                Write-Information -MessageData ('       ' + (& $paint -PaintText $commandLine -PaintStyle (
                            $PSStyle.Foreground.Cyan)))
            }
        }

        Write-Information -MessageData ''
    }

    # The installed module versions, newest first, as [version].
    $installedVersions = {
        $versionList = @()

        if (Test-Path -LiteralPath $moduleFolder -PathType Container) {
            foreach ($versionDir in Get-ChildItem -LiteralPath $moduleFolder -Directory) {
                $parsed = $null

                if ([version]::TryParse($versionDir.Name, [ref]$parsed)) {
                    $versionList += $parsed
                }
            }
        }

        @($versionList | Sort-Object -Descending)
    }

    # Every GPOHammer copy except the one at -Keep (decision 499), as @{ Version; Path }, by version then path.
    $otherCopies = {
        param ([string]$Keep)

        $keepFull = ''

        if ($Keep -ne '') {
            $keepFull = [System.IO.Path]::GetFullPath($Keep).TrimEnd('\')
        }

        $copyList = @(foreach ($listed in @(& $ops['ListModule'])) {
                $listedFull = [System.IO.Path]::GetFullPath([string]$listed.Path).TrimEnd('\')

                if ($listedFull -ne $keepFull) {
                    @{ Version = "$($listed.Version)"; Path = [string]$listed.Path }
                }
            })

        $byVersion = @{ Expression = { [version]$_.Version } }
        $byPath = @{ Expression = { $_.Path } }
        @($copyList | Sort-Object -Property $byVersion, $byPath)
    }

    # Replaces To with a copy of From.
    $copyTree = {
        param ([string]$From, [string]$To)

        if (Test-Path -LiteralPath $To) {
            Remove-Item -LiteralPath $To -Recurse -Force
        }

        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Path $To -Parent)
        Copy-Item -LiteralPath $From -Destination $To -Recurse -Force
    }

    # Reads the zip (read-only), shared by the install and -Check: its module, version and sources, one
    # row per check (Text, Result Pass or Fail, Detail), and the failure texts (a refusal's lines).
    $inspectZip = {
        param ([bool]$Replace)

        $zipRows = [System.Collections.Generic.List[object]]::new()
        $zipFailures = [System.Collections.Generic.List[string]]::new()

        $zipCheck = {
            param ([string]$RowText, [string]$PassDetail, [string]$FailText)

            if ($FailText -eq '') {
                $zipRows.Add([ordered]@{ Text = $RowText; Result = 'Pass'; Detail = $PassDetail })
            } else {
                $zipRows.Add([ordered]@{ Text = $RowText; Result = 'Fail'; Detail = $FailText })
                $zipFailures.Add($FailText)
            }
        }

        $zipModules = @()
        $zipRoot = $PSScriptRoot
        $zipModuleRoot = Join-Path -Path $zipRoot -ChildPath 'GPOHammer'

        if (Test-Path -LiteralPath $zipModuleRoot -PathType Container) {
            $zipModules = @(Get-ChildItem -LiteralPath $zipModuleRoot -Directory | Where-Object -FilterScript {
                    Test-Path -LiteralPath (Join-Path -Path $_.FullName -ChildPath 'GPOHammer.psd1') -PathType Leaf
                })
        }

        $zipVersion = $null

        if ($zipModules.Count -eq 0) {
            & $zipCheck -RowText 'The zip holds one GPOHammer module' -PassDetail '' -FailText (
                'The zip holds no GPOHammer module (GPOHammer\<version>\GPOHammer.psd1).')
        } elseif ($zipModules.Count -gt 1) {
            & $zipCheck -RowText 'The zip holds one GPOHammer module' -PassDetail '' -FailText (
                "The zip holds $($zipModules.Count) GPOHammer module versions; it must hold one.")
        } else {
            $manifestFile = Join-Path -Path $zipModules[0].FullName -ChildPath 'GPOHammer.psd1'
            $manifest = Import-PowerShellDataFile -LiteralPath $manifestFile
            $zipVersion = [version]$manifest['ModuleVersion']
            $moduleText = 'The zip holds one GPOHammer module'
            & $zipCheck -RowText $moduleText -PassDetail "GPOHammer $zipVersion" -FailText ''
            $versions = @(& $installedVersions)
            $versionFail = ''

            if ($versions -contains $zipVersion -and -not $Replace) {
                $versionFail = "GPOHammer $zipVersion is already installed; use -Force to replace it."
            } elseif ($versions.Count -gt 0 -and $versions[0] -gt $zipVersion) {
                $versionFail = (
                    "GPOHammer $($versions[0]) is installed, which is newer than $zipVersion; " +
                    'install a newer one.')
            }

            $canText = 'This version can be installed'
            & $zipCheck -RowText $canText -PassDetail "GPOHammer $zipVersion" -FailText $versionFail
        }

        $yamlParent = Join-Path -Path $zipRoot -ChildPath 'powershell-yaml'
        $studioParent = Join-Path -Path $zipRoot -ChildPath 'Studio'
        $zipSource = @{
            Yaml     = Join-Path -Path $yamlParent -ChildPath $yamlVersion
            Studio   = Join-Path -Path $studioParent -ChildPath 'gpohammer-studio.html'
            Icon     = Join-Path -Path $studioParent -ChildPath 'gpohammer.ico'
            Patterns = Join-Path -Path $zipRoot -ChildPath 'patterns'
            Setup    = Join-Path -Path $zipRoot -ChildPath 'setup.ps1'
            Runner   = Join-Path -Path $zipRoot -ChildPath 'runner.ps1'
            License  = Join-Path -Path $zipRoot -ChildPath 'LICENSE'
        }

        $yamlFail = ''
        $studioFail = ''
        $patternsFail = ''
        $iconFail = ''
        $setupFail = ''
        $runnerFail = ''

        if (-not (Test-Path -LiteralPath $zipSource.Yaml -PathType Container)) {
            $yamlFail = "The zip holds no powershell-yaml\$yamlVersion."
        }

        if (-not (Test-Path -LiteralPath $zipSource.Studio -PathType Leaf)) {
            $studioFail = 'The zip holds no Studio\gpohammer-studio.html.'
        }

        if (-not (Test-Path -LiteralPath $zipSource.Patterns -PathType Container)) {
            $patternsFail = 'The zip holds no patterns folder.'
        }

        if (-not (Test-Path -LiteralPath $zipSource.Icon -PathType Leaf)) {
            $iconFail = 'The zip holds no Studio\gpohammer.ico.'
        }

        if (-not (Test-Path -LiteralPath $zipSource.Setup -PathType Leaf)) {
            $setupFail = 'The zip holds no setup.ps1.'
        }

        if (-not (Test-Path -LiteralPath $zipSource.Runner -PathType Leaf)) {
            $runnerFail = 'The zip holds no runner.ps1.'
        }

        $yamlText = "The zip holds powershell-yaml $yamlVersion"
        & $zipCheck -RowText $yamlText -PassDetail $zipSource.Yaml -FailText $yamlFail
        & $zipCheck -RowText 'The zip holds the Studio' -PassDetail $zipSource.Studio -FailText $studioFail
        & $zipCheck -RowText 'The zip holds the patterns' -PassDetail $zipSource.Patterns -FailText $patternsFail
        & $zipCheck -RowText 'The zip holds the Studio icon' -PassDetail $zipSource.Icon -FailText $iconFail
        & $zipCheck -RowText 'The zip holds setup.ps1' -PassDetail $zipSource.Setup -FailText $setupFail
        & $zipCheck -RowText 'The zip holds runner.ps1' -PassDetail $zipSource.Runner -FailText $runnerFail

        @{
            Root     = $zipRoot
            Modules  = $zipModules
            Version  = $zipVersion
            Source   = $zipSource
            Row      = $zipRows
            Failures = $zipFailures
        }
    }
}

# end, not process: Windows PowerShell 5.1 feeds a redirected stdin to a -File script as pipeline input,
# and an empty one runs process no times, so install.ps1 did nothing and exited 0 (lab, 2026-11-24).
end {
    # Anything not a refusal is a bug: one error record and exit 1.
    trap {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        exit 1
    }

    # Checks that apply to every mode.
    if (-not (& $ops['IsWindows'])) {
        & $refuse -RefusalLine 'GPOHammer installs on Windows only.'
    }

    $failures = [System.Collections.Generic.List[string]]::new()
    $running = & $ops['PowerShellVersion']

    # Too old a PowerShell, at an elevated console for a plain install: offer to install PowerShell 7
    # for every user, then run this script again there (decision 511). Plain lines only: Windows
    # PowerShell 5.1 has no $PSStyle. The MSI comes from GitHub, checked against the SHA-256 GitHub
    # lists for it (decision 516): winget's PowerShell package became an MSIX on 2026-11-10, which
    # failed to install for every user and does not put pwsh.exe in Program Files.
    $offerPowerShell = $running -lt [version]'7.4' -and $PSCmdlet.ParameterSetName -eq 'Install' -and
    (-not $Check) -and (-not $NonInteractive) -and [bool](& $ops['IsElevated'])

    # Downloads and installs the newest PowerShell release with an MSI for this machine; emits
    # @{ Pwsh; Failure }: pwsh.exe's path, or the line saying which step failed.
    $installPowerShell = {
        $machineArchitecture = [System.Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE')
        $msiArchitecture = if ($machineArchitecture -eq 'ARM64') { 'arm64' } else { 'x64' }
        & $say -SayText "Reading PowerShell's releases from GitHub." -Tone Raw
        $releaseList = & $ops['PowerShellRelease']

        if ($releaseList.Error) {
            @{ Pwsh = $null; Failure = "Could not read PowerShell's releases from GitHub: $($releaseList.Error)" }
        } else {
            # The newest release by version, not by date: a 7.4 patch can come out after a 7.6 one.
            $chosen = $null

            foreach ($release in $releaseList.Release) {
                $releaseVersion = "$($release.tag_name)".TrimStart('v') -as [version]
                $msiPattern = '^PowerShell-\d+\.\d+\.\d+-win-' + $msiArchitecture + '\.msi$'
                $msiAsset = @($release.assets | Where-Object -FilterScript {
                        $_.name -match $msiPattern -and $null -ne $_.PSObject.Properties['digest'] -and
                        "$($_.digest)" -match '^sha256:[0-9A-Fa-f]{64}$'
                    }) | Select-Object -First 1
                $usable = (-not $release.prerelease) -and (-not $release.draft) -and $null -ne $releaseVersion -and
                $releaseVersion -ge [version]'7.4' -and $null -ne $msiAsset

                if ($usable -and ($null -eq $chosen -or $releaseVersion -gt $chosen.Version)) {
                    $chosen = @{ Version = $releaseVersion; Asset = $msiAsset }
                }
            }

            if ($null -eq $chosen) {
                @{
                    Pwsh    = $null
                    Failure = "GitHub lists no PowerShell 7.4 or later release with a win-$msiArchitecture MSI " +
                    'and its SHA-256.'
                }
            } else {
                $msiName = $chosen.Asset.name
                $downloadFolder = Join-Path -Path $env:Temp -ChildPath 'gpohammer-powershell'
                $null = New-Item -ItemType Directory -Path $downloadFolder -Force
                $msiPath = Join-Path -Path $downloadFolder -ChildPath $msiName
                $logPath = $msiPath + '.log'
                & $say -SayText "Downloading $msiName (PowerShell $($chosen.Version))." -Tone Raw
                $downloadFailure = & $ops['DownloadFile'] -Uri $chosen.Asset.browser_download_url -OutFile $msiPath
                $expectedHash = "$($chosen.Asset.digest)".Substring('sha256:'.Length)

                if ($downloadFailure) {
                    @{ Pwsh = $null; Failure = "Could not download $msiName from GitHub: $downloadFailure" }
                } elseif ((& $ops['FileHash'] -FilePath $msiPath) -ne $expectedHash) {
                    @{
                        Pwsh    = $null
                        Failure = "$msiName does not match the SHA-256 GitHub lists for it, so it was not run."
                    }
                } else {
                    $matchLine = "Its SHA-256 matches GitHub's. Installing it; this can take a few minutes."
                    & $say -Tone Raw -SayText $matchLine
                    $msiExit = & $ops['InstallMsi'] -MsiPath $msiPath -LogPath $logPath
                    $installedPwsh = & $ops['PwshPath']

                    if ($msiExit -ne 0 -and $msiExit -ne 3010) {
                        @{
                            Pwsh    = $null
                            Failure = "msiexec could not install $msiName (exit $msiExit); its log is $logPath."
                        }
                    } elseif (-not $installedPwsh) {
                        @{ Pwsh = $null; Failure = "$msiName installed, but left no pwsh.exe in Program Files." }
                    } else {
                        @{ Pwsh = $installedPwsh; Failure = '' }
                    }
                }
            }
        }
    }

    if ($offerPowerShell) {
        $forward = @(foreach ($switchName in 'Force', 'AddRsat', 'RemoveOldVersions') {
                if ($PSBoundParameters.ContainsKey($switchName)) {
                    '-' + $switchName
                }
            })
        # PowerShell 7 may be installed already, and the admin started this from Windows PowerShell:
        # run in it with no question and no download (the user, 2026-11-21). Program Files first, then
        # any pwsh.exe on PATH (the user, 2026-11-24): the first that is 7.4 or later.
        $presentPwsh = $null
        $presentVersion = $null
        $seenPwsh = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($pwshCandidate in @(@(& $ops['PwshPath']) + @(& $ops['PwshOnPath']))) {
            if ($null -eq $presentPwsh -and $pwshCandidate -and $seenPwsh.Add($pwshCandidate)) {
                $candidateVersion = & $ops['PwshVersion'] -PwshPath $pwshCandidate

                if ($null -ne $candidateVersion -and $candidateVersion -ge [version]'7.4') {
                    $presentPwsh = $pwshCandidate
                    $presentVersion = $candidateVersion
                }
            }
        }

        if ($null -ne $presentPwsh) {
            $presentLine = "PowerShell $presentVersion is installed. Running install.ps1 again in $presentPwsh."
            & $say -SayText $presentLine -Tone Raw
            exit (& $ops['Relaunch'] -PwshPath $presentPwsh -ScriptPath $PSCommandPath -Argument $forward)
        }

        $offer = "GPOHammer needs PowerShell 7.4 or later; this is $running. Download PowerShell 7 from " +
        'GitHub and install it for every user, then run install.ps1 again in it?'

        if (& $ops['Ask'] -Question $offer) {
            $powerShellInstall = & $installPowerShell
            $pwshPath = $powerShellInstall.Pwsh

            if ($pwshPath) {
                & $say -SayText "Running install.ps1 again in $pwshPath." -Tone Raw
                exit (& $ops['Relaunch'] -PwshPath $pwshPath -ScriptPath $PSCommandPath -Argument $forward)
            }

            $failures.Add($powerShellInstall.Failure)
            $failures.Add('Install PowerShell 7.4 or later yourself (https://aka.ms/powershell), then run ' +
                'install.ps1 in pwsh.')
        }
    }

    if ($running -lt [version]'7.4') {
        $failures.Add("GPOHammer needs PowerShell 7.4 or later; this is $running.")
    }

    if (-not (& $ops['IsElevated'])) {
        $failures.Add('Run install.ps1 in an elevated PowerShell (Run as administrator).')
    }

    if ($PSCmdlet.ParameterSetName -eq 'RemoveVersion') {
        if ($failures.Count -gt 0) {
            & $refuse -RefusalLine $failures.ToArray()
        }

        $versions = @(& $installedVersions)
        $wanted = $null

        if (-not [version]::TryParse($RemoveVersion, [ref]$wanted) -or $versions -notcontains $wanted) {
            $have = (@($versions | ForEach-Object -Process { "$_" }) -join ', ')
            & $refuse -RefusalLine "GPOHammer $RemoveVersion is not installed (installed: $have)."
        }

        if ($wanted -eq $versions[0]) {
            & $refuse -RefusalLine (
                "GPOHammer $RemoveVersion is the newest installed; the stable script and the Studio " +
                'match it. Remove an older version, or use -Uninstall.')
        }

        & $say -SayText 'Remove version' -Tone 'Heading'
        Remove-Item -LiteralPath (Join-Path -Path $moduleFolder -ChildPath "$wanted") -Recurse -Force
        & $say "Removed GPOHammer $wanted from $moduleFolder. The newest, $($versions[0]), stays."
        & $say -SayText "Removed GPOHammer $wanted." -Tone 'Done'
    } elseif ($Uninstall.IsPresent) {
        if ($failures.Count -gt 0) {
            & $refuse -RefusalLine $failures.ToArray()
        }

        & $say -SayText 'Uninstall' -Tone 'Heading'

        if (Test-Path -LiteralPath $moduleFolder) {
            Remove-Item -LiteralPath $moduleFolder -Recurse -Force
            & $say "Removed every GPOHammer module version ($moduleFolder)."
        } else {
            & $say "There is no GPOHammer module under $modulesRoot."
        }

        if (Test-Path -LiteralPath $homeFolder) {
            Remove-Item -LiteralPath $homeFolder -Recurse -Force
            & $say "Removed $homeFolder."
        }

        if (Test-Path -LiteralPath $shortcutFile) {
            Remove-Item -LiteralPath $shortcutFile -Force
            & $say "Removed the Start menu shortcut $shortcutFile."
        }

        & $say -Tone 'Skip' -SayText 'powershell-yaml is left installed; other tools may use it.'
        $tasks = @(& $ops['FindTask'])

        if ($tasks.Count -eq 0) {
            & $say -Tone 'Skip' -SayText 'No scheduled task runs GPOHammer.ps1.'
        }

        & $say -Tone 'Skip' -SayText 'Policy folders, repos and gMSAs are left as they are.'
        & $say -SayText 'GPOHammer is uninstalled.' -Tone 'Done'

        if ($tasks.Count -gt 0) {
            $nextStep.Add(@{
                    Text    = @('Remove or repoint the scheduled tasks that run GPOHammer.ps1:')
                    Command = @($tasks | ForEach-Object -Process {
                            "Unregister-ScheduledTask -TaskName '$($_ -replace "'", "''")' -Confirm:`$false"
                        })
                })
            & $sayNext
        }
    } elseif ($StudioOnly.IsPresent) {
        # The Studio alone: no module, no powershell-yaml, no RSAT. The checks first, all before any change.
        $edge = & $ops['EdgePath']

        if ($null -eq $edge) {
            $failures.Add('Microsoft Edge is not installed; the Studio opens in it.')
        }

        $studioOnlyParent = Join-Path -Path $PSScriptRoot -ChildPath 'Studio'
        $studioOnlySource = Join-Path -Path $studioOnlyParent -ChildPath 'gpohammer-studio.html'
        $iconOnlySource = Join-Path -Path $studioOnlyParent -ChildPath 'gpohammer.ico'
        $licenseOnlySource = Join-Path -Path $PSScriptRoot -ChildPath 'LICENSE'

        if (-not (Test-Path -LiteralPath $studioOnlySource -PathType Leaf)) {
            $failures.Add('The zip holds no Studio\gpohammer-studio.html.')
        }

        if (-not (Test-Path -LiteralPath $iconOnlySource -PathType Leaf)) {
            $failures.Add('The zip holds no Studio\gpohammer.ico.')
        }

        if ($failures.Count -gt 0) {
            & $refuse -RefusalLine $failures.ToArray()
        }

        & $say -SayText 'GPOHammer Studio install' -Tone 'Heading'
        & $say -Tone 'Skip' -SayText 'Only the Studio: no module, no powershell-yaml, no RSAT.'

        & $say -SayText 'Program Files' -Tone 'Heading'
        $studioOnlyFolder = Join-Path -Path $homeFolder -ChildPath 'Studio'
        $null = New-Item -ItemType Directory -Force -Path $studioOnlyFolder
        $studioOnlyTarget = Join-Path -Path $studioOnlyFolder -ChildPath 'gpohammer-studio.html'
        Copy-Item -LiteralPath $studioOnlySource -Destination $studioOnlyTarget -Force
        & $say "Installed the Studio $studioOnlyTarget."

        $iconOnlyTarget = Join-Path -Path $studioOnlyFolder -ChildPath 'gpohammer.ico'
        Copy-Item -LiteralPath $iconOnlySource -Destination $iconOnlyTarget -Force

        $selfOnlyTarget = Join-Path -Path $homeFolder -ChildPath 'install.ps1'
        Copy-Item -LiteralPath $PSCommandPath -Destination $selfOnlyTarget -Force
        & $say "Installed a copy of this script $selfOnlyTarget (for -Uninstall)."

        if (Test-Path -LiteralPath $licenseOnlySource -PathType Leaf) {
            $licenseOnlyTarget = Join-Path -Path $homeFolder -ChildPath 'LICENSE'
            Copy-Item -LiteralPath $licenseOnlySource -Destination $licenseOnlyTarget -Force
            & $say "Installed the licence $licenseOnlyTarget."
        }

        & $say -SayText 'Start menu' -Tone 'Heading'
        $studioOnlyArgument = '--app=' + [System.Uri]::new($studioOnlyTarget).AbsoluteUri
        & $ops['NewShortcut'] -Path $shortcutFile -Target $edge -Arguments $studioOnlyArgument -Icon (
            "$iconOnlyTarget,0")
        & $say "Added the Start menu shortcut for all users $shortcutFile."

        & $ops['Unblock'] -Path $homeFolder
        & $say 'Unblocked the copied files.'

        & $say -SayText 'GPOHammer Studio is installed.' -Tone 'Done'
        $nextStep.Add(@{
                Text    = @(
                    'Open GPOHammer Studio from the Start menu and open the policy folder.'
                    'In the git modes, Propose needs the full install: run install.ps1 without -StudioOnly.'
                )
                Command = @()
            })
        & $sayNext
    } else {
        # Install: the checks first, all before any change.
        $edge = & $ops['EdgePath']

        if ($null -eq $edge) {
            $failures.Add('Microsoft Edge is not installed; the Studio opens in it.')
        }

        $zipInfo = & $inspectZip -Replace $Force.IsPresent
        $zipModules = @($zipInfo.Modules)
        $newVersion = $zipInfo.Version
        $yamlSource = $zipInfo.Source.Yaml
        $studioSource = $zipInfo.Source.Studio
        $iconSource = $zipInfo.Source.Icon
        $patternsSource = $zipInfo.Source.Patterns
        $setupSource = $zipInfo.Source.Setup
        $runnerSource = $zipInfo.Source.Runner
        # A release zip always carries LICENSE (decision 498); a run from a bare tree may not.
        $licenseSource = $zipInfo.Source.License
        $licenseGiven = Test-Path -LiteralPath $licenseSource -PathType Leaf

        foreach ($zipFailure in $zipInfo.Failures) {
            $failures.Add($zipFailure)
        }

        # The terminal UI (decision 497 items 4-6): a run that would ask questions, at a console that can draw it,
        # goes to the wizard, which runs this script again as a child with -NonInteractive. The checks that refuse
        # in words (PowerShell 7.4, the zip's layout) came first; anything else runs as below.
        $viewWanted = (-not $Check.IsPresent) -and (-not $NonInteractive.IsPresent) -and
        $running -ge [version]'7.4' -and @($zipInfo.Failures).Count -eq 0 -and $zipModules.Count -gt 0

        if ($viewWanted) {
            $viewModule = Join-Path -Path $zipModules[0].FullName -ChildPath 'GPOHammer.psd1'
            $viewDrawable = [bool](& $ops['TerminalUi'] -ModulePath $viewModule)
        } else {
            $viewDrawable = $false
        }

        if ($viewDrawable) {
            $viewArgument = @{ Script = $PSCommandPath }

            if ($Force.IsPresent) {
                $viewArgument['Force'] = $true
            }

            $viewResult = & $ops['View'] -Name 'Install' -ViewArgument $viewArgument
            $viewOutcome = [string]$viewResult.Outcome
            $viewCode = $viewResult.ExitCode

            if ($viewOutcome -eq 'SetUp') {
                $viewResult = & $ops['View'] -Name 'Setup' -ViewArgument @{
                    Script = (Join-Path -Path $homeFolder -ChildPath 'setup.ps1')
                }
                $viewOutcome = [string]$viewResult.Outcome
                $viewCode = $viewResult.ExitCode
            }

            $viewExit = switch ($viewOutcome) {
                'Refused' { 4 }
                'Failed' { if ($null -ne $viewCode -and [int]$viewCode -gt 0) { [int]$viewCode } else { 1 } }
                default { 0 }
            }

            if ($viewOutcome -eq 'Cancelled') {
                & $say -SayText 'Nothing was changed.' -Tone 'Raw'
            }

            # The setup wizard's Next steps and any refusal, printed once it has closed, where they can be copied
            # (2026-11-18: the GitHub steps could only be read on its Run page).
            $afterLine = @(if ($null -ne $viewResult -and $viewResult.PSObject.Properties.Name -contains 'After') {
                    $viewResult.After
                })

            foreach ($afterText in $afterLine) {
                & $say -SayText $afterText -Tone 'Raw'
            }

            exit $viewExit
        }

        if ($Check.IsPresent) {
            # Read-only: every check as a row, what an install would do, one JSON object (decision 497 item 2).
            $checkRows = [System.Collections.Generic.List[object]]::new()
            $checkRows.Add([ordered]@{ Text = 'This is Windows'; Result = 'Pass'; Detail = '' })
            $psFail = "GPOHammer needs PowerShell 7.4 or later; this is $running."
            $psOk = $running -ge [version]'7.4'
            $checkRows.Add([ordered]@{
                    Text   = 'PowerShell is 7.4 or later'
                    Result = if ($psOk) { 'Pass' } else { 'Fail' }
                    Detail = if ($psOk) { "$running" } else { $psFail }
                })
            $elevFail = 'Run install.ps1 in an elevated PowerShell (Run as administrator).'
            $elevOk = $failures -notcontains $elevFail
            $checkRows.Add([ordered]@{
                    Text   = 'This session is elevated'
                    Result = if ($elevOk) { 'Pass' } else { 'Fail' }
                    Detail = if ($elevOk) { '' } else { $elevFail }
                })
            $edgeFail = 'Microsoft Edge is not installed; the Studio opens in it.'
            $checkRows.Add([ordered]@{
                    Text   = 'Microsoft Edge is installed'
                    Result = if ($null -eq $edge) { 'Fail' } else { 'Pass' }
                    Detail = if ($null -eq $edge) { $edgeFail } else { "$edge" }
                })

            foreach ($zipRow in $zipInfo.Row) {
                $checkRows.Add($zipRow)
            }

            $missing = @(& $ops['MissingRsat'])
            $isServer = [bool](& $ops['IsServer'])

            foreach ($rsatName in 'GroupPolicy', 'ActiveDirectory') {
                $rsatMissing = $missing -contains $rsatName
                $checkRows.Add([ordered]@{
                        Text   = "The RSAT module $rsatName is present"
                        Result = if ($rsatMissing) { 'Fail' } else { 'Pass' }
                        Detail = if ($rsatMissing) {
                            "The RSAT module $rsatName is missing; add it, then run install.ps1 again."
                        } else {
                            ''
                        }
                    })
            }

            $targetRows = [System.Collections.Generic.List[object]]::new()
            $addTarget = {
                param ([string]$TargetWhat, [string]$TargetWhere)

                $targetRows.Add([ordered]@{ What = $TargetWhat; Where = $TargetWhere })
            }

            if ($null -ne $newVersion) {
                $moduleWhere = Join-Path -Path $moduleFolder -ChildPath "$newVersion"
                & $addTarget "GPOHammer $newVersion module" $moduleWhere
            }

            $yamlParentPath = Join-Path -Path $modulesRoot -ChildPath 'powershell-yaml'
            $yamlTargetPath = Join-Path -Path $yamlParentPath -ChildPath $yamlVersion

            if (-not (Test-Path -LiteralPath $yamlTargetPath)) {
                & $addTarget "powershell-yaml $yamlVersion" $yamlTargetPath
            }

            $studioTargetPath = Join-Path -Path $homeFolder -ChildPath 'Studio'
            & $addTarget 'The stable script' (Join-Path -Path $homeFolder -ChildPath 'GPOHammer.ps1')
            & $addTarget 'The Studio' (Join-Path -Path $studioTargetPath -ChildPath 'gpohammer-studio.html')
            & $addTarget 'The Studio icon' (Join-Path -Path $studioTargetPath -ChildPath 'gpohammer.ico')
            & $addTarget 'The patterns' (Join-Path -Path $homeFolder -ChildPath 'patterns')
            & $addTarget 'A copy of install.ps1' (Join-Path -Path $homeFolder -ChildPath 'install.ps1')
            & $addTarget 'setup.ps1' (Join-Path -Path $homeFolder -ChildPath 'setup.ps1')
            & $addTarget 'runner.ps1' (Join-Path -Path $homeFolder -ChildPath 'runner.ps1')
            if ($licenseGiven) {
                & $addTarget 'The licence' (Join-Path -Path $homeFolder -ChildPath 'LICENSE')
            }
            & $addTarget 'The Start menu shortcut' $shortcutFile

            $checkKeep = ''

            if ($null -ne $newVersion) {
                $checkKeep = Join-Path -Path $moduleFolder -ChildPath "$newVersion"
            }

            $checkReport = [ordered]@{
                FormatVersion = 1
                Version       = if ($null -eq $newVersion) { $null } else { "$newVersion" }
                Installed     = @(@(& $installedVersions) | ForEach-Object -Process { "$_" })
                Checks        = $checkRows.ToArray()
                Failures      = $failures.ToArray()
                MissingRsat   = @($missing | ForEach-Object -Process { "$_" })
                IsServer      = $isServer
                Targets       = $targetRows.ToArray()
                OtherCopies   = @(@(& $otherCopies -Keep $checkKeep) | ForEach-Object -Process {
                        @{ Version = $_.Version; Path = $_.Path }
                    })
            }
            ConvertTo-Json -InputObject $checkReport -Depth 5

            if ($failures.Count -gt 0) {
                exit 4
            }

            exit 0
        }

        if ($failures.Count -gt 0) {
            & $refuse -RefusalLine $failures.ToArray()
        }

        & $say -SayText 'GPOHammer install' -Tone 'Heading'
        $missing = @(& $ops['MissingRsat'])

        if ($missing.Count -gt 0) {
            $missingLines = @($missing | ForEach-Object -Process {
                    "The RSAT module $_ is missing; add it, then run install.ps1 again."
                })

            if ($NonInteractive.IsPresent -and -not $AddRsat.IsPresent) {
                & $refuse -RefusalLine $missingLines
            }

            $isServer = [bool](& $ops['IsServer'])
            $kind = if ($isServer) { 'Windows features' } else { 'Windows capabilities' }
            # In colour: the first line bold, the question itself (the last line) bold yellow.
            $firstLine = "The RSAT module $($missing -join ', ') is missing."
            $lastLine = "Add it now ($kind)?"
            $question = (
                (& $paint -PaintText $firstLine -PaintStyle $PSStyle.Bold),
                (& $paint -PaintText $lastLine -PaintStyle ($PSStyle.Bold + $PSStyle.Foreground.Yellow))
            ) -join "`n"

            if (-not $AddRsat.IsPresent -and -not (& $ops['Ask'] -Question $question)) {
                & $refuse -RefusalLine $missingLines
            }

            & $say -SayText 'RSAT' -Tone 'Heading'
            & $say "Adding RSAT: $($missing -join ', ')."
            # Windows fetches them, often from Windows Update: a long wait with no output (the user, 2026-11-21).
            & $say 'This can take ten minutes or more, and shows nothing until it is done.'
            & $ops['AddRsat'] -Server $isServer -Module $missing
            $stillMissing = @(& $ops['MissingRsat'])

            if ($stillMissing.Count -gt 0) {
                & $refuse -RefusalLine @($stillMissing | ForEach-Object -Process {
                        "The RSAT module $_ is still missing after adding it."
                    })
            }
        }

        # The install.
        $moduleTarget = Join-Path -Path $moduleFolder -ChildPath "$newVersion"
        $installedModule = $moduleTarget
        & $say -SayText 'Module' -Tone 'Heading'
        & $copyTree -From $zipModules[0].FullName -To $moduleTarget
        & $say "Installed GPOHammer $newVersion to $moduleTarget."

        $yamlTargetParent = Join-Path -Path $modulesRoot -ChildPath 'powershell-yaml'
        $yamlTarget = Join-Path -Path $yamlTargetParent -ChildPath $yamlVersion

        if (Test-Path -LiteralPath $yamlTarget) {
            & $say -Tone 'Skip' -SayText "powershell-yaml $yamlVersion is already installed; left as it is."
        } else {
            & $copyTree -From $yamlSource -To $yamlTarget
            & $say "Installed powershell-yaml $yamlVersion to $yamlTarget."
            & $ops['Unblock'] -Path $yamlTarget
        }

        & $say -SayText 'Program Files' -Tone 'Heading'
        $null = New-Item -ItemType Directory -Force -Path $homeFolder
        $stableTarget = Join-Path -Path $homeFolder -ChildPath 'GPOHammer.ps1'
        $stableSource = Join-Path -Path $installedModule -ChildPath 'GPOHammer.ps1'
        Copy-Item -LiteralPath $stableSource -Destination $stableTarget -Force
        & $say "Installed the stable script $stableTarget (it loads the newest installed module)."

        $studioTargetParent = Join-Path -Path $homeFolder -ChildPath 'Studio'
        $studioTarget = Join-Path -Path $studioTargetParent -ChildPath 'gpohammer-studio.html'
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Path $studioTarget -Parent)
        Copy-Item -LiteralPath $studioSource -Destination $studioTarget -Force
        & $say "Installed the Studio $studioTarget."

        $iconTarget = Join-Path -Path $studioTargetParent -ChildPath 'gpohammer.ico'
        Copy-Item -LiteralPath $iconSource -Destination $iconTarget -Force

        & $copyTree -From $patternsSource -To (Join-Path -Path $homeFolder -ChildPath 'patterns')
        & $say "Installed the patterns to $(Join-Path -Path $homeFolder -ChildPath 'patterns')."

        $selfTarget = Join-Path -Path $homeFolder -ChildPath 'install.ps1'
        Copy-Item -LiteralPath $PSCommandPath -Destination $selfTarget -Force
        & $say "Installed a copy of this script $selfTarget (for -Uninstall and -RemoveVersion)."

        $setupTarget = Join-Path -Path $homeFolder -ChildPath 'setup.ps1'
        Copy-Item -LiteralPath $setupSource -Destination $setupTarget -Force
        & $say "Installed setup $setupTarget."

        $runnerTarget = Join-Path -Path $homeFolder -ChildPath 'runner.ps1'
        Copy-Item -LiteralPath $runnerSource -Destination $runnerTarget -Force
        & $say "Installed runner $runnerTarget."

        if ($licenseGiven) {
            $licenseTarget = Join-Path -Path $homeFolder -ChildPath 'LICENSE'
            Copy-Item -LiteralPath $licenseSource -Destination $licenseTarget -Force
            & $say "Installed the licence $licenseTarget."
        }

        & $say -SayText 'Start menu' -Tone 'Heading'
        $studioUri = [System.Uri]::new($studioTarget).AbsoluteUri
        $studioArgument = '--app=' + $studioUri
        & $ops['NewShortcut'] -Path $shortcutFile -Target $edge -Arguments $studioArgument -Icon "$iconTarget,0"
        & $say "Added the Start menu shortcut for all users $shortcutFile."

        & $ops['Unblock'] -Path $moduleTarget
        & $ops['Unblock'] -Path $homeFolder
        & $say 'Unblocked the copied files.'

        # Decision 499: every other copy goes, after the install has succeeded and the person agrees.
        $oldCopies = @(& $otherCopies -Keep $moduleTarget)

        if ($oldCopies.Count -gt 0) {
            & $say -SayText 'Other copies' -Tone 'Heading'

            foreach ($oldCopy in $oldCopies) {
                & $say "GPOHammer $($oldCopy.Version) in $($oldCopy.Path)"
            }

            $removeOld = $RemoveOldVersions.IsPresent

            if (-not $removeOld -and -not $NonInteractive.IsPresent) {
                $removeOld = [bool](& $ops['Ask'] -Question "Remove them? Only GPOHammer $newVersion stays.")
            }

            if (-not $removeOld) {
                & $say -Tone 'Skip' -SayText (
                    'Left them in place; run install.ps1 -RemoveOldVersions to remove them.')
            } else {
                foreach ($oldCopy in $oldCopies) {
                    $removeFailure = & $ops['RemoveFolder'] -Path $oldCopy.Path

                    if ($removeFailure) {
                        & $say -Tone 'Attention' -SayText (
                            "Left GPOHammer $($oldCopy.Version) in $($oldCopy.Path): $removeFailure " +
                            'A PowerShell window may have it loaded. Close them and run ' +
                            'install.ps1 -Force -RemoveOldVersions again.')
                    } else {
                        & $say "Removed GPOHammer $($oldCopy.Version) from $($oldCopy.Path)."
                        $oldParent = Split-Path -Path $oldCopy.Path -Parent

                        if ((Split-Path -Path $oldParent -Leaf) -eq 'GPOHammer' -and
                            (Test-Path -LiteralPath $oldParent -PathType Container) -and
                            @(Get-ChildItem -LiteralPath $oldParent -Force).Count -eq 0) {
                            $null = & $ops['RemoveFolder'] -Path $oldParent
                        }
                    }
                }
            }
        }

        & $say -SayText "GPOHammer $newVersion is installed." -Tone 'Done'
        $nextStep.Add(@{
                Text    = @('Run setup in an elevated PowerShell 7:')
                Command = @("& '$setupTarget'")
            })
        & $sayNext
    }

    exit 0
}
