# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Group Policy template reads - ADR-0005 rules 1 and 7, project decisions 33 and 34.
#
# A Group Policy template (GPT) is the SYSVOL half of a GPO: Policies\{GUID}\ with gpt.ini and the
# content files v1 manages, Machine\Registry.pol, User\Registry.pol and
# Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf. Each is decoded by its codec.
#
# Read from the PDC emulator's own share, \\<PDC>\SYSVOL\<domain>\Policies\{GUID}, never from the
# container's gPCFileSysPath as written, which is the domain DFS path and can land on another DC
# (ADR-0005 rule 1). The path is used for its domain and folder name only, and only in the shape
# every GPO in the domain has.
#
# A GPO whose GPT folder or gpt.ini is missing is refused, naming it (decision 34). A missing content
# file is normal and reads as null. The caller chooses the GPOs, so plan reads only bound ones, and
# the files are decoded here; a codec refusal is rethrown naming the GPO and the file.
#
# Measured in a test domain, 2026-10-18: 72 GPOs, every folder present, every gPCFileSysPath
# \\contoso.com\SysVol\contoso.com\Policies\{<the container's GUID>}, 6 of them
# spelling the share 'sysvol' (the Default Domain Policy among them), so the shape ignores case. gpt.ini
# everywhere (68 spelled GPT.INI, 4 gpt.ini; SMB ignores case), machine Registry.pol in 37, user in
# 5, GptTmpl.inf in 36. No content file is empty.
#
# The access list (project decision 35) is the GPT folder's DACL as SDDL, as stored; the engine
# maps it, with the container's, onto the declared permissions. Measured: 440 entries across the 72,
# all explicit, every DACL protected.

$script:GroupPolicyTemplateAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:GroupPolicyTemplatePathPattern = (
    '(?i)^\\\\(?<host>[^\\]+)\\SysVol\\(?<domain>[^\\]+)\\Policies\\(?<folder>\{[0-9A-Fa-f-]{36}\})$'
)
$script:GroupPolicyTemplateGptIni = 'gpt.ini'
$script:GroupPolicyTemplateMachinePol = 'Machine\Registry.pol'
$script:GroupPolicyTemplateUserPol = 'User\Registry.pol'
$script:GroupPolicyTemplateSecurity = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
# The Drives preference file (PRD-0009); GPMC keeps Drive Maps on the User side alone.
$script:GroupPolicyTemplateUserDrives = 'User\Preferences\Drives\Drives.xml'
# The Registry preference files (PRD-0010), one on each side.
$script:GroupPolicyTemplateMachineRegistryXml = 'Machine\Preferences\Registry\Registry.xml'
$script:GroupPolicyTemplateUserRegistryXml = 'User\Preferences\Registry\Registry.xml'
# The Files preference files (PRD-0011), one on each side.
$script:GroupPolicyTemplateMachineFilesXml = 'Machine\Preferences\Files\Files.xml'
$script:GroupPolicyTemplateUserFilesXml = 'User\Preferences\Files\Files.xml'
# The Folders preference files (PRD-0011), one on each side.
$script:GroupPolicyTemplateMachineFoldersXml = 'Machine\Preferences\Folders\Folders.xml'
$script:GroupPolicyTemplateUserFoldersXml = 'User\Preferences\Folders\Folders.xml'
# The Shortcuts preference files (PRD-0011), one on each side.
$script:GroupPolicyTemplateMachineShortcutsXml = 'Machine\Preferences\Shortcuts\Shortcuts.xml'
$script:GroupPolicyTemplateUserShortcutsXml = 'User\Preferences\Shortcuts\Shortcuts.xml'
# The Scheduled Tasks preference files (PRD-0012), one on each side.
$script:GroupPolicyTemplateMachineScheduledTasksXml = 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'
$script:GroupPolicyTemplateUserScheduledTasksXml = 'User\Preferences\ScheduledTasks\ScheduledTasks.xml'
# The Local Users and Groups preference files (PRD-0013), one on each side.
$script:GroupPolicyTemplateMachineGroupsXml = 'Machine\Preferences\Groups\Groups.xml'
$script:GroupPolicyTemplateUserGroupsXml = 'User\Preferences\Groups\Groups.xml'
# The advanced audit policy file (PRD-0020); computer side only.
$script:GroupPolicyTemplateAdvancedAuditPolicy = 'Machine\Microsoft\Windows NT\Audit\audit.csv'
# The Folder Redirection files (PRD-0016); user side only. fdeploy1.ini holds the folders; fdeploy.ini
# is the 20-byte stub GPMC writes beside it, ReadOnly and Hidden (decision 236), or that and an empty
# [FolderStatus], which apply writes over (decision 524).
$script:GroupPolicyTemplateFdeployIni = 'User\Documents & Settings\fdeploy1.ini'
$script:GroupPolicyTemplateFdeployStub = 'User\Documents & Settings\fdeploy.ini'
# The GPO comment (decision 300), at the GPT root; a plain file, as GPMC writes it.
$script:GroupPolicyTemplateGpoComment = 'GPO.cmt'
# The preference setting types' files (project decision 205), on each side GPMC has the type: the
# property <Side><Type>Xml and <Side>\Preferences\<Type>\<Type>.xml, as probe-random held them.
$script:GroupPolicyTemplateSettingXml = @(
    foreach ($row in $script:PreferenceSettingData.types) {
        foreach ($side in $row.sides) {
            [pscustomobject]@{
                Property = "$side$($row.type)Xml"
                File     = "$side\Preferences\$($row.type)\$($row.type).xml"
            }
        }
    }
)

# The Scripts files (PRD-0014): each side's two scripts inis, and a folder per script event holding
# its stored scripts. Measured in a test domain, 2026-10-28: nothing else under any GPO's Scripts folder.
$script:GroupPolicyTemplateScriptsIni = [ordered]@{ ScriptsIni = 'scripts.ini'; PsScriptsIni = 'psscripts.ini' }
$script:GroupPolicyTemplateScriptEvent = [ordered]@{
    Machine = @('Startup', 'Shutdown')
    User    = @('Logon', 'Logoff')
}

# The server's own SYSVOL share. One place, so the spec can point it at a test tree.
$script:GroupPolicyTemplateShare = {
    [CmdletBinding()]
    param ([string]$Server)

    "\\$Server\SYSVOL"
}

# Refuses when the server's SYSVOL Policies folder does not answer. Get-DomainSnapshot asks it too.
$script:GroupPolicyTemplateReach = {
    [CmdletBinding()]
    param ([string]$Policies, [string]$Server)

    if (-not (Test-Path -LiteralPath $Policies -PathType Container)) {
        $text = "Cannot reach '$Policies' on '$Server' over SMB (TCP 445)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
            'gpt.smb-unreachable', $null)
    }
}

# One GPT file through its codec, or null when the file is absent. A codec refusal keeps its category
# and gains the GPO and the file; any other failure is a Precondition refusal with the cause.
$script:GroupPolicyTemplateFile = {
    [CmdletBinding()]
    param ([string]$Folder, [string]$File, [string]$Gpo, [scriptblock]$Decode)

    $path = $Folder + '\' + $File

    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $null
    } else {
        try {
            & $Decode -Path $path
        } catch [GpoHammerException] {
            $text = "GPO $Gpo, $($File): $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, $_.Exception.Category, $_.Exception.Adr,
                'gpt.wrapped', $_.Exception)
        } catch {
            $text = "Cannot read $File of GPO $Gpo at '$path': $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
                'gpt.file-unreadable', $_.Exception)
        }
    }
}

# One side's stored scripts: every file in its script events' folders and their subfolders (decision
# 616), in event order then by name, each a GpoHammer.StoredScript with its bytes, and every folder
# holding no file at any depth a GpoHammer.StoredScriptFolder. Returns Script and Folder arrays.
# Anything else under <side>\Scripts\ is a shape GPMC was not seen to write, refused by name:
# another file or folder.
$script:GroupPolicyTemplateStoredScript = {
    [CmdletBinding()]
    param ([string]$Folder, [string]$Side, [string]$Gpo)

    $scriptsFolder = $Folder + '\' + $Side + '\Scripts'
    $events = $script:GroupPolicyTemplateScriptEvent[$Side]
    $found = [System.Collections.Generic.List[object]]::new()
    $folders = [System.Collections.Generic.List[object]]::new()

    if (Test-Path -LiteralPath $scriptsFolder -PathType Container) {
        try {
            $children = @(Get-ChildItem -LiteralPath $scriptsFolder -Force -ErrorAction Stop)
        } catch {
            $text = "Cannot list '$scriptsFolder' of GPO $($Gpo): $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
                'gpt.file-unreadable', $_.Exception)
        }

        foreach ($child in $children) {
            $held = "$Side\Scripts\$($child.Name)"

            if (-not $child.PSIsContainer) {
                if ($script:GroupPolicyTemplateScriptsIni.Values -notcontains $child.Name) {
                    $text = "GPO $Gpo holds '$held', not scripts.ini or psscripts.ini, the files GPMC writes there"
                    throw [GpoHammerException]::new($text, 'Codec', $script:GroupPolicyTemplateAdr,
                        'gpt.scripts-file', $null)
                }

                continue
            }

            $named = @($events | Where-Object -FilterScript { $_ -eq $child.Name })

            if ($named.Count -eq 0) {
                $text = "GPO $Gpo holds the folder '$held', not one of the $Side side's script events:"
                $text += ' ' + ($events -join ' or ')
                throw [GpoHammerException]::new($text, 'Codec', $script:GroupPolicyTemplateAdr,
                    'gpt.scripts-folder', $null)
            }

            $eventFolder = $child.FullName

            try {
                $inner = @(Get-ChildItem -LiteralPath $eventFolder -Force -Recurse -ErrorAction Stop)
            } catch {
                $text = "Cannot list '$eventFolder' of GPO $($Gpo): $($_.Exception.Message)"
                $adr = $script:GroupPolicyTemplateAdr
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'gpt.file-unreadable', $_.Exception)
            }

            $fileNames = [System.Collections.Generic.List[string]]::new()
            $directories = [System.Collections.Generic.List[string]]::new()

            foreach ($item in $inner) {
                $relative = $item.FullName.Substring($eventFolder.Length).TrimStart('\', '/')
                $file = "$Side\Scripts\$($named[0])\$relative"

                if ($item.PSIsContainer) {
                    $directories.Add($relative)

                    continue
                }

                $fileNames.Add($relative)

                try {
                    $content = [System.IO.File]::ReadAllBytes($item.FullName)
                } catch {
                    $text = "Cannot read $file of GPO $Gpo at '$($item.FullName)': $($_.Exception.Message)"
                    $adr = $script:GroupPolicyTemplateAdr
                    throw [GpoHammerException]::new($text, 'Precondition', $adr,
                        'gpt.file-unreadable', $_.Exception)
                }

                $found.Add([pscustomobject]@{
                        PSTypeName  = 'GpoHammer.StoredScript'
                        ScriptEvent = $named[0]
                        Name        = $relative
                        File        = $file
                        Content     = $content
                    })
            }

            # An empty folder holds no file at any depth below it.
            foreach ($directory in $directories) {
                $prefix = $directory + '\'
                $holds = $false

                foreach ($fileName in $fileNames) {
                    if ($fileName.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $holds = $true

                        break
                    }
                }

                if (-not $holds) {
                    $folders.Add([pscustomobject]@{
                            PSTypeName  = 'GpoHammer.StoredScriptFolder'
                            ScriptEvent = $named[0]
                            Folder      = $directory
                            File        = "$Side\Scripts\$($named[0])\$directory"
                        })
                }
            }
        }
    }

    $sorted = [System.Collections.Generic.List[object]]::new($found)
    $sorted.Sort([System.Comparison[object]] {
            param ($Left, $Right)

            $byEvent = [array]::IndexOf($events, $Left.ScriptEvent) - [array]::IndexOf($events, $Right.ScriptEvent)

            if ($byEvent -ne 0) {
                $byEvent
            } else {
                [string]::CompareOrdinal($Left.Name, $Right.Name)
            }
        })
    $sortedFolders = [System.Collections.Generic.List[object]]::new($folders)
    $sortedFolders.Sort([System.Comparison[object]] {
            param ($Left, $Right)

            $byEvent = [array]::IndexOf($events, $Left.ScriptEvent) - [array]::IndexOf($events, $Right.ScriptEvent)

            if ($byEvent -ne 0) {
                $byEvent
            } else {
                [string]::Compare($Left.Folder, $Right.Folder, [System.StringComparison]::OrdinalIgnoreCase)
            }
        })
    [pscustomobject]@{ Script = $sorted.ToArray(); Folder = $sortedFolders.ToArray() }
}


function Get-GroupPolicyTemplate {
    <#
        .SYNOPSIS
            Reads each GPO's Group Policy template from the PDC emulator's SYSVOL share.

        .DESCRIPTION
            Emits one GpoHammer.GroupPolicyTemplate per Group Policy container given, in the order
            given: Id, DisplayName, Path (the GPT folder read), GptIni (a GpoHammer.GptIni),
            MachineRegistryPol and UserRegistryPol (GpoHammer.RegistryPolFile), SecurityTemplate
            (GpoHammer.SecurityTemplate), UserDrives (User\Preferences\Drives\Drives.xml, a
            GpoHammer.PreferenceFile), MachineRegistryXml and UserRegistryXml (each side's
            Preferences\Registry\Registry.xml, a GpoHammer.PreferenceFile), MachineFilesXml and
            UserFilesXml (each side's Preferences\Files\Files.xml, likewise), MachineFoldersXml and
            UserFoldersXml (each side's Preferences\Folders\Folders.xml, likewise),
            MachineShortcutsXml and UserShortcutsXml (each side's Preferences\Shortcuts\Shortcuts.xml,
            likewise), MachineScheduledTasksXml and UserScheduledTasksXml (each side's
            Preferences\ScheduledTasks\ScheduledTasks.xml, likewise), MachineGroupsXml and
            UserGroupsXml (each side's Preferences\Groups\Groups.xml, likewise), AdvancedAuditPolicy
            (Machine\Microsoft\Windows NT\Audit\audit.csv, a GpoHammer.AdvancedAuditPolicy), one
            <Side><Type>Xml for each preference setting type on each side GPMC has it
            (MachineServicesXml, <Side>\Preferences\<Type>\<Type>.xml, likewise; project decision
            205), MachineScriptsIni, MachinePsScriptsIni, UserScriptsIni and UserPsScriptsIni (each
            side's Scripts\scripts.ini and Scripts\psscripts.ini, a GpoHammer.ScriptsIni; PRD-0014),
            MachineStoredScript and UserStoredScript (every file in the side's script event folders
            and their subfolders, each a GpoHammer.StoredScript: ScriptEvent, Name, the path
            relative to the event folder, File and Content, the bytes; none is an empty list),
            MachineScriptFolder and UserScriptFolder (each folder in an event folder holding no
            file at any depth, a GpoHammer.StoredScriptFolder: ScriptEvent, Folder and File;
            decision 616), FdeployIni (User\Documents & Settings\fdeploy1.ini, a
            GpoHammer.FdeployIni; PRD-0016), FdeployStub (fdeploy.ini beside it, a
            GpoHammer.FdeployStub: Path, Gpmc and VersionZero). With fdeploy1.ini absent, a
            fdeploy.ini that holds a setting is read as version zero (decision 526): FdeployIni is
            converted, with VersionZero true, and the stub has Gpmc false and VersionZero true. With
            fdeploy1.ini held, fdeploy.ini is read as a stub whatever it holds (Gpmc false unless it
            is the 20-byte stub GPMC writes); with neither setting nor fdeploy1.ini, it is refused
            unless it is that stub or holds no setting), GpoComment
            (GPO.cmt at the root, a GpoHammer.GpoComment; decision 300) and AccessList
            (the GPT folder's DACL, as SDDL). A content file that is absent is null.

            The folder is \\<Server>\SYSVOL\<domain>\Policies\{GUID}, the domain and folder name
            taken from the container's gPCFileSysPath.

            Refused with a GpoHammerException:
              - Precondition: the server's SYSVOL Policies folder cannot be reached (SMB, TCP 445);
              - Precondition: a gPCFileSysPath that is not \\<domain>\SysVol\<domain>\Policies\{GUID}
                with the container's own GUID;
              - Precondition: a GPO with no GPT folder, or no gpt.ini, on the server;
              - Precondition: a file that exists but cannot be read, or a folder whose access list
                cannot be read, with the cause;
              - Codec, or the codec's own category: a file its codec refuses, naming the GPO and
                the file;
              - Codec: anything under a side's Scripts folder but its two scripts inis and its
                script events' folders, or a folder inside one of those.

        .PARAMETER Server
            The DC to read from: the PDC emulator, from Get-PdcEmulator.

        .PARAMETER GroupPolicyContainer
            The GPOs to read, from Get-GroupPolicyContainer.

        .EXAMPLE
            $containers = @(Get-GroupPolicyContainer -Server $pdc.Name)
            $templates = @($containers | Get-GroupPolicyTemplate -Server $pdc.Name)

            Reads every GPO's GPT from the PDC emulator, for import.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GroupPolicyTemplate')]
    param (
        # The DC to read from.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The GPOs to read.
        [Parameter(Mandatory, ValueFromPipeline)]
        [PSTypeName('GpoHammer.GroupPolicyContainer')]
        [pscustomobject[]]$GroupPolicyContainer
    )

    begin {
        $share = & $script:GroupPolicyTemplateShare -Server $Server
        $reached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }

    process {
        foreach ($container in $GroupPolicyContainer) {
            $gpo = "'$($container.DisplayName)' {$($container.Id.ToString().ToUpperInvariant())}"
            $found = [regex]::Match([string]$container.FileSysPath, $script:GroupPolicyTemplatePathPattern)
            $folderId = [guid]::Empty
            $isOwn = $found.Success -and
            [guid]::TryParseExact($found.Groups['folder'].Value, 'B', [ref]$folderId) -and
            $folderId -eq $container.Id -and
            $found.Groups['host'].Value -eq $found.Groups['domain'].Value

            if (-not $isOwn) {
                $text = "GPO $gpo has gPCFileSysPath '$($container.FileSysPath)', not"
                $text += ' \\<domain>\SysVol\<domain>\Policies\{<its GUID>}, the shape every GPO has'
                throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
                    'gpt.path-shape', $null)
            }

            $policies = $share + '\' + $found.Groups['domain'].Value + '\Policies'

            if (-not $reached.Contains($policies)) {
                & $script:GroupPolicyTemplateReach -Policies $policies -Server $Server
                $null = $reached.Add($policies)
            }

            $folder = $policies + '\' + $found.Groups['folder'].Value

            if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
                $text = "GPO $gpo has no GPT folder at '$folder'; GPMC reports it as broken"
                throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
                    'gpt.no-gpt-folder', $null)
            }

            $gptIniDecode = {
                param ($Path)
                Get-GptIni -Path $Path
            }
            $polDecode = {
                param ($Path)
                Get-RegistryPol -Path $Path
            }
            $securityDecode = {
                param ($Path)
                Get-SecurityTemplate -Path $Path
            }
            $preferenceDecode = {
                param ($Path)
                Get-PreferenceFile -Path $Path
            }
            $auditDecode = {
                param ($Path)
                Get-AdvancedAuditPolicy -Path $Path
            }
            $scriptsIniDecode = {
                param ($Path)
                Get-ScriptsIni -Path $Path
            }
            $fdeployDecode = {
                param ($Path)
                Get-FdeployIni -Path $Path
            }
            $stubDecode = {
                param ($Path)
                & $script:FdeployIniStubRead -Path $Path -VersionOneHeld $false
            }
            $heldStubDecode = {
                param ($Path)
                & $script:FdeployIniStubRead -Path $Path -VersionOneHeld $true
            }
            # Null when fdeploy.ini holds no setting (the stub, or a file with only headers).
            $zeroDecode = {
                param ($Path)

                $zeroBytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)

                if (-not (& $script:FdeployIniNoSetting -Byte $zeroBytes)) {
                    Get-FdeployIni -Path $Path -VersionZero
                }
            }
            $commentDecode = {
                param ($Path)
                Get-GpoComment -Path $Path
            }
            $read = $script:GroupPolicyTemplateFile
            $fileArgs = @{ Folder = $folder; Gpo = $gpo }

            $gptIni = & $read @fileArgs -File $script:GroupPolicyTemplateGptIni -Decode $gptIniDecode

            if ($null -eq $gptIni) {
                $text = "GPO $gpo has no gpt.ini in '$folder'; GPMC reports it as broken"
                throw [GpoHammerException]::new($text, 'Precondition', $script:GroupPolicyTemplateAdr,
                    'gpt.no-gpt-ini', $null)
            }

            try {
                $accessList = (Get-Acl -LiteralPath $folder).GetSecurityDescriptorSddlForm('Access')
            } catch {
                $text = "Cannot read the access list of GPO $gpo's GPT folder '$folder': $($_.Exception.Message)"
                $adr = $script:GroupPolicyTemplateAdr
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'gpt.acl-unreadable', $_.Exception)
            }

            $machinePol = & $read @fileArgs -File $script:GroupPolicyTemplateMachinePol -Decode $polDecode
            $userPol = & $read @fileArgs -File $script:GroupPolicyTemplateUserPol -Decode $polDecode
            $security = & $read @fileArgs -File $script:GroupPolicyTemplateSecurity -Decode $securityDecode
            $drives = & $read @fileArgs -File $script:GroupPolicyTemplateUserDrives -Decode $preferenceDecode
            $xmlArgs = @{ Folder = $folder; Gpo = $gpo; Decode = $preferenceDecode }
            $machineXml = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineRegistryXml
            $userXml = & $read @xmlArgs -File $script:GroupPolicyTemplateUserRegistryXml
            $machineFiles = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineFilesXml
            $userFiles = & $read @xmlArgs -File $script:GroupPolicyTemplateUserFilesXml
            $machineFolders = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineFoldersXml
            $userFolders = & $read @xmlArgs -File $script:GroupPolicyTemplateUserFoldersXml
            $machineShortcuts = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineShortcutsXml
            $userShortcuts = & $read @xmlArgs -File $script:GroupPolicyTemplateUserShortcutsXml
            $machineTasks = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineScheduledTasksXml
            $userTasks = & $read @xmlArgs -File $script:GroupPolicyTemplateUserScheduledTasksXml
            $machineGroups = & $read @xmlArgs -File $script:GroupPolicyTemplateMachineGroupsXml
            $userGroups = & $read @xmlArgs -File $script:GroupPolicyTemplateUserGroupsXml
            $audit = & $read @fileArgs -File $script:GroupPolicyTemplateAdvancedAuditPolicy -Decode $auditDecode
            $fdeploy = & $read @fileArgs -File $script:GroupPolicyTemplateFdeployIni -Decode $fdeployDecode
            $fdeployStub = $null

            if ($null -eq $fdeploy) {
                # No fdeploy1.ini: a fdeploy.ini that holds a setting is read as version zero (decision 526).
                $fdeploy = & $read @fileArgs -File $script:GroupPolicyTemplateFdeployStub -Decode $zeroDecode

                if ($null -ne $fdeploy) {
                    $fdeployStub = [pscustomobject]@{
                        PSTypeName  = 'GpoHammer.FdeployStub'
                        Path        = $folder + '\' + $script:GroupPolicyTemplateFdeployStub
                        Gpmc        = $false
                        VersionZero = $true
                    }
                }
            }

            if ($null -eq $fdeployStub) {
                $stubRead = if ($null -ne $fdeploy) { $heldStubDecode } else { $stubDecode }
                $fdeployStub = & $read @fileArgs -File $script:GroupPolicyTemplateFdeployStub -Decode $stubRead
            }

            $comment = & $read @fileArgs -File $script:GroupPolicyTemplateGpoComment -Decode $commentDecode

            $template = [ordered]@{
                PSTypeName               = 'GpoHammer.GroupPolicyTemplate'
                Id                       = $container.Id
                DisplayName              = $container.DisplayName
                Path                     = $folder
                GptIni                   = $gptIni
                MachineRegistryPol       = $machinePol
                UserRegistryPol          = $userPol
                SecurityTemplate         = $security
                UserDrives               = $drives
                MachineRegistryXml       = $machineXml
                UserRegistryXml          = $userXml
                MachineFilesXml          = $machineFiles
                UserFilesXml             = $userFiles
                MachineFoldersXml        = $machineFolders
                UserFoldersXml           = $userFolders
                MachineShortcutsXml      = $machineShortcuts
                UserShortcutsXml         = $userShortcuts
                MachineScheduledTasksXml = $machineTasks
                UserScheduledTasksXml    = $userTasks
                MachineGroupsXml         = $machineGroups
                UserGroupsXml            = $userGroups
                AdvancedAuditPolicy      = $audit
                FdeployIni               = $fdeploy
                FdeployStub              = $fdeployStub
                GpoComment               = $comment
            }

            foreach ($setting in $script:GroupPolicyTemplateSettingXml) {
                $template[$setting.Property] = & $read @xmlArgs -File $setting.File
            }

            $iniArgs = @{ Folder = $folder; Gpo = $gpo; Decode = $scriptsIniDecode }

            foreach ($side in $script:GroupPolicyTemplateScriptEvent.Keys) {
                foreach ($ini in $script:GroupPolicyTemplateScriptsIni.GetEnumerator()) {
                    $template["$side$($ini.Key)"] = & $read @iniArgs -File "$side\Scripts\$($ini.Value)"
                }

                $stored = & $script:GroupPolicyTemplateStoredScript -Folder $folder -Side $side -Gpo $gpo
                $template["$($side)StoredScript"] = $stored.Script
                $template["$($side)ScriptFolder"] = $stored.Folder
            }

            $template['AccessList'] = $accessList
            [pscustomobject]$template
        }
    }
}


# ADR-0005 rule 9: writes go only to a bound GPO's GPT folder on a SYSVOL share, and only to the
# files apply manages.
$script:GroupPolicyTemplateWritePattern = (
    '(?i)^\\\\[^\\]+\\SYSVOL\\[^\\]+\\Policies\\\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$'
)
$script:GroupPolicyTemplateWritable = @(
    $script:GroupPolicyTemplateGptIni
    $script:GroupPolicyTemplateMachinePol
    $script:GroupPolicyTemplateUserPol
    $script:GroupPolicyTemplateSecurity
    $script:GroupPolicyTemplateUserDrives
    $script:GroupPolicyTemplateMachineRegistryXml
    $script:GroupPolicyTemplateUserRegistryXml
    $script:GroupPolicyTemplateMachineFilesXml
    $script:GroupPolicyTemplateUserFilesXml
    $script:GroupPolicyTemplateMachineFoldersXml
    $script:GroupPolicyTemplateUserFoldersXml
    $script:GroupPolicyTemplateMachineShortcutsXml
    $script:GroupPolicyTemplateUserShortcutsXml
    $script:GroupPolicyTemplateMachineScheduledTasksXml
    $script:GroupPolicyTemplateUserScheduledTasksXml
    $script:GroupPolicyTemplateMachineGroupsXml
    $script:GroupPolicyTemplateUserGroupsXml
    $script:GroupPolicyTemplateAdvancedAuditPolicy
    $script:GroupPolicyTemplateFdeployIni
    $script:GroupPolicyTemplateFdeployStub
    $script:GroupPolicyTemplateGpoComment
    $script:GroupPolicyTemplateSettingXml.File
    foreach ($side in $script:GroupPolicyTemplateScriptEvent.Keys) {
        foreach ($ini in $script:GroupPolicyTemplateScriptsIni.Values) {
            "$side\Scripts\$ini"
        }
    }
)
# GPMC writes the scripts inis and both fdeploy files Hidden (PRD-0014, PRD-0016), and fdeploy.ini
# ReadOnly too; a move over a file drops its attributes.
$script:GroupPolicyTemplateHidden = @(
    $script:GroupPolicyTemplateWritable | Where-Object -FilterScript { $_ -like '*\Scripts\*.ini' }
    $script:GroupPolicyTemplateFdeployIni
    $script:GroupPolicyTemplateFdeployStub
)
$script:GroupPolicyTemplateReadOnly = @($script:GroupPolicyTemplateFdeployStub)
# A stored script, or a folder of one: a relative path in its side's script event folder, each segment
# a name that is not all dots (PRD-0014, decision 616).
$script:GroupPolicyTemplateStoredScriptPattern = (
    '(?i)^(Machine\\Scripts\\(Startup|Shutdown)|User\\Scripts\\(Logon|Logoff))' +
    '(\\(?!\.+(\\|$))[^\\/:*?"<>|]+)+$'
)

# Deletes a script folder that holds no file at any depth, then each ancestor below the event folder
# that is empty of files in turn (decision 616).
$script:GroupPolicyTemplatePruneFolder = {
    [CmdletBinding()]
    param ([string]$Folder, [string]$EventFolder)

    $next = $Folder

    while ($next.Length -gt $EventFolder.Length -and
        (Test-Path -LiteralPath $next -PathType Container)) {
        $files = @(Get-ChildItem -LiteralPath $next -Recurse -File -Force -ErrorAction Stop)

        if ($files.Count -gt 0) {
            break
        }

        Remove-Item -LiteralPath $next -Recurse -Force -ErrorAction Stop
        $next = Split-Path -Path $next -Parent
    }
}

# Refuses a folder or a file outside rule 9's scope.
$script:GroupPolicyTemplateScope = {
    [CmdletBinding()]
    param ([string]$Path, [string]$File)

    if ($Path -notmatch $script:GroupPolicyTemplateWritePattern) {
        $text = "Write outside the GPT of a bound GPO: '$Path' is not \\<server>\SYSVOL\<domain>\Policies\{GUID}"
        throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
            'gpt.guard-write-scope', $null)
    }

    $isWritable = $File -in $script:GroupPolicyTemplateWritable -or
    $File -match $script:GroupPolicyTemplateStoredScriptPattern

    if (-not [string]::IsNullOrEmpty($File) -and -not $isWritable) {
        $text = "Write outside the GPT of a bound GPO: '$File' is not a file apply writes"
        throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
            'gpt.guard-write-scope', $null)
    }
}

# The path to write: an existing file keeps its own spelling (68 GPOs spell GPT.INI), so a write
# never renames one.
$script:GroupPolicyTemplateTarget = {
    [CmdletBinding()]
    param ([string]$Path, [string]$File)

    $target = $Path + '\' + $File
    $folder = Split-Path -Path $target -Parent
    $leaf = Split-Path -Path $target -Leaf

    if (Test-Path -LiteralPath $folder -PathType Container) {
        $held = @([System.IO.Directory]::GetFiles($folder, $leaf))

        if ($held.Count -eq 1) {
            $target = $held[0]
        }
    }

    $target
}


function Set-GroupPolicyTemplate {
    <#
        .SYNOPSIS
            Writes or deletes one content file of a GPO's Group Policy template on SYSVOL.

        .DESCRIPTION
            Writes the bytes to a sibling temporary file in the same folder, moves it over the file
            (ADR-0005 rule 5: never truncate and write in place), reads it back and checks the bytes
            match. Creates the file's folders when the GPO has none. An existing file keeps its
            name's spelling. With Content null, deletes the file, if there is one. Emits the full
            path written or deleted.

            Only gpt.ini, Machine\Registry.pol, User\Registry.pol,
            Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf and
            User\Preferences\Drives\Drives.xml, each side's preference files, each side's
            Scripts\scripts.ini and Scripts\psscripts.ini (written Hidden, as GPMC writes them), a
            stored script, one file name in a side's script event folder (PRD-0014), and
            User\Documents & Settings\fdeploy1.ini and fdeploy.ini (written Hidden, and fdeploy.ini
            ReadOnly, as GPMC writes them; PRD-0016), and GPO.cmt (decision 300), and only in a folder
            \\<server>\SYSVOL\<domain>\Policies\{GUID} (rule 9); anything else is refused, Category
            Sysvol. A write or delete that fails, or a file that reads back different, is refused,
            Category Sysvol, with the cause.

        .PARAMETER Path
            The GPT folder, from Get-GroupPolicyTemplate's Path: on the PDC emulator's own share.

        .PARAMETER File
            The file, by its path in the GPT.

        .PARAMETER Content
            The bytes to write, or null to delete the file.

        .EXAMPLE
            $null = Set-GroupPolicyTemplate -Path $gpt.Path -File 'Machine\Registry.pol' -Content $bytes

            Replaces the GPO's machine Registry.pol.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The GPT folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The file, by its path in the GPT.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$File,

        # The bytes, or null to delete. A stored script may hold none (PRD-0014).
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]]$Content
    )

    process {
        & $script:GroupPolicyTemplateScope -Path $Path -File $File
        $target = & $script:GroupPolicyTemplateTarget -Path $Path -File $File
        $verb = if ($null -eq $Content) { 'Delete' } else { 'Write' }

        if ($PSCmdlet.ShouldProcess($target, $verb)) {
            $temporary = $null

            try {
                if ($null -eq $Content) {
                    if (Test-Path -LiteralPath $target -PathType Leaf) {
                        Remove-Item -LiteralPath $target -Force -ErrorAction Stop
                    }

                    # Decision 616: a script folder left holding no file goes, and so does one named.
                    if ($File -match $script:GroupPolicyTemplateStoredScriptPattern) {
                        $eventPart = $File -replace '^((Machine|User)\\Scripts\\[^\\]+)\\.*$', '$1'
                        $eventFolder = $Path + '\' + $eventPart
                        $pruneArgs = @{
                            Folder      = (Split-Path -Path $target -Parent)
                            EventFolder = $eventFolder
                        }

                        if (Test-Path -LiteralPath $target -PathType Container) {
                            $pruneArgs['Folder'] = $target
                        }

                        & $script:GroupPolicyTemplatePruneFolder @pruneArgs
                    }
                } else {
                    $folder = Split-Path -Path $target -Parent

                    if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
                        $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop
                    }

                    $temporary = $target + '.' + [guid]::NewGuid().ToString('N') + '.gpohammer'
                    [System.IO.File]::WriteAllBytes($temporary, $Content)

                    # GPMC's fdeploy.ini is ReadOnly, and a move cannot replace a ReadOnly file.
                    if (Test-Path -LiteralPath $target -PathType Leaf) {
                        $held = Get-Item -LiteralPath $target -Force -ErrorAction Stop
                        $held.Attributes = $held.Attributes -band -bnot [System.IO.FileAttributes]::ReadOnly
                    }

                    Move-Item -LiteralPath $temporary -Destination $target -Force -ErrorAction Stop
                    $temporary = $null

                    if ($File -in $script:GroupPolicyTemplateHidden) {
                        $written = Get-Item -LiteralPath $target -Force -ErrorAction Stop
                        $written.Attributes = $written.Attributes -bor [System.IO.FileAttributes]::Hidden
                    }

                    if ($File -in $script:GroupPolicyTemplateReadOnly) {
                        $written = Get-Item -LiteralPath $target -Force -ErrorAction Stop
                        $written.Attributes = $written.Attributes -bor [System.IO.FileAttributes]::ReadOnly
                    }
                }
            } catch {
                $text = "Cannot $($verb.ToLowerInvariant()) '$target': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
                    'gpt.write-failed', $_.Exception)
            } finally {
                if ($null -ne $temporary -and (Test-Path -LiteralPath $temporary -PathType Leaf)) {
                    Remove-Item -LiteralPath $temporary -Force
                }
            }

            if ($null -ne $Content) {
                $back = [System.IO.File]::ReadAllBytes($target)

                if (-not [System.Linq.Enumerable]::SequenceEqual($back, $Content)) {
                    $text = "'$target' reads back $($back.Length) bytes that differ from the $($Content.Length)"
                    $text += ' written'
                    throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
                        'gpt.guard-read-back', $null)
                }
            }

            $target
        }
    }
}


function Test-GroupPolicyTemplate {
    <#
        .SYNOPSIS
            Checks a GPO's Group Policy template folder can be written, before apply writes to it.

        .DESCRIPTION
            ADR-0005 rule 6's pre-write gate: the folder must be
            \\<server>\SYSVOL\<domain>\Policies\{GUID} (rule 9), exist, and take a file: one is
            written and deleted again. Emits $true, or refuses with a GpoHammerException, Category
            Sysvol, naming the server and the reason.

        .PARAMETER Path
            The GPT folder, from Get-GroupPolicyTemplate's Path.

        .EXAMPLE
            $null = Test-GroupPolicyTemplate -Path $gpt.Path

            Refuses unless the GPT folder on the PDC emulator is writable.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: the file it writes is gone before it returns.
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The GPT folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:GroupPolicyTemplateScope -Path $Path -File $null
        $server = ($Path -split '\\')[2]
        $refused = "Refusing to write: SYSVOL on $server is not reachable or the GPT is not writable"

        if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
            $text = "$refused ('$Path' cannot be reached)"
            throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
                'gpt.sysvol-unreachable', $null)
        }

        $probe = $Path + '\' + [guid]::NewGuid().ToString('N') + '.gpohammer'

        try {
            [System.IO.File]::WriteAllBytes($probe, [byte[]]@())
            Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
        } catch {
            $text = "$refused ('$Path' does not take a file: $($_.Exception.Message))"
            throw [GpoHammerException]::new($text, 'Sysvol', $script:GroupPolicyTemplateAdr,
                'gpt.not-writable', $_.Exception)
        }

        $true
    }
}
