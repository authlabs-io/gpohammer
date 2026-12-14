# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference scheduled tasks - PRD-0012, ADR-0011, project decisions 170, 171, 173-186 and 187.
#
# The Scheduled Tasks preference type's layer over the preference file codec. A TaskV2 or
# ImmediateTaskV2 item held in a ScheduledTasks file and one declared in
# <side>.preferences.scheduledTasks both become one GpoHammer.PreferenceScheduledTask, so the two
# compare directly. Below task: is PowerShell's task object (decision 184), camelCase, each trigger
# and action kind its own type: (decision 170); the tables here rename it onto the Task Scheduler 2.0
# XML GPMC stores. Only what the Scheduled Tasks probe and a test domain's files captured is accepted; anything
# else is refused by name (docs/reference/live-probes.md, Scheduled Tasks probe). Targets, apply once
# and the rest of the Common tab are shared with every type (the engine's PreferenceFile.ps1).
#
# Compared by meaning: durations by their length (decision 180), accounts ignoring case (decision
# 174), days and months as sets, a task description of only whitespace as '' (decision 186). The
# Author is stamped, never declared or compared (decision 177).

$script:PreferenceScheduledTaskAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceScheduledTaskType = 'ScheduledTasks'
$script:PreferenceScheduledTaskPart = @{
    Machine = 'computer.preferences.scheduledTasks'
    User    = 'user.preferences.scheduledTasks'
}
# Each item kind, declared, and its element (decision 182).
$script:PreferenceScheduledTaskKind = [ordered]@{ scheduled = 'TaskV2'; immediate = 'ImmediateTaskV2' }
# Each action captured: the declared word, Properties' action, the image GPMC gives it, and the kinds
# that take it: GPMC greys an immediate task's action at create (decision 188, probe stages 10-14).
$script:PreferenceScheduledTaskAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0'; Kind = @('scheduled', 'immediate') }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1'; Kind = @('scheduled') }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2'; Kind = @('scheduled') }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3'; Kind = @('scheduled') }
)
# Decision 188: a new Delete with no held task of its name to keep takes the probe's a-delete task,
# GPMC's defaults for a new task (stage 12). A new map each call, so no caller shares one.
$script:PreferenceScheduledTaskDeleteTask = {
    [CmdletBinding()]
    param ()
    [ordered]@{
        description = ''
        principal   = [ordered]@{ logonType = 'interactive'; userId = 'NT AUTHORITY\System'; runLevel = 'limited' }
        triggers    = @()
        actions     = @(
            [ordered]@{ type = 'exec'; execute = 'cmd.exe'; arguments = ''; workingDirectory = '' }
        )
        settings    = [ordered]@{
            compatibility              = 'vista'
            allowDemandStart           = $true
            allowHardTerminate         = $true
            deleteExpiredTaskAfter     = ''
            disallowStartIfOnBatteries = $true
            enabled                    = $true
            executionTimeLimit         = 'P3D'
            hidden                     = $false
            idleSettings               = [ordered]@{
                idleDuration = 'PT10M'; waitTimeout = 'PT1H'; stopOnIdleEnd = $true; restartOnIdle = $false
            }
            multipleInstances          = 'ignoreNew'
            restartCount               = ''
            restartInterval            = ''
            runOnlyIfIdle              = $false
            runOnlyIfNetworkAvailable  = $false
            startWhenAvailable         = $false
            stopIfGoingOnBatteries     = $true
            wakeToRun                  = $false
        }
    }
}
# The item element's attributes: those captured, and the Common tab's, as every other type has.
$script:PreferenceScheduledTaskAttribute = @(
    'clsid', 'name', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Properties' attributes, in the order GPMC writes them; every captured item writes all of them.
$script:PreferenceScheduledTaskProperty = @('action', 'name', 'runAs', 'logonType')
# Declared item fields, in the schema's order.
$script:PreferenceScheduledTaskField = @(
    'type', 'name', 'action', 'disabled', 'description', 'task', 'options', 'preferenceTargets', 'targets'
)
# What a client reads for an immediate task's hidden trigger (decision 178).
$script:PreferenceScheduledTaskNow = '%LocalTimeXmlEx%'

# Each compatibility, declared, and Task version (decision 176).
$script:PreferenceScheduledTaskCompatibility = [ordered]@{ vista = '1.2'; win7 = '1.3' }
# Each logon type, declared, and as stored; a group writes none (decision 175).
$script:PreferenceScheduledTaskLogonType = [ordered]@{ interactive = 'InteractiveToken'; s4u = 'S4U'; group = '' }
# The GPP wrapper's logonType for a group, as GPMC writes it (probe stage 5).
$script:PreferenceScheduledTaskGroupLogon = 'Service Account'
$script:PreferenceScheduledTaskRunLevel = [ordered]@{ limited = 'LeastPrivilege'; highest = 'HighestAvailable' }
$script:PreferenceScheduledTaskInstances = [ordered]@{
    ignoreNew = 'IgnoreNew'; parallel = 'Parallel'; queue = 'Queue'; stopExisting = 'StopExisting'
}
$script:PreferenceScheduledTaskStateChange = [ordered]@{
    consoleConnect    = 'ConsoleConnect'
    consoleDisconnect = 'ConsoleDisconnect'
    remoteConnect     = 'RemoteConnect'
    remoteDisconnect  = 'RemoteDisconnect'
    sessionLock       = 'SessionLock'
    sessionUnlock     = 'SessionUnlock'
}
$script:PreferenceScheduledTaskDay = [ordered]@{
    monday = 'Monday'; tuesday = 'Tuesday'; wednesday = 'Wednesday'; thursday = 'Thursday'; friday = 'Friday'
    saturday = 'Saturday'; sunday = 'Sunday'
}
$script:PreferenceScheduledTaskMonth = [ordered]@{
    january = 'January'; february = 'February'; march = 'March'; april = 'April'; may = 'May'; june = 'June'
    july = 'July'; august = 'August'; september = 'September'; october = 'October'; november = 'November'
    december = 'December'
}

# Each trigger kind (decisions 170, 171): its element, its schedule element when it is a calendar
# trigger, and its own fields in PowerShell's order (MSFT_Task*Trigger). A schedule kind always has a
# start (GPMC stamps one) and takes a random delay; the others take a delay (decision 179).
$script:PreferenceScheduledTaskTrigger = [ordered]@{
    time               = @{ Element = 'TimeTrigger'; Schedule = $null; Field = @('randomDelay') }
    daily              = @{
        Element = 'CalendarTrigger'; Schedule = 'ScheduleByDay'; Field = @('daysInterval', 'randomDelay')
    }
    weekly             = @{
        Element  = 'CalendarTrigger'
        Schedule = 'ScheduleByWeek'
        Field    = @('daysOfWeek', 'randomDelay', 'weeksInterval')
    }
    monthly            = @{
        Element  = 'CalendarTrigger'
        Schedule = 'ScheduleByMonth'
        Field    = @('daysOfMonth', 'monthOfYear', 'randomDelay', 'runOnLastDayOfMonth')
    }
    monthlyDOW         = @{
        Element  = 'CalendarTrigger'
        Schedule = 'ScheduleByMonthDayOfWeek'
        Field    = @('daysOfWeek', 'monthOfYear', 'randomDelay', 'runOnLastWeekOfMonth', 'weeksOfMonth')
    }
    logon              = @{ Element = 'LogonTrigger'; Schedule = $null; Field = @('delay', 'userId') }
    boot               = @{ Element = 'BootTrigger'; Schedule = $null; Field = @('delay') }
    idle               = @{ Element = 'IdleTrigger'; Schedule = $null; Field = @() }
    registration       = @{ Element = 'RegistrationTrigger'; Schedule = $null; Field = @('delay') }
    event              = @{ Element = 'EventTrigger'; Schedule = $null; Field = @('delay', 'subscription') }
    sessionStateChange = @{
        Element = 'SessionStateChangeTrigger'; Schedule = $null; Field = @('delay', 'stateChange', 'userId')
    }
}
$script:PreferenceScheduledTaskScheduleKind = @('time', 'daily', 'weekly', 'monthly', 'monthlyDOW')
# A trigger's fields every kind has, around its own: type, the boundaries first, the rest last.
$script:PreferenceScheduledTaskTriggerHead = @('type', 'startBoundary', 'endBoundary')
$script:PreferenceScheduledTaskTriggerTail = @('executionTimeLimit', 'repetition', 'enabled')
$script:PreferenceScheduledTaskRepetition = @('interval', 'duration', 'stopAtDurationEnd')
# A trigger's simple fields, declared, and their element; the schedule's are read apart.
$script:PreferenceScheduledTaskTriggerElement = [ordered]@{
    startBoundary      = 'StartBoundary'
    endBoundary        = 'EndBoundary'
    randomDelay        = 'RandomDelay'
    delay              = 'Delay'
    userId             = 'UserId'
    subscription       = 'Subscription'
    stateChange        = 'StateChange'
    executionTimeLimit = 'ExecutionTimeLimit'
}

$script:PreferenceScheduledTaskTaskField = @('description', 'principal', 'triggers', 'actions', 'settings')
$script:PreferenceScheduledTaskActionField = @('type', 'execute', 'arguments', 'workingDirectory')
$script:PreferenceScheduledTaskIdle = @('idleDuration', 'waitTimeout', 'stopOnIdleEnd', 'restartOnIdle')
# The settings, in PowerShell's order (MSFT_TaskSettings3), compatibility first as Task's version;
# an immediate task declares neither of the two its type fixes (decision 178).
$script:PreferenceScheduledTaskSetting = @(
    'compatibility', 'allowDemandStart', 'allowHardTerminate', 'deleteExpiredTaskAfter',
    'disallowStartIfOnBatteries', 'enabled', 'executionTimeLimit', 'hidden', 'idleSettings',
    'multipleInstances', 'restartCount', 'restartInterval', 'runOnlyIfIdle', 'runOnlyIfNetworkAvailable',
    'startWhenAvailable', 'stopIfGoingOnBatteries', 'wakeToRun'
)
$script:PreferenceScheduledTaskImmediateFixed = @('deleteExpiredTaskAfter', 'startWhenAvailable')
# The true-or-false settings and their elements. Those GPMC sometimes leaves out read as false, the
# schema's default (decision 187 item 2).
$script:PreferenceScheduledTaskFlag = [ordered]@{
    allowDemandStart           = 'AllowStartOnDemand'
    allowHardTerminate         = 'AllowHardTerminate'
    disallowStartIfOnBatteries = 'DisallowStartIfOnBatteries'
    enabled                    = 'Enabled'
    hidden                     = 'Hidden'
    runOnlyIfIdle              = 'RunOnlyIfIdle'
    runOnlyIfNetworkAvailable  = 'RunOnlyIfNetworkAvailable'
    startWhenAvailable         = 'StartWhenAvailable'
    stopIfGoingOnBatteries     = 'StopIfGoingOnBatteries'
    wakeToRun                  = 'WakeToRun'
}
$script:PreferenceScheduledTaskOptionalFlag = @(
    'runOnlyIfIdle', 'runOnlyIfNetworkAvailable', 'startWhenAvailable', 'wakeToRun'
)
# The Settings children in the order GPMC writes a new task's (probe stages 1, 4 and 6).
$script:PreferenceScheduledTaskSettingOrder = @(
    'IdleSettings', 'MultipleInstancesPolicy', 'DisallowStartIfOnBatteries', 'StopIfGoingOnBatteries',
    'AllowHardTerminate', 'StartWhenAvailable', 'RunOnlyIfNetworkAvailable', 'AllowStartOnDemand', 'Enabled',
    'Hidden', 'RunOnlyIfIdle', 'WakeToRun', 'ExecutionTimeLimit', 'Priority', 'RestartOnFailure',
    'DeleteExpiredTaskAfter'
)

# The fields whose values are durations, accounts or sets: how meaning reads them.
$script:PreferenceScheduledTaskDurationField = @(
    'executionTimeLimit', 'randomDelay', 'delay', 'interval', 'duration', 'restartInterval',
    'deleteExpiredTaskAfter', 'idleDuration', 'waitTimeout'
)
$script:PreferenceScheduledTaskAccountField = @('userId', 'groupId')
$script:PreferenceScheduledTaskSetField = @('daysOfWeek', 'monthOfYear', 'daysOfMonth', 'weeksOfMonth')
# Decision 180: Task Scheduler's ranges, in seconds, for the durations that have one.
$script:PreferenceScheduledTaskMonth31 = [long]31 * 86400
$script:PreferenceScheduledTaskRange = @{
    interval        = @(60, $script:PreferenceScheduledTaskMonth31)
    duration        = @(60, [long]::MaxValue)
    restartInterval = @(60, $script:PreferenceScheduledTaskMonth31)
    idleDuration    = @(60, [long]::MaxValue)
    waitTimeout     = @(60, [long]::MaxValue)
}

# Decision 180: a duration's length in seconds, or $null when it is not a day-time duration (years,
# months, weeks, fractions and signs are not).
$script:PreferenceScheduledTaskSeconds = {
    [CmdletBinding()]
    param ([string]$Duration)

    $pattern = '^P(?=[0-9]|T[0-9])(?:([0-9]{1,9})D)?' +
    '(?:T(?=[0-9])(?:([0-9]{1,9})H)?(?:([0-9]{1,9})M)?(?:([0-9]{1,9})S)?)?$'
    $found = [regex]::Match($Duration, $pattern)

    if ($found.Success) {
        $seconds = [long]0
        $scale = @(86400, 3600, 60, 1)

        for ($index = 1; $index -le 4; $index++) {
            if ($found.Groups[$index].Success) {
                $seconds += [long]$found.Groups[$index].Value * $scale[$index - 1]
            }
        }

        $seconds
    }
}

# What is wrong with a duration for a field, or $null: not a duration, or outside the field's range.
$script:PreferenceScheduledTaskDurationProblem = {
    [CmdletBinding()]
    param ([string]$Duration, [string]$Name)

    $seconds = & $script:PreferenceScheduledTaskSeconds -Duration $Duration

    if ($null -eq $seconds) {
        'which is not a duration in days, hours, minutes and seconds, such as PT15M or P3D'
    } elseif ($script:PreferenceScheduledTaskRange.ContainsKey($Name)) {
        $range = $script:PreferenceScheduledTaskRange[$Name]

        if ($seconds -lt $range[0] -or $seconds -gt $range[1]) {
            $top = if ($range[1] -eq $script:PreferenceScheduledTaskMonth31) { ' to P31D' } else { '' }
            "which is outside Task Scheduler's range for it, PT1M$top"
        }
    }
}

# Decision 173: what is wrong with a time, or $null. A time is a date and a time to the second, with
# no zone, or a trailing Z where Zone allows it.
$script:PreferenceScheduledTaskTimeProblem = {
    [CmdletBinding()]
    param ([string]$Time, [bool]$Zone)

    $digits = $Time

    if ($Zone -and $Time.EndsWith('Z')) {
        $digits = $Time.Substring(0, $Time.Length - 1)
    }

    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::None
    $culture = [cultureinfo]::InvariantCulture
    $valid = $digits -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$' -and
    [datetime]::TryParseExact($digits, 'yyyy-MM-ddTHH:mm:ss', $culture, $styles, [ref]$parsed)

    if (-not $valid) {
        $suffix = if ($Zone) { ', or with Z after it' } else { ' and no zone' }
        "which is not a date and time to the second, such as 2027-07-01T09:00:00$suffix"
    }
}

# What is wrong with an account name, or $null: it is a name, kept as written (decision 174).
$script:PreferenceScheduledTaskAccountProblem = {
    [CmdletBinding()]
    param ([string]$Account)

    if ($Account.Length -eq 0) {
        'which is not an account name'
    } elseif ($Account.Trim() -cne $Account) {
        'which starts or ends with whitespace'
    }
}

# A list in a stable order, for meaning: sets compare whatever order they are written in.
$script:PreferenceScheduledTaskSorted = {
    [CmdletBinding()]
    param ([object[]]$Value)

    $list = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $Value) {
        $list.Add([string]$one)
    }

    $list.Sort([System.StringComparer]::Ordinal)
    Write-Output -InputObject $list.ToArray() -NoEnumerate
}

# A task's fields as they mean, recursively: durations as seconds, accounts in lower case, sets
# sorted, a task description of only whitespace as '' (decision 186).
$script:PreferenceScheduledTaskCanonical = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Name)

    if ($Value -is [System.Collections.IDictionary]) {
        $canonical = [ordered]@{}

        foreach ($key in $Value.Keys) {
            $canonical[[string]$key] = & $script:PreferenceScheduledTaskCanonical -Value $Value[$key] -Name $key
        }

        $canonical
    } elseif ($Name -cin $script:PreferenceScheduledTaskSetField) {
        Write-Output -InputObject (& $script:PreferenceScheduledTaskSorted -Value @($Value)) -NoEnumerate
    } elseif ($Value -is [System.Collections.IList]) {
        $items = @(foreach ($one in $Value) {
                & $script:PreferenceScheduledTaskCanonical -Value $one -Name ''
            })
        Write-Output -InputObject $items -NoEnumerate
    } elseif ($Value -is [string] -and $Value.Length -gt 0 -and
        $Name -cin $script:PreferenceScheduledTaskDurationField) {
        "seconds $(& $script:PreferenceScheduledTaskSeconds -Duration $Value)"
    } elseif ($Value -is [string] -and $Name -cin $script:PreferenceScheduledTaskAccountField) {
        $Value.ToLowerInvariant()
    } elseif ($Value -is [string] -and $Name -ceq 'description' -and $Value.Trim().Length -eq 0) {
        ''
    } else {
        $Value
    }
}

# One scheduled task, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167); Author is the held one, or null for a declared task (decision 177).
$script:PreferenceScheduledTaskNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceScheduledTaskAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image
    $task = [ordered]@{
        PSTypeName = 'GpoHammer.PreferenceScheduledTask'
        Position   = $Position
        Type       = $Field['Type']
        Name       = $Field['Name']
        Action     = $Field['Action']
        Image      = $image
        Task       = $Field['Task']
        Author     = $Field['Author']
    }

    foreach ($key in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce', 'Target') {
        $task[$key] = $Field[$key]
    }

    $task['Disabled'] = [bool]$Field['Disabled']
    # Why a Windows XP item's read differs from what the file holds (decision 534); null for any other.
    $task['Converted'] = $Field['Converted']
    $task['Item'] = $Item
    [pscustomobject]$task
}

# What a scheduled task means: its kind, name, action, task by meaning, Common tab and targets, so
# two are equal exactly when they mean the same. Image follows the action; Author is stamped.
$script:PreferenceScheduledTaskMeaning = {
    [CmdletBinding()]
    param ([object]$ScheduledTask)

    # Decision 188: a delete means its name; the task GPMC stores with it is not compared.
    $task = if ($ScheduledTask.Action -cne 'delete') {
        & $script:PreferenceScheduledTaskCanonical -Value $ScheduledTask.Task -Name 'task'
    }
    $fields = [ordered]@{
        Type   = $ScheduledTask.Type
        Name   = $ScheduledTask.Name
        Action = $ScheduledTask.Action
        Task   = $task
    }

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $ScheduledTask.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $ScheduledTask.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 12
}

# How a drift item names a scheduled task: its name and its position.
$script:PreferenceScheduledTaskSubject = {
    [CmdletBinding()]
    param ([object]$ScheduledTask)

    "$($ScheduledTask.Name) at $($ScheduledTask.Position)"
}

# Decision 181: what plan says of an immediate task apply writes.
$script:PreferenceScheduledTaskRerun = (
    'An immediate task runs again on every targeted machine when apply writes it')

# A held element's children by name, each once: refused when one is not listed or is written twice,
# when a required one is missing, when it holds text beside them, or has an attribute not listed.
$script:PreferenceScheduledTaskChildren = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [string[]]$Required, [string[]]$Optional, [string[]]$Attribute,
        [scriptblock]$Refuse, [string]$Repeated = '')

    foreach ($one in $Node.Attribute) {
        if ($one.Name -cnotin $Attribute) {
            & $Refuse -Code 'task.unknown-attribute' -Text (
                "has $Path attribute '$($one.Name)', which no scheduled task captured has")
        }
    }

    if ($null -ne $Node.Text -and $Node.Text.Trim().Length -gt 0) {
        & $Refuse -Code 'task.unexpected-text' -Text "has text in $Path, which no scheduled task captured has"
    }

    $found = @{}

    foreach ($child in $Node.Child) {
        $name = $child.Name

        if ($name -ceq $Repeated) {
            continue
        }

        if ($name -cnotin $Required -and $name -cnotin $Optional) {
            & $Refuse -Code 'task.unknown-element' -Text (
                "holds a '$name' in $Path, which GPMC does not write and no scheduled task captured has")
        }

        if ($found.ContainsKey($name)) {
            & $Refuse -Code 'task.repeated-element' -Text (
                "holds $Path/$name twice; every scheduled task captured has one")
        }

        $found[$name] = $child
    }

    foreach ($name in $Required) {
        if (-not $found.ContainsKey($name)) {
            & $Refuse -Code 'task.missing-element' -Text (
                "has no $Path/$name; every scheduled task captured has one")
        }
    }

    $found
}

# A held leaf element's text, '' for none; refused when it has attributes or children.
$script:PreferenceScheduledTaskText = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [scriptblock]$Refuse)

    if (@($Node.Attribute).Count -gt 0 -or @($Node.Child).Count -gt 0) {
        & $Refuse -Code 'task.unexpected-shape' -Text (
            "has $Path with attributes or children, which no scheduled task captured has")
    }

    if ($null -eq $Node.Text) { '' } else { [string]$Node.Text }
}

# A held true-or-false element.
$script:PreferenceScheduledTaskHeldFlag = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [scriptblock]$Refuse)

    $text = & $script:PreferenceScheduledTaskText -Node $Node -Path $Path -Refuse $Refuse

    if ($text -cnotin 'true', 'false') {
        & $Refuse -Code 'task.not-boolean' -Text "has $Path '$text', which is not true or false"
    }

    $text -ceq 'true'
}

# A held duration element, checked against its field's range (decision 180).
$script:PreferenceScheduledTaskHeldDuration = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [string]$Name, [scriptblock]$Refuse)

    $text = & $script:PreferenceScheduledTaskText -Node $Node -Path $Path -Refuse $Refuse
    $problem = & $script:PreferenceScheduledTaskDurationProblem -Duration $text -Name $Name

    if ($null -ne $problem) {
        & $Refuse -Code 'task.bad-duration' -Text "has $Path '$text', $problem"
    }

    $text
}

# A held whole number from Low to High, written as digits without a leading zero.
$script:PreferenceScheduledTaskHeldNumber = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [int]$Low, [int]$High, [scriptblock]$Refuse)

    $text = & $script:PreferenceScheduledTaskText -Node $Node -Path $Path -Refuse $Refuse

    if ($text -cnotmatch '^[1-9][0-9]{0,8}$' -or [int]$text -lt $Low -or [int]$text -gt $High) {
        & $Refuse -Code 'task.not-number' -Text "has $Path '$text', which is not a whole number from $Low to $High"
    }

    [int]$text
}

# A held list of named empty elements (days, months) as their declared names, in file order.
$script:PreferenceScheduledTaskHeldNames = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [System.Collections.IDictionary]$Name, [scriptblock]$Refuse)

    $children = & $script:PreferenceScheduledTaskChildren -Node $Node -Path $Path -Required @() -Optional @(
        $Name.Values) -Attribute @() -Refuse $Refuse
    $names = @(foreach ($child in $Node.Child) {
            $text = & $script:PreferenceScheduledTaskText -Node $child -Path "$Path/$($child.Name)" -Refuse $Refuse

            if ($text.Length -gt 0) {
                & $Refuse -Code 'task.unexpected-text' -Text (
                    "has text in $Path/$($child.Name), which no scheduled task captured has")
            }

            foreach ($declared in $Name.Keys) {
                if ($Name[$declared] -ceq $child.Name) {
                    $declared
                }
            }
        })

    if ($children.Count -eq 0) {
        & $Refuse -Code 'task.empty-list' -Text (
            "has an empty $Path; every scheduled task captured names one at least")
    }

    Write-Output -InputObject $names -NoEnumerate
}

# A held list of numbered elements (Day, Week) as numbers, and whether it names Last. The element
# repeats, one per number, where every other child is held once.
$script:PreferenceScheduledTaskHeldNumbers = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [string]$Element, [int]$High, [scriptblock]$Refuse)

    $childArgs = @{ Node = $Node; Path = $Path; Required = @(); Optional = @(); Attribute = @() }
    $null = & $script:PreferenceScheduledTaskChildren @childArgs -Refuse $Refuse -Repeated $Element
    $numbers = [System.Collections.Generic.List[object]]::new()
    $last = $false

    foreach ($child in $Node.Child) {
        $text = & $script:PreferenceScheduledTaskText -Node $child -Path "$Path/$Element" -Refuse $Refuse

        if ($text -ceq 'Last' -and -not $last) {
            $last = $true
        } elseif ($text -cmatch '^[1-9][0-9]?$' -and [int]$text -le $High -and $numbers -notcontains [int]$text) {
            $numbers.Add([int]$text)
        } else {
            & $Refuse -Code 'task.bad-number-list' -Text (
                "has $Path/$Element '$text', which is not 1 to $High or Last, each once")
        }
    }

    if ($numbers.Count -eq 0 -and -not $last) {
        & $Refuse -Code 'task.empty-list' -Text (
            "has an empty $Path; every scheduled task captured names one at least")
    }

    [pscustomobject]@{ Number = $numbers.ToArray(); Last = $last }
}

# A held repetition, as its declaration: interval, duration ('' for indefinitely; decision 180) and
# stopAtDurationEnd.
$script:PreferenceScheduledTaskHeldRepetition = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [scriptblock]$Refuse)

    $childArgs = @{
        Node      = $Node
        Path      = $Path
        Required  = @('Interval', 'StopAtDurationEnd')
        Optional  = @('Duration')
        Attribute = @()
        Refuse    = $Refuse
    }
    $children = & $script:PreferenceScheduledTaskChildren @childArgs
    $held = {
        param ([string]$Element, [string]$Name)

        $heldArgs = @{ Node = $children[$Element]; Path = "$Path/$Element"; Refuse = $Refuse }

        if ($Name.Length -gt 0) {
            & $script:PreferenceScheduledTaskHeldDuration @heldArgs -Name $Name
        } else {
            & $script:PreferenceScheduledTaskHeldFlag @heldArgs
        }
    }
    $duration = ''

    if ($children.ContainsKey('Duration')) {
        $duration = & $held -Element 'Duration' -Name 'duration'
    }

    [ordered]@{
        interval          = & $held -Element 'Interval' -Name 'interval'
        duration          = $duration
        stopAtDurationEnd = & $held -Element 'StopAtDurationEnd' -Name ''
    }
}

# A held trigger, as its declaration (decisions 170, 173, 179, 185).
$script:PreferenceScheduledTaskHeldTrigger = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [scriptblock]$Refuse)

    $kind = $null

    foreach ($name in $script:PreferenceScheduledTaskTrigger.Keys) {
        $spec = $script:PreferenceScheduledTaskTrigger[$name]

        if ($spec.Element -ceq $Node.Name) {
            $scheduled = $null -eq $spec.Schedule -or
            @($Node.Child | Where-Object -FilterScript { $_.Name -ceq $spec.Schedule }).Count -gt 0

            if ($scheduled) {
                $kind = $name
            }
        }
    }

    if ($null -eq $kind -and $Node.Name -ceq 'CalendarTrigger') {
        & $Refuse -Code 'task.trigger-no-schedule' -Text "has a $Path with no schedule GPMC writes"
    } elseif ($null -eq $kind) {
        & $Refuse -Code 'task.trigger-kind' -Text (
            "has trigger '$($Node.Name)' in $Path, which is not one GPMC writes")
    }

    $spec = $script:PreferenceScheduledTaskTrigger[$kind]
    $schedule = $kind -cin $script:PreferenceScheduledTaskScheduleKind
    $where = "$Path/$($Node.Name)"

    if ($Node.Name -ceq 'EventTrigger' -and @($Node.Child | Where-Object -FilterScript {
                $_.Name -ceq 'ValueQueries'
            }).Count -gt 0) {
        & $Refuse -Code 'task.trigger-value-queries' -Text "has $where/ValueQueries, which GPMC does not write"
    }

    $required = @('Enabled')
    $optional = @('EndBoundary', 'ExecutionTimeLimit', 'Repetition')

    if ($schedule) {
        $required += 'StartBoundary'
    } else {
        $optional += 'StartBoundary'
    }

    if ($null -ne $spec.Schedule) {
        $required += $spec.Schedule
    }

    foreach ($field in $spec.Field) {
        switch ($field) {
            'randomDelay' { $optional += 'RandomDelay' }
            'delay' { $optional += 'Delay' }
            'userId' { $optional += 'UserId' }
            'subscription' { $required += 'Subscription' }
            'stateChange' { $required += 'StateChange' }
        }
    }

    $childArgs = @{
        Node      = $Node
        Path      = $where
        Required  = $required
        Optional  = $optional
        Attribute = @()
        Refuse    = $Refuse
    }
    $children = & $script:PreferenceScheduledTaskChildren @childArgs
    $text = {
        param ([string]$Element)

        if ($children.ContainsKey($Element)) {
            & $script:PreferenceScheduledTaskText -Node $children[$Element] -Path "$where/$Element" -Refuse $Refuse
        } else {
            ''
        }
    }

    $start = & $text -Element 'StartBoundary'
    $end = & $text -Element 'EndBoundary'

    foreach ($pair in @(@('StartBoundary', $start, $false), @('EndBoundary', $end, $true))) {
        if ($pair[1].Length -gt 0) {
            $problem = & $script:PreferenceScheduledTaskTimeProblem -Time $pair[1] -Zone $pair[2]

            if ($null -ne $problem) {
                & $Refuse -Code 'task.bad-time' -Text "has $where/$($pair[0]) '$($pair[1])', $problem"
            }
        }
    }

    # Decision 185: GPMC never writes an expiry without a start.
    if ($end.Length -gt 0 -and $start.Length -eq 0) {
        & $Refuse -Code 'task.end-without-start' -Text (
            "has $where/EndBoundary without a StartBoundary, which GPMC never writes")
    }

    $trigger = [ordered]@{ type = $kind; startBoundary = $start; endBoundary = $end }
    # A schedule element's children, and one of them as a whole number or a list of numbers.
    $inner = {
        param ([string]$Element, [string[]]$Required)

        $innerArgs = @{
            Node      = $children[$Element]
            Path      = "$where/$Element"
            Required  = $Required
            Optional  = @()
            Attribute = @()
            Refuse    = $Refuse
        }
        & $script:PreferenceScheduledTaskChildren @innerArgs
    }
    $number = {
        param ([object]$Of, [string]$Element, [string]$Name, [int]$High)

        $numberArgs = @{ Node = $Of[$Name]; Path = "$where/$Element/$Name"; Refuse = $Refuse }
        & $script:PreferenceScheduledTaskHeldNumber @numberArgs -Low 1 -High $High
    }
    $numbers = {
        param ([object]$Of, [string]$Element, [string]$Name, [string]$Item, [int]$High)

        $numbersArgs = @{ Node = $Of[$Name]; Path = "$where/$Element/$Name"; Refuse = $Refuse }
        & $script:PreferenceScheduledTaskHeldNumbers @numbersArgs -Element $Item -High $High
    }

    foreach ($field in $spec.Field) {
        switch ($field) {
            { $_ -cin 'randomDelay', 'delay' } {
                $element = $script:PreferenceScheduledTaskTriggerElement[$field]
                $trigger[$field] = ''

                if ($children.ContainsKey($element)) {
                    $durationArgs = @{ Node = $children[$element]; Path = "$where/$element"; Name = $field }
                    $trigger[$field] = & $script:PreferenceScheduledTaskHeldDuration @durationArgs -Refuse $Refuse
                }
            }
            'userId' {
                $trigger[$field] = & $text -Element 'UserId'

                if ($children.ContainsKey('UserId')) {
                    $problem = & $script:PreferenceScheduledTaskAccountProblem -Account $trigger[$field]

                    if ($null -ne $problem) {
                        & $Refuse -Code 'task.bad-account' -Text (
                            "has $where/UserId '$($trigger[$field])', $problem")
                    }
                }
            }
            'subscription' {
                $trigger[$field] = & $text -Element 'Subscription'

                if ($trigger[$field].Length -eq 0) {
                    & $Refuse -Code 'task.empty-subscription' -Text "has an empty $where/Subscription"
                }
            }
            'stateChange' {
                $held = & $text -Element 'StateChange'
                $trigger[$field] = $null

                foreach ($declared in $script:PreferenceScheduledTaskStateChange.Keys) {
                    if ($script:PreferenceScheduledTaskStateChange[$declared] -ceq $held) {
                        $trigger[$field] = $declared
                    }
                }

                if ($null -eq $trigger[$field]) {
                    & $Refuse -Code 'task.state-change' -Text (
                        "has $where/StateChange '$held', which is not one GPMC writes")
                }
            }
            'daysInterval' {
                $found = & $inner -Element 'ScheduleByDay' -Required @('DaysInterval')
                $trigger[$field] = & $number -Of $found -Element 'ScheduleByDay' -Name 'DaysInterval' -High 365
            }
            'weeksInterval' {
                $found = & $inner -Element 'ScheduleByWeek' -Required @('WeeksInterval', 'DaysOfWeek')
                $trigger[$field] = & $number -Of $found -Element 'ScheduleByWeek' -Name 'WeeksInterval' -High 52
            }
            'daysOfWeek' {
                $scheduleNode = $children[$spec.Schedule]
                $daysNode = @($scheduleNode.Child | Where-Object -FilterScript { $_.Name -ceq 'DaysOfWeek' })

                if ($daysNode.Count -ne 1) {
                    & $Refuse -Code 'task.missing-element' -Text (
                        "has no $where/$($spec.Schedule)/DaysOfWeek; every scheduled task captured has one")
                }

                $namesArgs = @{
                    Node   = $daysNode[0]
                    Path   = "$where/$($spec.Schedule)/DaysOfWeek"
                    Name   = $script:PreferenceScheduledTaskDay
                    Refuse = $Refuse
                }
                $trigger[$field] = & $script:PreferenceScheduledTaskHeldNames @namesArgs
            }
            'monthOfYear' {
                $scheduleNode = $children[$spec.Schedule]
                $monthsNode = @($scheduleNode.Child | Where-Object -FilterScript { $_.Name -ceq 'Months' })

                if ($monthsNode.Count -ne 1) {
                    & $Refuse -Code 'task.missing-element' -Text (
                        "has no $where/$($spec.Schedule)/Months; every scheduled task captured has one")
                }

                $namesArgs = @{
                    Node   = $monthsNode[0]
                    Path   = "$where/$($spec.Schedule)/Months"
                    Name   = $script:PreferenceScheduledTaskMonth
                    Refuse = $Refuse
                }
                $trigger[$field] = & $script:PreferenceScheduledTaskHeldNames @namesArgs
            }
            'daysOfMonth' {
                $found = & $inner -Element 'ScheduleByMonth' -Required @('DaysOfMonth', 'Months')
                $days = & $numbers -Of $found -Element 'ScheduleByMonth' -Name 'DaysOfMonth' -Item 'Day' -High 31
                $trigger[$field] = $days.Number
                $trigger['runOnLastDayOfMonth'] = $days.Last
            }
            'weeksOfMonth' {
                $element = 'ScheduleByMonthDayOfWeek'
                $found = & $inner -Element $element -Required @('Weeks', 'DaysOfWeek', 'Months')
                $weeks = & $numbers -Of $found -Element $element -Name 'Weeks' -Item 'Week' -High 4
                $trigger[$field] = $weeks.Number
                $trigger['runOnLastWeekOfMonth'] = $weeks.Last
            }
        }
    }

    $ordered = [ordered]@{}

    foreach ($name in $script:PreferenceScheduledTaskTriggerHead) {
        $ordered[$name] = $trigger[$name]
    }

    foreach ($name in $spec.Field) {
        $ordered[$name] = $trigger[$name]
    }

    $ordered['executionTimeLimit'] = ''

    if ($children.ContainsKey('ExecutionTimeLimit')) {
        $limitArgs = @{
            Node = $children['ExecutionTimeLimit']; Path = "$where/ExecutionTimeLimit"; Refuse = $Refuse
        }
        $limit = & $script:PreferenceScheduledTaskHeldDuration @limitArgs -Name 'executionTimeLimit'
        $ordered['executionTimeLimit'] = $limit
    }

    $ordered['repetition'] = ''

    if ($children.ContainsKey('Repetition')) {
        $repetitionArgs = @{ Node = $children['Repetition']; Path = "$where/Repetition"; Refuse = $Refuse }
        $ordered['repetition'] = & $script:PreferenceScheduledTaskHeldRepetition @repetitionArgs
    }

    $enabledArgs = @{ Node = $children['Enabled']; Path = "$where/Enabled"; Refuse = $Refuse }
    $ordered['enabled'] = & $script:PreferenceScheduledTaskHeldFlag @enabledArgs
    $ordered
}

# An attribute's value as written, or $null when the node has none.
$script:PreferenceScheduledTaskValue = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $found = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $found = $attribute.Value
        }
    }

    $found
}

# The declared name a stored one has in a table, or $null.
$script:PreferenceScheduledTaskDeclared = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Table, [string]$Stored)

    $found = $null

    foreach ($declared in $Table.Keys) {
        if ($Table[$declared] -ceq $Stored) {
            $found = $declared
        }
    }

    $found
}

# A held principal, as its declaration (decision 175): interactive and s4u name a user, group a
# group, and each a run level.
$script:PreferenceScheduledTaskHeldPrincipal = {
    [CmdletBinding()]
    param ([object]$Node, [scriptblock]$Refuse)

    $path = 'Task/Principals/Principal'
    $principalArgs = @{
        Node      = $Node
        Path      = $path
        Required  = @('RunLevel')
        Optional  = @('UserId', 'LogonType', 'GroupId')
        Attribute = @('id')
        Refuse    = $Refuse
    }
    $children = & $script:PreferenceScheduledTaskChildren @principalArgs
    $id = & $script:PreferenceScheduledTaskValue -Node $Node -Name 'id'

    if ($id -cne 'Author') {
        & $Refuse -Code 'task.principal-id' -Text "has $path id '$id'; every scheduled task captured has Author"
    }

    $read = {
        param ([string]$Element)

        & $script:PreferenceScheduledTaskText -Node $children[$Element] -Path "$path/$Element" -Refuse $Refuse
    }
    $principal = [ordered]@{}

    if ($children.ContainsKey('GroupId')) {
        if ($children.ContainsKey('UserId') -or $children.ContainsKey('LogonType')) {
            & $Refuse -Code 'task.principal-group-mix' -Text (
                "has $path with a GroupId beside a UserId or LogonType, which GPMC does not write")
        }

        $principal['logonType'] = 'group'
        $principal['groupId'] = & $read -Element 'GroupId'
        $account = 'groupId'
    } else {
        foreach ($name in 'UserId', 'LogonType') {
            if (-not $children.ContainsKey($name)) {
                & $Refuse -Code 'task.missing-element' -Text (
                    "has no $path/$name; every scheduled task captured has one or a GroupId")
            }
        }

        $stored = & $read -Element 'LogonType'
        $table = $script:PreferenceScheduledTaskLogonType
        $logonType = & $script:PreferenceScheduledTaskDeclared -Table $table -Stored $stored

        if ($null -eq $logonType -or $logonType -ceq 'group') {
            & $Refuse -Code 'task.logon-type' -Text (
                "has $path/LogonType '$stored', which is not InteractiveToken or S4U; a stored password is " +
                'never managed')
        }

        $principal['logonType'] = $logonType
        $principal['userId'] = & $read -Element 'UserId'
        $account = 'userId'
    }

    $problem = & $script:PreferenceScheduledTaskAccountProblem -Account $principal[$account]

    if ($null -ne $problem) {
        & $Refuse -Code 'task.bad-account' -Text "has $path account '$($principal[$account])', $problem"
    }

    $stored = & $read -Element 'RunLevel'
    $table = $script:PreferenceScheduledTaskRunLevel
    $principal['runLevel'] = & $script:PreferenceScheduledTaskDeclared -Table $table -Stored $stored

    if ($null -eq $principal['runLevel']) {
        & $Refuse -Code 'task.run-level' -Text (
            "has $path/RunLevel '$stored', which is not LeastPrivilege or HighestAvailable")
    }

    $principal
}

# A held Settings, as its declaration; an immediate task's fixed two are checked, not declared
# (decision 178).
$script:PreferenceScheduledTaskHeldSettings = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Kind, [string]$Compatibility, [scriptblock]$Refuse)

    $path = 'Task/Settings'
    $required = @(
        'IdleSettings', 'MultipleInstancesPolicy', 'DisallowStartIfOnBatteries', 'StopIfGoingOnBatteries',
        'AllowHardTerminate', 'AllowStartOnDemand', 'Enabled', 'Hidden', 'ExecutionTimeLimit', 'Priority'
    )
    $optional = @(
        'StartWhenAvailable', 'RunOnlyIfNetworkAvailable', 'RunOnlyIfIdle', 'WakeToRun', 'RestartOnFailure',
        'DeleteExpiredTaskAfter'
    )

    if ($Kind -ceq 'immediate') {
        $required += 'StartWhenAvailable', 'DeleteExpiredTaskAfter'
    }

    $settingsArgs = @{
        Node      = $Node
        Path      = $path
        Required  = $required
        Optional  = $optional
        Attribute = @()
        Refuse    = $Refuse
    }
    $children = & $script:PreferenceScheduledTaskChildren @settingsArgs
    $leaf = $script:PreferenceScheduledTaskText
    $flag = $script:PreferenceScheduledTaskHeldFlag
    $duration = $script:PreferenceScheduledTaskHeldDuration
    $priority = & $leaf -Node $children['Priority'] -Path "$path/Priority" -Refuse $Refuse

    if ($priority -cne '7') {
        & $Refuse -Code 'task.priority' -Text "has $path/Priority '$priority'; GPMC always writes 7"
    }

    $settings = [ordered]@{ compatibility = $Compatibility }

    $all = $script:PreferenceScheduledTaskSetting

    foreach ($name in $all[1..($all.Count - 1)]) {
        $element = $script:PreferenceScheduledTaskFlag[$name]

        if ($null -ne $element) {
            $settings[$name] = $false

            if ($children.ContainsKey($element)) {
                $settings[$name] = & $flag -Node $children[$element] -Path "$path/$element" -Refuse $Refuse
            }
        } elseif ($name -ceq 'deleteExpiredTaskAfter') {
            $settings[$name] = ''

            if ($children.ContainsKey('DeleteExpiredTaskAfter')) {
                $deleteArgs = @{
                    Node = $children['DeleteExpiredTaskAfter']; Path = "$path/DeleteExpiredTaskAfter"
                }
                $settings[$name] = & $duration @deleteArgs -Name $name -Refuse $Refuse
            }
        } elseif ($name -ceq 'executionTimeLimit') {
            $limitArgs = @{ Node = $children['ExecutionTimeLimit']; Path = "$path/ExecutionTimeLimit" }
            $settings[$name] = & $duration @limitArgs -Name $name -Refuse $Refuse
        } elseif ($name -ceq 'idleSettings') {
            $idlePath = "$path/IdleSettings"
            $idleArgs = @{
                Node      = $children['IdleSettings']
                Path      = $idlePath
                Required  = @('Duration', 'WaitTimeout', 'StopOnIdleEnd', 'RestartOnIdle')
                Optional  = @()
                Attribute = @()
                Refuse    = $Refuse
            }
            $idle = & $script:PreferenceScheduledTaskChildren @idleArgs
            $idleHeld = {
                param ([string]$Element, [string]$Field)

                $heldArgs = @{ Node = $idle[$Element]; Path = "$idlePath/$Element"; Refuse = $Refuse }

                if ($Field.Length -gt 0) {
                    & $duration @heldArgs -Name $Field
                } else {
                    & $flag @heldArgs
                }
            }
            $settings[$name] = [ordered]@{
                idleDuration  = & $idleHeld -Element 'Duration' -Field 'idleDuration'
                waitTimeout   = & $idleHeld -Element 'WaitTimeout' -Field 'waitTimeout'
                stopOnIdleEnd = & $idleHeld -Element 'StopOnIdleEnd' -Field ''
                restartOnIdle = & $idleHeld -Element 'RestartOnIdle' -Field ''
            }
        } elseif ($name -ceq 'multipleInstances') {
            $policyArgs = @{ Node = $children['MultipleInstancesPolicy']; Path = "$path/MultipleInstancesPolicy" }
            $stored = & $leaf @policyArgs -Refuse $Refuse
            $table = $script:PreferenceScheduledTaskInstances
            $settings[$name] = & $script:PreferenceScheduledTaskDeclared -Table $table -Stored $stored

            if ($null -eq $settings[$name]) {
                & $Refuse -Code 'task.instances-policy' -Text (
                    "has $path/MultipleInstancesPolicy '$stored', which is not one GPMC writes")
            }
        } elseif ($name -ceq 'restartCount') {
            $settings['restartCount'] = ''
            $settings['restartInterval'] = ''

            if ($children.ContainsKey('RestartOnFailure')) {
                $restartPath = "$path/RestartOnFailure"
                $restartArgs = @{
                    Node      = $children['RestartOnFailure']
                    Path      = $restartPath
                    Required  = @('Interval', 'Count')
                    Optional  = @()
                    Attribute = @()
                    Refuse    = $Refuse
                }
                $restart = & $script:PreferenceScheduledTaskChildren @restartArgs
                $countArgs = @{ Node = $restart['Count']; Path = "$restartPath/Count"; Low = 1; High = 255 }
                $settings['restartCount'] = & $script:PreferenceScheduledTaskHeldNumber @countArgs -Refuse $Refuse
                $intervalArgs = @{
                    Node = $restart['Interval']; Path = "$restartPath/Interval"; Name = 'restartInterval'
                }
                $settings['restartInterval'] = & $duration @intervalArgs -Refuse $Refuse
            }
        }
    }

    if ($Kind -ceq 'immediate') {
        if (-not $settings['startWhenAvailable'] -or $settings['deleteExpiredTaskAfter'] -cne 'PT0S') {
            & $Refuse -Code 'task.immediate-settings' -Text (
                'is an immediate task without StartWhenAvailable true and DeleteExpiredTaskAfter PT0S, which ' +
                'GPMC fixes for one')
        }

        foreach ($name in $script:PreferenceScheduledTaskImmediateFixed) {
            $settings.Remove($name)
        }
    }

    $settings
}

# A held Task, as its declaration (decision 184).
$script:PreferenceScheduledTaskHeldTask = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Kind, [scriptblock]$Refuse)

    $taskArgs = @{
        Node      = $Node
        Path      = 'Task'
        Required  = @('RegistrationInfo', 'Principals', 'Settings', 'Triggers', 'Actions')
        Optional  = @()
        Attribute = @('version')
        Refuse    = $Refuse
    }
    $children = & $script:PreferenceScheduledTaskChildren @taskArgs
    $version = & $script:PreferenceScheduledTaskValue -Node $Node -Name 'version'
    $table = $script:PreferenceScheduledTaskCompatibility
    $compatibility = & $script:PreferenceScheduledTaskDeclared -Table $table -Stored $version

    if ($null -eq $compatibility) {
        & $Refuse -Code 'task.version' -Text "has Task version '$version', which is not 1.2 or 1.3"
    }

    $infoArgs = @{
        Node      = $children['RegistrationInfo']
        Path      = 'Task/RegistrationInfo'
        Required  = @('Author', 'Description')
        Optional  = @()
        Attribute = @()
        Refuse    = $Refuse
    }
    $info = & $script:PreferenceScheduledTaskChildren @infoArgs
    $leaf = $script:PreferenceScheduledTaskText
    $author = & $leaf -Node $info['Author'] -Path 'Task/RegistrationInfo/Author' -Refuse $Refuse
    $description = & $leaf -Node $info['Description'] -Path 'Task/RegistrationInfo/Description' -Refuse $Refuse

    $principalsArgs = @{
        Node      = $children['Principals']
        Path      = 'Task/Principals'
        Required  = @('Principal')
        Optional  = @()
        Attribute = @()
        Refuse    = $Refuse
    }
    $principals = & $script:PreferenceScheduledTaskChildren @principalsArgs
    $principal = & $script:PreferenceScheduledTaskHeldPrincipal -Node $principals['Principal'] -Refuse $Refuse

    $triggersNode = $children['Triggers']

    $hasText = $null -ne $triggersNode.Text -and $triggersNode.Text.Trim().Length -gt 0

    if (@($triggersNode.Attribute).Count -gt 0 -or $hasText) {
        & $Refuse -Code 'task.unexpected-text' -Text (
            'has Task/Triggers with attributes or text, which no scheduled task captured has')
    }

    $triggers = [System.Collections.Generic.List[object]]::new()

    if ($Kind -ceq 'immediate') {
        # Decision 178: an immediate task's one trigger is fixed, now.
        $fixed = @($triggersNode.Child)
        $now = $script:PreferenceScheduledTaskNow
        $isFixed = $fixed.Count -eq 1 -and $fixed[0].Name -ceq 'TimeTrigger' -and
        @($fixed[0].Attribute).Count -eq 0 -and @($fixed[0].Child).Count -eq 3

        if ($isFixed) {
            $expected = @(@('StartBoundary', $now), @('EndBoundary', $now), @('Enabled', 'true'))

            foreach ($one in $expected) {
                $child = @($fixed[0].Child | Where-Object -FilterScript { $_.Name -ceq $one[0] })

                if ($child.Count -ne 1 -or $child[0].Text -cne $one[1] -or @($child[0].Child).Count -gt 0) {
                    $isFixed = $false
                }
            }
        }

        if (-not $isFixed) {
            & $Refuse -Code 'task.immediate-trigger' -Text (
                "is an immediate task with a trigger other than GPMC's fixed one, a TimeTrigger at " +
                "$now")
        }
    } else {
        $index = 0

        foreach ($child in $triggersNode.Child) {
            $index++
            $triggerArgs = @{ Node = $child; Path = "Task/Triggers[$index]"; Refuse = $Refuse }
            $triggers.Add((& $script:PreferenceScheduledTaskHeldTrigger @triggerArgs))
        }
    }

    $actionsNode = $children['Actions']
    $actionsArgs = @{
        Node      = $actionsNode
        Path      = 'Task/Actions'
        Required  = @()
        Optional  = @()
        Attribute = @('Context')
        Refuse    = $Refuse
    }
    $context = & $script:PreferenceScheduledTaskValue -Node $actionsNode -Name 'Context'

    if ($context -cne 'Author') {
        & $Refuse -Code 'task.actions-context' -Text (
            "has Task/Actions Context '$context'; every scheduled task captured has Author")
    }

    $actions = [System.Collections.Generic.List[object]]::new()

    foreach ($child in $actionsNode.Child) {
        if ($child.Name -cin 'SendEmail', 'ShowMessage', 'ComHandler') {
            & $Refuse -Code 'task.action-kind' -Text (
                "holds a $($child.Name) action, which GPOHammer does not manage; only Start a program is " +
                'built')
        }

        if ($child.Name -cne 'Exec') {
            $actionsArgs['Optional'] = @('Exec')
            $null = & $script:PreferenceScheduledTaskChildren @actionsArgs
        }

        $execArgs = @{
            Node      = $child
            Path      = 'Task/Actions/Exec'
            Required  = @('Command')
            Optional  = @('Arguments', 'WorkingDirectory')
            Attribute = @()
            Refuse    = $Refuse
        }
        $exec = & $script:PreferenceScheduledTaskChildren @execArgs
        $action = [ordered]@{ type = 'exec' }

        $fields = @(
            @('execute', 'Command'), @('arguments', 'Arguments'), @('workingDirectory', 'WorkingDirectory')
        )

        foreach ($pair in $fields) {
            $action[$pair[0]] = ''

            if ($exec.ContainsKey($pair[1])) {
                $fieldPath = "Task/Actions/Exec/$($pair[1])"
                $action[$pair[0]] = & $leaf -Node $exec[$pair[1]] -Path $fieldPath -Refuse $Refuse
            }
        }

        if ($action['execute'].Length -eq 0) {
            & $Refuse -Code 'task.empty-command' -Text 'has an empty Task/Actions/Exec/Command'
        }

        $actions.Add($action)
    }

    if ($actions.Count -eq 0) {
        & $Refuse -Code 'task.no-action' -Text 'has no action; every scheduled task captured has one'
    }

    $task = [ordered]@{ description = $description; principal = $principal }

    if ($Kind -ceq 'scheduled') {
        $task['triggers'] = $triggers.ToArray()
    }

    $task['actions'] = $actions.ToArray()
    $settingsArgs = @{
        Node = $children['Settings']; Kind = $Kind; Compatibility = $compatibility; Refuse = $Refuse
    }
    $task['settings'] = & $script:PreferenceScheduledTaskHeldSettings @settingsArgs

    [pscustomobject]@{ Task = $task; Author = $author }
}

# A declared map's keys, each listed and present: refused when it is not a map, or has a key not
# listed or misses one.
$script:PreferenceScheduledTaskMap = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Path, [string[]]$Key, [scriptblock]$Reject)

    if ($Value -isnot [System.Collections.IDictionary]) {
        & $Reject -Text "has $Path '$Value', which is not a map"
    }

    foreach ($one in $Value.Keys) {
        if ([string]$one -cnotin $Key) {
            & $Reject -Text "has $Path.$one, which $Path does not have"
        }
    }

    foreach ($one in $Key) {
        if (-not $Value.Contains($one)) {
            & $Reject -Text "has no $Path.$one; every field is stated"
        }
    }
}

# A declared value checked by kind: text, a flag, a duration or time ('' allowed when Blank), a
# whole number, an account, or a name from a table. Returns the value as held reads give it.
$script:PreferenceScheduledTaskCheck = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Path, [string]$As, [bool]$Blank, [object]$Range, [scriptblock]$Reject)

    $name = @($Path -split '\.')[-1]

    if ($As -ceq 'flag') {
        if ($Value -isnot [bool]) {
            & $Reject -Text "has $Path '$Value', which is not true or false"
        }

        $Value
    } elseif ($As -ceq 'number') {
        $isNumber = ($Value -is [int] -or $Value -is [long]) -and $Value -ge $Range[0] -and $Value -le $Range[1]

        if ($Blank -and $Value -is [string] -and $Value.Length -eq 0) {
            ''
        } elseif (-not $isNumber) {
            & $Reject -Text "has $Path '$Value', which is not a whole number from $($Range[0]) to $($Range[1])"
        } else {
            [int]$Value
        }
    } else {
        if ($Value -isnot [string]) {
            & $Reject -Text "has $Path '$Value', which is not text"
        }

        if ($Value.Length -eq 0 -and $Blank) {
            ''
        } else {
            $problem = switch ($As) {
                'duration' { & $script:PreferenceScheduledTaskDurationProblem -Duration $Value -Name $name }
                'time' {
                    & $script:PreferenceScheduledTaskTimeProblem -Time $Value -Zone ($name -ceq 'endBoundary')
                }
                'account' { & $script:PreferenceScheduledTaskAccountProblem -Account $Value }
                'name' {
                    if ($Value -cnotin @($Range.Keys)) {
                        "which is not $(@($Range.Keys) -join ', ')"
                    }
                }
                'filled' {
                    if ($Value.Length -eq 0) { 'which is empty' }
                }
            }

            if ($null -ne $problem) {
                & $Reject -Text "has $Path '$Value', $problem"
            }

            $Value
        }
    }
}

# A declared list of names from a table, or of numbers to High, each once; Empty allows none.
$script:PreferenceScheduledTaskCheckList = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Path, [object]$Table, [int]$High, [bool]$Empty, [scriptblock]$Reject)

    if ($Value -isnot [System.Collections.IList]) {
        & $Reject -Text "has $Path '$Value', which is not a list"
    }

    $seen = [System.Collections.Generic.List[object]]::new()

    foreach ($one in $Value) {
        $known = if ($null -ne $Table) {
            $one -is [string] -and $one -cin @($Table.Keys)
        } else {
            ($one -is [int] -or $one -is [long]) -and $one -ge 1 -and $one -le $High
        }
        $what = if ($null -ne $Table) { @($Table.Keys) -join ', ' } else { "1 to $High" }

        if (-not $known -or $seen -contains $one) {
            & $Reject -Text "has $Path item '$one', which is not one of $what, each once"
        }

        $seen.Add($(if ($null -ne $Table) { [string]$one } else { [int]$one }))
    }

    if ($seen.Count -eq 0 -and -not $Empty) {
        & $Reject -Text "has an empty $Path; it names one at least"
    }

    Write-Output -InputObject $seen.ToArray() -NoEnumerate
}

# A declared repetition: '' for none, or interval, duration ('' for indefinitely) and
# stopAtDurationEnd.
$script:PreferenceScheduledTaskDeclaredRepetition = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Path, [scriptblock]$Reject)

    if ($Value -is [string] -and $Value.Length -eq 0) {
        ''
    } else {
        $keys = $script:PreferenceScheduledTaskRepetition
        $null = & $script:PreferenceScheduledTaskMap -Value $Value -Path $Path -Key $keys -Reject $Reject
        $check = {
            param ([string]$Name, [string]$As, [bool]$Blank)

            $checkArgs = @{ Value = $Value[$Name]; Path = "$Path.$Name"; As = $As; Blank = $Blank }
            & $script:PreferenceScheduledTaskCheck @checkArgs -Reject $Reject
        }
        [ordered]@{
            interval          = & $check -Name 'interval' -As 'duration'
            duration          = & $check -Name 'duration' -As 'duration' -Blank $true
            stopAtDurationEnd = & $check -Name 'stopAtDurationEnd' -As 'flag'
        }
    }
}

# A declared trigger (decisions 170, 173, 179, 185), in the shape held reads give.
$script:PreferenceScheduledTaskDeclaredTrigger = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Path, [scriptblock]$Reject)

    if ($Value -isnot [System.Collections.IDictionary]) {
        & $Reject -Text "has $Path '$Value', which is not a map"
    }

    $kind = $Value['type']

    if ($kind -isnot [string] -or $kind -cnotin @($script:PreferenceScheduledTaskTrigger.Keys)) {
        & $Reject -Text (
            "has $Path.type '$kind', which is not $(@($script:PreferenceScheduledTaskTrigger.Keys) -join ', ')")
    }

    $spec = $script:PreferenceScheduledTaskTrigger[$kind]
    $keys = @($script:PreferenceScheduledTaskTriggerHead) + @($spec.Field) +
    @($script:PreferenceScheduledTaskTriggerTail)
    $null = & $script:PreferenceScheduledTaskMap -Value $Value -Path $Path -Key $keys -Reject $Reject
    $schedule = $kind -cin $script:PreferenceScheduledTaskScheduleKind
    $check = {
        param ([string]$Name, [string]$As, [bool]$Blank, [object]$Range)

        $checkArgs = @{ Value = $Value[$Name]; Path = "$Path.$Name"; As = $As; Blank = $Blank; Range = $Range }
        & $script:PreferenceScheduledTaskCheck @checkArgs -Reject $Reject
    }
    $list = {
        param ([string]$Name, [object]$Table, [int]$High, [bool]$Empty)

        $listArgs = @{ Value = $Value[$Name]; Path = "$Path.$Name"; Table = $Table; High = $High; Empty = $Empty }
        & $script:PreferenceScheduledTaskCheckList @listArgs -Reject $Reject
    }

    $trigger = [ordered]@{
        type          = $kind
        startBoundary = & $check -Name 'startBoundary' -As 'time' -Blank (-not $schedule)
        endBoundary   = & $check -Name 'endBoundary' -As 'time' -Blank $true
    }

    # Decision 185: GPMC never writes an expiry without a start.
    if ($trigger['endBoundary'].Length -gt 0 -and $trigger['startBoundary'].Length -eq 0) {
        & $Reject -Text (
            "has $Path.endBoundary without a startBoundary, which GPMC never writes")
    }

    foreach ($name in $spec.Field) {
        $trigger[$name] = switch ($name) {
            'randomDelay' { & $check -Name $name -As 'duration' -Blank $true }
            'delay' { & $check -Name $name -As 'duration' -Blank $true }
            'userId' { & $check -Name $name -As 'account' -Blank $true }
            'subscription' { & $check -Name $name -As 'filled' }
            'stateChange' { & $check -Name $name -As 'name' -Range $script:PreferenceScheduledTaskStateChange }
            'daysInterval' { & $check -Name $name -As 'number' -Range @(1, 365) }
            'weeksInterval' { & $check -Name $name -As 'number' -Range @(1, 52) }
            'daysOfWeek' {
                , (& $list -Name $name -Table $script:PreferenceScheduledTaskDay -High 0 -Empty $false)
            }
            'monthOfYear' {
                , (& $list -Name $name -Table $script:PreferenceScheduledTaskMonth -High 0 -Empty $false)
            }
            'daysOfMonth' { , (& $list -Name $name -Table $null -High 31 -Empty $true) }
            'weeksOfMonth' { , (& $list -Name $name -Table $null -High 4 -Empty $true) }
            'runOnLastDayOfMonth' { & $check -Name $name -As 'flag' }
            'runOnLastWeekOfMonth' { & $check -Name $name -As 'flag' }
        }
    }

    foreach ($pair in @(@('daysOfMonth', 'runOnLastDayOfMonth'), @('weeksOfMonth', 'runOnLastWeekOfMonth'))) {
        if ($trigger.Contains($pair[0]) -and @($trigger[$pair[0]]).Count -eq 0 -and -not $trigger[$pair[1]]) {
            & $Reject -Text "has an empty $Path.$($pair[0]) and $($pair[1]) false; it names one at least"
        }
    }

    $trigger['executionTimeLimit'] = & $check -Name 'executionTimeLimit' -As 'duration' -Blank $true
    $repetitionArgs = @{ Value = $Value['repetition']; Path = "$Path.repetition"; Reject = $Reject }
    $trigger['repetition'] = & $script:PreferenceScheduledTaskDeclaredRepetition @repetitionArgs
    $trigger['enabled'] = & $check -Name 'enabled' -As 'flag'
    $trigger
}

# A declared task (decision 184), in the shape held reads give.
$script:PreferenceScheduledTaskDeclaredTask = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Kind, [scriptblock]$Reject)

    $taskKeys = @($script:PreferenceScheduledTaskTaskField | Where-Object -FilterScript {
            $Kind -ceq 'scheduled' -or $_ -cne 'triggers'
        })

    if ($Kind -ceq 'immediate' -and $Value -is [System.Collections.IDictionary] -and $Value.Contains('triggers')) {
        & $Reject -Text (
            'has task.triggers, which an immediate task does not declare: GPMC fixes its trigger')
    }

    $null = & $script:PreferenceScheduledTaskMap -Value $Value -Path 'task' -Key $taskKeys -Reject $Reject
    $check = {
        param ([object]$Of, [string]$Path, [string]$As, [bool]$Blank, [object]$Range)

        $checkArgs = @{ Value = $Of; Path = $Path; As = $As; Blank = $Blank; Range = $Range }
        & $script:PreferenceScheduledTaskCheck @checkArgs -Reject $Reject
    }

    $task = [ordered]@{
        description = & $check -Of $Value['description'] -Path 'task.description' -As 'text' -Blank $true
    }

    $given = $Value['principal']
    $logonType = if ($given -is [System.Collections.IDictionary]) { $given['logonType'] } else { $null }

    if ($logonType -isnot [string] -or $logonType -cnotin @($script:PreferenceScheduledTaskLogonType.Keys)) {
        & $Reject -Text (
            "has task.principal.logonType '$logonType', which is not interactive, s4u or group; a stored " +
            'password is never managed')
    }

    $account = if ($logonType -ceq 'group') { 'groupId' } else { 'userId' }
    $keys = @('logonType', $account, 'runLevel')
    $null = & $script:PreferenceScheduledTaskMap -Value $given -Path 'task.principal' -Key $keys -Reject $Reject
    $task['principal'] = [ordered]@{
        logonType = $logonType
        $account  = & $check -Of $given[$account] -Path "task.principal.$account" -As 'account'
        runLevel  = & $check -Of $given['runLevel'] -Path 'task.principal.runLevel' -As 'name' -Range (
            $script:PreferenceScheduledTaskRunLevel)
    }

    if ($Kind -ceq 'scheduled') {
        $given = $Value['triggers']

        if ($given -isnot [System.Collections.IList]) {
            & $Reject -Text "has task.triggers '$given', which is not a list"
        }

        $triggers = [System.Collections.Generic.List[object]]::new()

        for ($index = 0; $index -lt $given.Count; $index++) {
            $triggerArgs = @{ Value = $given[$index]; Path = "task.triggers[$($index + 1)]"; Reject = $Reject }
            $triggers.Add((& $script:PreferenceScheduledTaskDeclaredTrigger @triggerArgs))
        }

        $task['triggers'] = $triggers.ToArray()
    }

    $given = $Value['actions']

    if ($given -isnot [System.Collections.IList] -or $given.Count -eq 0) {
        & $Reject -Text 'has task.actions that are not a list of one action at least'
    }

    $actions = [System.Collections.Generic.List[object]]::new()

    for ($index = 0; $index -lt $given.Count; $index++) {
        $path = "task.actions[$($index + 1)]"
        $one = $given[$index]
        $type = if ($one -is [System.Collections.IDictionary]) { $one['type'] } else { $null }

        if ($type -cin 'sendEmail', 'showMessage', 'comHandler') {
            & $Reject -Text (
                "has $path.type $type, which GPOHammer does not manage; only exec is built")
        }

        if ($type -cne 'exec') {
            & $Reject -Text "has $path.type '$type', which is not exec"
        }

        $keys = $script:PreferenceScheduledTaskActionField
        $null = & $script:PreferenceScheduledTaskMap -Value $one -Path $path -Key $keys -Reject $Reject
        $field = {
            param ([string]$Name, [string]$As)

            & $check -Of $one[$Name] -Path "$path.$Name" -As $As -Blank ($As -ceq 'text')
        }
        $actions.Add([ordered]@{
                type             = 'exec'
                execute          = & $field -Name 'execute' -As 'filled'
                arguments        = & $field -Name 'arguments' -As 'text'
                workingDirectory = & $field -Name 'workingDirectory' -As 'text'
            })
    }

    $task['actions'] = $actions.ToArray()

    $given = $Value['settings']
    $settingKeys = @($script:PreferenceScheduledTaskSetting | Where-Object -FilterScript {
            $Kind -ceq 'scheduled' -or $_ -cnotin $script:PreferenceScheduledTaskImmediateFixed
        })

    if ($Kind -ceq 'immediate' -and $given -is [System.Collections.IDictionary]) {
        foreach ($name in $script:PreferenceScheduledTaskImmediateFixed) {
            if ($given.Contains($name)) {
                & $Reject -Text (
                    "has task.settings.$name, which an immediate task does not declare: GPMC fixes it")
            }
        }
    }

    $mapArgs = @{ Value = $given; Path = 'task.settings'; Key = $settingKeys; Reject = $Reject }
    $null = & $script:PreferenceScheduledTaskMap @mapArgs
    $settings = [ordered]@{}

    foreach ($name in $settingKeys) {
        $path = "task.settings.$name"

        $settings[$name] = if ($script:PreferenceScheduledTaskFlag.Contains($name)) {
            & $check -Of $given[$name] -Path $path -As 'flag'
        } else {
            switch ($name) {
                'compatibility' {
                    $table = $script:PreferenceScheduledTaskCompatibility
                    & $check -Of $given[$name] -Path $path -As 'name' -Range $table
                }
                'deleteExpiredTaskAfter' { & $check -Of $given[$name] -Path $path -As 'duration' -Blank $true }
                'executionTimeLimit' { & $check -Of $given[$name] -Path $path -As 'duration' }
                'multipleInstances' {
                    $table = $script:PreferenceScheduledTaskInstances
                    & $check -Of $given[$name] -Path $path -As 'name' -Range $table
                }
                'restartCount' {
                    & $check -Of $given[$name] -Path $path -As 'number' -Blank $true -Range @(1, 255)
                }
                'restartInterval' { & $check -Of $given[$name] -Path $path -As 'duration' -Blank $true }
                'idleSettings' {
                    $idle = $given[$name]
                    $idleArgs = @{ Value = $idle; Path = $path; Key = $script:PreferenceScheduledTaskIdle }
                    $null = & $script:PreferenceScheduledTaskMap @idleArgs -Reject $Reject
                    $idleField = {
                        param ([string]$Name, [string]$As)

                        & $check -Of $idle[$Name] -Path "$path.$Name" -As $As
                    }
                    [ordered]@{
                        idleDuration  = & $idleField -Name 'idleDuration' -As 'duration'
                        waitTimeout   = & $idleField -Name 'waitTimeout' -As 'duration'
                        stopOnIdleEnd = & $idleField -Name 'stopOnIdleEnd' -As 'flag'
                        restartOnIdle = & $idleField -Name 'restartOnIdle' -As 'flag'
                    }
                }
            }
        }
    }

    # Decision 180: Task Scheduler sets both restart fields or neither.
    if (($settings['restartCount'] -is [string]) -ne ($settings['restartInterval'].Length -eq 0)) {
        & $Reject -Text (
            'has one of task.settings.restartCount and restartInterval without the other; both are set or both ' +
            'are empty')
    }

    $task['settings'] = $settings
    $task
}

# A node, for the writer.
$script:PreferenceScheduledTaskElement = {
    [CmdletBinding()]
    param ([string]$Name, [object]$Text, [object[]]$Child, [object[]]$Attribute)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $Name
        Attribute  = @(foreach ($pair in $Attribute) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $pair[0]; Value = $pair[1]
                }
            })
        Text       = $Text
        Child      = @($Child)
    }
}

# A trigger's elements, in the order GPMC writes a new one's (probe stages 2, 3, 6 and 9).
$script:PreferenceScheduledTaskTriggerNode = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Trigger)

    $element = $script:PreferenceScheduledTaskElement
    $spec = $script:PreferenceScheduledTaskTrigger[$Trigger['type']]
    $leaf = {
        param ([string]$Name, [object]$Text)

        if ($null -ne $Text -and ([string]$Text).Length -gt 0) {
            & $element -Name $Name -Text ([string]$Text) -Child @() -Attribute @()
        }
    }
    $flag = {
        param ([string]$Name, [bool]$Value)

        & $element -Name $Name -Text $(if ($Value) { 'true' } else { 'false' }) -Child @() -Attribute @()
    }
    $named = {
        param ([string]$Name, [System.Collections.IDictionary]$Table, [object[]]$Value)

        $children = @(foreach ($declared in $Table.Keys) {
                if ($declared -cin $Value) {
                    & $element -Name $Table[$declared] -Text $null -Child @() -Attribute @()
                }
            })
        & $element -Name $Name -Text $null -Child $children -Attribute @()
    }
    $numbered = {
        param ([string]$Name, [string]$Item, [object[]]$Value, [bool]$Last)

        $sorted = [System.Collections.Generic.List[int]]::new()

        foreach ($one in $Value) {
            $sorted.Add([int]$one)
        }

        $sorted.Sort()
        $children = @(foreach ($one in $sorted) {
                & $element -Name $Item -Text ([string]$one) -Child @() -Attribute @()
            }
            if ($Last) {
                & $element -Name $Item -Text 'Last' -Child @() -Attribute @()
            })
        & $element -Name $Name -Text $null -Child $children -Attribute @()
    }
    $tail = {
        & $leaf -Name 'ExecutionTimeLimit' -Text $Trigger['executionTimeLimit']
        $repetition = $Trigger['repetition']

        if ($repetition -is [System.Collections.IDictionary]) {
            $repeat = @(
                & $leaf -Name 'Interval' -Text $repetition['interval']
                & $leaf -Name 'Duration' -Text $repetition['duration']
                & $flag -Name 'StopAtDurationEnd' -Value $repetition['stopAtDurationEnd']
            )
            & $element -Name 'Repetition' -Text $null -Child $repeat -Attribute @()
        }
    }

    $day = $script:PreferenceScheduledTaskDay
    $month = $script:PreferenceScheduledTaskMonth
    $children = if ($Trigger['type'] -cin $script:PreferenceScheduledTaskScheduleKind) {
        @(
            & $leaf -Name 'StartBoundary' -Text $Trigger['startBoundary']
            & $flag -Name 'Enabled' -Value $Trigger['enabled']

            switch ($Trigger['type']) {
                'daily' {
                    $interval = & $leaf -Name 'DaysInterval' -Text $Trigger['daysInterval']
                    & $element -Name 'ScheduleByDay' -Text $null -Child @($interval) -Attribute @()
                }
                'weekly' {
                    $week = @(
                        & $leaf -Name 'WeeksInterval' -Text $Trigger['weeksInterval']
                        & $named -Name 'DaysOfWeek' -Table $day -Value $Trigger['daysOfWeek']
                    )
                    & $element -Name 'ScheduleByWeek' -Text $null -Child $week -Attribute @()
                }
                'monthly' {
                    $schedule = @(
                        $last = $Trigger['runOnLastDayOfMonth']
                        & $numbered -Name 'DaysOfMonth' -Item 'Day' -Value $Trigger['daysOfMonth'] -Last $last
                        & $named -Name 'Months' -Table $month -Value $Trigger['monthOfYear']
                    )
                    & $element -Name 'ScheduleByMonth' -Text $null -Child $schedule -Attribute @()
                }
                'monthlyDOW' {
                    $schedule = @(
                        $last = $Trigger['runOnLastWeekOfMonth']
                        & $numbered -Name 'Weeks' -Item 'Week' -Value $Trigger['weeksOfMonth'] -Last $last
                        & $named -Name 'DaysOfWeek' -Table $day -Value $Trigger['daysOfWeek']
                        & $named -Name 'Months' -Table $month -Value $Trigger['monthOfYear']
                    )
                    & $element -Name 'ScheduleByMonthDayOfWeek' -Text $null -Child $schedule -Attribute @()
                }
            }

            & $leaf -Name 'RandomDelay' -Text $Trigger['randomDelay']
            & $tail
            & $leaf -Name 'EndBoundary' -Text $Trigger['endBoundary']
        )
    } else {
        $stateChange = $null

        if ($Trigger.Contains('stateChange')) {
            $stateChange = $script:PreferenceScheduledTaskStateChange[$Trigger['stateChange']]
        }

        @(
            & $flag -Name 'Enabled' -Value $Trigger['enabled']
            & $leaf -Name 'StateChange' -Text $stateChange
            & $leaf -Name 'Subscription' -Text $(
                if ($Trigger.Contains('subscription')) { $Trigger['subscription'] })
            & $leaf -Name 'UserId' -Text $(if ($Trigger.Contains('userId')) { $Trigger['userId'] })
            & $leaf -Name 'Delay' -Text $(if ($Trigger.Contains('delay')) { $Trigger['delay'] })
            & $tail
            & $leaf -Name 'StartBoundary' -Text $Trigger['startBoundary']
            & $leaf -Name 'EndBoundary' -Text $Trigger['endBoundary']
        )
    }

    & $element -Name $spec.Element -Text $null -Child $children -Attribute @()
}

# A new TaskV2 or ImmediateTaskV2 item for a declared task, stamped as GPMC stamps an item it saves,
# in the order GPMC writes a new task's elements (probe stages 1 to 9), Author the run account
# (decision 177). A delete states no task (decision 188): it keeps the Properties of the first held
# task of its kind and name, as GPMC's flip to Delete does (probe stage 16), else takes a-delete's.
$script:PreferenceScheduledTaskNode = {
    [CmdletBinding()]
    param ([object]$ScheduledTask, [string]$Uid, [string]$Changed, [string]$Author, [object[]]$Held = @())

    $element = $script:PreferenceScheduledTaskElement
    $kindName = $script:PreferenceScheduledTaskKind[$ScheduledTask.Type]
    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceScheduledTaskType
            })[0].items | Where-Object -FilterScript { $_.element -ceq $kindName })[0]
    $action = @($script:PreferenceScheduledTaskAction | Where-Object -FilterScript {
            $_.Name -ceq $ScheduledTask.Action
        })[0]
    $task = $ScheduledTask.Task
    $keptProperties = $null

    if ($ScheduledTask.Action -ceq 'delete') {
        $source = @($Held | Where-Object -FilterScript {
                $_.Type -ceq $ScheduledTask.Type -and $_.Name -ceq $ScheduledTask.Name
            })

        if ($source.Count -gt 0) {
            $task = $source[0].Task
            $keptProperties = @($source[0].Item.Node.Child | Where-Object -FilterScript {
                    $_.Name -ceq 'Properties'
                })[0]
        } else {
            $task = & $script:PreferenceScheduledTaskDeleteTask
        }
    }

    $settings = $task['settings']
    $principal = $task['principal']
    $immediate = $ScheduledTask.Type -ceq 'immediate'
    $leaf = {
        param ([string]$Name, [object]$Text)

        & $element -Name $Name -Text ([string]$Text) -Child @() -Attribute @()
    }
    $flag = {
        param ([string]$Name, [bool]$Value)

        & $leaf -Name $Name -Text $(if ($Value) { 'true' } else { 'false' })
    }

    $itemAttributes = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in @(
            @('clsid', $kind.clsid), @('name', $ScheduledTask.Name), @('image', $action.Image),
            @('changed', $Changed), @('uid', $Uid))) {
        $itemAttributes.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $pair[0]; Value = $pair[1]
            })
    }

    foreach ($one in @(& $script:PreferenceFileEngineCommonAttribute -Item $ScheduledTask)) {
        $itemAttributes.Add($one)
    }

    $account = if ($principal['logonType'] -ceq 'group') { $principal['groupId'] } else { $principal['userId'] }
    $wrapperLogon = $script:PreferenceScheduledTaskLogonType[$principal['logonType']]

    if ($principal['logonType'] -ceq 'group') {
        $wrapperLogon = $script:PreferenceScheduledTaskGroupLogon
    }

    $runLevel = & $leaf -Name 'RunLevel' -Text $script:PreferenceScheduledTaskRunLevel[$principal['runLevel']]
    $principalChildren = if ($principal['logonType'] -ceq 'group') {
        @($runLevel, (& $leaf -Name 'GroupId' -Text $account))
    } else {
        @(
            (& $leaf -Name 'UserId' -Text $account),
            (& $leaf -Name 'LogonType' -Text $wrapperLogon),
            $runLevel
        )
    }

    $description = if ($task['description'].Length -gt 0) { $task['description'] } else { $null }
    $registration = & $element -Name 'RegistrationInfo' -Text $null -Child @(
        (& $leaf -Name 'Author' -Text $Author),
        (& $element -Name 'Description' -Text $description -Child @() -Attribute @())
    ) -Attribute @()
    $principals = & $element -Name 'Principals' -Text $null -Child @(
        (& $element -Name 'Principal' -Text $null -Child $principalChildren -Attribute @(, @('id', 'Author')))
    ) -Attribute @()

    $settingChildren = @{}
    $idle = $settings['idleSettings']
    $settingChildren['IdleSettings'] = & $element -Name 'IdleSettings' -Text $null -Child @(
        (& $leaf -Name 'Duration' -Text $idle['idleDuration']),
        (& $leaf -Name 'WaitTimeout' -Text $idle['waitTimeout']),
        (& $flag -Name 'StopOnIdleEnd' -Value $idle['stopOnIdleEnd']),
        (& $flag -Name 'RestartOnIdle' -Value $idle['restartOnIdle'])
    ) -Attribute @()
    $instances = $script:PreferenceScheduledTaskInstances[$settings['multipleInstances']]
    $settingChildren['MultipleInstancesPolicy'] = & $leaf -Name 'MultipleInstancesPolicy' -Text $instances

    foreach ($name in $script:PreferenceScheduledTaskFlag.Keys) {
        $stored = $script:PreferenceScheduledTaskFlag[$name]

        if ($settings.Contains($name)) {
            # GPMC leaves an immediate task's greyed conditions out unless they are ticked (probe stage 7).
            $optional = $name -cin $script:PreferenceScheduledTaskOptionalFlag

            if (-not $immediate -or -not $optional -or $settings[$name]) {
                $settingChildren[$stored] = & $flag -Name $stored -Value $settings[$name]
            }
        }
    }

    $limit = $settings['executionTimeLimit']
    $settingChildren['ExecutionTimeLimit'] = & $leaf -Name 'ExecutionTimeLimit' -Text $limit
    $settingChildren['Priority'] = & $leaf -Name 'Priority' -Text '7'

    if ($settings['restartInterval'].Length -gt 0) {
        $settingChildren['RestartOnFailure'] = & $element -Name 'RestartOnFailure' -Text $null -Child @(
            (& $leaf -Name 'Interval' -Text $settings['restartInterval']),
            (& $leaf -Name 'Count' -Text $settings['restartCount'])
        ) -Attribute @()
    }

    if ($immediate) {
        $settingChildren['StartWhenAvailable'] = & $flag -Name 'StartWhenAvailable' -Value $true
        $settingChildren['DeleteExpiredTaskAfter'] = & $leaf -Name 'DeleteExpiredTaskAfter' -Text 'PT0S'
    } elseif ($settings['deleteExpiredTaskAfter'].Length -gt 0) {
        $expiry = $settings['deleteExpiredTaskAfter']
        $settingChildren['DeleteExpiredTaskAfter'] = & $leaf -Name 'DeleteExpiredTaskAfter' -Text $expiry
    }

    $ordered = @(foreach ($name in $script:PreferenceScheduledTaskSettingOrder) {
            if ($settingChildren.ContainsKey($name)) {
                $settingChildren[$name]
            }
        })
    $settingsNode = & $element -Name 'Settings' -Text $null -Child $ordered -Attribute @()

    # One trigger is still a list: an if assigned whole would unroll it to its node.
    $triggerChildren = @(if ($immediate) {
            $now = $script:PreferenceScheduledTaskNow
            & $element -Name 'TimeTrigger' -Text $null -Child @(
                (& $leaf -Name 'StartBoundary' -Text $now),
                (& $leaf -Name 'EndBoundary' -Text $now),
                (& $flag -Name 'Enabled' -Value $true)
            ) -Attribute @()
        } else {
            foreach ($trigger in $task['triggers']) {
                & $script:PreferenceScheduledTaskTriggerNode -Trigger $trigger
            }
        })
    $triggersNode = & $element -Name 'Triggers' -Text $null -Child $triggerChildren -Attribute @()

    $actionsNode = & $element -Name 'Actions' -Text $null -Child @(foreach ($one in $task['actions']) {
            $exec = @(
                & $leaf -Name 'Command' -Text $one['execute']

                foreach ($pair in @(@('Arguments', 'arguments'), @('WorkingDirectory', 'workingDirectory'))) {
                    if ($one[$pair[1]].Length -gt 0) {
                        & $leaf -Name $pair[0] -Text $one[$pair[1]]
                    }
                }
            )
            & $element -Name 'Exec' -Text $null -Child $exec -Attribute @()
        }) -Attribute @(, @('Context', 'Author'))

    # GPMC writes an empty Triggers before Settings, a filled one after it (probe stages 1 and 2).
    $taskChildren = if ($triggerChildren.Count -eq 0) {
        @($registration, $principals, $triggersNode, $settingsNode, $actionsNode)
    } else {
        @($registration, $principals, $settingsNode, $triggersNode, $actionsNode)
    }
    $taskNode = & $element -Name 'Task' -Text $null -Child $taskChildren -Attribute @(
        , @('version', $script:PreferenceScheduledTaskCompatibility[$settings['compatibility']]))

    $propertyValues = @{
        action    = $action.Code
        name      = $ScheduledTask.Name
        runAs     = $account
        logonType = $wrapperLogon
    }
    $properties = & $element -Name 'Properties' -Text $null -Child @($taskNode) -Attribute @(
        foreach ($name in $script:PreferenceScheduledTaskProperty) {
            , @($name, $propertyValues[$name])
        })

    if ($null -ne $keptProperties) {
        $properties = $keptProperties.PSObject.Copy()
        $properties.Attribute = @(foreach ($attribute in $keptProperties.Attribute) {
                if ($attribute.Name -ceq 'action') {
                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = 'action'; Value = $action.Code
                    }
                } else {
                    $attribute
                }
            })
    }

    $children = [System.Collections.Generic.List[object]]::new()
    $children.Add($properties)

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $ScheduledTask.Target -RunOnceId $runOnceId

    if ($null -ne $filters) {
        $children.Add($filters)
    }

    $node = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $kind.element
        Attribute  = $itemAttributes.ToArray()
        Text       = $null
        Child      = $children.ToArray()
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $ScheduledTask.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $ScheduledTask.Name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}

# An account holding a preference variable, such as the XP conversion's '%LogonDomain%\%LogonUser%',
# is expanded by the client when the task registers, so plan does not look it up (decision 545).
$script:PreferenceScheduledTaskVariable = '%[A-Za-z]+%'

# Every account name a GPO definition's content declares in scheduled tasks, for plan's lookup
# (decision 174): each principal's userId and groupId and each trigger's userId. Read leniently,
# since load refuses what is malformed; a delete declares no task (decision 188).
$script:PreferenceScheduledTaskDeclaredAccount = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]

    foreach ($side in 'computer', 'user') {
        $block = $Content[$side]
        $preferences = if ($block -is $map) { $block['preferences'] } else { $null }
        $entries = if ($preferences -is $map) { $preferences['scheduledTasks'] } else { $null }

        foreach ($entry in @($entries)) {
            $task = if ($entry -is $map) { $entry['task'] } else { $null }

            if ($task -is $map) {
                $holders = [System.Collections.Generic.List[object]]::new()
                $holders.Add($task['principal'])

                foreach ($trigger in @($task['triggers'])) {
                    $holders.Add($trigger)
                }

                foreach ($holder in $holders) {
                    foreach ($field in $script:PreferenceScheduledTaskAccountField) {
                        $account = if ($holder -is $map) { $holder[$field] } else { $null }

                        if ($account -is [string] -and $account.Length -gt 0 -and
                            $account -notmatch $script:PreferenceScheduledTaskVariable) {
                            $account
                        }
                    }
                }
            }
        }
    }
}

# Decision 174 on a side's declared tasks: each account a task names must resolve to an account, or
# a client fails to register the task on every targeted machine, invisibly.
$script:PreferenceScheduledTaskAccountCheck = {
    [CmdletBinding()]
    param ([object[]]$ScheduledTask, [System.Collections.IDictionary]$NtAccountSid, [string]$Part)

    $adr = $script:PreferenceScheduledTaskAdr

    foreach ($one in $ScheduledTask) {
        if ($null -ne $one.Task) {
            $principal = $one.Task['principal']
            $named = [System.Collections.Generic.List[object]]::new()
            $principalField = if ($principal['logonType'] -ceq 'group') { 'groupId' } else { 'userId' }
            $named.Add(@("principal $principalField", $principal[$principalField]))

            # An immediate task has no triggers.
            $triggers = @(if ($one.Task.Contains('triggers')) { $one.Task['triggers'] })

            for ($index = 0; $index -lt $triggers.Count; $index++) {
                $trigger = $triggers[$index]

                if ($trigger.Contains('userId')) {
                    $named.Add(@("triggers[$index] userId", $trigger['userId']))
                }
            }

            foreach ($pair in $named) {
                $account = $pair[1]

                if (-not [string]::IsNullOrEmpty($account) -and
                    $account -notmatch $script:PreferenceScheduledTaskVariable) {
                    if (-not $NtAccountSid.Contains($account)) {
                        $text = "No SID lookup result for '$account'"
                        throw [GpoHammerException]::new($text, 'Precondition', $adr, 'task.no-lookup', $null)
                    }

                    if ($null -eq $NtAccountSid[$account]) {
                        $text = "$Part[$($one.Position)] '$($one.Name)': $($pair[0]) '$account' resolves to no" +
                        ' account; a client could not register the task'
                        throw [GpoHammerException]::new($text, 'Precondition', $adr, 'task.account-no-sid', $null)
                    }
                }
            }
        }
    }
}

# Windows XP forms (decision 534): a Task or ImmediateTask item is read as the Windows 7 task it
# converts to, disabled, under a name of its own. Each element's captured attributes, and the words
# GPMC's XP dialog stores, are here.
$script:PreferenceScheduledTaskXpPrefix = 'Migrated XP - '
$script:PreferenceScheduledTaskXpAccount = '%LogonDomain%\%LogonUser%'
$script:PreferenceScheduledTaskXpIdleDuration = 'PT5M'
$script:PreferenceScheduledTaskXpProperty = @(
    'action', 'name', 'appName', 'args', 'startIn', 'comment', 'enabled', 'deleteWhenDone', 'maxRunTime',
    'startOnlyIfIdle', 'idleMinutes', 'deadlineMinutes', 'stopOnIdleEnd', 'noStartIfOnBatteries',
    'stopIfGoingOnBatteries', 'systemRequired'
)
# What an immediate task's Properties does not have: no action, no enabled, no delete when done.
$script:PreferenceScheduledTaskXpImmediateAbsent = @('action', 'enabled', 'deleteWhenDone')
$script:PreferenceScheduledTaskXpTriggerAttribute = @(
    'type', 'startHour', 'startMinutes', 'beginYear', 'beginMonth', 'beginDay', 'hasEndDate', 'endYear',
    'endMonth', 'endDay', 'repeatTask', 'minutesInterval', 'repeatUnit', 'minutesDuration',
    'killAtDurationEnd', 'interval', 'days', 'months', 'week', 'idleMinute'
)
# A trigger's type as stored, and the declared kind it converts to (MONTHLY with a week is monthlyDOW).
$script:PreferenceScheduledTaskXpType = [ordered]@{
    DAILY = 'daily'; WEEKLY = 'weekly'; MONTHLY = 'monthly'; ONCE = 'time'; STARTUP = 'boot'; LOGON = 'logon'
    IDLE = 'idle'
}
# The bits of a weekly schedule's days, from Sunday = 1; the months' bits run from January = 1.
$script:PreferenceScheduledTaskXpDayBit = @(
    'sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'
)
# A monthly schedule's week words captured: FIRST and LAST (the weeks, as Task Scheduler's numbers).
$script:PreferenceScheduledTaskXpWeek = @('FIRST', 'LAST')
$script:PreferenceScheduledTaskXpRepeatUnit = @('MINUTES', 'HOURS')
# The hidden OS filter an XP Immediate Task carries: the three Windows versions it runs on.
$script:PreferenceScheduledTaskXpHiddenVersion = @('XP', '2K3', '2K3R2')

# A whole number attribute from Low to High, written as digits (leading zeros allowed: GPMC pads), or
# $null when it is absent and not Needed.
$script:PreferenceScheduledTaskXpWhole = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [string]$Field, [long]$Low, [long]$High, [bool]$Needed,
        [scriptblock]$Refuse)

    $held = & $script:PreferenceScheduledTaskValue -Node $Node -Name $Field

    if ($null -eq $held -and $Needed) {
        & $Refuse -Code 'task.xp-missing-field' -Text (
            "has $Path with no $Field, which every Windows XP item captured has")
    }

    if ($null -ne $held) {
        if ($held -cnotmatch '^[0-9]{1,10}$' -or [long]$held -lt $Low -or [long]$held -gt $High) {
            & $Refuse -Code 'task.xp-not-number' -Text (
                "has $Path $Field '$held', which is not a whole number from $Low to $High")
        }

        [long]$held
    }
}

# A 0-or-1 attribute as true or false; absent is Default.
$script:PreferenceScheduledTaskXpFlag = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Path, [string]$Field, [bool]$Default, [scriptblock]$Refuse)

    $held = & $script:PreferenceScheduledTaskValue -Node $Node -Name $Field

    if ($null -ne $held -and $held -cnotin '0', '1') {
        & $Refuse -Code 'task.xp-not-flag' -Text "has $Path $Field '$held', which is not 0 or 1"
    }

    if ($null -eq $held) {
        $Default
    } else {
        $held -ceq '1'
    }
}

# A length in seconds as a Task Scheduler duration, in days, hours, minutes and seconds (PT10M, PT1H,
# PT7H45M, P1D), as a GPMC-written value reads.
$script:PreferenceScheduledTaskXpDuration = {
    [CmdletBinding()]
    param ([long]$Seconds)

    $days = [long][math]::Floor($Seconds / 86400)
    $rest = $Seconds - $days * 86400
    $hours = [long][math]::Floor($rest / 3600)
    $minutes = [long][math]::Floor(($rest - $hours * 3600) / 60)
    $left = $rest - $hours * 3600 - $minutes * 60
    $text = 'P'

    if ($days -gt 0) {
        $text += "$($days)D"
    }

    if ($rest -gt 0) {
        $text += 'T'

        if ($hours -gt 0) {
            $text += "$($hours)H"
        }

        if ($minutes -gt 0) {
            $text += "$($minutes)M"
        }

        if ($left -gt 0) {
            $text += "$($left)S"
        }
    } elseif ($days -eq 0) {
        $text = 'PT0S'
    }

    $text
}

# The names whose bit is set in a mask, in the order of the bits.
$script:PreferenceScheduledTaskXpBitName = {
    [CmdletBinding()]
    param ([long]$Mask, [string[]]$Order)

    $names = @(for ($bit = 0; $bit -lt $Order.Count; $bit++) {
            if (($Mask -shr $bit) -band 1) {
                $Order[$bit]
            }
        })
    Write-Output -InputObject $names -NoEnumerate
}

# One XP trigger as its Windows 7 declaration (decision 534 item 3). Only the attributes its type
# uses are read: GPMC's dialog leaves the previous schedule's on the next. Emits the trigger, whether it
# has an end, and an IDLE trigger's idle minutes (dropped, item 7).
$script:PreferenceScheduledTaskXpTrigger = {
    [CmdletBinding()]
    param ([object]$Node, [int]$Index, [scriptblock]$Refuse)

    $path = "Properties/Triggers/Trigger[$Index]"
    $shapeArgs = @{
        Node      = $Node
        Path      = $path
        Required  = @()
        Optional  = @()
        Attribute = $script:PreferenceScheduledTaskXpTriggerAttribute
        Refuse    = $Refuse
    }
    $null = & $script:PreferenceScheduledTaskChildren @shapeArgs
    $word = & $script:PreferenceScheduledTaskValue -Node $Node -Name 'type'
    $kind = $null

    foreach ($stored in $script:PreferenceScheduledTaskXpType.get_Keys()) {
        if ($stored -ceq $word) {
            $kind = $script:PreferenceScheduledTaskXpType[$stored]
        }
    }

    if ($null -eq $kind) {
        & $Refuse -Code 'task.xp-schedule-type' -Text (
            "has $path type '$word', which is not DAILY, WEEKLY, MONTHLY, ONCE, STARTUP, LOGON or IDLE")
    }

    $whole = {
        param ([string]$Field, [long]$Low, [long]$High)

        $wholeArgs = @{ Node = $Node; Path = $path; Field = $Field; Low = $Low; High = $High; Refuse = $Refuse }
        & $script:PreferenceScheduledTaskXpWhole @wholeArgs -Needed $true
    }
    $flag = {
        param ([string]$Field)

        $flagArgs = @{ Node = $Node; Path = $path; Field = $Field; Default = $false; Refuse = $Refuse }
        & $script:PreferenceScheduledTaskXpFlag @flagArgs
    }
    $stamp = {
        param ([string]$Clock)

        $year = & $whole -Field "$($Clock)Year" -Low 1601 -High 9999
        $month = & $whole -Field "$($Clock)Month" -Low 1 -High 12
        $day = & $whole -Field "$($Clock)Day" -Low 1 -High 31
        $time = '23:59:59'

        if ($Clock -ceq 'begin') {
            $hour = & $whole -Field 'startHour' -Low 0 -High 23
            $minute = & $whole -Field 'startMinutes' -Low 0 -High 59
            $time = '{0:D2}:{1:D2}:00' -f $hour, $minute
        }

        $text = '{0:D4}-{1:D2}-{2:D2}T{3}' -f $year, $month, $day, $time
        $problem = & $script:PreferenceScheduledTaskTimeProblem -Time $text -Zone $false

        if ($null -ne $problem) {
            & $Refuse -Code 'task.xp-bad-date' -Text "has $path $Clock date '$text', $problem"
        }

        $text
    }

    $start = & $stamp -Clock 'begin'
    $hasEnd = & $flag -Field 'hasEndDate'
    $end = ''

    if ($hasEnd) {
        $end = & $stamp -Clock 'end'
    }

    $repetition = ''

    if (& $flag -Field 'repeatTask') {
        $unit = & $script:PreferenceScheduledTaskValue -Node $Node -Name 'repeatUnit'

        if ($unit -cnotin $script:PreferenceScheduledTaskXpRepeatUnit) {
            & $Refuse -Code 'task.xp-repeat-unit' -Text (
                "has $path repeatUnit '$unit', which is not MINUTES or HOURS")
        }

        # Intervals and durations are in minutes whatever repeatUnit says (probe stage 4).
        $every = & $whole -Field 'minutesInterval' -Low 1 -High 99999999
        $lasts = & $whole -Field 'minutesDuration' -Low 1 -High 99999999
        $repetition = [ordered]@{
            interval          = & $script:PreferenceScheduledTaskXpDuration -Seconds ($every * 60)
            duration          = & $script:PreferenceScheduledTaskXpDuration -Seconds ($lasts * 60)
            stopAtDurationEnd = & $flag -Field 'killAtDurationEnd'
        }

        foreach ($field in 'interval', 'duration') {
            $problem = & $script:PreferenceScheduledTaskDurationProblem -Duration $repetition[$field] -Name $field

            if ($null -ne $problem) {
                & $Refuse -Code 'task.xp-repeat-value' -Text (
                    "has $path repeat $field '$($repetition[$field])', $problem")
            }
        }
    }

    $more = @{}
    $idle = $null

    if ($kind -ceq 'daily') {
        $more['daysInterval'] = [int](& $whole -Field 'interval' -Low 1 -High 365)
    } elseif ($kind -ceq 'weekly') {
        $more['weeksInterval'] = [int](& $whole -Field 'interval' -Low 1 -High 52)
        $mask = & $whole -Field 'days' -Low 1 -High 127
        $more['daysOfWeek'] = & $script:PreferenceScheduledTaskXpBitName -Mask $mask -Order (
            $script:PreferenceScheduledTaskXpDayBit)
    } elseif ($kind -ceq 'monthly') {
        $monthMask = & $whole -Field 'months' -Low 1 -High 4095
        $more['monthOfYear'] = & $script:PreferenceScheduledTaskXpBitName -Mask $monthMask -Order (
            @($script:PreferenceScheduledTaskMonth.get_Keys()))
        $week = & $script:PreferenceScheduledTaskValue -Node $Node -Name 'week'

        if ($null -ne $week) {
            # Monthly on a weekday: week FIRST or LAST, and days names the weekday.
            $kind = 'monthlyDOW'

            if ($week -cnotin $script:PreferenceScheduledTaskXpWeek) {
                & $Refuse -Code 'task.xp-week' -Text "has $path week '$week', which is not FIRST or LAST"
            }

            $dayName = [string](& $script:PreferenceScheduledTaskValue -Node $Node -Name 'days')

            if ($dayName -cnotmatch '^[A-Z]+$' -or $dayName.ToLowerInvariant() -cnotin
                $script:PreferenceScheduledTaskXpDayBit) {
                & $Refuse -Code 'task.xp-day-name' -Text (
                    "has $path days '$dayName', which is not a day name such as MONDAY")
            }

            $more['daysOfWeek'] = [object[]]@($dayName.ToLowerInvariant())
            $more['weeksOfMonth'] = [object[]]@(if ($week -ceq 'FIRST') { 1 })
            $more['runOnLastWeekOfMonth'] = $week -ceq 'LAST'
        } else {
            $dayMask = & $whole -Field 'days' -Low 1 -High 2147483647
            $more['daysOfMonth'] = [object[]]@(for ($day = 1; $day -le 31; $day++) {
                    if (($dayMask -shr ($day - 1)) -band 1) {
                        $day
                    }
                })
            $more['runOnLastDayOfMonth'] = $false
        }
    } elseif ($kind -ceq 'idle') {
        $idleArgs = @{ Node = $Node; Path = $path; Field = 'idleMinute'; Low = 1; High = 99999999 }
        $idle = & $script:PreferenceScheduledTaskXpWhole @idleArgs -Needed $false -Refuse $Refuse
    }

    $trigger = [ordered]@{ type = $kind; startBoundary = $start; endBoundary = $end }

    foreach ($field in $script:PreferenceScheduledTaskTrigger[$kind].Field) {
        if ($more.ContainsKey($field)) {
            $trigger[$field] = $more[$field]
        } else {
            $trigger[$field] = ''
        }
    }

    $trigger['executionTimeLimit'] = ''
    $trigger['repetition'] = $repetition
    $trigger['enabled'] = $true

    [pscustomobject]@{ Trigger = $trigger; HasEnd = $hasEnd; IdleMinute = $idle }
}

# The Settings tab of an XP item, laid over the Windows 7 defaults in Settings (decision 534 items 3, 6
# and 7): the task is disabled, no limit unless maxRunTime says, a battery flag absent is 1 and every
# other absent flag 0. Emits what the conversion drops, as the text of its note.
$script:PreferenceScheduledTaskXpSettings = {
    [CmdletBinding()]
    param ([object]$Node, [System.Collections.IDictionary]$Settings, [bool]$Immediate, [bool]$HasEnd,
        [scriptblock]$Refuse)

    $path = 'Properties'
    $flag = {
        param ([string]$Field, [bool]$Default)

        $flagArgs = @{ Node = $Node; Path = $path; Field = $Field; Default = $Default; Refuse = $Refuse }
        & $script:PreferenceScheduledTaskXpFlag @flagArgs
    }
    # Minutes as a duration, or nothing when absent. One minute is Task Scheduler's least, so no range check.
    $minutes = {
        param ([string]$Field)

        $wholeArgs = @{
            Node = $Node; Path = $path; Field = $Field; Low = 1; High = 99999999; Needed = $false; Refuse = $Refuse
        }
        $held = & $script:PreferenceScheduledTaskXpWhole @wholeArgs

        if ($null -ne $held) {
            & $script:PreferenceScheduledTaskXpDuration -Seconds ($held * 60)
        }
    }

    $Settings['enabled'] = $false
    $Settings['executionTimeLimit'] = 'PT0S'
    $limitArgs = @{
        Node = $Node; Path = $path; Field = 'maxRunTime'; Low = 0; High = 9999999999; Needed = $false
        Refuse = $Refuse
    }
    $limit = & $script:PreferenceScheduledTaskXpWhole @limitArgs

    if ($null -ne $limit) {
        if ($limit % 1000 -ne 0) {
            & $Refuse -Code 'task.xp-max-run-time' -Text (
                "has $path maxRunTime '$limit', which is not a whole number of seconds in milliseconds")
        }

        $Settings['executionTimeLimit'] = & $script:PreferenceScheduledTaskXpDuration -Seconds ($limit / 1000)
    }

    $Settings['runOnlyIfIdle'] = & $flag -Field 'startOnlyIfIdle' -Default $false
    $idle = $Settings['idleSettings']
    $duration = & $minutes -Field 'idleMinutes'

    if ($null -ne $duration) {
        $idle['idleDuration'] = $duration
    }

    $timeout = & $minutes -Field 'deadlineMinutes'

    if ($null -ne $timeout) {
        $idle['waitTimeout'] = $timeout
    }

    $idle['stopOnIdleEnd'] = & $flag -Field 'stopOnIdleEnd' -Default $false
    $Settings['disallowStartIfOnBatteries'] = & $flag -Field 'noStartIfOnBatteries' -Default $true
    $Settings['stopIfGoingOnBatteries'] = & $flag -Field 'stopIfGoingOnBatteries' -Default $true
    $Settings['wakeToRun'] = & $flag -Field 'systemRequired' -Default $false

    if (-not $Immediate -and (& $flag -Field 'deleteWhenDone' -Default $false)) {
        if ($HasEnd) {
            $Settings['deleteExpiredTaskAfter'] = 'PT0S'
        } else {
            'its delete-when-done is dropped: no schedule has an end date, and Task Scheduler 2.0 refuses one ' +
            'without'
        }
    }
}

# Whether a node is the hidden FilterCollection an XP Immediate Task carries: hidden, AND, not off,
# holding exactly the three FilterOs rows (NT; XP, 2K3, 2K3R2; the second and third OR).
$script:PreferenceScheduledTaskXpHiddenFilterIs = {
    [CmdletBinding()]
    param ([object]$Node)

    $is = {
        param ([object]$Of, [string]$Name, [System.Collections.IDictionary]$Expected)

        $same = $Of.Name -ceq $Name -and @($Of.Attribute).Count -eq $Expected.Count

        foreach ($key in $Expected.get_Keys()) {
            if ((& $script:PreferenceScheduledTaskValue -Node $Of -Name $key) -cne $Expected[$key]) {
                $same = $false
            }
        }

        $same
    }
    $rows = @($Node.Child)
    $versions = $script:PreferenceScheduledTaskXpHiddenVersion
    $collection = @{ hidden = '1'; bool = 'AND'; not = '0' }
    $same = (& $is -Of $Node -Name 'FilterCollection' -Expected $collection) -and $rows.Count -eq $versions.Count

    for ($row = 0; $same -and $row -lt $versions.Count; $row++) {
        $join = if ($row -eq 0) { 'AND' } else { 'OR' }
        $expected = @{
            hidden = '1'; not = '0'; bool = $join; class = 'NT'; version = $versions[$row]; type = 'NE'
            edition = 'NE'; sp = 'NE'
        }
        $same = (& $is -Of $rows[$row] -Name 'FilterOs' -Expected $expected) -and @($rows[$row].Child).Count -eq 0
    }

    $same
}

# A Windows XP Task or ImmediateTask item, read as the Windows 7 task it converts to (decision 534):
# refused by name for a Delete, a runAs, a cpassword and anything no capture holds; otherwise the
# Windows 7 default of its side with the item's fields laid over it, settings.enabled false, and
# Converted saying what the conversion changes. Emits the GpoHammer.PreferenceScheduledTask.
$script:PreferenceScheduledTaskXpItem = {
    [CmdletBinding()]
    param ([object]$Item, [string]$Side, [string]$Where, [scriptblock]$Refuse,
        [System.Collections.IDictionary]$NtAccountName)

    $node = $Item.Node
    $immediate = $Item.Kind -ceq 'ImmediateTask'
    $taskKind = if ($immediate) { 'immediate' } else { 'scheduled' }
    $label = "$taskKind task"
    $value = {
        param ([object]$Of, [string]$Field)

        & $script:PreferenceScheduledTaskValue -Node $Of -Name $Field
    }

    if ([string]::IsNullOrEmpty($Side)) {
        & $Refuse -Code 'task.xp-needs-side' -Text (
            "is a Windows XP $label; reading it needs -Side, its account depends on the side")
    }

    foreach ($attribute in $node.Attribute) {
        $known = $attribute.Name -cin $script:PreferenceScheduledTaskAttribute

        if (-not $known -or ($immediate -and $attribute.Name -ceq 'image')) {
            & $Refuse -Code 'task.xp-unknown-attribute' -Text (
                "has attribute '$($attribute.Name)', which no Windows XP $label captured has")
        }
    }

    if (-not $immediate -and $null -eq (& $value -Of $node -Field 'image')) {
        & $Refuse -Code 'task.xp-no-image' -Text 'has no image; every Windows XP scheduled task captured has one'
    }

    foreach ($child in $node.Child) {
        if ($child.Name -cnotin 'Properties', 'Filters') {
            & $Refuse -Code 'task.xp-unknown-element' -Text (
                "holds a '$($child.Name)', which no Windows XP $label captured has")
        }
    }

    $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

    if ($properties.Count -ne 1) {
        & $Refuse -Code 'task.xp-properties-count' -Text (
            "has $($properties.Count) Properties elements; every Windows XP $label captured has one")
    }

    $held = $properties[0]

    foreach ($field in 'runAs', 'cpassword') {
        if ($null -ne (& $value -Of $held -Field $field)) {
            & $Refuse -Code 'task.xp-run-as' -Text (
                "has Properties $field; GPMC writes none for a Windows XP item and the account it ran as is " +
                'unmeasured (a password is MS14-025): recreate it as a Windows 7 task')
        }
    }

    if ($immediate) {
        foreach ($field in $script:PreferenceScheduledTaskXpImmediateAbsent) {
            if ($null -ne (& $value -Of $held -Field $field)) {
                & $Refuse -Code 'task.xp-immediate-properties' -Text (
                    "has Properties $field; a Windows XP immediate task has none")
            }
        }
    }

    $code = 'C'

    if (-not $immediate) {
        $code = & $value -Of $held -Field 'action'

        if ($code -ceq 'D') {
            & $Refuse -Code 'task.xp-delete' -Text (
                'is a Windows XP Delete: converted, it would delete tasks of that name on every targeted ' +
                'machine. Delete it in GPMC, or recreate it as a Windows 7 Delete')
        }
    }

    $action = @($script:PreferenceScheduledTaskAction | Where-Object -FilterScript { $_.Code -ceq $code })

    if ($action.Count -eq 0) {
        & $Refuse -Code 'task.xp-action-code' -Text "has action '$code', which is not C, R, U or D"
    }

    $action = $action[0]
    $allowed = @($script:PreferenceScheduledTaskXpProperty | Where-Object -FilterScript {
            -not ($immediate -and $_ -cin $script:PreferenceScheduledTaskXpImmediateAbsent)
        })
    $partsArgs = @{
        Node      = $held
        Path      = 'Properties'
        Required  = @(if (-not $immediate) { 'Triggers' })
        Optional  = @()
        Attribute = $allowed
        Refuse    = $Refuse
    }
    $parts = & $script:PreferenceScheduledTaskChildren @partsArgs
    $name = & $value -Of $held -Field 'name'

    if ($null -eq $name -or $name.Length -eq 0) {
        & $Refuse -Code 'task.xp-no-name' -Text 'has no Properties name; every Windows XP item captured has one'
    }

    if ((& $value -Of $node -Field 'name') -cne $name) {
        & $Refuse -Code 'task.xp-name-mismatch' -Text (
            "has name '$(& $value -Of $node -Field 'name')'; GPMC writes '$name', the Properties name")
    }

    $program = & $value -Of $held -Field 'appName'

    if ($null -eq $program -or $program.Length -eq 0) {
        & $Refuse -Code 'task.xp-no-app' -Text 'has no Properties appName; every Windows XP item captured has one'
    }

    if (-not $immediate) {
        $enabledArgs = @{ Node = $held; Path = 'Properties'; Field = 'enabled'; Default = $true; Refuse = $Refuse }
        $null = & $script:PreferenceScheduledTaskXpFlag @enabledArgs
    }

    $triggers = [System.Collections.Generic.List[object]]::new()
    $dropped = [System.Collections.Generic.List[string]]::new()
    $hasEnd = $false

    if (-not $immediate) {
        $triggersNode = $parts['Triggers']
        $triggersArgs = @{
            Node = $triggersNode; Path = 'Properties/Triggers'; Required = @(); Optional = @(); Attribute = @()
            Refuse = $Refuse; Repeated = 'Trigger'
        }
        $null = & $script:PreferenceScheduledTaskChildren @triggersArgs

        foreach ($child in $triggersNode.Child) {
            $triggerArgs = @{ Node = $child; Index = $triggers.Count + 1; Refuse = $Refuse }
            $read = & $script:PreferenceScheduledTaskXpTrigger @triggerArgs
            $triggers.Add($read.Trigger)
            $hasEnd = $hasEnd -or $read.HasEnd

            if ($null -ne $read.IdleMinute) {
                $dropped.Add(
                    "schedule $($triggers.Count)'s idle minutes ($($read.IdleMinute)) are dropped: a Windows 7 " +
                    'task has one idle duration')
            }
        }
    }

    $task = & $script:PreferenceScheduledTaskDeleteTask
    $task['description'] = [string](& $value -Of $held -Field 'comment')

    if ($Side -ceq 'User') {
        $task['principal']['userId'] = $script:PreferenceScheduledTaskXpAccount
    }

    $task['actions'] = @(
        [ordered]@{
            type             = 'exec'
            execute          = $program
            arguments        = [string](& $value -Of $held -Field 'args')
            workingDirectory = [string](& $value -Of $held -Field 'startIn')
        }
    )

    if ($immediate) {
        $task.Remove('triggers')
        $task['settings'].Remove('deleteExpiredTaskAfter')
        $task['settings'].Remove('startWhenAvailable')
        $task['settings']['idleSettings']['idleDuration'] = $script:PreferenceScheduledTaskXpIdleDuration
    } else {
        $task['triggers'] = $triggers.ToArray()
    }

    $settingsArgs = @{
        Node = $held; Settings = $task['settings']; Immediate = $immediate; HasEnd = $hasEnd; Refuse = $Refuse
    }

    $deleteNote = @(& $script:PreferenceScheduledTaskXpSettings @settingsArgs)

    $newName = $script:PreferenceScheduledTaskXpPrefix + $name
    $reason = @(
        "a Windows XP $label, which Windows skips today; apply writes it as a Windows 7 one, disabled"
        "renamed '$name' to '$newName' so it takes over no task of the old name"
    ) + $deleteNote + @($dropped.ToArray())

    # The hidden XP and 2003 OS filter is dropped: disabled does its job (decision 534 item 3).
    $commonNode = $node
    $filters = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Filters' })

    if ($immediate -and $filters.Count -eq 1) {
        $kept = [System.Collections.Generic.List[object]]::new()
        $found = $false

        foreach ($filter in $filters[0].Child) {
            if (-not $found -and (& $script:PreferenceScheduledTaskXpHiddenFilterIs -Node $filter)) {
                $found = $true
            } else {
                $kept.Add($filter)
            }
        }

        if ($found) {
            $others = @($node.Child | Where-Object -FilterScript { $_.Name -cne 'Filters' })

            if ($kept.Count -gt 0) {
                $others += [pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceNode'
                    Name       = 'Filters'
                    Attribute  = $filters[0].Attribute
                    Text       = $filters[0].Text
                    Child      = @($kept.ToArray())
                }
            }

            $commonNode = [pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceNode'
                Name       = $node.Name
                Attribute  = $node.Attribute
                Text       = $node.Text
                Child      = @($others)
            }
        }
    }

    $field = [ordered]@{
        Type      = $taskKind
        Name      = $newName
        Action    = $action.Name
        Task      = $task
        Author    = $null
        Converted = $reason -join '; '
    }
    $commonArgs = @{
        Node   = $commonNode
        Action = $action.Name
        Where  = $Where
        Type   = 'ScheduledTasks'
        Refuse = $Refuse
    }

    if ($null -ne $NtAccountName) {
        $commonArgs['NtAccountName'] = $NtAccountName
    }

    $common = & $script:PreferenceFileEngineHeldCommon @commonArgs

    foreach ($key in $common.Keys) {
        $field[$key] = $common[$key]
    }

    & $script:PreferenceScheduledTaskNew -Position $Item.Position -Field $field -Item $Item
}


function Get-PreferenceScheduledTask {
    <#
        .SYNOPSIS
            Reads the preference scheduled tasks a ScheduledTasks preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceScheduledTask per TaskV2, ImmediateTaskV2, Task or
            ImmediateTask item, in file order: Position, Type (scheduled or immediate; decision 182),
            Name, Action (create, replace, update or delete; decision 188), Image (the one GPMC
            writes for the action, whatever the item holds; decision 167), Task (PowerShell's task
            object in its declared shape, values as held, a delete's too, though no compare reads
            it; decisions 184 and 188), Author (the held one, never compared; decision 177), Description
            (decision 151), StopOnError, RunAsUser, RemoveWhenNotApplied, ApplyOnce, Target (from
            Get-PreferenceTarget), Converted (why a Windows XP item reads as it does; null for any
            other) and Item, the GpoHammer.PreferenceItem it was read from. Elements
            are read by meaning, in any order (PRD-0012 note 5); a setting GPMC sometimes leaves out
            reads as false.

            A Windows XP item (a Task or ImmediateTask, which Windows skips today; decision 534) is
            read as the Windows 7 task it converts to, and needs -Side, because the account its
            task runs as is the side's Windows 7 default: SYSTEM on the Machine side, the logged-on
            user on the User side. Its Name is the stored name with the prefix 'Migrated XP - ', so
            the converted task takes over no task of the old name; it is read disabled
            (settings.enabled false); an absent maxRunTime is no limit; a battery flag absent is 1
            and every other absent flag 0; an immediate task's hidden Windows XP and Server 2003 OS
            filter is dropped; the start is the begin date and time, the end the last second of the
            end date; delete-when-done is kept, as PT0S, only when a trigger has an end; an IDLE
            trigger's idle minutes are dropped. Converted holds the reason, in words, and is null
            for every other item.

            Only what the Scheduled Tasks probe and a test domain's files captured is read. Refused, Category
            Codec, naming the file, item and element: an attribute, element or text not captured,
            and each element decision 178 lists; a Windows XP Delete, runAs or cpassword, a trigger
            type, repeat unit or week no capture holds, a flag not 0 or 1, and an XP item read with
            no -Side (decision 534); what
            Get-PreferenceTarget refuses; a hidden target (decision 143); an action not C, R, U or
            D, or any but create on an immediate task; a name not the Properties name; a wrapper runAs or
            logonType that does not match the principal (decision 175); a logon type that stores a
            password; a Task version not 1.2 or 1.3 (decision 176); a trigger kind, schedule, state
            change, day, month or week GPMC does not write; a time not to the second, or a Z
            anywhere but an end (decision 173); an end without a start (decision 185); a duration
            not in days, hours, minutes and seconds, or outside Task Scheduler's range (decision
            180); a priority not 7, or an immediate task whose fixed trigger or settings differ
            (decision 178); a send email, show message or COM handler action (decision 171); no
            action; and the Common tab written other than as captured.

        .PARAMETER PreferenceFile
            A ScheduledTasks preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .PARAMETER Side
            The side the file is on, Machine or User. Left out, a Windows XP item is refused.

        .EXAMPLE
            $items = @(Get-PreferenceScheduledTask -PreferenceFile $gpt.MachineScheduledTasksXml -Side Machine)

            Reads the scheduled tasks a GPO's Computer side holds, in the order a client applies
            them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceScheduledTask')]
    param (
        # The ScheduledTasks preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # SID to name, from the adapter, for import.
        [Parameter()]
        [System.Collections.IDictionary]$NtAccountName,

        # The side the file is on, for a Windows XP item's account.
        [Parameter()]
        [ValidateSet('Machine', 'User')]
        [string]$Side
    )

    process {
        $file = if ([string]::IsNullOrEmpty($PreferenceFile.Path)) {
            'Preference file'
        } else {
            "Preference file '$($PreferenceFile.Path)'"
        }

        if ($PreferenceFile.Type -cne $script:PreferenceScheduledTaskType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a ScheduledTasks file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceScheduledTaskAdr,
                'task.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            # Named apart: the refuse reads it when called, from helpers that have a $where of their own.
            $taskWhere = "$file scheduled task $($item.Position)"
            $node = $item.Node
            $refuse = {
                param ([Parameter(Mandatory)][string]$Code, [string]$Text)

                throw [GpoHammerException]::new("$taskWhere $Text", 'Codec', $script:PreferenceScheduledTaskAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceScheduledTaskValue -Node $Of -Name $Name
            }

            $table = $script:PreferenceScheduledTaskKind
            $kind = & $script:PreferenceScheduledTaskDeclared -Table $table -Stored $item.Kind

            if ($null -eq $kind -and $item.Kind -cin 'Task', 'ImmediateTask') {
                $xpArgs = @{ Item = $item; Side = $Side; Where = $taskWhere; Refuse = $refuse }

                if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                    $xpArgs['NtAccountName'] = $NtAccountName
                }

                & $script:PreferenceScheduledTaskXpItem @xpArgs
                continue
            }

            if ($null -eq $kind) {
                & $refuse -Code 'task.kind' -Text (
                    "is a $($item.Kind), which GPOHammer does not manage; only Task, ImmediateTask, TaskV2 " +
                    'and ImmediateTaskV2 are built')
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceScheduledTaskAttribute) {
                    & $refuse -Code 'task.unknown-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no scheduled task captured has")
                }
            }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuse -Code 'task.no-image' -Text 'has no image; every scheduled task captured has one'
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuse -Code 'task.unknown-element' -Text (
                        "holds a '$($child.Name)', which no scheduled task captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuse -Code 'task.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every scheduled task captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceScheduledTaskProperty) {
                    & $refuse -Code 'task.unknown-attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no scheduled task captured has")
                }
            }

            $written = @{}

            foreach ($name in $script:PreferenceScheduledTaskProperty) {
                $written[$name] = & $value -Of $held -Name $name

                if ($null -eq $written[$name]) {
                    & $refuse -Code 'task.missing-attribute' -Text (
                        "has no Properties attribute '$name'; every scheduled task captured has it")
                }
            }

            $code = $written['action']
            $action = @($script:PreferenceScheduledTaskAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuse -Code 'task.action-code' -Text (
                    "has action '$code', which is not C, R, U or D")
            }

            $action = $action[0]

            if ($kind -cnotin $action.Kind) {
                & $refuse -Code 'task.immediate-action' -Text (
                    "is an immediate task with action $code; GPMC offers an immediate task create alone")
            }

            $name = $written['name']

            if ($name.Length -eq 0) {
                & $refuse -Code 'task.empty-name' -Text 'has an empty Properties name'
            }

            if ((& $value -Of $node -Name 'name') -cne $name) {
                & $refuse -Code 'task.name-mismatch' -Text (
                    "has name '$(& $value -Of $node -Name 'name')'; GPMC writes '$name', the Properties name")
            }

            $tasks = @($held.Child)

            if ($tasks.Count -ne 1 -or $tasks[0].Name -cne 'Task') {
                & $refuse -Code 'task.properties-content' -Text (
                    'has Properties holding other than one Task; every scheduled task captured holds one')
            }

            $read = & $script:PreferenceScheduledTaskHeldTask -Node $tasks[0] -Kind $kind -Refuse $refuse
            $principal = $read.Task['principal']
            $account = $principal['userId']

            if ($principal['logonType'] -ceq 'group') {
                $account = $principal['groupId']
            }

            $wrapperLogon = if ($principal['logonType'] -ceq 'group') {
                $script:PreferenceScheduledTaskGroupLogon
            } else {
                $script:PreferenceScheduledTaskLogonType[$principal['logonType']]
            }

            # Decision 175: GPMC derives the wrapper's account and logon type from the principal.
            if ($written['runAs'] -cne $account -or $written['logonType'] -cne $wrapperLogon) {
                & $refuse -Code 'task.principal-mismatch' -Text (
                    "has Properties runAs '$($written['runAs'])' and logonType '$($written['logonType'])'; GPMC " +
                    "writes '$account' and '$wrapperLogon' for its principal")
            }

            $field = [ordered]@{
                Type   = $kind
                Name   = $name
                Action = $action.Name
                Task   = $read.Task
                Author = $read.Author
            }
            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $taskWhere
                Type   = 'ScheduledTasks'
                Refuse = $refuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $common = & $script:PreferenceFileEngineHeldCommon @commonArgs

            foreach ($key in $common.Keys) {
                $field[$key] = $common[$key]
            }

            & $script:PreferenceScheduledTaskNew -Position $item.Position -Field $field -Item $item
        }
    }
}


function New-PreferenceScheduledTask {
    <#
        .SYNOPSIS
            Builds one preference scheduled task from its declaration in
            <side>.preferences.scheduledTasks.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceScheduledTask, in the shape Get-PreferenceScheduledTask
            reads, Item and Author null. The declaration states type (scheduled or immediate;
            decision 182), name, action (create for an immediate task; create, replace, update or
            delete for a scheduled one; decision 188), description if it has one (decision 151),
            task but on a delete, options and targets; a delete's Task is null, and apply writes the
            task GPMC keeps with it. Below task is PowerShell's task object
            (decisions 170, 184): description, principal (logonType interactive, s4u or group, then
            userId or groupId, then runLevel limited or highest; decision 175), triggers (a
            scheduled task alone; each its kind's fields, decision 179), actions (exec) and settings
            (compatibility vista or win7, decision 176, and every other setting but the two an
            immediate task's type fixes, decision 178). An unset optional field is '' (decision
            179).

            Refused, Category Schema, naming its place: a field not listed or missing; a task on a
            delete (decision 188); a type,
            action, logon type, run level, trigger kind, state change, day, month, multiple
            instances or compatibility not listed; a name that is empty or starts or ends with
            whitespace; a time not to the second, or a Z anywhere but an end (decision 173); an end
            without a start (decision 185); a duration not in days, hours, minutes and seconds, or
            outside Task Scheduler's range (decision 180); a number out of its range; days, weeks
            or months not each once, or none; one of restartCount and restartInterval without the
            other; triggers or a fixed setting on an immediate task (decision 178); no action, or a
            sendEmail, showMessage or comHandler one (decision 171); and what the Common tab
            refuses.

        .PARAMETER Content
            One scheduled task's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $item = New-PreferenceScheduledTask -Content $items[0] -Position 1 -Side Machine

            Builds the first scheduled task declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceScheduledTask')]
    param (
        # One scheduled task's declaration.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its place in the list, from 1.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # The side it is declared on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side
    )

    process {
        $part = $script:PreferenceScheduledTaskPart[$Side]
        # Named apart: the refuse reads it when called, from helpers that have locals of their own.
        $taskAt = "$part[$Position]"
        $reject = {
            param ([string]$Text)

            throw [GpoHammerException]::new("$taskAt $Text", 'Schema', $script:PreferenceScheduledTaskAdr,
                'task.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceScheduledTaskField) {
                & $reject -Text "has field '$key', which a scheduled task does not have"
            }
        }

        $deleted = $Content['action'] -ceq 'delete'

        $stated = @($script:PreferenceScheduledTaskField | Where-Object -FilterScript {
                $_ -cnotin 'disabled', 'description', 'preferenceTargets' -and -not ($deleted -and $_ -ceq 'task')
            })

        foreach ($name in $stated) {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every scheduled task states it"
            }
        }

        # Decision 188: a delete is its name; apply writes the task GPMC would keep with it.
        if ($deleted -and $Content.Contains('task')) {
            & $reject -Text 'has task, which a delete does not state'
        }

        $kind = $Content['type']

        if ($kind -isnot [string] -or $kind -cnotin @($script:PreferenceScheduledTaskKind.Keys)) {
            & $reject -Text "has type '$kind', which is not scheduled or immediate"
        }

        $action = $Content['action']
        $known = @($script:PreferenceScheduledTaskAction | Where-Object -FilterScript {
                $_.Name -ceq $action -and $kind -cin $_.Kind
            })

        if ($known.Count -eq 0) {
            $allowed = if ($kind -ceq 'immediate') {
                'create for an immediate'
            } else {
                'create, replace, update or delete for a scheduled'
            }
            & $reject -Text "has action '$action', which is not $allowed task"
        }

        $name = $Content['name']

        if ($name -isnot [string] -or $name.Length -eq 0 -or $name.Trim() -cne $name) {
            & $reject -Text "has name '$name', which is not a name without whitespace at its edges"
        }

        $taskArgs = @{ Value = $Content['task']; Kind = $kind; Reject = $reject }
        $field = [ordered]@{
            Type   = $kind
            Name   = $name
            Action = $action
            Task   = if (-not $deleted) { & $script:PreferenceScheduledTaskDeclaredTask @taskArgs }
            Author = $null
        }
        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = "$part[$Position]"
            Refuse  = $reject
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceScheduledTaskNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceScheduledTask {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference scheduled tasks with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.scheduledTasks or
            user.preferences.scheduledTasks, for each task not paired, in the order of the merged
            list: Remove for a held one, Current the item, and Add for a declared one, Desired the
            item; and a Change for a pair whose held image GPMC would not write, with that cleanup
            (decision 167), and for a held Windows XP task, whose cleanup is the reason it reads as a
            disabled Windows 7 task (apply writes it as one). Subject is the task's name and its position
            in its own list. An Add of an immediate task notes that it runs again on every targeted
            machine (decision 181); no other item carries a note. A task changed in one field is one
            Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's scheduled tasks on that side, from Get-PreferenceScheduledTask.

        .PARAMETER Desired
            The definition's scheduled tasks on that side, from New-PreferenceScheduledTask.

        .EXAMPLE
            Compare-PreferenceScheduledTask -Gpo 'tier-0' -Side Machine -Current $held -Desired $declared

            Emits the scheduled tasks apply adds and removes on the Computer side.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The side compared.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The GPO's scheduled tasks on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceScheduledTask')]
        [object[]]$Current,

        # The definition's scheduled tasks on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceScheduledTask')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceScheduledTaskMeaning -ScheduledTask $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceScheduledTaskSubject -ScheduledTask $one
            }
        }
        $part = $script:PreferenceScheduledTaskPart[$Side]
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
            Current        = $Current
            Desired        = $Desired
            CurrentMeaning = [string[]]@(& $meaning -Of $Current)
            DesiredMeaning = [string[]]@(& $meaning -Of $Desired)
            CurrentSubject = [string[]]@(& $subject -Of $Current)
            DesiredSubject = [string[]]@(& $subject -Of $Desired)
            DesiredNote    = [string[]]@(foreach ($one in $Desired) {
                    if ($one.Type -ceq 'immediate') { $script:PreferenceScheduledTaskRerun } else { '' }
                })
        }
        & $script:PreferenceFileEngineDrift @driftArgs
    }
}
