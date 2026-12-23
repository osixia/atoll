# The port of the service only opens for SYSTEM (ARCHITECTURE.md 11.7), so that it runs
# as a task at startup, from a folder only administrators can change.
# An installation that fails puts the former service back (ARCHITECTURE.md 13.1).
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:ProgramFiles 'OsixiaAtoll'
$guest = Join-Path $folder 'guest'
$former = "$folder.former"
$failed = "$folder.failed"
$task = 'Osixia Atoll'
$menusTask = 'Osixia Atoll menus'

function StopService {
    # A new service replaces the one running, whose program cannot be replaced
    # while it runs.
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Get-Process -Name osixia-atoll-guest-agent -ErrorAction SilentlyContinue | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
    # Also close an orphaned child from a failed old supervisor, restricted to
    # our installation, never a browser or another application.
    Get-Process -Name osixia-atoll-guest-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $folder 'osixia-atoll-guest-agent.exe') -or $_.Path -eq (Join-Path $folder 'guest\osixia-atoll-guest-agent.exe') } |
        Stop-Process -Force -PassThru -ErrorAction SilentlyContinue | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
}
function StartService {
    Start-ScheduledTask -TaskName $task
    # A launcher that cannot run ends at once.
    Start-Sleep -Seconds 5
    if ((Get-ScheduledTask -TaskName $task).State -ne 'Running') { throw 'The service did not start.' }
}
function ExportTask($name) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { Export-ScheduledTask -TaskName $name }
}
function RestoreTask($name, $xml) {
    if ($xml) {
        Register-ScheduledTask -TaskName $name -Xml $xml -Force | Out-Null
    } elseif (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}

$stopped = $false
$kept = $false
try {
    # The computer stopped while a former service was put back.
    if ((Test-Path $former) -and -not (Test-Path $folder)) { Rename-Item -LiteralPath $former -NewName 'OsixiaAtoll' }
    foreach ($path in @($former,$failed)) { if (Test-Path $path) { Remove-Item -LiteralPath $path -Recurse -Force } }
    $fresh = -not (Test-Path $folder)
    $formerTask = ExportTask $task
    $formerMenus = ExportTask $menusTask
    $stopped = $true
    StopService
    # The former service whole, with its owners and rights, until the new one
    # runs. Below 8, robocopy succeeded.
    if (-not $fresh) {
        & "$env:SystemRoot\System32\robocopy.exe" $folder $former /E /COPY:DATSO /DCOPY:DAT /XJ /SL /R:2 /W:1 | Out-Null
        if ($LASTEXITCODE -ge 8) { throw 'The former service could not be kept.' }
        $kept = $true
    }
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    New-Item -ItemType Directory -Force -Path $guest | Out-Null
    foreach ($path in @($folder,$guest)) {
        if ((Get-Item -Force $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The installation folder must not be a link.' }
    }
    # Only SYSTEM and administrators may replace binaries, key or journal.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $read = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($read)
    Set-Acl -Path $guest -AclObject $acl
    Set-Acl -Path $folder -AclObject $acl
    # Existing files must lose user ownership and explicit write permissions.
    $icon = Join-Path $folder 'osixia-atoll.ico'
    $protectedFiles = @((Join-Path $folder 'osixia-atoll-guest-agent.exe'), $icon, (Join-Path $folder 'send.lnk'))
    foreach ($name in @('osixia-atoll-guest-agent.exe','update-key.pub','state.pb','previous','candidate','child.pid')) { $protectedFiles += Join-Path $guest $name }
    foreach ($path in $protectedFiles) {
        if (Test-Path $path) {
            if ((Get-Item -Force $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'An installation file must not be a link.' }
            $fileAcl = New-Object System.Security.AccessControl.FileSecurity
            $fileAcl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
            $fileAcl.SetAccessRuleProtection($true,$false)
            foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
                $fileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow')))
            }
            $fileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')),'ReadAndExecute','Allow')))
            Set-Acl -Path $path -AclObject $fileAcl
        }
    }
    Copy-Item -Force (Join-Path $PSScriptRoot 'osixia-atoll-guest-agent.exe') (Join-Path $folder 'osixia-atoll-guest-agent.exe')
    Copy-Item -Force (Join-Path $PSScriptRoot 'osixia-atoll.ico') $icon
    # The program is a window application (-H=windowsgui): PowerShell would not
    # wait for it, nor give its exit code, with a plain call.
    $update = Start-Process -FilePath (Join-Path $folder 'osixia-atoll-guest-agent.exe') -Wait -PassThru -NoNewWindow -ArgumentList @(
        'install-update',
        ('"' + (Join-Path $PSScriptRoot 'guest-updates\windows-amd64.atupd') + '"'),
        ('"' + (Join-Path $PSScriptRoot 'guest-updates\update-key.pub') + '"'))
    if ($update.ExitCode -ne 0) { throw 'Signed guest update installation failed.' }
    $action = New-ScheduledTaskAction -Execute (Join-Path $folder 'osixia-atoll-guest-agent.exe') -Argument 'supervise'
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

    # The send to another islet (ARCHITECTURE.md 11.7): "Envoyer vers > Un autre
    # ilot" in the right click of each account, those made later included, and
    # "Envoyer des fichiers" in the Start menu. Both only run the program with the
    # send command; the service does the rest. Written without accents:
    # PowerShell 5 reads this file in the code page of the system.
    $program = Join-Path $guest 'osixia-atoll-guest-agent.exe'
    $shell = New-Object -ComObject WScript.Shell
    function New-Shortcut($path, $description) {
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = $program
        $link.Arguments = 'send'
        $link.IconLocation = "$icon,0"
        $link.Description = $description
        $link.Save()
    }
    # Store the template under administrator control. The Go service publishes
    # shortcuts in the active user's menus only when another islet exists.
    New-Shortcut (Join-Path $folder 'send.lnk') "Envoyer des fichiers avec Osixia Atoll"
    # Refresh only this person's shortcuts at logon, with their ordinary rights.
    $menuAction = New-ScheduledTaskAction -Execute $program -Argument 'refresh-sharing'
    $menuTrigger = New-ScheduledTaskTrigger -AtLogOn
    $menuPrincipal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    Register-ScheduledTask -TaskName $menusTask -Action $menuAction -Trigger $menuTrigger -Principal $menuPrincipal -Force | Out-Null
    StartService
} catch {
    Write-Host "L'installation du service a echoue : $_"
    if (-not $stopped) {
        Write-Host "Rien n'a change dans cet ilot."
        exit 1
    }
    try {
        StopService
        RestoreTask $task $formerTask
        RestoreTask $menusTask $formerMenus
        # Moved aside first: a file still held leaves the folder whole.
        if (($kept -or $fresh) -and (Test-Path $folder)) { Rename-Item -LiteralPath $folder -NewName 'OsixiaAtoll.failed' }
        if ($kept) { Rename-Item -LiteralPath $former -NewName 'OsixiaAtoll' }
        foreach ($path in @($former,$failed)) { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue }
        if ($formerTask) {
            StartService
            Write-Host 'Le service precedent a ete remis en marche.'
        } else {
            Write-Host "Aucun service n'a ete installe."
        }
    } catch {
        Write-Host "Le service precedent n'a pas pu etre remis en marche : $_"
        Write-Host "Redemarrez l'ilot, puis relancez l'installation."
    }
    exit 1
}
Remove-Item -LiteralPath $former -Recurse -Force -ErrorAction SilentlyContinue
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
Remove-Item -LiteralPath (Join-Path $menu 'Envoyer des fichiers.lnk') -ErrorAction SilentlyContinue
Write-Host 'Service installe.'
