# Builds a Windows islet for osixia-atoll-islet build (ARCHITECTURE.md 12.9),
# in one of two modes, each only when the hypervisor says so (an OEM string of
# the SMBIOS, which no disc nor device of an islet can give):
#
#   build   at the first logon of the unattended setup, from the seed disc: the
#           drivers and guest tools of virtio-win, the setup.ps1 of the
#           recipe, the Osixia Atoll service, what Atoll needs of Windows,
#           then this script kept for the finish, started with the computer;
#   finish  at the start, as SYSTEM, nobody logged on: the build account
#           and the applications installed for it alone removed, Windows
#           generalized by sysprep, this script removed.
#
# Its progress goes to the serial port COM1, which osixia-atoll-islet reads;
# its last line says how it ended. Then the VM stops.
param([Parameter(Mandatory = $true)][ValidateSet('build', 'finish')][string]$Mode)
$ErrorActionPreference = 'Stop'
$marker = 'opt/net.osixia.atoll.build=' + $Mode
$account = 'atoll-build'
$kept = Join-Path $env:ProgramData 'OsixiaAtoll\build'
$task = 'Osixia Atoll build'
$self = $MyInvocation.MyCommand.Path

# Not asked by the hypervisor: nothing, silently (the check start of the
# build runs the finish task too).
$oem = @((Get-CimInstance -ClassName Win32_ComputerSystem).OEMStringArray)
if ($oem -notcontains $marker) { exit 0 }

$port = $null
try {
    $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200
    # ASCII by default, which writes « ? » for each accent; the console is
    # copied as it is to the terminal, in UTF-8. The UTF-8 BOM of this file
    # makes Windows PowerShell 5.1 read its accents as UTF-8 too.
    $port.Encoding = New-Object System.Text.UTF8Encoding $false
    $port.Open()
} catch { $port = $null }
function Say([string]$text) {
    if ($port) { try { $port.WriteLine($text) } catch {} }
}
# The first drive whose root holds name.
function Find([string]$name) {
    foreach ($drive in Get-PSDrive -PSProvider FileSystem) {
        $path = Join-Path $drive.Root $name
        if (Test-Path -LiteralPath $path) { return $path }
    }
    throw "$name introuvable"
}
function Run([string]$file) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $file 2>&1 | ForEach-Object { Say "$_" }
    if ($LASTEXITCODE) { throw "$file : $LASTEXITCODE" }
}
function SetDword([string]$key, [string]$name, $value) {
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -Path $key -Name $name -Value $value -Type DWord
}

function Build {
    $seed = Split-Path -Parent $self
    Say '== Pilotes et outils invités'
    $tools = Find 'virtio-win-guest-tools.exe'
    $p = Start-Process -FilePath $tools -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
    # 3010: installed, a restart pending, which the shutdown below gives.
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "virtio-win-guest-tools : $($p.ExitCode)" }

    Say '== Recette'
    $env:OSIXIA_ATOLL_BUILD_FILES = Join-Path $seed 'files'
    $env:OSIXIA_ATOLL_BUILD_COMMON = Join-Path $seed 'common'
    Run (Join-Path $seed 'setup.ps1')

    Say '== Service Osixia Atoll'
    Run (Find 'osixia-atoll-install-guest-agent.ps1')

    Say '== Ce dont Osixia Atoll a besoin'
    # The time comes from the computer: the service sets it, w32time would
    # ask a server from each islet.
    Stop-Service -Name w32time -ErrorAction SilentlyContinue
    Set-Service -Name w32time -StartupType Disabled
    # No encryption of the disk by its TPM: Atoll refuses BitLocker.
    SetDword 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker' 'PreventDeviceEncryption' 1
    # Atoll locks this computer, not each islet: no lock screen (Windows has
    # no screen saver by default), no lock after inactivity, no sleep;
    # locking by hand stays.
    SetDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreen' 1
    SetDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 0
    & powercfg.exe /change standby-timeout-ac 0
    & powercfg.exe /change hibernate-timeout-ac 0
    & powercfg.exe /hibernate off
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_NONE CONSOLELOCK 0
    # The build account is not opened again: the finish removes it.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogon -Name 'AutoAdminLogon' -Value '0'
    Remove-ItemProperty -Path $winlogon -Name 'DefaultPassword', 'AutoLogonCount' -ErrorAction SilentlyContinue

    Say '== Finition préparée'
    New-Item -ItemType Directory -Force -Path $kept | Out-Null
    # By their identifiers: the names of the groups follow the language.
    & icacls.exe $kept /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw "icacls : $LASTEXITCODE" }
    Copy-Item -LiteralPath (Join-Path $seed 'osixia-atoll-build.ps1'), (Join-Path $seed 'osixia-atoll-oobe.xml') -Destination $kept -Force
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $kept 'osixia-atoll-build.ps1') + '" finish')
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $principal -Force | Out-Null

    Say '== Ce qui ne se partage pas'
    Remove-Item -Path "$env:TEMP\*", "$env:windir\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
    Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | ForEach-Object { try { [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog($_.LogName) } catch {} }
    Say '== Disque'
    Optimize-Volume -DriveLetter C -ReTrim -ErrorAction SilentlyContinue
}

function Finish {
    Say '== Compte de la construction'
    # The account and its profile go, as sysprep fails on the applications
    # installed for an account. Windows may still open it at this start:
    # disabled first, its session closed, its profile removed once free.
    Disable-LocalUser -Name $account -ErrorAction SilentlyContinue
    Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -like "*\$account" } |
        Select-Object -ExpandProperty SessionId -Unique | ForEach-Object { & logoff.exe $_ }
    for ($try = 1; ; $try++) {
        try {
            Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$account" } | Remove-CimInstance
            break
        } catch {
            if ($try -ge 24) { throw }
            Start-Sleep -Seconds 5
        }
    }
    Remove-LocalUser -Name $account -ErrorAction SilentlyContinue
    if (Get-LocalUser -Name $account -ErrorAction SilentlyContinue) { throw "$account toujours là" }

    Say '== Applications installées pour un seul compte'
    # Sysprep refuses (0x80073cf2) an application installed for one account
    # but not for all, as the Store does by itself (Microsoft.Copilot):
    # removed, unless Windows provides it for every account or needs it.
    # Those it keeps are reported by sysprep in its log, shown below.
    $provided = @(Get-AppxProvisionedPackage -Online | ForEach-Object { $_.DisplayName })
    Get-AppxPackage -AllUsers -PackageTypeFilter Main |
        Where-Object { $provided -notcontains $_.Name -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' } |
        ForEach-Object {
            Say $_.PackageFullName
            try { Remove-AppxPackage -Package $_.PackageFullName -AllUsers } catch { Say "$_" }
        }
    # The Store updates the applications of the islet again; it still
    # installs none by itself (DisableWindowsConsumerFeatures stays).
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' -Name 'AutoDownload' -ErrorAction SilentlyContinue

    Say '== Ce qui ne doit pas rester'
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    $answers = Join-Path $env:windir 'Temp\osixia-atoll-oobe.xml'
    Copy-Item -LiteralPath (Join-Path $kept 'osixia-atoll-oobe.xml') -Destination $answers -Force
    Remove-Item -LiteralPath $kept -Recurse -Force

    Say '== Sysprep'
    $sysprep = Join-Path $env:windir 'System32\Sysprep\sysprep.exe'
    $succeeded = Join-Path $env:windir 'System32\Sysprep\Sysprep_succeeded.tag'
    Remove-Item -LiteralPath $succeeded -Force -ErrorAction SilentlyContinue
    # Quiet: on a failure sysprep stops, instead of waiting on its window
    # until the limit of the finish.
    $p = Start-Process -FilePath $sysprep -ArgumentList '/generalize', '/oobe', '/quit', '/quiet', "/unattend:$answers" -Wait -PassThru
    $state = (Get-ItemProperty -Path 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -ErrorAction SilentlyContinue).GeneralizationState
    # 7 is a Windows never generalized; it changes once sysprep has. Its BCD
    # warnings about the firmware are usual in a VM.
    if ($p.ExitCode -ne 0 -or $state -eq 7 -or -not (Test-Path -LiteralPath $succeeded)) {
        $panther = Join-Path $env:windir 'System32\Sysprep\Panther'
        Get-Content -LiteralPath (Join-Path $panther 'setuperr.log') -ErrorAction SilentlyContinue | ForEach-Object { Say "$_" }
        # The cause, such as an application installed for one account
        # (0x80073cf2), is often only in the detailed log.
        Get-Content -LiteralPath (Join-Path $panther 'setupact.log') -ErrorAction SilentlyContinue |
            Where-Object { $_ -match 'SYSPRP' -and $_ -match 'Error|Fail|0x8' } | Select-Object -Last 20 | ForEach-Object { Say "$_" }
        throw "sysprep : $($p.ExitCode), état $state"
    }
}

$status = 'FAILED'
try {
    if ($Mode -eq 'build') { Build } else { Finish }
    $status = 'OK'
} catch {
    Say "$_"
    # What helps to know why, on the console of the build only.
    Say '== Diagnostic'
    Get-ChildItem -Force -Recurse -LiteralPath (Join-Path $env:ProgramFiles 'OsixiaAtoll') -ErrorAction SilentlyContinue | ForEach-Object { Say "$($_.FullName) $($_.Length)" }
    Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { Say "Defender : $($_.Resources) $($_.ThreatID) $($_.ActionSuccess)" }
    Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 10 -ErrorAction SilentlyContinue | ForEach-Object { Say "Defender $($_.Id) : $($_.Message -replace '\s+', ' ')" }
}
Say "ATOLL-BUILD-$status"
if ($port) { $port.Close() }
& shutdown.exe /s /t 5 /f
