#Requires -Version 5.1
# Установка агента MK FW (Windows). Запускать от администратора после проверки отпечатка CA.
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$CaFile,
    [Parameter(Mandatory = $true)][string]$Token
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Запустите от имени администратора."
    }
}

Assert-Admin
if (-not (Test-Path -LiteralPath $CaFile)) {
    throw "Файл CA не найден: $CaFile"
}

$baseUrl = "https://$Server"
$installRoot = Join-Path ${env:ProgramFiles} "MKFW\Agent"
$dataDir = Join-Path $env:ProgramData "MKFW\Agent"
$bin = Join-Path $installRoot "mkfw-agent.exe"
$serviceName = "mkfw-agent"

New-Item -ItemType Directory -Force -Path $installRoot | Out-Null
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

# ACL: только SYSTEM и Administrators
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
@(
    "NT AUTHORITY\SYSTEM",
    "BUILTIN\Administrators"
) | ForEach-Object {
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $_, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $dataDir -AclObject $acl

# SHA-256 агента вшивает сервер при раздаче скрипта; сам скрипт проверен по SHA-256 из команды панели.
# Поэтому проверка TLS здесь не нужна (в PowerShell 5.1 её по своему CA не сделать).
$expectedAgentSha = '__MKFW_AGENT_WIN_SHA256__'
if ($expectedAgentSha -notmatch '^[0-9a-f]{64}$') {
    throw "На сервере нет агента win-x64 (соберите publish) — установка невозможна."
}

function Get-MkFwFile([string]$Url, [string]$Path) {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        Invoke-WebRequest -Uri $Url -OutFile $Path -SkipCertificateCheck -UseBasicParsing
        return
    }
    $prev = [Net.ServicePointManager]::ServerCertificateValidationCallback
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    try { (New-Object Net.WebClient).DownloadFile($Url, $Path) }
    finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $prev }
}
$tmp = Join-Path $env:TEMP ("mkfw-agent-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Скачивание агента win-x64…"
    Get-MkFwFile "$baseUrl/api/agent/download/win-x64" (Join-Path $tmp "mkfw-agent.exe")
    $expected = $expectedAgentSha
    $actual = (Get-FileHash -LiteralPath (Join-Path $tmp "mkfw-agent.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "Контрольная сумма агента не совпала. ожидалось=$expected получено=$actual"
    }

    # Повторная установка/обновление: сначала остановить и снять службу — иначе exe занят.
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $serviceName | Out-Null
        Start-Sleep -Seconds 2
    }
    Copy-Item -LiteralPath (Join-Path $tmp "mkfw-agent.exe") -Destination $bin -Force
    Copy-Item -LiteralPath $CaFile -Destination (Join-Path $dataDir "ca.pem") -Force
    $caFp = (Get-FileHash -LiteralPath (Join-Path $dataDir "ca.pem") -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath (Join-Path $dataDir "ca.sha256") -Value $caFp -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $dataDir "enroll.token") -Value $Token -Encoding ASCII -NoNewline
    # повторный запуск = перерегистрация: ждём новую отметку (аудит 1b M2)
    Remove-Item -LiteralPath (Join-Path $dataDir "enrolled.ok") -ErrorAction SilentlyContinue

    $cfgObj = [ordered]@{
        MkFwAgent = [ordered]@{
            ServerUrl = $baseUrl
            TrustCaPath = (Join-Path $dataDir "ca.pem")
            DataDir = $dataDir
            CaFingerprintSha256 = $caFp
        }
    }
    $cfgJson = $cfgObj | ConvertTo-Json -Depth 5
    Set-Content -LiteralPath (Join-Path $installRoot "appsettings.json") -Value $cfgJson -Encoding UTF8


    New-Service -Name $serviceName -BinaryPathName "`"$bin`"" -DisplayName "MK FW Agent" `
        -Description "Агент MK FW" -StartupType Automatic | Out-Null
    sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
    Start-Service -Name $serviceName

    Write-Host "Ожидание регистрации (до 60 с)…"
    $deadline = (Get-Date).AddSeconds(60)
    $ok = $false
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath (Join-Path $dataDir "enrolled.ok")) {
            $ok = $true
            break
        }
        Start-Sleep -Seconds 2
    }

    if ($ok) {
        Write-Host "Агент установлен и зарегистрирован."
        exit 0
    }

    Write-Error "Агент установлен, но регистрация за 60 с не подтверждена. Журнал событий: источник MKFW Agent."
    exit 1
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
