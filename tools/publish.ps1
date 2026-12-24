#Requires -Version 5.1
<#
.SYNOPSIS
  Publish MK FW: агенты → пакеты (MSI/RPM/DEB) → server-linux-x64/agents/…
  Точка для подписи кода — после сборки пакетов (пока нет).
#>
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$dotnet = Join-Path $env:USERPROFILE ".dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) {
    throw "Не найден SDK: $dotnet"
}

# nFPM: закреплённая версия + SHA-256 Windows x86_64 zip
$NfpmVersion = "2.49.2"
$NfpmZipName = "nfpm_${NfpmVersion}_Windows_x86_64.zip"
$NfpmSha256 = "bff0281ea31e9606b203809750309073b7a721bac09e6d866b9b917125c73aa0"
$NfpmUrl = "https://github.com/goreleaser/nfpm/releases/download/v$NfpmVersion/$NfpmZipName"
$NfpmLinuxTar = "nfpm_${NfpmVersion}_Linux_x86_64.tar.gz"
$NfpmLinuxUrl = "https://github.com/goreleaser/nfpm/releases/download/v$NfpmVersion/$NfpmLinuxTar"
# SHA-256 архива linux amd64 (заполняется/проверяется при publish; ошибка скачивания — сбой).
$NfpmLinuxSha256 = "494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15"

function Get-ProductVersion {
    $propsPath = Join-Path $repoRoot "Directory.Build.props"
    [xml]$xml = Get-Content -LiteralPath $propsPath
    $version = $xml.Project.PropertyGroup.Version | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($version)) {
        throw "Не удалось прочитать Version из Directory.Build.props"
    }
    return $version.Trim()
}

function Get-FileSha256Hex([string]$path) {
    $hash = Get-FileHash -LiteralPath $path -Algorithm SHA256
    return $hash.Hash.ToLowerInvariant()
}

function Write-Utf8NoBom([string]$path, [string]$text) {
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($path, $text, $enc)
}

function Write-Sha256Sidecar([string]$path) {
    $name = Split-Path -Leaf $path
    $sha = Get-FileSha256Hex $path
    Write-Utf8NoBom ($path + ".sha256") "$sha  $name`n"
}

function Publish-Agent {
    param(
        [string]$Rid,
        [string]$OutDir,
        [string]$BinaryName
    )
    if (Test-Path $OutDir) {
        Remove-Item -LiteralPath $OutDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

    Write-Host "publish agent ($Rid) → $OutDir"
    & $dotnet publish (Join-Path $repoRoot "src\MkFw.Agent\MkFw.Agent.csproj") `
        -c Release `
        -r $Rid `
        --self-contained true `
        -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true `
        -o $OutDir
    if ($LASTEXITCODE -ne 0) {
        throw "publish agent failed: $Rid"
    }

    $published = Get-ChildItem -LiteralPath $OutDir -File | Where-Object {
        $_.Name -match '^MkFw\.Agent(\.exe)?$'
    } | Select-Object -First 1
    if ($null -eq $published) {
        throw "Не найден бинарник агента в $OutDir"
    }

    $target = Join-Path $OutDir $BinaryName
    if ($published.FullName -ne $target) {
        Move-Item -LiteralPath $published.FullName -Destination $target -Force
    }

    Write-Sha256Sidecar $target

    if ($Rid -eq "win-x64") {
        Write-Host "selfcheck --offline на обрезанном $BinaryName"
        & $target selfcheck --offline
        if ($LASTEXITCODE -ne 0) {
            throw "selfcheck --offline не прошёл (код $LASTEXITCODE): $target"
        }
    }
}

function Ensure-Nfpm {
    $cacheDir = Join-Path $repoRoot "tools\.cache\nfpm\$NfpmVersion"
    $exe = Join-Path $cacheDir "nfpm.exe"
    New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
    $zipPath = Join-Path $cacheDir $NfpmZipName
    if (-not (Test-Path $zipPath)) {
        Write-Host "Скачивание nFPM $NfpmVersion…"
        try {
            Invoke-WebRequest -Uri $NfpmUrl -OutFile $zipPath -UseBasicParsing
        }
        catch {
            throw "Не удалось скачать nFPM ($NfpmUrl). Нужна сеть или положите $NfpmZipName в $cacheDir. $_"
        }
    }

    $actual = Get-FileSha256Hex $zipPath
    if ($actual -ne $NfpmSha256) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "SHA-256 nFPM не совпал (ожидалось $NfpmSha256, получено $actual)."
    }

    Write-Host "Распаковка nFPM (кэш архива совпал)…"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $cacheDir -Force
    if (-not (Test-Path $exe)) {
        throw "После распаковки не найден $exe"
    }
    return $exe
}

function Build-Msi {
    param(
        [string]$AgentWinDir,
        [string]$OutMsi,
        [string]$Version
    )
    Write-Host "wix build → $OutMsi"
    Push-Location $repoRoot
    try {
        & $dotnet tool restore | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "dotnet tool restore failed" }

        & $dotnet wix extension add "WixToolset.Util.wixext/5.0.2" 2>&1 | Out-Host

        $wixArgs = @(
            "wix", "build",
            (Join-Path $repoRoot "installer\windows\Package.wxs"),
            "-arch", "x64",
            "-ext", "WixToolset.Util.wixext/5.0.2",
            "-d", "AgentPublishDir=$AgentWinDir",
            "-d", "ProductVersion=$Version",
            "-o", $OutMsi,
            "-pdbtype", "none"
        )
        & $dotnet @wixArgs
        if ($LASTEXITCODE -ne 0) {
            throw "wix build failed"
        }
    }
    finally {
        Pop-Location
    }

    Stamp-TemplateMsi -MsiPath $OutMsi -Version $Version
    $bytes = [System.IO.File]::ReadAllBytes($OutMsi)
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($ascii.Contains("A1B2C3D4-E5F6-4789-8BCD-111111111111")) {
        throw "В выпущенном MSI осталась заглушка ProductCode."
    }

    Write-Host "wix msi validate…"
    $validateOut = & $dotnet wix msi validate $OutMsi 2>&1 | ForEach-Object { $_.ToString() }
    $validateOut | ForEach-Object { Write-Host $_ }
    $validateCode = $LASTEXITCODE
    if ($validateCode -ne 0) {
        $unexpected = @($validateOut | Where-Object {
            $_ -match 'ICE\d+' -and $_ -notmatch 'ICE61'
        })
        if ($unexpected.Count -gt 0) {
            throw "wix msi validate failed (код $validateCode): $($unexpected -join '; ')"
        }
        Write-Host "wix msi validate: ожидаемый ICE61 (код $validateCode)."
    }
}

function Stamp-TemplateMsi {
    param(
        [string]$MsiPath,
        [string]$Version
    )
    $stampCs = Join-Path $repoRoot "tools\StampMsiTemplate.cs"
    Write-Host "stamp template ProductCode → $MsiPath"
    & $dotnet run --file $stampCs -- $MsiPath $Version
    if ($LASTEXITCODE -ne 0) {
        throw "StampMsiTemplate failed"
    }
}

function Build-LinuxPackages {
    param(
        [string]$AgentLinuxBin,
        [string]$PackagesDir,
        [string]$Version
    )
    $nfpm = Ensure-Nfpm
    $linuxDir = Join-Path $repoRoot "installer\linux"
    $template = Get-Content -LiteralPath (Join-Path $linuxDir "nfpm.yaml") -Raw -Encoding UTF8
    $rendered = $template.
        Replace('${VERSION}', $Version).
        Replace('${AGENT_BIN}', ($AgentLinuxBin -replace '\\', '/')).
        Replace('${SERVICE_UNIT}', ((Join-Path $linuxDir "mkfw-agent.service") -replace '\\', '/')).
        Replace('${SCRIPTS_DIR}', ((Join-Path $linuxDir "scripts") -replace '\\', '/')).
        Replace('${DEFAULT_CONFIG}', ((Join-Path $linuxDir "agent.json.default") -replace '\\', '/'))

    $tmpYaml = Join-Path $PackagesDir "nfpm.generated.yaml"
    Write-Utf8NoBom $tmpYaml $rendered

    $rpmName = "mkfw-agent-$Version.x86_64.rpm"
    $debName = "mkfw-agent_${Version}_amd64.deb"
    $rpmOut = Join-Path $PackagesDir $rpmName
    $debOut = Join-Path $PackagesDir $debName

    $prevEpoch = $env:SOURCE_DATE_EPOCH
    $env:SOURCE_DATE_EPOCH = "946684800"
    try {
        Write-Host "nfpm package rpm → $rpmOut"
        & $nfpm package -f $tmpYaml -p rpm -t $rpmOut
        if ($LASTEXITCODE -ne 0) { throw "nfpm rpm failed" }

        Write-Host "nfpm package deb → $debOut"
        & $nfpm package -f $tmpYaml -p deb -t $debOut
        if ($LASTEXITCODE -ne 0) { throw "nfpm deb failed" }
    }
    finally {
        if ($null -eq $prevEpoch) {
            Remove-Item Env:SOURCE_DATE_EPOCH -ErrorAction SilentlyContinue
        }
        else {
            $env:SOURCE_DATE_EPOCH = $prevEpoch
        }
    }

    Write-Sha256Sidecar $rpmOut
    Write-Sha256Sidecar $debOut
    Remove-Item -LiteralPath $tmpYaml -Force -ErrorAction SilentlyContinue
}

$version = Get-ProductVersion
$outRoot = Join-Path $repoRoot "dist\$version"
Write-Host "Версия: $version"
Write-Host "Выход:  $outRoot"

if (Test-Path $outRoot) {
    Remove-Item -LiteralPath $outRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $outRoot -Force | Out-Null

$agentLinuxDist = Join-Path $outRoot "agent-linux-x64"
$agentWinDist = Join-Path $outRoot "agent-win-x64"
Publish-Agent -Rid "linux-x64" -OutDir $agentLinuxDist -BinaryName "mkfw-agent"
Publish-Agent -Rid "win-x64" -OutDir $agentWinDist -BinaryName "mkfw-agent.exe"

$packagesDir = Join-Path $outRoot "packages"
New-Item -ItemType Directory -Path $packagesDir -Force | Out-Null

$msiName = "mkfw-agent-$version-x64.msi"
$msiPath = Join-Path $packagesDir $msiName
Build-Msi -AgentWinDir $agentWinDist -OutMsi $msiPath -Version $version
Write-Sha256Sidecar $msiPath

# Точка для подписи кода (Authenticode / rpm --addsign / debsigs) — пока нет.
Build-LinuxPackages -AgentLinuxBin (Join-Path $agentLinuxDist "mkfw-agent") -PackagesDir $packagesDir -Version $version

$serverDir = Join-Path $outRoot "server-linux-x64"
New-Item -ItemType Directory -Path $serverDir -Force | Out-Null
Write-Host "publish server → server-linux-x64"
& $dotnet publish (Join-Path $repoRoot "src\MkFw.Server\MkFw.Server.csproj") `
    -c Release `
    -r linux-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $serverDir
if ($LASTEXITCODE -ne 0) {
    throw "publish server failed"
}

$agentsInServer = Join-Path $serverDir "agents"
New-Item -ItemType Directory -Path (Join-Path $agentsInServer "linux-x64") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $agentsInServer "win-x64") -Force | Out-Null
$packagesInServer = Join-Path $agentsInServer "packages"
New-Item -ItemType Directory -Path $packagesInServer -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $agentLinuxDist "mkfw-agent") -Destination (Join-Path $agentsInServer "linux-x64\mkfw-agent") -Force
Copy-Item -LiteralPath (Join-Path $agentLinuxDist "mkfw-agent.sha256") -Destination (Join-Path $agentsInServer "linux-x64\mkfw-agent.sha256") -Force
Copy-Item -LiteralPath (Join-Path $agentWinDist "mkfw-agent.exe") -Destination (Join-Path $agentsInServer "win-x64\mkfw-agent.exe") -Force
Copy-Item -LiteralPath (Join-Path $agentWinDist "mkfw-agent.exe.sha256") -Destination (Join-Path $agentsInServer "win-x64\mkfw-agent.exe.sha256") -Force
# только пакеты и их .sha256 (-LiteralPath не раскрывает маску — раньше не копировалось ничего)
Get-ChildItem -LiteralPath $packagesDir -File |
    Where-Object { $_.Name -match '\.(msi|rpm|deb)(\.sha256)?$' } |
    Copy-Item -Destination $packagesInServer -Force

$installerDest = Join-Path $serverDir "installer"
if (Test-Path (Join-Path $repoRoot "installer\linux")) {
    if (Test-Path $installerDest) { Remove-Item -LiteralPath $installerDest -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $repoRoot "installer\linux") -Destination (Join-Path $installerDest "linux") -Recurse -Force
}

$serverTools = Join-Path $serverDir "tools"
New-Item -ItemType Directory -Path $serverTools -Force | Out-Null
$nfpmLinuxCache = Join-Path $repoRoot "tools\.cache\nfpm\$NfpmVersion"
$nfpmLinuxBin = Join-Path $nfpmLinuxCache "nfpm"
$tarPath = Join-Path $nfpmLinuxCache $NfpmLinuxTar
New-Item -ItemType Directory -Path $nfpmLinuxCache -Force | Out-Null
if (-not (Test-Path $tarPath)) {
    Write-Host "Скачивание nFPM (linux x86_64) для сервера…"
    try {
        Invoke-WebRequest -Uri $NfpmLinuxUrl -OutFile $tarPath -UseBasicParsing
    }
    catch {
        throw "Не удалось скачать nFPM linux ($NfpmLinuxUrl). $_"
    }
}
$actualTar = Get-FileSha256Hex $tarPath
if ($actualTar -ne $NfpmLinuxSha256) {
    Remove-Item -LiteralPath $tarPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 nFPM linux не совпал (ожидалось $NfpmLinuxSha256, получено $actualTar)."
}
Write-Host "Распаковка nFPM linux (кэш архива совпал)…"
tar -xzf $tarPath -C $nfpmLinuxCache nfpm
if (-not (Test-Path $nfpmLinuxBin)) {
    throw "После распаковки не найден nFPM linux: $nfpmLinuxBin"
}
Copy-Item -LiteralPath $nfpmLinuxBin -Destination (Join-Path $serverTools "nfpm") -Force
$nfpmSha = Get-FileSha256Hex (Join-Path $serverTools "nfpm")
Write-Utf8NoBom (Join-Path $serverTools "nfpm.sha256.txt") "$nfpmSha  nfpm v$NfpmVersion linux-x86_64`n"

$distRoot = Join-Path $repoRoot "dist"
# не трогать только что собранный $outRoot (иначе 0.13.0 снесётся при наличии 0.13.1/0.13.2 в dist)
$oldDist = Get-ChildItem -LiteralPath $distRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^\d+\.\d+' -and $_.FullName -ne $outRoot } |
    Sort-Object { [version]$_.Name } -Descending |
    Select-Object -Skip 2
foreach ($d in $oldDist) {
    Write-Host "Удаляю старый dist $($d.Name)"
    Remove-Item -LiteralPath $d.FullName -Recurse -Force
}

Write-Host "Готово:"
Get-ChildItem -LiteralPath $outRoot -Directory | ForEach-Object {
    $size = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum
    "{0,-22} {1:N1} МБ" -f $_.Name, ($size / 1MB)
}
Write-Host "Пакеты:"
Get-ChildItem -LiteralPath $packagesDir -File | ForEach-Object {
    "{0,-40} {1:N1} КБ" -f $_.Name, ($_.Length / 1KB)
}
