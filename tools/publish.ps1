#Requires -Version 5.1
<#
.SYNOPSIS
  Publish MK FW: сначала агенты (кладутся в server-linux-x64/agents/…), затем сервер.
#>
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$dotnet = Join-Path $env:USERPROFILE ".dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) {
    throw "Не найден SDK: $dotnet"
}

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

    $sha = Get-FileSha256Hex $target
    Set-Content -LiteralPath ($target + ".sha256") -Value "$sha  $BinaryName" -Encoding ASCII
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
Copy-Item -LiteralPath (Join-Path $agentLinuxDist "mkfw-agent") -Destination (Join-Path $agentsInServer "linux-x64\mkfw-agent") -Force
Copy-Item -LiteralPath (Join-Path $agentLinuxDist "mkfw-agent.sha256") -Destination (Join-Path $agentsInServer "linux-x64\mkfw-agent.sha256") -Force
Copy-Item -LiteralPath (Join-Path $agentWinDist "mkfw-agent.exe") -Destination (Join-Path $agentsInServer "win-x64\mkfw-agent.exe") -Force
Copy-Item -LiteralPath (Join-Path $agentWinDist "mkfw-agent.exe.sha256") -Destination (Join-Path $agentsInServer "win-x64\mkfw-agent.exe.sha256") -Force

Write-Host "Готово:"
Get-ChildItem -LiteralPath $outRoot -Directory | ForEach-Object {
    $size = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum
    "{0,-22} {1:N1} МБ" -f $_.Name, ($size / 1MB)
}
