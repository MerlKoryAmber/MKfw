#Requires -Version 5.1
<#
.SYNOPSIS
  Publish MK FW server (linux-x64) and agent (linux-x64, win-x64) into dist/<version>/…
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

$version = Get-ProductVersion
$outRoot = Join-Path $repoRoot "dist\$version"
Write-Host "Версия: $version"
Write-Host "Выход:  $outRoot"

$targets = @(
    @{ Project = "src\MkFw.Server\MkFw.Server.csproj"; Rid = "linux-x64"; Folder = "server-linux-x64" },
    @{ Project = "src\MkFw.Agent\MkFw.Agent.csproj"; Rid = "linux-x64"; Folder = "agent-linux-x64" },
    @{ Project = "src\MkFw.Agent\MkFw.Agent.csproj"; Rid = "win-x64"; Folder = "agent-win-x64" }
)

foreach ($t in $targets) {
    $outDir = Join-Path $outRoot $t.Folder
    if (Test-Path $outDir) {
        Remove-Item -LiteralPath $outDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null

    Write-Host "publish $($t.Project) ($($t.Rid)) → $($t.Folder)"
    & $dotnet publish (Join-Path $repoRoot $t.Project) `
        -c Release `
        -r $t.Rid `
        --self-contained true `
        -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true `
        -o $outDir
    if ($LASTEXITCODE -ne 0) {
        throw "publish failed: $($t.Project) $($t.Rid)"
    }
}

Write-Host "Готово:"
Get-ChildItem -LiteralPath $outRoot -Directory | ForEach-Object {
    $size = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File | Measure-Object -Property Length -Sum).Sum
    "{0,-22} {1:N1} МБ" -f $_.Name, ($size / 1MB)
}
