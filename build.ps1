#requires -Version 5.1
<#
.SYNOPSIS
  一键运行纯 Java 核心层测试并使用 Gradle 构建 Jetpack Compose Material 3 Release APK
#>
param(
    [switch]$SkipTests,
    [switch]$DebugBuild
)

$ErrorActionPreference = "Stop"

$projectDir = $PSScriptRoot
$gradleBat  = Join-Path $projectDir "gradlew.bat"
if (-not (Test-Path $gradleBat)) {
    $cachedGradle = Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-8.11.1-bin" -Recurse -Filter "gradle.bat" -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
    if ($cachedGradle) { $gradleBat = $cachedGradle }
    else { throw "未找到 gradlew.bat 或本地缓存的 gradle-8.11.1" }
}

function Resolve-JdkBin {
    $candidates = @(
        (Get-Command javac.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue | ForEach-Object { Split-Path -Parent $_ }),
        "C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot\bin"
    )
    foreach ($dir in $candidates) {
        if ($dir -and (Test-Path (Join-Path $dir "javac.exe"))) { return $dir }
    }
    throw "未找到 JDK 17"
}

$jdkBin = Resolve-JdkBin
$javac  = Join-Path $jdkBin "javac.exe"
$java   = Join-Path $jdkBin "java.exe"

if (-not $SkipTests) {
    $testDir = Join-Path $projectDir "build\test_classes"
    if (Test-Path $testDir) { Remove-Item -Recurse -Force $testDir }
    New-Item -ItemType Directory -Force -Path $testDir | Out-Null

    Write-Host "[1/2] 运行纯 Java 核心层单元测试..." -ForegroundColor Cyan
    $coreFiles = @(Get-ChildItem (Join-Path $projectDir "app\src\main\java\com\th1056\claudeenvcheck\core") -Filter "*.java" |
        Select-Object -ExpandProperty FullName)
    $testSrc = Join-Path $projectDir "tests\RunCoreTests.java"
    & $javac -encoding UTF-8 --release 17 -d $testDir @coreFiles $testSrc
    if ($LASTEXITCODE -ne 0) { throw "核心层测试编译失败" }
    & $java -cp $testDir RunCoreTests
    if ($LASTEXITCODE -ne 0) { throw "核心层单元测试未通过！" }
}

$task = if ($DebugBuild) { ":app:assembleDebug" } else { ":app:assembleRelease" }
Write-Host "[2/2] 运行 Gradle $task ..." -ForegroundColor Cyan
Push-Location $projectDir
try {
    & $gradleBat $task --no-daemon
    if ($LASTEXITCODE -ne 0) { throw "Gradle 构建失败" }
} finally {
    Pop-Location
}

$apkSub = if ($DebugBuild) { "app\build\outputs\apk\debug\app-debug.apk" } else { "app\build\outputs\apk\release\app-release.apk" }
$apkSrc = Join-Path $projectDir $apkSub
$outDir = Join-Path $projectDir "build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outApk = Join-Path $outDir "ClaudeEnvCheck-v2.0.0.apk"
Copy-Item $apkSrc $outApk -Force
Get-Item $outApk | Select-Object FullName, Length
