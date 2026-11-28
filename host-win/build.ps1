# Build Script for Al-Kobri Windows 10 x64 Host (`alkobri.exe`)
# Uses the built-in Windows 10 .NET Framework 4.8 C# compiler (`csc.exe`) — zero downloads required.

$ErrorActionPreference = "Stop"

$CscPath = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $CscPath)) {
    throw "Built-in Windows C# compiler not found at: $CscPath"
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$OutDir = Join-Path $ProjectRoot "dist"
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

$OutExe = Join-Path $OutDir "alkobri.exe"
$Sources = Get-ChildItem -Path (Join-Path $ScriptDir "src") -Filter "*.cs" | Sort-Object Name | Select-Object -ExpandProperty FullName

Write-Host "Compiling $($Sources.Count) C# source files into portable x64 binary: $OutExe ..."

& $CscPath `
    /nologo `
    /target:winexe `
    /platform:x64 `
    /optimize+ `
    "/out:$OutExe" `
    /r:System.dll `
    /r:System.Core.dll `
    /r:System.Numerics.dll `
    /r:System.Security.dll `
    /r:System.Drawing.dll `
    /r:System.Windows.Forms.dll `
    /r:System.Web.Extensions.dll `
    $Sources

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

Write-Host "Build succeeded: $OutExe"
