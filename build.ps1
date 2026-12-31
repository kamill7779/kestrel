#Requires -Version 5.1
<#
.SYNOPSIS
    Kestrel Windows 构建入口（BoringSSL 需要 MSVC 环境）。

.DESCRIPTION
    wreq 的 TLS 后端为 BoringSSL（btls / btls-sys），Windows 构建时需要现场编译：
      * C/C++ 编译器 + Windows SDK  → 来自 VS2022 的 vcvars64.bat
      * nasm                        → BoringSSL 的汇编模块
      * Strawberry Perl             → BoringSSL 的生成脚本
      * libclang (LLVM)             → btls-sys 的 bindgen，需 LIBCLANG_PATH

    本脚本自动探测 VS2022（Professional / Community / Enterprise / BuildTools）的
    vcvars64.bat，导入环境变量、设置 LIBCLANG_PATH / PATH，再执行 cargo。

.PARAMETER Test
    改为执行 `cargo test --release`（其余参数照样透传）。

.PARAMETER CargoArgs
    透传给 cargo 的额外参数，例如 `.\build.ps1 --bin tls_probe`。

.EXAMPLE
    .\build.ps1

.EXAMPLE
    .\build.ps1 --bin tls_probe

.EXAMPLE
    .\build.ps1 -Test
#>
[CmdletBinding()]
param(
    [switch] $Test,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $CargoArgs
)

$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$VcVarsCandidates = @(
    'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
)
$VcVars = $VcVarsCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$LlvmDir = 'C:\Program Files\LLVM\bin'
$LibClang = Join-Path $LlvmDir 'libclang.dll'

# ── 0) 非 ASCII 路径兜底（BoringSSL 的 nasm 无法打开含非 ASCII 字符的路径）──
# 优先 KESTREL_ASCII_ROOT，向后兼容 SENTINEL_ASCII_ROOT，默认 C:\kestrel-ascii。
$AsciiLinkName = if ($env:KESTREL_ASCII_ROOT) {
    $env:KESTREL_ASCII_ROOT
} elseif ($env:SENTINEL_ASCII_ROOT) {
    $env:SENTINEL_ASCII_ROOT
} else {
    'C:\kestrel-ascii'
}

if ($Root -notmatch '[^\x00-\x7F]') {
    Write-Host "[build] 项目路径已是纯 ASCII，无需联接兜底（忽略 $AsciiLinkName）"
} else {
    $ParentDir = Split-Path -Parent $Root
    $needCreate = $true
    if (Test-Path -LiteralPath $AsciiLinkName) {
        $existing = Get-Item -LiteralPath $AsciiLinkName -Force
        if ($existing.LinkType -ne 'Junction') {
            throw "$AsciiLinkName 已存在且不是目录联接；请删掉它，或用 KESTREL_ASCII_ROOT 指定另一个位置"
        }
        $target = $existing.Target
        if ($target -and ($target -eq $ParentDir)) {
            $needCreate = $false
            Write-Host "[build] ASCII 联接复用：$AsciiLinkName -> $ParentDir"
        } else {
            Write-Host "[build] ASCII 联接指向旧路径（$target），重建为 $ParentDir"
            cmd.exe /c rmdir "$AsciiLinkName" | Out-Null
        }
    }
    if ($needCreate) {
        cmd.exe /c mklink /J "$AsciiLinkName" "$ParentDir" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "创建 ASCII 目录联接失败：mklink /J `"$AsciiLinkName`" `"$ParentDir`""
        }
        Write-Host "[build] 非 ASCII 路径兜底：$AsciiLinkName -> $ParentDir"
    }
    $Root = Join-Path $AsciiLinkName (Split-Path -Leaf $Root)
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'Cargo.toml'))) {
        throw "ASCII 联接不可用：$Root\Cargo.toml 不存在（检查 $AsciiLinkName 是否指向 $ParentDir）"
    }
    Write-Host "[build] 从 ASCII 路径构建：$Root（产物仍在本项目 target\release\）"
}

if (-not $VcVars) {
    throw "找不到 VS2022 vcvars64.bat（需要安装 Visual Studio 2022 或 Build Tools 的 C++ 桌面开发工作负载）"
}
if (-not (Test-Path -LiteralPath $LibClang)) {
    throw "找不到 $LibClang（btls-sys 的 bindgen 需要 libclang；请安装 LLVM 或调整 `$LlvmDir）"
}

# ── 1) 导入 vcvars64 环境变量到当前 PowerShell 进程 ──────────────────────
Write-Host "[build] vcvars64 : $VcVars"
$vcEnv = & cmd.exe /c "call `"$VcVars`" >nul 2>&1 && set"
if ($LASTEXITCODE -ne 0) {
    throw "call vcvars64.bat 失败（exit $LASTEXITCODE）"
}
$imported = 0
foreach ($line in $vcEnv) {
    if ($line -match '^([^=]+)=(.*)$') {
        [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2])
        $imported++
    }
}
Write-Host "[build] 导入环境变量 : $imported 项"

# ── 2) libclang（btls-sys bindgen）────────────────────────────────────────
$env:LIBCLANG_PATH = $LlvmDir
if ($env:PATH -notlike "*$LlvmDir*") {
    $env:PATH = "$LlvmDir;$env:PATH"
}
Write-Host "[build] LIBCLANG_PATH: $env:LIBCLANG_PATH"

# ── 3) cargo ──────────────────────────────────────────────────────────────
$extra = @($CargoArgs | Where-Object { $_ -ne '' })
$cargo = if ($Test) { @('test', '--release') } else { @('build', '--release') }
$cargo = @($cargo + $extra)

Push-Location -LiteralPath $Root
try {
    Write-Host "[build] cargo $($cargo -join ' ')"
    & cargo @cargo
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
