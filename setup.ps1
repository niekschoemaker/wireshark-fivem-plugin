<#
.SYNOPSIS
    Sets up the build environment for the FiveM Wireshark dissector plugin,
    builds it, and installs the DLL into the Wireshark personal plugins folder.

.DESCRIPTION
    This script:
      1. Downloads Wireshark 3.6.1 source code (if not already present).
      2. Runs Wireshark's win-setup.ps1 to download build dependencies
         (GLib, GnuTLS, etc.).
      3. Configures the Wireshark build tree with CMake (generates config.h).
      4. Copies the plugin source into the tree and builds it.
      5. Copies the resulting fivem.dll to your personal plugins folder.

    Requirements:
      - Visual Studio 2019 or 2022 (with C++ workload)
      - CMake 3.16+     (you have 3.27.1)
      - Python 3         (you have 3.10)
      - Git              (for Wireshark source; otherwise we download a tarball)
      - Internet access  (to download source + build deps)

.PARAMETER WorkDir
    Working directory for downloads and build artifacts.
    Default: C:\dev\wireshark-build

.PARAMETER SkipSourceDownload
    If set, assumes the Wireshark source is already at $WorkDir\wireshark-3.6.1.

.PARAMETER VsVersion
    Visual Studio version year (2019 or 2022). Default: auto-detect.
#>

[CmdletBinding()]
param(
    [string]$WorkDir = "C:\dev\wireshark-build",
    [switch]$SkipSourceDownload,
    [string]$VsVersion = ""
)

$ErrorActionPreference = "Stop"
$PluginSrcDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ---------------------------------------------------------------------------
# Helper: find Visual Studio
# ---------------------------------------------------------------------------
function Find-VsDevCmd {
    $candidates = @(
        "F:\Program Files\Visual Studio\Common7\Tools\VsDevCmd.bat"
        "F:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat"
        "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
        "C:\Program Files\Microsoft Visual Studio\2019\Community\Common7\Tools\VsDevCmd.bat"
        "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\Common7\Tools\VsDevCmd.bat"
        "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\Common7\Tools\VsDevCmd.bat"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "Could not find VsDevCmd.bat. Please install Visual Studio with C++ workload."
}

# ---------------------------------------------------------------------------
# Step 0 – Sanity checks
# ---------------------------------------------------------------------------
Write-Host "`n=== Step 0: Checking prerequisites ===" -ForegroundColor Cyan

if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    throw "CMake not found. Install CMake 3.16+."
}
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python not found. Install Python 3.x."
}

$vsDevCmd = Find-VsDevCmd
Write-Host "  Visual Studio: $vsDevCmd"
Write-Host "  CMake:         $(cmake --version | Select-Object -First 1)"
Write-Host "  Python:        $(python --version 2>&1)"

# Create work directory
if (-not (Test-Path $WorkDir)) {
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}

# ---------------------------------------------------------------------------
# Step 1 – Download Wireshark 3.6.1 source
# ---------------------------------------------------------------------------
$wsSrcDir = Join-Path $WorkDir "wireshark-3.6.1"

if (-not $SkipSourceDownload -and -not (Test-Path $wsSrcDir)) {
    Write-Host "`n=== Step 1: Downloading Wireshark 3.6.1 source ===" -ForegroundColor Cyan
    $tarUrl = "https://2.na.dl.wireshark.org/src/all-versions/wireshark-3.6.1.tar.xz"
    $tarFile = Join-Path $WorkDir "wireshark-3.6.1.tar.xz"

    if (-not (Test-Path $tarFile)) {
        Write-Host "  Downloading from $tarUrl ..."
        Invoke-WebRequest -Uri $tarUrl -OutFile $tarFile -UseBasicParsing
    }

    Write-Host "  Extracting (requires tar, ships with Windows 10+) ..."
    Push-Location $WorkDir
    tar -xf $tarFile
    Pop-Location

    if (-not (Test-Path $wsSrcDir)) {
        throw "Extraction failed - $wsSrcDir not found."
    }
    Write-Host "  Source extracted to $wsSrcDir"
} else {
    Write-Host "`n=== Step 1: Wireshark source already present at $wsSrcDir ===" -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# Step 2 – Copy plugin into source tree
# ---------------------------------------------------------------------------
Write-Host "`n=== Step 2: Copying plugin source into Wireshark tree ===" -ForegroundColor Cyan

$pluginDst = Join-Path $wsSrcDir "plugins\epan\fivem"
if (-not (Test-Path $pluginDst)) {
    New-Item -ItemType Directory -Path $pluginDst -Force | Out-Null
}
Copy-Item (Join-Path $PluginSrcDir "packet-fivem.cpp") $pluginDst -Force
Copy-Item (Join-Path $PluginSrcDir "CMakeLists.txt")   $pluginDst -Force

# Add BUILDING_IN_TREE definition to the plugin's CMakeLists for in-tree mode
$pluginCmake = Join-Path $pluginDst "CMakeLists.txt"
$pluginContent = Get-Content $pluginCmake -Raw
if ($pluginContent -notmatch "set\(BUILDING_IN_TREE TRUE\)") {
    # Prepend the flag so the in-tree path is taken
    $pluginContent = "set(BUILDING_IN_TREE TRUE)`n" + $pluginContent
    Set-Content -Path $pluginCmake -Value $pluginContent
    Write-Host "  Prepended BUILDING_IN_TREE to plugin CMakeLists.txt"
} else {
    Write-Host "  Plugin CMakeLists.txt already has BUILDING_IN_TREE."
}
# Note: The root Wireshark CMakeLists.txt does not have an intermediate
# plugins/epan/CMakeLists.txt in the 3.6.1 release tarball.
# We add fivem via -DCUSTOM_PLUGIN_SRC_DIR passed to cmake in Step 3.

# ---------------------------------------------------------------------------
# Step 3 – Configure Wireshark with CMake
# ---------------------------------------------------------------------------
Write-Host "`n=== Step 3: Configuring Wireshark build (CMake) ===" -ForegroundColor Cyan

$buildDir = Join-Path $wsSrcDir "build"
if (-not (Test-Path $buildDir)) {
    New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
}

# Determine generator
$generator = "Visual Studio 17 2022"
if ($vsDevCmd -match "2019" -or $vsDevCmd -match "\\16\\") {
    $generator = "Visual Studio 16 2019"
}

Write-Host "  Generator: $generator"
Write-Host "  Build dir: $buildDir"
Write-Host "  This may take a while (downloads dependencies) ..."

# Set env vars required by the Wireshark CMake build system
# PLATFORM must be 'x64' (sanity-checked by CMakeLists.txt when using MSVC x64)
$env:PLATFORM = "x64"
# WIRESHARK_BASE_DIR tells CMake where to place/find the prebuilt 3rd-party libs.
# CMake will call win-setup.ps1 internally with: -Destination "$WorkDir\wireshark-win64-libs-3.6"
$env:WIRESHARK_BASE_DIR = $WorkDir

Push-Location $buildDir

cmake -G $generator -A x64 `
    -DBUILD_wireshark=OFF `
    -DBUILD_tshark=OFF `
    -DBUILD_rawshark=OFF `
    -DBUILD_dumpcap=OFF `
    -DBUILD_text2pcap=OFF `
    -DBUILD_mergecap=OFF `
    -DBUILD_reordercap=OFF `
    -DBUILD_editcap=OFF `
    -DBUILD_capinfos=OFF `
    -DBUILD_captype=OFF `
    -DBUILD_randpkt=OFF `
    -DBUILD_dftest=OFF `
    -DBUILD_corbaidl2wrs=OFF `
    -DBUILD_dcerpcidl2wrs=OFF `
    -DBUILD_xxx2deb=OFF `
    -DBUILD_androiddump=OFF `
    -DBUILD_sshdump=OFF `
    -DBUILD_ciscodump=OFF `
    -DBUILD_dpauxmon=OFF `
    -DBUILD_randpktdump=OFF `
    -DBUILD_wifidump=OFF `
    -DBUILD_udpdump=OFF `
    -DBUILD_sharkd=OFF `
    -DBUILD_mmdbresolve=OFF `
    -DENABLE_STATIC=OFF `
    -DFETCH_lua=OFF `
    -DCUSTOM_PLUGIN_SRC_DIR=plugins/epan/fivem `
    $wsSrcDir

if ($LASTEXITCODE -ne 0) {
    Pop-Location
    throw "CMake configuration failed."
}
Pop-Location

# ---------------------------------------------------------------------------
# Step 4 – Build just the fivem plugin
# ---------------------------------------------------------------------------
Write-Host "`n=== Step 4: Building fivem plugin ===" -ForegroundColor Cyan

cmake --build $buildDir --target fivem --config RelWithDebInfo

if ($LASTEXITCODE -ne 0) {
    throw "Build failed."
}

# ---------------------------------------------------------------------------
# Step 5 – Install the DLL
# ---------------------------------------------------------------------------
Write-Host "`n=== Step 5: Installing plugin ===" -ForegroundColor Cyan

$dllCandidates = @(
    (Join-Path $buildDir "run\RelWithDebInfo\plugins\3.6\epan\fivem.dll"),
    (Join-Path $buildDir "plugins\epan\fivem\RelWithDebInfo\fivem.dll"),
    (Join-Path $buildDir "run\plugins\3.6\epan\fivem.dll")
)

$dllPath = $null
foreach ($c in $dllCandidates) {
    if (Test-Path $c) { $dllPath = $c; break }
}

if (-not $dllPath) {
    # Search for it
    $found = Get-ChildItem $buildDir -Recurse -Filter "fivem.dll" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $dllPath = $found.FullName }
}

if (-not $dllPath) {
    Write-Warning "Could not locate fivem.dll in build tree. Check the build output."
    Write-Host "Build directory: $buildDir"
} else {
    $installDir = "$env:APPDATA\Wireshark\plugins\3.6\epan"
    if (-not (Test-Path $installDir)) {
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    }
    Copy-Item $dllPath $installDir -Force
    Write-Host "  Installed: $installDir\fivem.dll" -ForegroundColor Green
    Write-Host "`n  Restart Wireshark to load the plugin." -ForegroundColor Yellow
}

Write-Host "`n=== Done ===" -ForegroundColor Green
