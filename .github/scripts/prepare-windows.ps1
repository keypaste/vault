# Prepare the native MSVC library for the Windows conformance job.
param(
    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string] $Arch
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$osArch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
if ($osArch -ne $Arch) { throw "Expected Windows $Arch, found $osArch" }

# rustc.exe can be a rustup proxy, so check the active compiler's host triple.
$cpu = if ($Arch -eq 'arm64') { 'aarch64' } else { 'x86_64' }
if ((rustc -vV) -notcontains "host: $cpu-pc-windows-msvc") {
    throw "Expected a native $Arch MSVC Rust toolchain"
}

$archive = Join-Path $env:RUNNER_TEMP 'sodium.zip'
Invoke-WebRequest "$env:SODIUM_RELEASE/libsodium-1.0.23-msvc.zip" -OutFile $archive
$expected = '99500269599821142ec2391ee5b455c3b2a376b22a8230a5ba7e0da5443e5669'
if ((Get-FileHash -Algorithm SHA256 $archive).Hash -ne $expected) {
    throw 'Unexpected libsodium archive digest'
}
$root = Join-Path $env:RUNNER_TEMP 'sodium'
Expand-Archive -LiteralPath $archive -DestinationPath $root
$dir = Join-Path $root "libsodium\$Arch\Release\v143\dynamic"
$dll = Join-Path $dir 'libsodium.dll'
Get-Item -LiteralPath (Join-Path $dir 'libsodium.lib') | Out-Null

# Windows on Arm can run x64 programs, so a successful launch alone is insufficient.
$machine = if ($Arch -eq 'arm64') { 'Arm64' } else { 'Amd64' }
$tools = (Get-Command python.exe, clang.exe, dotnet.exe).Path
foreach ($file in $tools + $dll) {
    $reader = [Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead($file))
    try {
        $actual = $reader.PEHeaders.CoffHeader.Machine.ToString()
        Write-Host "$actual $file"
        if ($actual -ne $machine) { throw "Expected $machine, found $actual in $file" }
    } finally {
        $reader.Dispose()
    }
}

"SODIUM_LIB_DIR=$dir" >> $env:GITHUB_ENV
"SODIUM_LIBRARY=$dll" >> $env:GITHUB_ENV
$dir >> $env:GITHUB_PATH
