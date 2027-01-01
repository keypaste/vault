param(
    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string] $Arch
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

# Windows on Arm also runs x64 programs, so passing tests do not prove a native build.
$cpu = if ($Arch -eq 'arm64') { 'aarch64' } else { 'x86_64' }
if ((rustc -vV) -notcontains "host: $cpu-pc-windows-msvc") {
    throw "Expected a native $Arch MSVC Rust toolchain"
}

# The format pins this version.
$version = '1.0.22'
$archive = Join-Path $env:RUNNER_TEMP 'sodium.zip'
Invoke-WebRequest "https://github.com/jedisct1/libsodium/releases/download/$version-RELEASE/libsodium-$version-msvc.zip" -OutFile $archive
if ((Get-FileHash -Algorithm SHA256 $archive).Hash -ne '3e03a726fac4bc09cb61d8f29d658ef7a5eca0811de59082130414f7ca2e4279') {
    throw 'Unexpected libsodium archive digest'
}
$root = Join-Path $env:RUNNER_TEMP 'sodium'
Expand-Archive -LiteralPath $archive -DestinationPath $root
$dir = Join-Path $root "libsodium\$Arch\Release\v143\dynamic"

"SODIUM_LIB_DIR=$dir" >> $env:GITHUB_ENV
$dir >> $env:GITHUB_PATH
