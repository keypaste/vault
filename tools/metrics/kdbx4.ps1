# Set the cost on a temporary KeePassXC import. The meter never runs this helper.
param(
    [Parameter(Mandatory)] [string] $Library,
    [Parameter(Mandatory)] [string] $Source,
    [Parameter(Mandatory)] [string] $OutputFile,
    [Parameter(Mandatory)] [ValidateSet("gzip", "none")] [string] $Mode
)
$ErrorActionPreference = "Stop"
if (Test-Path -LiteralPath $OutputFile) { throw "Fixture destination already exists" }
Add-Type -LiteralPath $Library
$password = [Console]::ReadLine()
$composite = [KeePassLib.Keys.CompositeKey]::new()
$composite.AddUserKey([KeePassLib.Keys.KcpPassword]::new($password))
$db = [KeePassLib.PwDatabase]::new()
$db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath($Source), $composite, $null)
try {
    $kdf = [KeePassLib.Cryptography.KeyDerivation.Argon2Kdf]::new([KeePassLib.Cryptography.KeyDerivation.Argon2Type]::ID)
    $params = $kdf.GetDefaultParameters()
    $params.SetUInt32('V', 19)
    $params.SetUInt32('P', 1)
    $params.SetUInt64('I', 2)
    $params.SetUInt64('M', 67108864)
    $kdf.Randomize($params)
    $db.KdfParameters = $params
    if ($Mode -eq "gzip") { $db.Compression = [KeePassLib.PwCompressionAlgorithm]::GZip }
    else { $db.Compression = [KeePassLib.PwCompressionAlgorithm]::None }
    $db.HistoryMaxItems = -1
    $db.HistoryMaxSize = -1
    $db.SaveAs([KeePassLib.Serialization.IOConnectionInfo]::FromPath($OutputFile), $true, $null)
}
finally {
    $db.Close()
}
