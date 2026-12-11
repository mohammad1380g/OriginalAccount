param(
    [string]$Dotnet='dotnet',
    [string]$SevenZip='C:\Program Files\7-Zip\7z.exe',
    [string]$CacheDirectory=(Join-Path $PSScriptRoot '..\.cache'),
    [string]$OutputDirectory=(Join-Path $PSScriptRoot '..\dist'),
    [switch]$ValidateWindowsFirewall
)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$version=(Get-Content -LiteralPath (Join-Path $root 'VERSION') -Raw).Trim()
if($version -notmatch '^\d+\.\d+\.\d+$'){throw 'Invalid VERSION'}
if([string]::IsNullOrWhiteSpace($env:RELEASE_PASSWORD)){throw 'RELEASE_PASSWORD is required; no unencrypted release is created.'}
if(-not(Test-Path -LiteralPath $SevenZip -PathType Leaf)){throw 'Install 7-Zip from its official website first.'}
$cache=[IO.Path]::GetFullPath($CacheDirectory)
$output=[IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $cache,$output | Out-Null
$archive=Join-Path $output 'OriginalAccount-win-x64.zip'
if(Test-Path -LiteralPath $archive){throw 'Output archive already exists. Use a new OutputDirectory; releases are not overwritten.'}
$session=Join-Path $cache ('package-'+[Guid]::NewGuid().ToString('N'))
$stage=Join-Path $session ('OriginalAccount-'+$version+'-win-x64')
New-Item -ItemType Directory -Force -Path $stage | Out-Null

function Download-Verified([string]$Name,[string]$Url,[string]$Sha256) {
    $target=Join-Path $cache $Name
    if(-not(Test-Path -LiteralPath $target)) {
        Invoke-WebRequest -Uri $Url -OutFile $target -UseBasicParsing
    }
    if((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $Sha256){throw "Checksum mismatch: $Name"}
    return $target
}
$binaryZip=Download-Verified 'sing-box-1.14.9-windows-amd64.zip' 'https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip' '51FE912F6B357ACA1863A747E9E521603C922FDC1557EECBEF5F1271186C76F1'
$sourceZip=Download-Verified 'sing-box-1.14.9.zip' 'https://codeload.github.com/SagerNet/sing-box/zip/refs/tags/v1.14.9' 'CF2C304FD501F3D6D2E5D8961898325AEA5273366E098149A85F92CCCE57A028'
$engineExtract=Join-Path $session 'upstream'
Expand-Archive -LiteralPath $binaryZip -DestinationPath $engineExtract
$coreFiles=@(Get-ChildItem -LiteralPath $engineExtract -Recurse -File -Filter 'sing-box.exe')
$cronetFiles=@(Get-ChildItem -LiteralPath $engineExtract -Recurse -File -Filter 'libcronet.dll')
if($coreFiles.Count -ne 1 -or $cronetFiles.Count -ne 1){throw 'Unexpected upstream archive layout'}
$core=$coreFiles[0].FullName
if((Get-FileHash -LiteralPath $core).Hash -ne '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'){throw 'Unexpected core binary'}
if((Get-FileHash -LiteralPath $cronetFiles[0].FullName).Hash -ne '605AF9EFEB8DAEAB3926F6C3F34E0F075EDF31645E2952BE2E2A5DCA13A97FC2'){throw 'Unexpected Cronet library'}

& $Dotnet run --project (Join-Path $root 'Sepehr.Tests\Sepehr.Tests.csproj') -c Release -- $core (Join-Path $session 'core-tests') 2>&1 | Tee-Object -FilePath (Join-Path $stage 'core-tests.txt')
if($LASTEXITCODE -ne 0){throw 'Core tests failed'}
& (Join-Path $root 'Sepehr.Tests\Network.Tests.ps1') -WorkDirectory (Join-Path $session 'network-tests') -ValidateWindowsRules:$ValidateWindowsFirewall | Tee-Object -FilePath (Join-Path $stage 'network-tests.txt')
& $Dotnet run --project (Join-Path $root 'Sepehr.UiTests\Sepehr.UiTests.csproj') -c Release 2>&1 | Tee-Object -FilePath (Join-Path $stage 'ui-tests.txt')
if($LASTEXITCODE -ne 0){throw 'WPF resource tests failed'}
& (Join-Path $root 'build.ps1') -Dotnet $Dotnet -Output $stage -Version $version
if(-not(Test-Path -LiteralPath (Join-Path $stage 'AghaMamadVPN.exe'))){throw 'Application was not published'}
$manifest=[xml](Get-Content -LiteralPath (Join-Path $root 'Sepehr.App\app.manifest') -Raw)
if($manifest.SelectSingleNode('//*[local-name()="requestedExecutionLevel"]').level -ne 'requireAdministrator'){throw 'Production manifest must request Administrator'}

New-Item -ItemType Directory -Force -Path (Join-Path $stage 'engine'),(Join-Path $stage 'sources'),(Join-Path $stage 'licenses') | Out-Null
Copy-Item -LiteralPath $core,$cronetFiles[0].FullName -Destination (Join-Path $stage 'engine')
Copy-Item -LiteralPath $sourceZip -Destination (Join-Path $stage 'sources')
Get-ChildItem -LiteralPath (Join-Path $root 'third-party') -File | Copy-Item -Destination (Join-Path $stage 'licenses')
Copy-Item -LiteralPath (Join-Path $root 'README-fa.md'),(Join-Path $root 'TESTING.md') -Destination $stage
Set-Content -LiteralPath (Join-Path $stage 'VERSION.txt') -Value $version -Encoding UTF8
$checksums=@(Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant(),$_.FullName.Substring($stage.Length+1).Replace('\','/')
})
Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Value $checksums -Encoding ASCII

Push-Location $session
try {
    # Password is supplied through an environment variable, never stored in source or release notes.
    & $SevenZip a -tzip $archive (Split-Path $stage -Leaf) '-mem=AES256' '-mx=5' "-p$env:RELEASE_PASSWORD" '-bd' '-y'
    if($LASTEXITCODE -ne 0){throw 'Encrypted archive creation failed'}
} finally {Pop-Location}
& $SevenZip t $archive "-p$env:RELEASE_PASSWORD" '-bd' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Archive integrity/password check failed'}
$wrongPassword='incorrect-'+[Guid]::NewGuid().ToString('N')
& $SevenZip t $archive "-p$wrongPassword" '-bd' 2>&1 | Out-Null
if($LASTEXITCODE -eq 0){throw 'Archive unexpectedly accepts an incorrect password'}
$listing=& $SevenZip l $archive '-slt'
if(-not($listing -match 'Method = AES-256')){throw 'AES-256 encryption was not detected'}
Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS.txt') -Encoding ASCII -Value ('{0}  OriginalAccount-win-x64.zip' -f (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant())
Write-Output "Verified encrypted release: $archive"
