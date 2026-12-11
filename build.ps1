param([string]$Dotnet='dotnet',[string]$Output=(Join-Path $PSScriptRoot 'dist'),[string]$Version=(Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim())
$ErrorActionPreference='Stop'
if($Version -notmatch '^\d+\.\d+\.\d+$'){throw 'Version must be numeric major.minor.patch'}
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
& $Dotnet publish (Join-Path $PSScriptRoot 'Sepehr.App\Sepehr.App.csproj') -c Release -p:PreviewBuild=false "-p:Version=$Version" -p:DebugType=None -p:DebugSymbols=false -o $Output
if($LASTEXITCODE -ne 0){throw 'Build failed'}
Write-Output 'Copy the verified official sing-box 1.14.9 Windows AMD64 files to dist\engine before use. See README-fa.md.'
