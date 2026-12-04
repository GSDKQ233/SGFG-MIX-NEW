[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$out = Join-Path (Split-Path -Parent $src) 'SGFG-Desktop.exe'
$csc = Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$inputs = @('Wfp.cs','GuardService.cs','TrayStyle.cs','Desktop.cs','Diagnostics.cs','Setup.cs') | ForEach-Object { Join-Path $src $_ }
& $csc /nologo /utf8output /platform:x64 /target:winexe /optimize+ /warn:4 /codepage:65001 "/out:$out" '/reference:System.ServiceProcess.dll' '/reference:System.Windows.Forms.dll' '/reference:System.Drawing.dll' '/reference:System.Web.Extensions.dll' '/reference:System.Security.dll' '/reference:System.IO.Compression.dll' '/reference:System.IO.Compression.FileSystem.dll' @inputs
if ($LASTEXITCODE -ne 0) { throw "Desktop build failed ($LASTEXITCODE)" }
Get-FileHash -Algorithm SHA256 -LiteralPath $out | Select-Object Hash,Path

$directory=Split-Path -Parent $src
$hashes=[ordered]@{}
foreach($f in @('SGFG-Desktop.exe','SGFG-Vue.exe','sgfg.py','guard_client.py','management.py','node_health.py')) {
    $hashes[$f]=(Get-FileHash -LiteralPath (Join-Path $directory $f) -Algorithm SHA256).Hash.ToLowerInvariant()
}
[IO.File]::WriteAllText((Join-Path $directory 'desktop-release.json'),($hashes | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
