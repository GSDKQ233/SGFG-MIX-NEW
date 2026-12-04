[CmdletBinding()]
param([ValidateSet('Install','Uninstall','Validate')][string]$Action='Install',
      [ValidateSet('On','Off')][string]$AutoConnect='On')
$ErrorActionPreference='Stop'
$arguments=@($Action.ToLowerInvariant())
if($Action -eq 'Install' -and $AutoConnect -eq 'Off'){$arguments+='--manual'}
$app=Join-Path $PSScriptRoot 'SGFG-Desktop.exe'
$p=Start-Process -FilePath $app -ArgumentList $arguments -WindowStyle Hidden -PassThru
# The tray remains resident. Wait only for the installer itself.
$p.WaitForExit()
if($p.ExitCode){
    $log=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SGFG\sing-box-omhy-1.4\desktop-setup.log'
    if(Test-Path -LiteralPath $log){Get-Content -LiteralPath $log -Tail 3 -Encoding utf8}
    throw "SGFG setup returned $($p.ExitCode)"
}
if($Action -eq 'Validate'){
    Get-Content -LiteralPath (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'SGFGDesktop\guard-selftest.json') -Raw -Encoding utf8
}
