@echo off
setlocal DisableDelayedExpansion
if "%~1"=="" exit /b 1
if "%~2"=="" exit /b 1
set "BSR_HASH_FILE=%~f1"
set "BSR_DRIVER_FILE=%~f2"
rem Keep paths out of PowerShell source. MD5 matches the existing driver build.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference='Stop';" ^
  "function Read-Md5($path) {" ^
  "  $stream=[IO.File]::OpenRead($path); $md5=$null;" ^
  "  try { $md5=[Security.Cryptography.MD5]::Create(); [BitConverter]::ToString($md5.ComputeHash($stream)).Replace('-','') }" ^
  "  finally { $stream.Dispose(); if ($md5) { $md5.Dispose() } }" ^
  "};" ^
  "$expected=[IO.File]::ReadAllText($env:BSR_HASH_FILE) -replace '\s','';" ^
  "if ($expected -notmatch '^[0-9a-f]{32}$') { throw 'Invalid driver hash file' };" ^
  "$target=$env:BSR_DRIVER_FILE; $source=$target;" ^
  "if ([IO.Path]::GetDirectoryName($target) -eq [IO.Path]::Combine([Environment]::SystemDirectory,'drivers')) {" ^
  "  $key='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager';" ^
  "  $ops=[Microsoft.Win32.Registry]::GetValue($key,'PendingFileRenameOperations',$null);" ^
  "  for ($i=0; $i+1 -lt $ops.Length; $i+=2) {" ^
  "    $dest=$ops[$i+1].TrimStart('!') -replace '^\\\?\?\\','';" ^
  "    if ($dest -eq $target) { $source=$ops[$i] -replace '^\\\?\?\\','' }" ^
  "  }" ^
  "};" ^
  "if ((Read-Md5 $source) -ne $expected) { throw 'Driver hash mismatch' };" ^
  "Write-Output ('Driver hash verified for '+$target)" >hash.log 2>&1
exit /b %errorlevel%
