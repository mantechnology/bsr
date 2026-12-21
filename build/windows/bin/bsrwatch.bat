@echo off

set "BSR_LOG_DIR=%~dp0..\log"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\bsrvflt" /v log_path 2^>nul') do if /i "%%A"=="REG_SZ" set "BSR_LOG_DIR=%%B"
Powershell.exe -command "Get-Content '%BSR_LOG_DIR%\bsr.log' -Wait -Tail 100"