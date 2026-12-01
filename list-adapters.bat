@echo off
rem ============================================================================
rem  list-adapters.bat - tampilkan indeks adapter + IPv4 + MAC (urutan Scapy).
rem  Jalankan di TIAP PC untuk tahu angka yang benar buat sender.bat/receiver.bat.
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

"%PY%" list_adapters.py
echo.
pause
endlocal
