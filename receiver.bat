@echo off
rem ============================================================================
rem  receiver.bat - jalankan sisi RECEIVER Periodic-B (input diisi MANUAL).
rem  Jalankan file ini LEBIH DAHULU, di PC receiver.
rem
rem  Anda akan diminta mengetik sendiri di jendela ini:
rem     1) indeks adapter jaringan
rem     2) IPv4 sender (untuk filter pointer)
rem     3) mode counter (1 = utc_clock, 2 = utc_group)
rem  Tip: jalankan list-adapters.bat untuk melihat indeks + IPv4 tiap adapter.
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

rem --- pilih interpreter: venv bila ada, kalau tidak python global -------------
if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

rem --- Scapy/Npcap umumnya butuh hak Administrator untuk capture/kirim frame ---
net session >nul 2>&1
if errorlevel 1 (
    echo [PERINGATAN] Jendela ini BUKAN Administrator.
    echo              Scapy/Npcap biasanya perlu hak admin untuk sniff/kirim paket.
    echo              Tutup, lalu klik kanan "Run as administrator" bila capture gagal.
    echo.
)

echo ============================================================
echo  RECEIVER Periodic-B - isi input secara manual di bawah.
echo  (jalankan list-adapters.bat bila belum tahu indeks/IPv4)
echo ============================================================
echo.

"%PY%" receiverMain.py

echo.
echo [receiver.bat] proses receiver berakhir.
pause
endlocal
