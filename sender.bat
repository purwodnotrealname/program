@echo off
rem ============================================================================
rem  sender.bat - jalankan sisi SENDER Periodic-B (input diisi MANUAL).
rem  Jalankan SETELAH receiver siap, di PC sender.
rem
rem  Anda akan diminta mengetik sendiri di jendela ini:
rem     1) bit pesan (hanya 0/1)
rem     2) indeks adapter jaringan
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
    echo              Tutup, lalu klik kanan "Run as administrator" bila pengiriman gagal.
    echo.
)

echo ============================================================
echo  SENDER Periodic-B - isi input secara manual di bawah.
echo  Pastikan receiver SUDAH berjalan dan mode counter kedua
echo  sisi SAMA. (jalankan list-adapters.bat bila belum tahu indeks)
echo ============================================================
echo.

"%PY%" senderMain.py

echo.
echo [sender.bat] proses sender berakhir.
pause
endlocal
