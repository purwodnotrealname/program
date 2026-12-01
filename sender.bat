@echo off
rem ============================================================================
rem  sender.bat - jalankan sisi SENDER Periodic-B sebagai instance mandiri.
rem  Jalankan SETELAH receiver siap, di PC sender.
rem
rem  Urutan input yang diisi otomatis ke senderMain.py:
rem     1) bit pesan (hanya 0/1)
rem     2) indeks adapter jaringan
rem     3) mode counter (1 = utc_clock, 2 = utc_group)
rem
rem  Override lewat argumen:
rem     sender.bat <bitPesan> <indeksAdapter> <mode>
rem     contoh: sender.bat 10110100 2 2
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

rem --- EDIT nilai default berikut sesuai PC sender Anda ------------------------
set "MSG=%~1"
if "%MSG%"=="" set "MSG=10110100"
set "IDX=%~2"
if "%IDX%"=="" set "IDX=0"
set "MODE=%~3"
if "%MODE%"=="" set "MODE=2"
rem ----------------------------------------------------------------------------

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
echo  SENDER Periodic-B
echo    message bits  : %MSG%
echo    adapter index : %IDX%
echo    counter mode  : %MODE%   ^(1=utc_clock, 2=utc_group^)
echo    python        : %PY%
echo ------------------------------------------------------------
echo  Pastikan receiver.bat SUDAH berjalan di PC receiver, dan
echo  mode counter di kedua sisi SAMA (%MODE%).
echo  Tip: daftar indeks adapter tampil saat "%PY% senderMain.py".
echo ============================================================
echo.

rem --- tulis jawaban ke file sementara lalu umpankan ke stdin program ----------
set "ANS=%TEMP%\pb_sender_ans_%RANDOM%.txt"
(
    echo %MSG%
    echo %IDX%
    echo %MODE%
)> "%ANS%"
"%PY%" senderMain.py < "%ANS%"
del "%ANS%" >nul 2>&1

echo.
echo [sender.bat] proses sender berakhir.
pause
endlocal
