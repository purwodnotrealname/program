@echo off
rem ============================================================================
rem  receiver.bat - jalankan sisi RECEIVER Periodic-B sebagai instance mandiri.
rem  Jalankan file ini LEBIH DAHULU, di PC receiver.
rem
rem  Urutan input yang diisi otomatis ke receiverMain.py:
rem     1) indeks adapter jaringan
rem     2) IPv4 sender (untuk filter pointer)
rem     3) mode counter (1 = utc_clock, 2 = utc_group)
rem
rem  Override lewat argumen:
rem     receiver.bat <indeksAdapter> <ipSender> <mode>
rem     contoh: receiver.bat 3 192.168.1.50 2
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

rem --- EDIT nilai default berikut sesuai PC receiver Anda ----------------------
set "IDX=%~1"
if "%IDX%"=="" set "IDX=0"
set "SENDER_IP=%~2"
if "%SENDER_IP%"=="" set "SENDER_IP=192.168.1.50"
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
    echo              Tutup, lalu klik kanan "Run as administrator" bila capture gagal.
    echo.
)

echo ============================================================
echo  RECEIVER Periodic-B
echo    adapter index : %IDX%
echo    sender IPv4   : %SENDER_IP%
echo    counter mode  : %MODE%   ^(1=utc_clock, 2=utc_group^)
echo    python        : %PY%
echo ------------------------------------------------------------
echo  Tip: untuk melihat daftar indeks adapter, jalankan sekali
echo       "%PY% receiverMain.py" secara manual.
echo ============================================================
echo.

rem --- tulis jawaban ke file sementara lalu umpankan ke stdin program ----------
set "ANS=%TEMP%\pb_receiver_ans_%RANDOM%.txt"
(
    echo %IDX%
    echo %SENDER_IP%
    echo %MODE%
)> "%ANS%"
"%PY%" receiverMain.py < "%ANS%"
del "%ANS%" >nul 2>&1

echo.
echo [receiver.bat] proses receiver berakhir.
pause
endlocal
