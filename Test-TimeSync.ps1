<#
.SYNOPSIS
    Uji jangka panjang akurasi sinkronisasi waktu Windows: offset, drift, dan latensi pergantian detik.

.DESCRIPTION
    Setiap siklus (default 60 detik) skrip ini:
      1. Mengukur offset jam lokal terhadap beberapa server NTP referensi memakai klien SNTP sendiri
         (bukan w32tm), dengan timestamp resolusi tinggi (GetSystemTimePreciseAsFileTime).
         Per server dikirim beberapa query dan diambil yang delay-nya paling kecil.
         Offset akhir = median antar server. (offset = referensi - lokal)
      2. Mengukur latensi pergantian detik: seberapa telat program mendeteksi batas detik pada jam
         resolusi tinggi, dan seberapa telat jam "kasar" (GetSystemTimeAsFileTime, dipakai API lama)
         menampilkan detik baru.
      3. Mencatat status layanan W32Time dan snapshot "w32tm /query /status /verbose".
    Di akhir (atau saat Ctrl+C) dibuat ringkasan statistik: min/maks/median/P95/P99/stddev offset,
    jumlah lompatan (step) akibat resync, dan estimasi drift (ppm dan ms/jam) per segmen.

    Mode normal  : sinkronisasi tetap aktif -> mengukur AKURASI hasil sinkronisasi Anda.
    Mode -FreeRun: layanan W32Time dihentikan dan task dinonaktifkan sementara -> mengukur DRIFT
                   ALAMI osilator PC. Semua dikembalikan otomatis di akhir. Wajib Administrator.

    Tips: pilih server referensi yang BERBEDA dari yang dipakai w32time (time.windows.com dan
    id.pool.ntp.org), supaya pengukuran independen.

.PARAMETER DurationHours       Lama pengujian (jam). Default 3.
.PARAMETER IntervalSeconds     Jarak antar siklus pengukuran (detik, minimal 15). Default 60.
.PARAMETER ReferenceServers    Daftar server NTP referensi.
.PARAMETER QueriesPerServer    Jumlah query per server per siklus (diambil delay terkecil).
.PARAMETER TickSamples         Jumlah batas detik yang diuji per siklus (0 = nonaktif).
.PARAMETER StepThresholdMs     Perubahan offset antar sampel yang dianggap "lompatan" (ms).
.PARAMETER TaskName            Nama scheduled task sinkronisasi (untuk preflight dan FreeRun).
.PARAMETER OutDir              Folder hasil. Default: %USERPROFILE%\TimeSyncTest_<waktu>.
.PARAMETER FreeRun             Matikan sinkronisasi selama uji (butuh Administrator).

.EXAMPLE
    .\Test-TimeSync.ps1 -DurationHours 3
.EXAMPLE
    .\Test-TimeSync.ps1 -DurationHours 6 -IntervalSeconds 30
.EXAMPLE
    .\Test-TimeSync.ps1 -DurationHours 4 -FreeRun
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(0.01, 168)][double]$DurationHours = 3,
    [ValidateRange(15, 3600)][int]$IntervalSeconds = 60,
    [string[]]$ReferenceServers = @('time.cloudflare.com', 'time.google.com', 'pool.ntp.org'),
    [ValidateRange(1, 10)][int]$QueriesPerServer = 4,
    [ValidateRange(0, 50)][int]$TickSamples = 5,
    [double]$StepThresholdMs = 50,
    [int]$SnapshotEveryCycles = 10,
    [string]$TaskName = 'SyncWaktuNTP',
    [string]$OutDir,
    [switch]$FreeRun
)

$ErrorActionPreference = 'Continue'

# Paksa format angka invariant (Windows Indonesia memakai koma desimal -> merusak CSV)
$ci = [System.Globalization.CultureInfo]::InvariantCulture
[System.Threading.Thread]::CurrentThread.CurrentCulture = $ci

$utf8 = New-Object System.Text.UTF8Encoding($false)

# ----------------------------------------------------------------------------------------------
# Kode C#: klien SNTP + pengukur latensi pergantian detik
# ----------------------------------------------------------------------------------------------
$csharp = @'
using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

public class SntpResult
{
    public bool Ok;
    public string Error;
    public double OffsetMs;
    public double DelayMs;
    public int Stratum;
    public string Address;
}

public class TickResult
{
    public double[] DetectLatencyUs;
    public double[] CoarseLagMs;
}

public static class TimeProbe
{
    [DllImport("kernel32.dll")]
    private static extern void GetSystemTimePreciseAsFileTime(out long fileTime);

    [DllImport("kernel32.dll")]
    private static extern void GetSystemTimeAsFileTime(out long fileTime);

    private const long TicksPerSecond = 10000000L;
    private static readonly long Ft1900 = new DateTime(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();

    public static long PreciseTicks() { long t; GetSystemTimePreciseAsFileTime(out t); return t; }
    public static long CoarseTicks() { long t; GetSystemTimeAsFileTime(out t); return t; }

    private static double FtToSec1900(long ft)
    {
        return (double)(ft - Ft1900) / TicksPerSecond;
    }

    private static void WriteNtp(byte[] b, int off, long fileTime)
    {
        long ticks = fileTime - Ft1900;
        uint sec = (uint)(ticks / TicksPerSecond);
        uint frac = (uint)(((double)(ticks % TicksPerSecond)) * 4294967296.0 / TicksPerSecond);
        b[off] = (byte)(sec >> 24);
        b[off + 1] = (byte)(sec >> 16);
        b[off + 2] = (byte)(sec >> 8);
        b[off + 3] = (byte)sec;
        b[off + 4] = (byte)(frac >> 24);
        b[off + 5] = (byte)(frac >> 16);
        b[off + 6] = (byte)(frac >> 8);
        b[off + 7] = (byte)frac;
    }

    private static double ReadNtp(byte[] b, int off)
    {
        uint sec = ((uint)b[off] << 24) | ((uint)b[off + 1] << 16) | ((uint)b[off + 2] << 8) | (uint)b[off + 3];
        uint frac = ((uint)b[off + 4] << 24) | ((uint)b[off + 5] << 16) | ((uint)b[off + 6] << 8) | (uint)b[off + 7];
        return (double)sec + (double)frac / 4294967296.0;
    }

    // offset = ((T2 - T1) + (T3 - T4)) / 2  ; delay = (T4 - T1) - (T3 - T2)
    public static SntpResult Query(string host, int timeoutMs)
    {
        SntpResult r = new SntpResult();
        r.Error = "";
        r.Address = "";
        try
        {
            IPAddress ip = null;
            foreach (IPAddress a in Dns.GetHostAddresses(host))
            {
                if (a.AddressFamily == AddressFamily.InterNetwork) { ip = a; break; }
            }
            if (ip == null) { r.Error = "DNS: tidak ada alamat IPv4"; return r; }
            r.Address = ip.ToString();

            byte[] req = new byte[48];
            req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)

            using (UdpClient udp = new UdpClient(AddressFamily.InterNetwork))
            {
                udp.Client.ReceiveTimeout = timeoutMs;
                udp.Client.SendTimeout = timeoutMs;
                udp.Connect(ip, 123);

                long t1 = PreciseTicks();
                WriteNtp(req, 40, t1);
                long sw1 = Stopwatch.GetTimestamp();
                udp.Send(req, req.Length);

                IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                byte[] resp = udp.Receive(ref ep);
                long t4 = PreciseTicks();
                long sw4 = Stopwatch.GetTimestamp();

                if (resp.Length < 48) { r.Error = "Respons terlalu pendek"; return r; }
                int li = resp[0] >> 6;
                int mode = resp[0] & 0x07;
                r.Stratum = resp[1];
                if (mode != 4) { r.Error = "Mode respons tidak valid"; return r; }
                if (r.Stratum == 0) { r.Error = "Kiss-o-Death / stratum 0"; return r; }
                if (li == 3) { r.Error = "Server belum sinkron (LI=3)"; return r; }
                for (int i = 0; i < 8; i++)
                {
                    if (resp[24 + i] != req[40 + i]) { r.Error = "Originate timestamp tidak cocok"; return r; }
                }

                double T1 = FtToSec1900(t1);
                double T4 = FtToSec1900(t4);
                double T2 = ReadNtp(resp, 32);
                double T3 = ReadNtp(resp, 40);
                double rtt = (double)(sw4 - sw1) / (double)Stopwatch.Frequency;

                r.DelayMs = (rtt - (T3 - T2)) * 1000.0;
                r.OffsetMs = (((T2 - T1) + (T3 - T4)) / 2.0) * 1000.0;
                r.Ok = true;
            }
        }
        catch (SocketException)
        {
            r.Error = "Timeout / socket error (UDP 123 diblokir?)";
        }
        catch (Exception ex)
        {
            r.Error = ex.GetType().Name + ": " + ex.Message;
        }
        return r;
    }

    // Menunggu 'count' batas detik pada jam lokal. Mengukur:
    //  - DetectLatencyUs : keterlambatan deteksi batas detik pada jam presisi (mikrodetik)
    //  - CoarseLagMs     : berapa lama jam kasar (GetSystemTimeAsFileTime) baru menampilkan detik baru
    //                      (NaN bila tidak bisa diukur karena thread terlambat bangun)
    public static TickResult TickLatency(int count)
    {
        TickResult res = new TickResult();
        res.DetectLatencyUs = new double[count];
        res.CoarseLagMs = new double[count];
        ThreadPriority old = Thread.CurrentThread.Priority;
        try
        {
            Thread.CurrentThread.Priority = ThreadPriority.Highest;
            for (int i = 0; i < count; i++)
            {
                long now = PreciseTicks();
                long next = ((now / TicksPerSecond) + 1) * TicksPerSecond;
                if (next - now < 500000L) { next += TicksPerSecond; }

                long sleepMs = (next - now) / 10000L - 30;
                if (sleepMs > 0) { Thread.Sleep((int)sleepMs); }

                long p;
                do { p = PreciseTicks(); } while (p < next);
                res.DetectLatencyUs[i] = (p - next) / 10.0;

                long c = CoarseTicks();
                if (c >= next)
                {
                    res.CoarseLagMs[i] = double.NaN;
                }
                else
                {
                    do { c = CoarseTicks(); } while (c < next);
                    long p2 = PreciseTicks();
                    res.CoarseLagMs[i] = (p2 - next) / 10000.0;
                }
            }
        }
        finally
        {
            Thread.CurrentThread.Priority = old;
        }
        return res;
    }
}
'@

if (-not ([System.Management.Automation.PSTypeName]'TimeProbe').Type) {
    Add-Type -TypeDefinition $csharp -Language CSharp
}

# ----------------------------------------------------------------------------------------------
# Fungsi bantu
# ----------------------------------------------------------------------------------------------
function Add-Text {
    param([string]$Path, [string]$Text)
    [System.IO.File]::AppendAllText($Path, $Text, $utf8)
}

function ConvertTo-CsvField {
    param([string]$Value)
    return '"' + ($Value -replace '"', '""') + '"'
}

function Format-Num {
    param($Value, [int]$Decimals = 3)
    if ($null -eq $Value) { return '-' }
    $d = [double]$Value
    if ([double]::IsNaN($d)) { return '-' }
    return $d.ToString('F' + $Decimals, $ci)
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    try {
        return ((& $Exe @Arguments 2>&1 | Out-String).Trim())
    } catch {
        return ('ERROR: ' + $_.Exception.Message)
    }
}

function Get-Percentile {
    param([double[]]$Sorted, [double]$P)
    if ($null -eq $Sorted -or $Sorted.Count -eq 0) { return [double]::NaN }
    if ($Sorted.Count -eq 1) { return $Sorted[0] }
    $rank = ($P / 100.0) * ($Sorted.Count - 1)
    $lo = [int][math]::Floor($rank)
    $hi = [int][math]::Ceiling($rank)
    return $Sorted[$lo] + ($Sorted[$hi] - $Sorted[$lo]) * ($rank - $lo)
}

function Get-Stats {
    param([double[]]$Values)
    if ($null -eq $Values -or $Values.Count -eq 0) { return $null }
    $sorted = [double[]]@($Values | Sort-Object)
    $n = $sorted.Count
    $sum = 0.0
    foreach ($v in $sorted) { $sum += $v }
    $mean = $sum / $n
    $ss = 0.0
    foreach ($v in $sorted) { $ss += ($v - $mean) * ($v - $mean) }
    $sd = 0.0
    if ($n -gt 1) { $sd = [math]::Sqrt($ss / ($n - 1)) }
    return [pscustomobject]@{
        N      = $n
        Min    = $sorted[0]
        Max    = $sorted[$n - 1]
        Mean   = $mean
        Median = (Get-Percentile $sorted 50)
        P95    = (Get-Percentile $sorted 95)
        P99    = (Get-Percentile $sorted 99)
        StdDev = $sd
    }
}

# Kemiringan regresi linear (satuan Y per satuan X)
function Get-Slope {
    param([double[]]$X, [double[]]$Y)
    $n = $X.Count
    if ($n -lt 2) { return [double]::NaN }
    $mx = ($X | Measure-Object -Average).Average
    $my = ($Y | Measure-Object -Average).Average
    $sxx = 0.0
    $sxy = 0.0
    for ($i = 0; $i -lt $n; $i++) {
        $dx = $X[$i] - $mx
        $sxx += $dx * $dx
        $sxy += $dx * ($Y[$i] - $my)
    }
    if ($sxx -eq 0) { return [double]::NaN }
    return $sxy / $sxx
}

function Measure-Reference {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($srv in $ReferenceServers) {
        $best = $null
        $lastErr = ''
        for ($i = 0; $i -lt $QueriesPerServer; $i++) {
            $q = [TimeProbe]::Query($srv, 2000)
            if ($q.Ok) {
                if ($null -eq $best -or $q.DelayMs -lt $best.DelayMs) { $best = $q }
            } else {
                $lastErr = $q.Error
            }
            if ($i -lt ($QueriesPerServer - 1)) { Start-Sleep -Milliseconds 200 }
        }
        if ($null -ne $best) {
            $out.Add([pscustomobject]@{
                Server = $srv; Ok = $true; Address = $best.Address
                OffsetMs = [double]$best.OffsetMs; DelayMs = [double]$best.DelayMs
                Stratum = [int]$best.Stratum; Error = ''
            })
        } else {
            $out.Add([pscustomobject]@{
                Server = $srv; Ok = $false; Address = ''
                OffsetMs = [double]::NaN; DelayMs = [double]::NaN
                Stratum = 0; Error = $lastErr
            })
        }
    }
    return $out.ToArray()
}

function Save-W32Snapshot {
    param([string]$Label)
    $txt = '===== ' + $Label + ' | UTC ' + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss.fff') + " =====`r`n"
    $txt += (Invoke-Native 'w32tm.exe' @('/query', '/status', '/verbose')) + "`r`n`r`n"
    Add-Text $script:snapLog $txt
}

function Get-Preflight {
    $o = New-Object System.Collections.Generic.List[string]
    $o.Add('Waktu UTC sekarang : ' + [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss.fff'))
    $o.Add('Zona waktu lokal   : ' + [TimeZoneInfo]::Local.Id + '  (jam sistem Windows tetap UTC di dalam; zona hanya tampilan)')
    $o.Add('PowerShell         : ' + $PSVersionTable.PSVersion.ToString())
    $svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
    if ($svc) { $o.Add('Layanan W32Time    : ' + $svc.Status + ' (StartType: ' + $svc.StartType + ')') }
    else { $o.Add('Layanan W32Time    : tidak ditemukan') }
    $o.Add('')
    $o.Add('--- w32tm /query /source ---')
    $o.Add((Invoke-Native 'w32tm.exe' @('/query', '/source')))
    $o.Add('')
    $o.Add('--- w32tm /query /peers ---')
    $o.Add((Invoke-Native 'w32tm.exe' @('/query', '/peers')))
    $o.Add('')
    $o.Add('--- w32tm /query /status ---')
    $o.Add((Invoke-Native 'w32tm.exe' @('/query', '/status')))
    $o.Add('')
    $o.Add('--- w32tm /query /configuration ---')
    $o.Add((Invoke-Native 'w32tm.exe' @('/query', '/configuration')))
    $o.Add('')
    $o.Add("--- Scheduled task '" + $TaskName + "' ---")
    try {
        $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $ti = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
        $o.Add('State            : ' + $t.State)
        $o.Add('LastRunTime      : ' + $ti.LastRunTime)
        $o.Add('LastTaskResult   : ' + $ti.LastTaskResult + '  (0 = sukses)')
        $o.Add('NextRunTime      : ' + $ti.NextRunTime)
    } catch {
        $o.Add('Task tidak ditemukan / tidak bisa dibaca: ' + $_.Exception.Message)
    }
    return ($o -join "`r`n")
}

function Write-Summary {
    param(
        [System.Collections.Generic.List[object]]$Samples,
        [string]$Path,
        [datetime]$StartUtc,
        [datetime]$EndUtc,
        $PostResyncOffsetMs
    )
    $L = New-Object System.Collections.Generic.List[string]
    $valid = @($Samples | Where-Object { -not [double]::IsNaN($_.OffsetMs) })

    $L.Add('==================== RINGKASAN UJI SINKRONISASI WAKTU ====================')
    if ($FreeRun) { $L.Add('Mode                : FreeRun (sinkronisasi dimatikan -> drift alami)') }
    else { $L.Add('Mode                : Normal (sinkronisasi aktif -> akurasi hasil sinkronisasi)') }
    $L.Add('Mulai (UTC)         : ' + $StartUtc.ToString('yyyy-MM-dd HH:mm:ss'))
    $L.Add('Selesai (UTC)       : ' + $EndUtc.ToString('yyyy-MM-dd HH:mm:ss'))
    $L.Add('Durasi aktual       : ' + (Format-Num (($EndUtc - $StartUtc).TotalHours) 2) + ' jam')
    $L.Add('Server referensi    : ' + ($ReferenceServers -join ', '))
    $L.Add('Sampel valid/total  : ' + $valid.Count + ' / ' + $Samples.Count)

    if ($valid.Count -eq 0) {
        $L.Add('')
        $L.Add('Tidak ada sampel valid. Periksa koneksi internet / firewall (UDP 123 keluar).')
    } else {
        $off = [double[]]@($valid | ForEach-Object { $_.OffsetMs })
        $abs = [double[]]@($off | ForEach-Object { [math]::Abs($_) })
        $so = Get-Stats $off

        $L.Add('')
        $L.Add('--- Offset jam lokal (offset = referensi - lokal; positif = jam lokal tertinggal) ---')
        $L.Add('Min / Maks (ms)     : ' + (Format-Num $so.Min) + ' / ' + (Format-Num $so.Max))
        $L.Add('Rata-rata (ms)      : ' + (Format-Num $so.Mean))
        $L.Add('Median (ms)         : ' + (Format-Num $so.Median))
        $L.Add('StdDev (ms)         : ' + (Format-Num $so.StdDev))
        $L.Add('P95 / P99 |offset|  : ' + (Format-Num (Get-Percentile ([double[]]@($abs | Sort-Object)) 95)) + ' / ' + (Format-Num (Get-Percentile ([double[]]@($abs | Sort-Object)) 99)) + ' ms')
        $worst = $valid | Sort-Object { [math]::Abs($_.OffsetMs) } -Descending | Select-Object -First 1
        $L.Add('|Offset| terbesar   : ' + (Format-Num ([math]::Abs($worst.OffsetMs))) + ' ms pada ' + $worst.Utc.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC')
        foreach ($thr in 1, 5, 10, 50, 100, 1000) {
            $c = @($abs | Where-Object { $_ -le $thr }).Count
            $L.Add(('Sampel |offset| <= {0,4} ms : {1} %' -f $thr, (Format-Num (100.0 * $c / $abs.Count) 1)))
        }

        $dly = [double[]]@($valid | Where-Object { -not [double]::IsNaN($_.BestDelayMs) } | ForEach-Object { $_.BestDelayMs })
        if ($dly.Count -gt 0) {
            $sd = Get-Stats $dly
            $L.Add('')
            $L.Add('--- Kualitas pengukuran (delay jaringan ke server referensi) ---')
            $L.Add('Delay median / P95  : ' + (Format-Num $sd.Median) + ' / ' + (Format-Num $sd.P95) + ' ms')
            $L.Add('Batas ketidakpastian: sekitar +/- ' + (Format-Num ($sd.Median / 2.0)) + ' ms (delay/2). Klaim akurasi di bawah angka ini tidak bermakna.')
        }

        $tAvg = [double[]]@($valid | Where-Object { -not [double]::IsNaN($_.TickAvgUs) } | ForEach-Object { $_.TickAvgUs })
        $tMax = [double[]]@($valid | Where-Object { -not [double]::IsNaN($_.TickMaxUs) } | ForEach-Object { $_.TickMaxUs })
        $cAvg = [double[]]@($valid | Where-Object { -not [double]::IsNaN($_.CoarseAvgMs) } | ForEach-Object { $_.CoarseAvgMs })
        $cMax = [double[]]@($valid | Where-Object { -not [double]::IsNaN($_.CoarseMaxMs) } | ForEach-Object { $_.CoarseMaxMs })
        if ($tAvg.Count -gt 0) {
            $sa = Get-Stats $tAvg
            $sm = Get-Stats $tMax
            $L.Add('')
            $L.Add('--- Latensi pergantian detik ---')
            $L.Add('Deteksi batas detik (jam presisi): rata-rata ' + (Format-Num $sa.Mean 1) + ' us | P99 dari maks per siklus ' + (Format-Num $sm.P99 1) + ' us | maks ' + (Format-Num $sm.Max 1) + ' us')
            if ($cAvg.Count -gt 0) {
                $sc = Get-Stats $cAvg
                $scm = Get-Stats $cMax
                $L.Add('Jam kasar (GetSystemTimeAsFileTime) telat menampilkan detik baru: rata-rata ' + (Format-Num $sc.Mean 3) + ' ms | maks ' + (Format-Num $scm.Max 3) + ' ms')
            }
            $L.Add('Catatan: ini mengukur kualitas/jitter jam dan penjadwalan OS, BUKAN akurasi terhadap UTC (itu = offset di atas).')
        }

        $steps = @($valid | Where-Object { $_.Step })
        $L.Add('')
        $L.Add('--- Lompatan (step) offset > ' + (Format-Num $StepThresholdMs 0) + ' ms antar sampel (indikasi resync menggeser jam) ---')
        $L.Add('Jumlah lompatan     : ' + $steps.Count)
        foreach ($s in ($steps | Select-Object -First 20)) {
            $L.Add('  ' + $s.Utc.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC  delta offset ' + (Format-Num $s.DeltaMs) + ' ms')
        }

        # Segmen antar lompatan -> estimasi drift
        $segs = New-Object System.Collections.Generic.List[object]
        $cur = New-Object System.Collections.Generic.List[object]
        foreach ($s in $valid) {
            if ($s.Step -and $cur.Count -gt 0) {
                $segs.Add($cur.ToArray())
                $cur = New-Object System.Collections.Generic.List[object]
            }
            $cur.Add($s)
        }
        if ($cur.Count -gt 0) { $segs.Add($cur.ToArray()) }

        $L.Add('')
        $L.Add('--- Estimasi drift (regresi linear offset terhadap waktu) ---')
        $L.Add('Slope positif = jam lokal berjalan lebih LAMBAT dari referensi; negatif = lebih CEPAT.')
        $L.Add('1 ppm = 0,0036 detik/jam = 3,6 ms/jam = 86,4 ms/hari.')
        if ($valid.Count -ge 5) {
            $xs = [double[]]@($valid | ForEach-Object { $_.ElapsedSec })
            $slope = Get-Slope $xs $off
            if (-not [double]::IsNaN($slope)) {
                $L.Add('Seluruh uji         : ' + (Format-Num ($slope * 1000.0) 3) + ' ppm  (' + (Format-Num ($slope * 3600.0) 2) + ' ms/jam)')
            }
        }
        $segPpm = New-Object System.Collections.Generic.List[double]
        $idx = 0
        foreach ($seg in $segs) {
            $idx++
            if ($seg.Count -lt 5) { continue }
            $sx = [double[]]@($seg | ForEach-Object { $_.ElapsedSec })
            $sy = [double[]]@($seg | ForEach-Object { $_.OffsetMs })
            $sl = Get-Slope $sx $sy
            if ([double]::IsNaN($sl)) { continue }
            $segPpm.Add($sl * 1000.0)
            if ($segPpm.Count -le 15) {
                $L.Add(('Segmen {0,2} ({1,4} sampel) : {2} ppm  ({3} ms/jam)' -f $idx, $seg.Count, (Format-Num ($sl * 1000.0) 3), (Format-Num ($sl * 3600.0) 2)))
            }
        }
        if ($segPpm.Count -gt 0) {
            $sp = Get-Stats ([double[]]$segPpm.ToArray())
            $L.Add('Median drift antar segmen: ' + (Format-Num $sp.Median 3) + ' ppm')
        }
        if (-not $FreeRun) {
            $L.Add('Catatan: saat sinkronisasi aktif, W32Time terus mengoreksi jam, jadi angka ini BUKAN drift alami.')
            $L.Add('         Jalankan ulang dengan -FreeRun untuk mengukur drift alami perangkat keras.')
        } else {
            $L.Add('Offset akhir uji (FreeRun) = akumulasi drift selama uji: ' + (Format-Num $off[$off.Count - 1]) + ' ms')
        }
    }

    if ($null -ne $PostResyncOffsetMs -and -not [double]::IsNaN([double]$PostResyncOffsetMs)) {
        $L.Add('')
        $L.Add('Offset ~10 detik setelah resync pemulihan: ' + (Format-Num $PostResyncOffsetMs) + ' ms')
    }

    $L.Add('')
    $L.Add('--- Scheduled task ---')
    try {
        $ti = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
        $L.Add('LastRunTime / LastTaskResult : ' + $ti.LastRunTime + ' / ' + $ti.LastTaskResult + '  (0 = sukses)')
    } catch {
        $L.Add("Task '" + $TaskName + "' tidak ditemukan.")
    }
    $L.Add('')
    $L.Add('File hasil di: ' + $script:OutDir)

    $L | ForEach-Object { Write-Host $_ }
    [System.IO.File]::WriteAllText($Path, ($L -join "`r`n"), $utf8)
}

# ----------------------------------------------------------------------------------------------
# Persiapan
# ----------------------------------------------------------------------------------------------
if ($FreeRun -and -not (Test-Admin)) {
    throw 'Mode -FreeRun memerlukan PowerShell yang dijalankan sebagai Administrator.'
}

$startUtc = [DateTime]::UtcNow
if (-not $OutDir) { $OutDir = Join-Path $env:USERPROFILE ('TimeSyncTest_' + $startUtc.ToString('yyyyMMdd_HHmmss')) }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$samplesCsv = Join-Path $OutDir 'samples.csv'
$perServerCsv = Join-Path $OutDir 'per_server.csv'
$snapLog = Join-Path $OutDir 'w32tm_status.log'
$summaryTxt = Join-Path $OutDir 'summary.txt'
$eventsCsv = Join-Path $OutDir 'time_service_events.csv'
$preflightTxt = Join-Path $OutDir 'preflight.txt'

Add-Text $samplesCsv ("Seq,UtcTime,ElapsedSec,OffsetMs,DeltaMs,BestDelayMs,ServersOk,Step,TickDetectAvgUs,TickDetectMaxUs,CoarseLagAvgMs,CoarseLagMaxMs,W32Time`r`n")
Add-Text $perServerCsv ("Seq,UtcTime,Server,Address,OffsetMs,DelayMs,Stratum,Error`r`n")

$pre = Get-Preflight
[System.IO.File]::WriteAllText($preflightTxt, $pre, $utf8)

$totalCycles = [int][math]::Floor($DurationHours * 3600.0 / $IntervalSeconds) + 1
Write-Host ''
Write-Host '=== Uji sinkronisasi waktu Windows ===' -ForegroundColor Cyan
Write-Host ('Durasi        : {0} jam ({1} siklus, tiap {2} detik)' -f $DurationHours, $totalCycles, $IntervalSeconds)
Write-Host ('Referensi     : ' + ($ReferenceServers -join ', '))
Write-Host ('Mode          : ' + $(if ($FreeRun) { 'FreeRun (sinkronisasi dimatikan sementara)' } else { 'Normal' }))
Write-Host ('Folder hasil  : ' + $OutDir)
Write-Host 'Tekan Ctrl+C kapan saja; ringkasan tetap dibuat dari data yang sudah terkumpul.'
Write-Host ''

# FreeRun: matikan sinkronisasi sementara
$restore = @{ SvcWasRunning = $false; TaskWasEnabled = $false; TaskExists = $false }
if ($FreeRun) {
    $svc0 = Get-Service -Name w32time -ErrorAction SilentlyContinue
    if ($svc0) { $restore.SvcWasRunning = ($svc0.Status -eq 'Running') }
    $task0 = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task0) {
        $restore.TaskExists = $true
        $restore.TaskWasEnabled = ($task0.State -ne 'Disabled')
        if ($restore.TaskWasEnabled) { Disable-ScheduledTask -TaskName $TaskName | Out-Null }
    }
    Stop-Service -Name w32time -Force -ErrorAction SilentlyContinue
    Write-Host 'FreeRun: W32Time dihentikan dan task dinonaktifkan sementara.' -ForegroundColor Yellow
}

$samples = New-Object System.Collections.Generic.List[object]
$postOffset = $null
$sw = [System.Diagnostics.Stopwatch]::StartNew()

Save-W32Snapshot 'AWAL'

try {
    for ($k = 0; $k -lt $totalCycles; $k++) {
        # jadwal absolut supaya tidak ada akumulasi keterlambatan loop
        $wait = ($k * $IntervalSeconds) - $sw.Elapsed.TotalSeconds
        if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }

        $elapsed = $sw.Elapsed.TotalSeconds
        $utc = [DateTime]::UtcNow
        $utcText = $utc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

        # Status layanan (FreeRun: pastikan tetap mati)
        $svcNow = Get-Service -Name w32time -ErrorAction SilentlyContinue
        $svcState = 'N/A'
        if ($svcNow) { $svcState = [string]$svcNow.Status }
        if ($FreeRun -and $svcState -eq 'Running') {
            Stop-Service -Name w32time -Force -ErrorAction SilentlyContinue
            Write-Warning 'W32Time sempat hidup lagi (trigger start); dihentikan ulang.'
        }

        # 1) Offset terhadap referensi
        $refs = @(Measure-Reference)
        $okRefs = @($refs | Where-Object { $_.Ok })
        $offset = [double]::NaN
        $bestDelay = [double]::NaN
        if ($okRefs.Count -gt 0) {
            $sortedOff = [double[]]@($okRefs | ForEach-Object { $_.OffsetMs } | Sort-Object)
            $offset = Get-Percentile $sortedOff 50
            $bestDelay = ($okRefs | ForEach-Object { $_.DelayMs } | Measure-Object -Minimum).Minimum
        }
        foreach ($r in $refs) {
            Add-Text $perServerCsv (('{0},{1},{2},{3},{4},{5},{6},{7}' -f ($k + 1), $utcText, $r.Server, $r.Address, (Format-Num $r.OffsetMs 3), (Format-Num $r.DelayMs 3), $r.Stratum, (ConvertTo-CsvField $r.Error)) + "`r`n")
        }

        # 2) Latensi pergantian detik
        $tAvg = [double]::NaN; $tMax = [double]::NaN; $cAvg = [double]::NaN; $cMax = [double]::NaN
        if ($TickSamples -gt 0) {
            $tr = [TimeProbe]::TickLatency($TickSamples)
            $tAvg = ($tr.DetectLatencyUs | Measure-Object -Average).Average
            $tMax = ($tr.DetectLatencyUs | Measure-Object -Maximum).Maximum
            $lag = @($tr.CoarseLagMs | Where-Object { -not [double]::IsNaN($_) })
            if ($lag.Count -gt 0) {
                $cAvg = ($lag | Measure-Object -Average).Average
                $cMax = ($lag | Measure-Object -Maximum).Maximum
            }
        }

        # 3) Deteksi lompatan
        $delta = [double]::NaN
        $isStep = $false
        if (-not [double]::IsNaN($offset)) {
            $prev = $null
            for ($j = $samples.Count - 1; $j -ge 0; $j--) {
                if (-not [double]::IsNaN($samples[$j].OffsetMs)) { $prev = $samples[$j].OffsetMs; break }
            }
            if ($null -ne $prev) {
                $delta = $offset - $prev
                if ([math]::Abs($delta) -gt $StepThresholdMs) { $isStep = $true }
            }
        }

        $row = [pscustomobject]@{
            Seq = $k + 1; Utc = $utc; ElapsedSec = $elapsed
            OffsetMs = $offset; DeltaMs = $delta; BestDelayMs = $bestDelay
            ServersOk = $okRefs.Count; Step = $isStep
            TickAvgUs = $tAvg; TickMaxUs = $tMax; CoarseAvgMs = $cAvg; CoarseMaxMs = $cMax
            W32Time = $svcState
        }
        $samples.Add($row)

        Add-Text $samplesCsv (('{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12}' -f $row.Seq, $utcText, (Format-Num $elapsed 1), (Format-Num $offset 3), (Format-Num $delta 3), (Format-Num $bestDelay 3), $row.ServersOk, [int]$isStep, (Format-Num $tAvg 1), (Format-Num $tMax 1), (Format-Num $cAvg 3), (Format-Num $cMax 3), $svcState) + "`r`n")

        if ($SnapshotEveryCycles -gt 0 -and (($k + 1) % $SnapshotEveryCycles) -eq 0) {
            Save-W32Snapshot ('SIKLUS ' + ($k + 1))
        }

        $ts = [TimeSpan]::FromSeconds($elapsed)
        $line = '[{0:00}:{1:00}:{2:00}] #{3,-4} offset={4,9} ms  delay={5,7} ms  ref={6}/{7}  tickMax={8,8} us  coarseMax={9,7} ms{10}' -f `
            [int][math]::Floor($ts.TotalHours), $ts.Minutes, $ts.Seconds, ($k + 1), (Format-Num $offset 3), (Format-Num $bestDelay 2), $okRefs.Count, $refs.Count, (Format-Num $tMax 1), (Format-Num $cMax 2), $(if ($isStep) { '  <-- STEP' } else { '' })
        if ($isStep) { Write-Host $line -ForegroundColor Yellow }
        elseif ($okRefs.Count -eq 0) { Write-Host $line -ForegroundColor Red }
        else { Write-Host $line }
    }
}
finally {
    $sw.Stop()
    Write-Host ''
    Write-Host 'Menyelesaikan uji...' -ForegroundColor Cyan

    Save-W32Snapshot 'AKHIR'

    if ($FreeRun) {
        if ($restore.SvcWasRunning) { Start-Service -Name w32time -ErrorAction SilentlyContinue }
        if ($restore.TaskExists -and $restore.TaskWasEnabled) {
            Enable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
        }
        Write-Host 'FreeRun: layanan W32Time dan task dikembalikan seperti semula.' -ForegroundColor Yellow
        [void](Invoke-Native 'w32tm.exe' @('/resync', '/rediscover'))
        Start-Sleep -Seconds 10
        $post = @(Measure-Reference | Where-Object { $_.Ok })
        if ($post.Count -gt 0) {
            $postOffset = Get-Percentile ([double[]]@($post | ForEach-Object { $_.OffsetMs } | Sort-Object)) 50
        }
    }

    $endUtc = [DateTime]::UtcNow

    # Event log layanan waktu selama pengujian (jika terbaca)
    try {
        $evts = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Time-Service'; StartTime = $startUtc.ToLocalTime() } -ErrorAction Stop
        $evts | Sort-Object TimeCreated | Select-Object `
            @{ n = 'TimeUtc'; e = { $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } }, `
            Id, LevelDisplayName, `
            @{ n = 'Message'; e = { ($_.Message -split "`r?`n")[0] } } |
            Export-Csv -Path $eventsCsv -NoTypeInformation -Encoding UTF8
        Write-Host ('Event Time-Service tercatat: ' + @($evts).Count + ' (lihat time_service_events.csv)')
    } catch {
        Write-Host 'Tidak ada event Time-Service selama uji (atau log tidak bisa dibaca tanpa Administrator).'
    }

    Write-Summary -Samples $samples -Path $summaryTxt -StartUtc $startUtc -EndUtc $endUtc -PostResyncOffsetMs $postOffset
}