# Periodic-B: dokumentasi program

Periodic-B mengirim rangkaian bit dari proses **sender** ke proses **receiver** melalui pointer mDNS multicast. Kedua proses menghasilkan counter 4-bit yang diselaraskan dengan UTC. Sender mengirim pointer ketika nilai counternya cocok dengan bagian pesan berikutnya. Saat pointer tertangkap, receiver mengaitkannya dengan sampel counter lokal terbaru di buffer.

Nama `secret_bits` pada file hasil adalah nama penyimpanan. Program ini tidak mengenkripsi pesan. Pointer mDNS dan beberapa file hasil memuat bit atau metadata pesan dalam bentuk yang dapat dibaca.

## Daftar isi

- [Arsitektur](#arsitektur)
- [Alur komunikasi](#alur-komunikasi)
- [Mode counter](#mode-counter)
- [Pemulihan packet loss](#pemulihan-packet-loss)
- [Menyiapkan dan menjalankan](#menyiapkan-dan-menjalankan)
- [File dan hasil](#file-dan-hasil)
- [Modul utama](#modul-utama)
- [Batasan saat ini](#batasan-saat-ini)

## Arsitektur

```mermaid
flowchart LR
    subgraph Sender
        SM[senderMain.py] --> EX[ICDExtractor]
        EX --> MT[SequentialBitMatcher]
        EX --> PS[PointerSignalSender]
    end

    subgraph Receiver
        RM[receiverMain.py] --> RX[ReceiverHistoryExtractor]
        RX --> PR[PointerRecognizer]
        RX --> HB[ReceiverHistoryStore]
        RX --> SB[ReceiverSecretBitsStore]
    end

    PS -->|mDNS pointer multicast| PR
    PS -->|startup signaling| RX
```

Sender dan receiver adalah program terpisah. Keduanya perlu berjalan pada jaringan yang sama dan memilih mode counter yang sama.

## Alur komunikasi

1. **Pilih pesan dan adapter.** Sender menerima pesan biner (`0` dan `1`), lalu sender dan receiver memilih adapter jaringan. Receiver juga meminta alamat IPv4 sender untuk menyaring pointer.
2. **Mulai receiver lebih dahulu.** Receiver mulai menangkap broadcast ARP dan paket mDNS. Ini memberi receiver kesempatan untuk melihat startup sender.
3. **Sinkronkan awal sesi.** Kedua mode menggunakan arm mDNS dan broadcast ARP sebagai bagian dari proses startup. Mode UTC biasa melanjutkan dengan pointer `start`; mode group mendapatkan anchor awal dari arm dan ARP.
4. **Buat counter UTC.** Counter adalah nilai 4-bit `0–15` yang meningkat setiap detik dan dihitung relatif terhadap anchor bersama:

   ```text
   counter = (local_tick_epoch - start_tick_epoch) modulo 16
   ```

   Pada mode group, `start_tick_epoch` untuk perhitungan counter adalah anchor group yang sedang berjalan.
5. **Cocokkan pesan.** Sender membagi pesan menjadi jendela sampai 4 bit. Setiap nilai counter dibandingkan dengan jendela pesan berikutnya. Sender mengirim pointer mDNS hanya jika nilainya cocok. Untuk jendela terakhir yang lebih pendek dari 4 bit, pencocokan memakai bit paling kiri dari nilai counter.
6. **Validasi dan catat di receiver.** Receiver memeriksa sumber IPv4, signature TXT mDNS, mode, dan metadata group. Receiver memilih sampel counter lokal terbaru yang sudah masuk buffer saat paket tertangkap; ia tidak memakai `tick_epoch` dari pointer data. Pada mode group, window pointer juga harus cocok dengan counter lokal terbaru.
7. **Simpan hasil.** Receiver mencatat counter, pointer, hasil pencocokan, dan bit yang berhasil diterima. Mode group juga menyimpan status dan jendela per group agar pointer duplikat tidak dihitung sebagai jendela baru.

Pointer menggunakan mDNS multicast IPv4 `224.0.0.251`, UDP port `5353`, dan record TXT dengan signature `app=hcc-pointer-v1`. Metadata pointer data memuat `counter_mode`, `counter_bits`, dan informasi jendela; mode group juga membawa indeks group. Pointer data tidak menyertakan `tick_epoch` atau anchor per-window. Receiver menghitung anchor setiap group dari anchor startup dan slot tetap 133 detik.

## Mode counter

Menu hanya menyediakan dua mode:

| Pilihan | Mode | Cara kerja |
| --- | --- | --- |
| `1` | UTC-derived (`utc_clock`) | Sesi dimulai dari tick UTC bersama. Counter berulang `0–15` setiap 16 detik. Pointer yang hilang tidak diminta ulang secara otomatis. |
| `2` | UTC group (`utc_group`) | Pesan diproses dalam group berisi sampai 8 pointer (maksimum 32 bit). Setiap group punya 128 detik untuk counter dan buffer tetap 5 detik. |

Kedua komputer harus memiliki jam UTC yang tersinkronisasi dengan baik. Mode group memakai anchor awal `T0` pada UTC `detik 00`; group berindeks `g` (mulai dari 0) dimulai pada `T0 + g * 133 detik`. Jadi group pertama mulai di `T0`, group kedua `T0 + 133 detik`, dan seterusnya. Batas group setelah anchor awal tidak perlu jatuh pada menit UTC.

### Startup mode UTC-derived

Sender mengirim arm, mengamati broadcast ARP, lalu mengirim pointer start yang menyertakan anchor ARP dan `start_at_epoch`. Tick sesi dijadwalkan beberapa detik setelah pengamatan ARP agar receiver sempat menerima pointer start. Receiver mencocokkan pointer start dengan anchor ARP yang diamatinya.

### Startup mode UTC group

Arm sender mengumumkan anchor menit UTC berikutnya dan metadata sesi. Setelah broadcast ARP yang sesuai diamati, counter group pertama dimulai pada anchor `detik 00`; sender tidak mengirim pointer start terpisah setelah ARP. Counter aktif selama 128 tick UTC. Lima detik berikutnya menjadi buffer untuk menerima pointer data yang terlambat atau sedang dalam perjalanan, lalu kedua sisi masuk ke group berikutnya menurut jadwal anchor yang sama.

## Pemulihan packet loss

Mode UTC-derived tidak memiliki acknowledgment atau replay untuk data pointer. Jika pointer hilang, receiver tidak memperoleh jendela tersebut secara otomatis.

Mode UTC group saat ini tidak mengirim kontrol group, ACK, atau permintaan replay. Kedua sisi tetap mengikuti slot tetap 133 detik walaupun matcher sender selesai lebih cepat. Receiver menerima pointer data selama buffer 5 detik dengan memakai sampel counter terakhir dari jendela 128 detik. Setelah buffer tutup, receiver menandai group `complete` atau `unsolved` secara lokal berdasarkan pointer yang diterima, lalu otomatis maju. Packet loss pada pointer data dapat meninggalkan jendela kosong; mekanisme retry belum aktif.

Contoh durasi: 2 group memakai `2 * (128 + 5) = 266` detik. Pesan 2048 bit berisi 512 window 4-bit, yaitu 64 group dan total jadwal 8512 detik. Pesan 100 bit berisi 25 pointer/window, sehingga memakai 4 group; group terakhir hanya berisi satu pointer dan tetap mendapat slot penuh.

## Menyiapkan dan menjalankan

Persyaratan Python tercantum di [`requirements.txt`](requirements.txt), saat ini hanya `scapy`. Adapter jaringan harus mendukung capture dan pengiriman paket melalui Scapy; izin sistem operasi atau backend capture yang sesuai mungkin diperlukan.

Contoh perintah PowerShell dari direktori program:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Buka dua terminal pada jaringan yang sama.

Terminal receiver:

```powershell
python receiverMain.py
```

Masukkan indeks adapter, IPv4 sender, dan mode counter.

Terminal sender:

```powershell
python senderMain.py
```

Masukkan bit pesan, indeks adapter yang sesuai, dan mode counter yang sama dengan receiver. Biarkan kedua proses berjalan hingga selesai atau hentikan dengan `Ctrl+C`.

## File dan hasil

| File atau lokasi | Isi |
| --- | --- |
| `engineDump/history_results.json` | Sampel counter yang dibuat sender. |
| `engineDump/history_match_results.json` | Ringkasan pencocokan jendela pesan, seluruh attempt, dan daftar group `unsolved`. |
| `engineDump/pointer_signals.json` | Catatan pointer yang dikirim sender, kontrol group yang diterima, IP/MAC sumber receiver, dan ACK. |
| `engine/rEngine/receiverlogdump/receiver_periodic_b_history.log` | Log event receiver dalam format JSON Lines. Counter dan event pointer ditambahkan sebagai baris baru. |
| `engine/rEngine/receiverlogdump/receiver_periodic_b_history_buffer.json` | Rolling buffer empat counter terbaru. |
| `engine/rEngine/receiverlogdump/receiver_secret_bits.json` | Bit yang diterima, event pointer, serta status/progres group. |

File log dan JSON receiver bersifat persisten. Jalankan dengan lokasi penyimpanan yang tepat jika ingin memulai sesi baru tanpa mencampurkan hasil lama.

## Modul utama

| Modul | Tanggung jawab |
| --- | --- |
| `senderMain.py` | Meminta pesan, adapter, dan mode; menyambungkan extractor, matcher, dan pengirim pointer. |
| `receiverMain.py` | Meminta adapter, IP sender, dan mode; menjalankan receiver. |
| `engine/interface_utils.py` | Memilih adapter dan mode counter. |
| `engine/periodic_counter.py` | Konstanta counter, tick UTC, anchor menit, dan perhitungan nilai 4-bit. |
| `engine/arp_anchor.py` | Memvalidasi broadcast ARP dan membuat ID anchor stabil. |
| `engine/pointer_protocol.py` | Konstanta alamat multicast, port, service suffix, dan signature protokol. |
| `engine/sEngine/history_extract.py` | Menjadwalkan sampel counter sender dan menjalankan siklus group. |
| `engine/sEngine/history_match.py` | Memecah pesan menjadi jendela bit dan melacak hasil match. |
| `engine/sEngine/pointer_signal.py` | Membuat dan mengirim pointer mDNS serta menangani kontrol group dari receiver. |
| `engine/rEngine/pointer_recognition.py` | Memvalidasi paket mDNS dan membaca metadata TXT. |
| `engine/rEngine/history_extract.py` | Menjalankan receiver, memvalidasi tick/pointer, dan mengatur replay, status group, serta ACK. |
| `engine/rEngine/history_buffer.py` | Menyimpan counter terbaru dan log event receiver. |
| `engine/rEngine/secret_bits.py` | Menyimpan bit hasil pointer, menghindari penambahan duplikat, dan melacak group. |
| `engine/sEngine/history_bits.py` | Utilitas konversi catatan counter UTC menjadi catatan bit 4-bit. |
| `packet_filter.py` | Utilitas filter paket PoI terpisah dari alur utama sender–receiver. |

## Batasan saat ini

- Kedua host harus berada di jaringan yang mengizinkan broadcast ARP dan mDNS multicast.
- Ketepatan jadwal bergantung pada sinkronisasi jam UTC dan kemampuan host menangani tick/paket tepat waktu.
- Mode UTC-derived tidak mengoreksi pointer data yang hilang.
- Mode group mengizinkan satu replay saja; group yang masih tidak lengkap ditandai `unsolved`.
- `secret_bits` bukan enkripsi atau jaminan kerahasiaan. Signature protokol dan pemeriksaan IP berfungsi untuk mengenali paket yang diharapkan, bukan autentikasi kriptografis.
- Mekanisme pemulihan untuk group `unsolved` belum tersedia.
