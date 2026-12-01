"""Tampilkan indeks adapter Scapy beserta IPv4 dan MAC-nya.

Indeks di sini SAMA dengan yang diminta senderMain.py / receiverMain.py,
karena keduanya memakai engine.interface_utils.choose_network_interface yang
mengurutkan adapter dari scapy.get_if_list(). Pakai angka yang IPv4-nya alamat
LAN Anda (bukan 0.0.0.0) untuk mengisi sender.bat / receiver.bat.
"""

from engine.interface_utils import describe_interface, list_interfaces


def _safe_ipv4(iface):
    try:
        from scapy.all import get_if_addr

        return get_if_addr(iface) or "0.0.0.0"
    except Exception:
        return "0.0.0.0"


def _safe_mac(iface):
    try:
        from scapy.all import get_if_hwaddr

        return get_if_hwaddr(iface) or "--"
    except Exception:
        return "--"


def main():
    interfaces = list_interfaces()
    if not interfaces:
        print("No network interfaces found.")
        return

    print("\nScapy interface list (index matches sender/receiver prompts):\n")
    header = f" {'idx':>4}  {'IPv4':<15}  {'MAC':<17}  adapter"
    print(header)
    print(f" {'-' * 4}  {'-' * 15}  {'-' * 17}  {'-' * 32}")

    usable = []
    for index, iface in enumerate(interfaces):
        ipv4 = _safe_ipv4(iface)
        mac = _safe_mac(iface)
        name = describe_interface(iface)
        has_ip = ipv4 not in ("0.0.0.0", "", None)
        flag = "  <-- usable IPv4" if has_ip else ""
        if has_ip:
            usable.append((index, ipv4, name))
        print(f" [{index:>2}]  {ipv4:<15}  {mac:<17}  {name}{flag}")

    print("\nCara pakai:")
    print("  - SENDER  : pilih index yang IPv4-nya alamat LAN Anda (bukan 0.0.0.0).")
    print("  - RECEIVER: pilih index adapter LAN-nya sendiri, dan isi SENDER_IP")
    print("              di receiver.bat dengan IPv4 adapter yang dipakai SENDER.")
    print("  - Kedua PC HARUS di segmen LAN sama (ARP broadcast + mDNS multicast).")
    if usable:
        print("\nKandidat adapter dengan IPv4:")
        for index, ipv4, name in usable:
            print(f"  index {index}  ->  {ipv4}  ({name})")
    else:
        print("\n[PERINGATAN] Tidak ada adapter ber-IPv4 yang terdeteksi.")
    print()


if __name__ == "__main__":
    main()
