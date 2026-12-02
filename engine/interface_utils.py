"""Pilihan adapter bersama yang dipakai entry point sender dan receiver."""

from scapy.all import conf, get_if_list

from engine.periodic_counter import GROUP_MODE, SLOT_MODE


def list_interfaces():
    """Ambil identifier adapter yang akan diberikan ke Scapy."""
    return get_if_list()


def describe_interface(interface_name):
    """Ambil label singkat adapter untuk tampilan, tanpa alamat jaringan."""
    try:
        interface = conf.ifaces.dev_from_networkname(interface_name)
    except Exception:
        return "Adapter details unavailable"

    for value in (interface.name, interface.description):
        if value and value != interface_name:
            return value
    return "Windows network adapter"


def choose_network_interface(prompt):
    """Tampilkan nama adapter, validasi indeks, lalu kembalikan identifier Scapy.

    Fungsi ini menggantikan pemilih yang sebelumnya terduplikasi di kedua
    entry point utama.
    """
    interfaces = list_interfaces()
    if not interfaces:
        print("No network interfaces found")
        raise SystemExit(1)

    print("Available network interfaces:")
    for index, interface_name in enumerate(interfaces):
        print(f"  [{index}] {describe_interface(interface_name)}")

    while True:
        choice = input(prompt).strip()
        try:
            index = int(choice)
            if not 0 <= index < len(interfaces):
                raise IndexError
            return interfaces[index]
        except (ValueError, IndexError):
            print("Invalid selection. Enter one of the listed indexes.")


def choose_counter_mode():
    """Pick the fixed-group counter mode; sender and receiver must match."""
    print("Counter modes (sender and receiver must choose the same):")
    print(
        "  [1] Group (utc_group): 8 pointers per 128s group, window index from "
        "ARRIVAL ORDER; a lost pointer only lowers the count."
    )
    print(
        "  [2] Group+slot (utc_group_slot): each group's 8 windows are pinned "
        "to 8 fixed 16-second slots, so an empty slot pinpoints the exact "
        "missing window."
    )
    while True:
        choice = input("Select counter mode: ").strip()
        if choice == "1":
            return GROUP_MODE
        if choice == "2":
            return SLOT_MODE
        print("Invalid selection. Enter 1 or 2.")
