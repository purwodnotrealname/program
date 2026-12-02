import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import conf, get_if_addr, get_if_hwaddr, sendp
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.sendrecv import sniff

from engine.arp_anchor import ARP_ANCHOR_FILTER, get_arp_anchor
from engine.periodic_counter import (
    GROUP_MODE,
    UTC_COUNTER_MODES,
    UTC_MODE,
    UTC_POINTER_SEND_MAX_PHASE_SECONDS,
    UTC_POINTER_SEND_MIN_PHASE_SECONDS,
    UTC_START_LEAD_TICKS,
    UTC_TICK_PHASE_SECONDS,
    next_utc_minute_anchor_epoch,
    utc_tick_epoch,
)

MDNS_GROUP_IP = "224.0.0.251"
MDNS_GROUP_MAC = "01:00:5e:00:00:fb"
MDNS_PORT = 5353
SIGNAL_SIGNATURE = "app=hcc-pointer-v1"
SIGNAL_LOG_FILE = (
    Path(__file__).resolve().parents[2]
    / "engineDump"
    / "pointer_signals.json"
)


class PointerSignalSender:

    def __init__(
        self,
        iface=None,
        message_bits="",
        output_file=SIGNAL_LOG_FILE,
        counter_mode=UTC_MODE,
    ):
        if not message_bits or any(bit not in "01" for bit in message_bits):
            raise ValueError("message_bits must be a non-empty binary string")
        if counter_mode not in UTC_COUNTER_MODES:
            raise ValueError(f"unsupported counter mode: {counter_mode!r}")

        self.iface = iface if iface is not None else conf.iface
        self.message_bits = message_bits
        self.counter_mode = counter_mode
        self.session_id = uuid.uuid4().hex[:12]
        self.source_ip = get_if_addr(self.iface)
        self.source_mac = get_if_hwaddr(self.iface)
        self.output_file = Path(output_file)
        self._record_lock = threading.Lock()

        if self.source_ip == "0.0.0.0":
            raise RuntimeError(
                f"Interface {self.iface!r} has no usable IPv4 address; "
                "cannot send an mDNS pointer signal."
            )

    def _build_packet(self, event_id):
        """Build a CONTENT-FREE data pointer: a pure timing trigger.

        The frame deliberately carries no message bits, no counter value, and
        no window/group index. The only TXT fields are the constant protocol
        signature and the counter mode, so the receiver can tell this is one
        of our pointers rather than ordinary mDNS traffic; the sender's IPv4
        in the IP header is the only sender-identifying datum. The message is
        conveyed solely by WHEN the pointer is sent, decoded against the
        receiver's own independently derived counter. ``event_id`` is an
        opaque random id used only as the mDNS instance name, so even the
        record name reveals no window position.
        """
        txt_fields = [
            SIGNAL_SIGNATURE,
            f"counter_mode={self.counter_mode}",
        ]
        return self._build_mdns_packet(event_id, txt_fields)

    def _build_mdns_packet(self, event_id, txt_fields):
        """Build the shared mDNS frame used by both pointer signal types."""
        instance_name = f"{event_id}._hcc-pointer._udp.local."
        answer = DNSRR(
            rrname=instance_name,
            type="TXT",
            cacheflush=1,
            ttl=120,
            rdata=[field.encode("ascii") for field in txt_fields],
        )
        return (
            Ether(src=self.source_mac, dst=MDNS_GROUP_MAC)
            / IP(src=self.source_ip, dst=MDNS_GROUP_IP, ttl=255)
            / UDP(sport=MDNS_PORT, dport=MDNS_PORT)
            / DNS(id=0, qr=1, aa=1, ancount=1, an=answer)
        )

    def _append_record(self, record):
        with self._record_lock:
            self.output_file.parent.mkdir(parents=True, exist_ok=True)
            if self.output_file.exists():
                with self.output_file.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                records = (
                    data.get("signals", [])
                    if isinstance(data, dict)
                    else []
                )
            else:
                records = []

            records.append(record)
            with self.output_file.open("w", encoding="utf-8") as f:
                json.dump({"signals": records}, f, indent=2)

    def _send_packet(self, packet, record):
        try:
            sendp(packet, iface=self.iface, count=1, verbose=False)
        except Exception as exc:
            record["send_status"] = "failed"
            record["send_error"] = str(exc)
            self._append_record(record)
            raise

        self._append_record(record)

    def send_for_match(self, attempt):
        if self.counter_mode in UTC_COUNTER_MODES:
            while True:
                now = time.time()
                phase = now - int(now)
                if (
                    UTC_POINTER_SEND_MIN_PHASE_SECONDS
                    <= phase
                    <= UTC_POINTER_SEND_MAX_PHASE_SECONDS
                ):
                    break
                if phase < UTC_POINTER_SEND_MIN_PHASE_SECONDS:
                    delay = UTC_POINTER_SEND_MIN_PHASE_SECONDS - phase
                else:
                    delay = (
                        1.0
                        - phase
                        + UTC_POINTER_SEND_MIN_PHASE_SECONDS
                    )
                time.sleep(delay)

        sample_no = attempt["sample_no"]
        # Opaque wire id: the mDNS instance name must reveal no window or
        # group position. The window details below stay in this LOCAL sender
        # record only (counter_identity / match); they are never on the wire.
        event_id = f"p{uuid.uuid4().hex[:16]}"
        packet = self._build_packet(event_id)
        record = {
            "event_id": event_id,
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(timespec="milliseconds"),
            "interface": self.iface,
            "source_ip": self.source_ip,
            "source_mac": self.source_mac,
            "destination_ip": MDNS_GROUP_IP,
            "destination_port": MDNS_PORT,
            "counter_mode": self.counter_mode,
            "counter_identity": {
                "sample_no": sample_no,
                "window_index": attempt["window_index"],
            },
            "message_bits": self.message_bits,
            "message_bit_length": len(self.message_bits),
            "match": attempt,
            "wire_frame_hex": bytes(packet).hex(),
            "send_status": "sent",
        }

        self._send_packet(packet, record)
        print(
            f"       - mDNS pointer multicast sent for {event_id} "
            f"({len(self.message_bits)} message bits)"
        )
        return None

    def send_start_signal(self):
        if self.counter_mode == GROUP_MODE:
            print(
                "Sending startup mDNS arm with the next UTC :00 anchor, "
                "then waiting for broadcast ARP...",
                flush=True,
            )
            return self._send_group_startup_arm_and_wait_arp()
        print(
            "Sending startup mDNS arm before waiting for a broadcast "
            "ARP anchor...",
            flush=True,
        )
        arm_event_id = f"s{self.session_id}-periodic-arm"
        arm_packet = self._build_mdns_packet(
            arm_event_id,
            [
                SIGNAL_SIGNATURE,
                f"event_id={arm_event_id}",
                f"counter_mode={self.counter_mode}",
                "signal_type=arm",
            ],
        )
        arm_record = {
            "event_id": arm_event_id,
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(timespec="milliseconds"),
            "interface": self.iface,
            "source_ip": self.source_ip,
            "source_mac": self.source_mac,
            "destination_ip": MDNS_GROUP_IP,
            "destination_port": MDNS_PORT,
            "counter_mode": self.counter_mode,
            "signal_type": "arm",
            "wire_frame_hex": bytes(arm_packet).hex(),
            "send_status": "sent",
        }
        self._send_packet(arm_packet, arm_record)
        print(f"Startup mDNS arm sent for {arm_event_id}", flush=True)

        print("Waiting for a broadcast ARP frame...", flush=True)
        anchor_observed_at = []

        def record_anchor_observation(_packet):
            if not anchor_observed_at:
                anchor_observed_at.append(time.time())

        anchor_packets = sniff(
            iface=self.iface,
            filter=ARP_ANCHOR_FILTER,
            count=1,
            store=True,
            prn=record_anchor_observation,
        )
        if not anchor_packets:
            raise RuntimeError("No broadcast ARP anchor was captured.")
        if not anchor_observed_at:
            raise RuntimeError("Could not timestamp the ARP anchor observation.")
        anchor = get_arp_anchor(anchor_packets[0])
        if anchor is None:
            raise RuntimeError("Captured ARP frame is not a valid broadcast anchor.")

        print(
            f"ARP anchor observed ({anchor['src_ip']} -> {anchor['target_ip']}, "
            f"id={anchor['anchor_id']}).",
            flush=True,
        )
        anchor_wallclock = anchor_observed_at[0]
        start_at_epoch = None
        start_at_epoch = utc_tick_epoch(anchor_wallclock) + UTC_START_LEAD_TICKS

        event_id = f"s{self.session_id}-periodic-start"
        start_fields = [
            SIGNAL_SIGNATURE,
            f"event_id={event_id}",
            f"counter_mode={self.counter_mode}",
            "signal_type=start",
            f"anchor_id={anchor['anchor_id']}",
        ]
        start_fields.append(f"start_at_epoch={start_at_epoch}")
        packet = self._build_mdns_packet(
            event_id,
            start_fields,
        )
        record = {
            "event_id": event_id,
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(timespec="milliseconds"),
            "interface": self.iface,
            "source_ip": self.source_ip,
            "source_mac": self.source_mac,
            "destination_ip": MDNS_GROUP_IP,
            "destination_port": MDNS_PORT,
            "counter_mode": self.counter_mode,
            "signal_type": "start",
            "arp_anchor": anchor,
            "wire_frame_hex": bytes(packet).hex(),
            "send_status": "sent",
        }
        record["start_at_epoch"] = start_at_epoch
        self._send_packet(packet, record)
        start_at = datetime.fromtimestamp(
            start_at_epoch + UTC_TICK_PHASE_SECONDS
        ).isoformat(timespec="milliseconds")
        print(
            f"Startup pointer sent for {event_id}; both UTC counters "
            f"will begin at {start_at}.",
            flush=True,
        )
        return start_at_epoch

    def _send_group_startup_arm_and_wait_arp(self):
        """Announce the shared UTC start epoch before both sides observe ARP."""
        while True:
            start_at_epoch = next_utc_minute_anchor_epoch(time.time())
            arm_event_id = f"s{self.session_id}-group-arm-{start_at_epoch}"
            fields = [
                SIGNAL_SIGNATURE,
                f"event_id={arm_event_id}",
                f"counter_mode={GROUP_MODE}",
                "signal_type=arm",
                f"sender_session_id={self.session_id}",
                f"message_bit_length={len(self.message_bits)}",
                f"start_at_epoch={start_at_epoch}",
            ]
            packet = self._build_mdns_packet(arm_event_id, fields)
            record = {
                "event_id": arm_event_id,
                "session_id": self.session_id,
                "timestamp": datetime.now().isoformat(timespec="milliseconds"),
                "interface": self.iface,
                "source_ip": self.source_ip,
                "source_mac": self.source_mac,
                "destination_ip": MDNS_GROUP_IP,
                "destination_port": MDNS_PORT,
                "counter_mode": GROUP_MODE,
                "signal_type": "arm",
                "message_bit_length": len(self.message_bits),
                "start_at_epoch": start_at_epoch,
                "wire_frame_hex": bytes(packet).hex(),
                "send_status": "sent",
            }
            self._send_packet(packet, record)
            print(
                f"Startup arm sent; both sides will use the next UTC :00 anchor "
                f"{start_at_epoch}. Waiting for broadcast ARP...",
                flush=True,
            )

            anchor_observed_at = []

            def record_anchor_observation(_packet):
                if not anchor_observed_at:
                    anchor_observed_at.append(time.time())

            anchor_packets = sniff(
                iface=self.iface,
                filter=ARP_ANCHOR_FILTER,
                count=1,
                store=True,
                prn=record_anchor_observation,
            )
            if not anchor_packets or not anchor_observed_at:
                raise RuntimeError("No broadcast ARP anchor was captured.")
            anchor = get_arp_anchor(anchor_packets[0])
            if anchor is None:
                raise RuntimeError("Captured ARP frame is not a valid broadcast anchor.")

            anchor_wallclock = anchor_observed_at[0]
            if start_at_epoch <= utc_tick_epoch(anchor_wallclock):
                print(
                    "The shared UTC start epoch passed before ARP arrived; "
                    "sending a fresh startup arm and waiting for another ARP.",
                    flush=True,
                )
                continue

            anchor_utc = datetime.fromtimestamp(
                start_at_epoch, timezone.utc
            ).isoformat(timespec="seconds")
            print(
                f"ARP anchor observed ({anchor['src_ip']} -> "
                f"{anchor['target_ip']}, id={anchor['anchor_id']}). "
                f"Waiting for UTC :00 anchor {anchor_utc}; no post-ARP "
                "start pointer is sent.",
                flush=True,
            )
            return start_at_epoch

    def close(self):
        """No resources to release: the sender never listens to the receiver.

        Kept for API compatibility with the sender entry point's ``finally``
        block. In this fixed-schedule design the sender only transmits
        content-free pointers; there is no receiver-to-sender channel.
        """
        return
