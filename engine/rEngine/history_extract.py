"""Tangkap anchor ARP dan pointer Periodic-B untuk menghubungkan counter."""

import json
import queue
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from scapy.sendrecv import AsyncSniffer

from engine.arp_anchor import ARP_ANCHOR_FILTER, get_arp_anchor
from engine.interface_utils import describe_interface
from engine.periodic_counter import (
    GROUP_BUFFER_SECONDS,
    GROUP_COUNTER_SECONDS,
    GROUP_MODE,
    GROUP_SLOT_SECONDS,
    GROUP_WINDOW_COUNT,
    OUTPUT_BITS,
    UTC_COUNTER_MODES,
    UTC_MODE,
    UTC_TICK_PHASE_SECONDS,
    counter_for_utc_tick,
    is_utc_minute_anchor_epoch,
    timestamp_now,
    utc_tick_epoch,
)
from engine.pointer_protocol import (
    MDNS_GROUP_IP,
    MDNS_PORT,
)
from .history_buffer import ReceiverHistoryStore
from .pointer_recognition import PointerRecognizer
from .secret_bits import ReceiverSecretBitsStore


# Receiver menangkap anchor ARP dan pointer; counter dibuat lokal per interval.
POINTER_FILTER = (
    f"(udp and dst port {MDNS_PORT} and dst host {MDNS_GROUP_IP})"
)
CAPTURE_FILTER = f"({ARP_ANCHOR_FILTER} or {POINTER_FILTER})"
POINTER_IDLE_COUNTER_SAMPLES = 32


class ReceiverHistoryExtractor:
    """Kelola start-pointer, sampling periodik, dan pointer data."""

    def __init__(
        self,
        iface,
        buffer_path,
        log_path,
        secret_bits_path,
        pointer_source_ip,
        counter_mode=UTC_MODE,
    ):
        """Hubungkan recognizer, buffer, dan penyimpan secret untuk satu interface."""
        if counter_mode not in UTC_COUNTER_MODES:
            raise ValueError("Receiver supports UTC or UTC group mode")
        self.iface = iface
        self.counter_mode = counter_mode
        self.store = ReceiverHistoryStore(
            buffer_path,
            log_path,
            counter_mode=counter_mode,
        )
        self.secret_bits_store = ReceiverSecretBitsStore(secret_bits_path)
        self.pointer_recognizer = PointerRecognizer(pointer_source_ip)
        self.session_id = uuid.uuid4().hex
        self.sample_count = 0
        self._group_display_sample_count = 0
        self.captured_packet_count = 0
        self.recognized_pointer_count = 0
        self.recognition_rejections = {}
        self._next_utc_tick_epoch = None
        self._utc_start_tick_epoch = None
        self._group_counter_anchor_epoch = None
        self._group_counter_end_epoch = None
        self._group_buffer_end_epoch = None
        self._group_total_count = 0
        self._startup_armed = False
        self._startup_start_at_epoch = None
        self._startup_sender_session_id = None
        self._startup_message_bit_length = None
        self._start_pointer_seen = False
        self._pending_start = None
        self._last_pointer_sample_count = None
        self._stop_requested = threading.Event()
        self._observed_arp_anchors = OrderedDict()
        # Content-free data pointers carry no window index, so the receiver
        # assigns each pointer to the next window by ARRIVAL ORDER within the
        # group and dedupes two pointers that land in the same UTC second.
        self._group_received_window_count = 0
        self._group_last_data_tick = None
        self._group_counter_paused = False
        self._group_received_data = False
        self._active_group = None
        self._group_expected_group_index = None
        self._group_expected_attempt = None
        self._queue = queue.Queue()
        self._worker = None

    def _on_sniff_packet(self, packet):
        """Antrekan frame dengan waktu kedatangannya agar worker menjaga urutan event."""
        self.captured_packet_count += 1
        try:
            capture_timestamp = float(packet.time)
            wallclock = datetime.fromtimestamp(capture_timestamp).isoformat(
                timespec="milliseconds"
            )
        except (AttributeError, TypeError, ValueError, OverflowError, OSError):
            capture_timestamp = time.time()
            wallclock = datetime.now().isoformat(timespec="milliseconds")
        self._queue.put(
            (packet, wallclock, capture_timestamp)
        )

    def _record_periodic_value(self, clock_tick_epoch=None):
        """Buat satu nilai counter, simpan ke buffer, dan tulis ke log receiver."""
        self.sample_count += 1
        if self.counter_mode == GROUP_MODE:
            self._group_display_sample_count += 1
            display_sample_count = self._group_display_sample_count
        else:
            display_sample_count = self.sample_count
        if clock_tick_epoch is None or self._utc_start_tick_epoch is None:
            raise RuntimeError("UTC start tick has not been initialized")
        counter_anchor_epoch = self._utc_start_tick_epoch
        if self.counter_mode == GROUP_MODE:
            if self._group_counter_anchor_epoch is None:
                raise RuntimeError("Group UTC anchor has not been initialized")
            counter_anchor_epoch = self._group_counter_anchor_epoch
        counter = counter_for_utc_tick(clock_tick_epoch, counter_anchor_epoch)
        counter_bits = f"{counter:0{OUTPUT_BITS}b}"
        record = {
            "session_id": self.session_id,
            "sample_no": self.sample_count,
            "protocol": "PERIODIC",
            "counter_mode": self.counter_mode,
            "timestamp": timestamp_now(),
            "counter": counter,
            "counter_bits": counter_bits,
        }
        if clock_tick_epoch is not None:
            record["clock_tick_epoch"] = clock_tick_epoch
        self.store.add(record)
        print(
            f"[{display_sample_count:04d}] PERIODIC counter={counter:02d} "
            f"- bits={counter_bits} "
            f"(buffer {len(self.store.newest_first)}/"
            f"{self.store.capacity})",
            flush=True,
        )

    def _check_pointer_idle_timeout(self, clock_tick_epoch=None):
        """Apply the existing no-pointer stop only in ordinary UTC mode."""
        if self.counter_mode == GROUP_MODE:
            return False
        if self._last_pointer_sample_count is None:
            return False
        idle_samples = self.sample_count - self._last_pointer_sample_count
        if idle_samples >= POINTER_IDLE_COUNTER_SAMPLES:
            print(
                f"No data pointer received for "
                f"{POINTER_IDLE_COUNTER_SAMPLES} counter attempts; "
                "stopping receiver.",
                flush=True,
            )
            self._stop_requested.set()
        return False

    def _finalize_fixed_group_buffer(self):
        """Save local completeness after the fixed receive buffer closes."""
        active = self._active_group
        if active is None:
            return
        progress = self.secret_bits_store.group_progress(
            active["sender_session_id"],
            active["group_index"],
            active["group_window_count"],
        )
        # A full group expects 8 pointers / 32 bits; the final group expects
        # only its own window count. Anything short of that at the end of the
        # fixed 128s counter + 5s buffer is a detected error, not a success.
        error_detected = not progress["complete"]
        status = "error_detected" if error_detected else "complete"
        self.secret_bits_store.set_group_status(
            sender_session_id=active["sender_session_id"],
            group_index=active["group_index"],
            group_window_count=active["group_window_count"],
            message_bit_length=active["message_bit_length"],
            status=status,
            attempt=1,
            missing_window_indices=progress["missing_window_indices"],
        )
        received_windows = progress["received_window_count"]
        expected_windows = active["group_window_count"]
        self.store.append_event({
            "event_type": "group_fixed_buffer_complete",
            "session_id": self.session_id,
            "timestamp": timestamp_now(),
            "group_index": active["group_index"],
            "group_attempt": 1,
            "status": status,
            "error_detected": error_detected,
            "received_window_count": received_windows,
            "expected_window_count": expected_windows,
            "received_bit_count": received_windows * OUTPUT_BITS,
            "expected_bit_count": expected_windows * OUTPUT_BITS,
            "missing_window_indices": progress["missing_window_indices"],
            "counter_seconds": GROUP_COUNTER_SECONDS,
            "buffer_seconds": GROUP_BUFFER_SECONDS,
        })
        if error_detected:
            print(
                f"Group {active['group_index'] + 1} ERROR DETECTED: only "
                f"{received_windows}/{expected_windows} pointers "
                f"({received_windows * OUTPUT_BITS}/"
                f"{expected_windows * OUTPUT_BITS} bits) after the "
                f"{GROUP_COUNTER_SECONDS}s counter + {GROUP_BUFFER_SECONDS}s "
                f"buffer; missing windows {progress['missing_window_indices']}. "
                "Advancing to the next group on the fixed schedule.",
                flush=True,
            )
        else:
            print(
                f"Group {active['group_index'] + 1} buffer closed: "
                f"{received_windows}/{expected_windows} pointers, "
                "status=complete.",
                flush=True,
            )

    def _start_fixed_group(self, group_index, start_epoch):
        """Set the receiver's local state for the next scheduled group."""
        total_windows = (
            self._startup_message_bit_length + OUTPUT_BITS - 1
        ) // OUTPUT_BITS
        group_start_window = group_index * GROUP_WINDOW_COUNT
        window_count = min(
            GROUP_WINDOW_COUNT,
            max(0, total_windows - group_start_window),
        )
        self._group_counter_anchor_epoch = start_epoch
        self._group_counter_end_epoch = start_epoch + GROUP_COUNTER_SECONDS
        self._group_buffer_end_epoch = None
        self._group_counter_paused = False
        self._group_display_sample_count = 0
        self._group_received_window_count = 0
        self._group_last_data_tick = None
        self._group_expected_group_index = group_index
        self._group_expected_attempt = 1
        self._active_group = {
            "sender_session_id": self._startup_sender_session_id,
            "group_index": group_index,
            "group_attempt": 1,
            "group_window_count": window_count,
            "message_bit_length": self._startup_message_bit_length,
        }
        self._next_utc_tick_epoch = start_epoch
        self.store.append_event({
            "event_type": "group_fixed_slot_start",
            "session_id": self.session_id,
            "timestamp": timestamp_now(),
            "group_index": group_index,
            "group_attempt": 1,
            "group_start_tick_epoch": start_epoch,
            "counter_end_tick_epoch": self._group_counter_end_epoch,
            "buffer_end_tick_epoch": start_epoch + GROUP_SLOT_SECONDS,
            "counter_seconds": GROUP_COUNTER_SECONDS,
            "buffer_seconds": GROUP_BUFFER_SECONDS,
        })
        print(
            f"Group {group_index + 1} counter starts at UTC tick "
            f"{start_epoch}; fixed end is "
            f"{self._group_counter_end_epoch}.",
            flush=True,
        )

    def _emit_due_periodic_values(self, now_epoch=None):
        """Advance UTC samples and the fixed group counter/buffer watchdog."""
        if self.counter_mode not in UTC_COUNTER_MODES:
            return
        if self._stop_requested.is_set():
            return
        if now_epoch is None:
            now_epoch = time.time()
        due_tick_epoch = utc_tick_epoch(now_epoch)
        if self._next_utc_tick_epoch is None:
            return

        if self.counter_mode != GROUP_MODE:
            while (
                self._next_utc_tick_epoch <= due_tick_epoch
                and not self._stop_requested.is_set()
            ):
                tick_epoch = self._next_utc_tick_epoch
                if self._check_pointer_idle_timeout(tick_epoch):
                    return
                self._record_periodic_value(clock_tick_epoch=tick_epoch)
                self._next_utc_tick_epoch += 1
            return

        while not self._stop_requested.is_set():
            if self._group_counter_paused:
                buffer_end = self._group_buffer_end_epoch
                if buffer_end is None or due_tick_epoch < buffer_end:
                    return
                self._finalize_fixed_group_buffer()
                current_group = self._group_expected_group_index or 0
                if current_group + 1 >= self._group_total_count:
                    self.store.append_event({
                        "event_type": "group_fixed_schedule_complete",
                        "session_id": self.session_id,
                        "timestamp": timestamp_now(),
                        "group_count": self._group_total_count,
                    })
                    self._active_group = None
                    self._next_utc_tick_epoch = None
                    self._stop_requested.set()
                    print(
                        "Final group buffer closed; receiver capture is stopping.",
                        flush=True,
                    )
                    return
                self._start_fixed_group(current_group + 1, buffer_end)
                continue

            group_end = self._group_counter_end_epoch
            if group_end is None:
                return
            if due_tick_epoch < group_end:
                while (
                    self._next_utc_tick_epoch <= due_tick_epoch
                    and self._next_utc_tick_epoch < group_end
                    and not self._stop_requested.is_set()
                ):
                    tick_epoch = self._next_utc_tick_epoch
                    self._record_periodic_value(clock_tick_epoch=tick_epoch)
                    self._next_utc_tick_epoch += 1
                return

            while (
                self._next_utc_tick_epoch < group_end
                and not self._stop_requested.is_set()
            ):
                tick_epoch = self._next_utc_tick_epoch
                self._record_periodic_value(clock_tick_epoch=tick_epoch)
                self._next_utc_tick_epoch += 1
            self._group_counter_paused = True
            self._group_buffer_end_epoch = group_end + GROUP_BUFFER_SECONDS
            self._next_utc_tick_epoch = self._group_buffer_end_epoch
            active = self._active_group or {}
            self.store.append_event({
                "event_type": "group_counter_timeout",
                "session_id": self.session_id,
                "timestamp": timestamp_now(),
                "group_index": active.get("group_index"),
                "counter_end_tick_epoch": group_end,
                "buffer_end_tick_epoch": self._group_buffer_end_epoch,
                "counter_seconds": GROUP_COUNTER_SECONDS,
                "buffer_seconds": GROUP_BUFFER_SECONDS,
            })
            print(
                f"Group {active.get('group_index', 0) + 1} counter timeout; "
                f"receiver buffer runs until "
                f"{self._group_buffer_end_epoch}.",
                flush=True,
            )

    def _record_start_pointer(
        self,
        pointer_record,
        timestamp,
        start_at_epoch=None,
    ):
        """Schedule counter ticks from the matched ARP observation time."""
        self._start_pointer_seen = True
        if self.counter_mode == GROUP_MODE:
            self._last_pointer_sample_count = self.sample_count
        if (
            isinstance(start_at_epoch, bool)
            or not isinstance(start_at_epoch, int)
        ):
            raise ValueError("UTC startup pointer has no shared start tick epoch")
        if (
            self.counter_mode == GROUP_MODE
            and not is_utc_minute_anchor_epoch(start_at_epoch)
        ):
            raise ValueError(
                "UTC group startup requires a wall-clock second-00 anchor"
            )
        self._utc_start_tick_epoch = start_at_epoch
        self._next_utc_tick_epoch = start_at_epoch
        if self.counter_mode == GROUP_MODE:
            self._group_display_sample_count = 0
            total_windows = (
                self._startup_message_bit_length + OUTPUT_BITS - 1
            ) // OUTPUT_BITS
            self._group_total_count = (
                total_windows + GROUP_WINDOW_COUNT - 1
            ) // GROUP_WINDOW_COUNT
            self._group_received_data = False
            self._start_fixed_group(0, start_at_epoch)
        start_event = {
            "event_type": "periodic_b_start_pointer",
            "session_id": self.session_id,
            "protocol": "mDNS",
            "counter_mode": self.counter_mode,
            "timestamp": timestamp,
            "anchor_id": pointer_record.get("anchor_id"),
            "arp_anchor": self._observed_arp_anchors.get(
                pointer_record.get("anchor_id")
            ),
            **pointer_record,
        }
        if start_at_epoch is not None:
            start_event["start_at_epoch"] = start_at_epoch
        self.store.append_event(start_event)
        if self.counter_mode == GROUP_MODE:
            start_at = datetime.fromtimestamp(
                start_at_epoch + UTC_TICK_PHASE_SECONDS,
                timezone.utc,
            ).isoformat(timespec="milliseconds")
            print(
                "Startup arm and broadcast ARP observed; counter for group 1, "
                f"will start at the next UTC :00 anchor {start_at}; "
                "sample log index starts at 0001.",
                flush=True,
            )
        else:
            start_at = datetime.fromtimestamp(
                start_at_epoch + UTC_TICK_PHASE_SECONDS
            ).isoformat(timespec="milliseconds")
            print(
                "Startup pointer matched its ARP anchor; both UTC counters "
                f"will start at {start_at}.",
                flush=True,
            )
        self._emit_due_periodic_values(time.time())

    def _record_arm_pointer(self, pointer_record, timestamp):
        """Arm the receiver so only later ARP frames can anchor this run."""
        if self._start_pointer_seen:
            if self.counter_mode != GROUP_MODE or self._group_received_data:
                return
            self._start_pointer_seen = False
            self._next_utc_tick_epoch = None
            self._group_counter_anchor_epoch = None
            self._group_counter_end_epoch = None
            self._group_buffer_end_epoch = None
            self._group_total_count = 0
            self._active_group = None
            self._group_counter_paused = False
            self._group_received_window_count = 0
            self._group_last_data_tick = None
            self._group_expected_group_index = None
            self._group_expected_attempt = None
            self._group_received_data = False
        start_at_epoch = None
        sender_session_id = pointer_record.get("sender_session_id")
        message_bit_length = None
        if self.counter_mode == GROUP_MODE:
            try:
                start_at_epoch = int(pointer_record["start_at_epoch"])
                message_bit_length = int(pointer_record["message_bit_length"])
            except (KeyError, TypeError, ValueError):
                self._note_recognition_rejection(
                    "group startup arm has no valid shared UTC anchor or message length"
                )
                return
            if (
                not sender_session_id
                or message_bit_length <= 0
                or not is_utc_minute_anchor_epoch(start_at_epoch)
                or start_at_epoch <= utc_tick_epoch()
            ):
                self._note_recognition_rejection(
                    "group startup arm has invalid sender metadata or an expired UTC anchor"
                )
                return
        self._startup_armed = True
        self._startup_start_at_epoch = start_at_epoch
        self._startup_sender_session_id = sender_session_id
        self._startup_message_bit_length = message_bit_length
        self._pending_start = None
        self._observed_arp_anchors.clear()
        self.store.append_event({
            "event_type": "periodic_b_arm_pointer",
            "session_id": self.session_id,
            "protocol": "mDNS",
            "counter_mode": self.counter_mode,
            "timestamp": timestamp,
            **pointer_record,
        })
        print(
            "Startup mDNS arm received; waiting for a broadcast ARP anchor.",
            flush=True,
        )

    def _observe_arp_anchor(self, packet, timestamp):
        """Remember recent broadcast ARP frames so start can match its anchor."""
        anchor = get_arp_anchor(packet)
        if anchor is None:
            return False

        if not self._startup_armed or self._start_pointer_seen:
            return True

        anchor_id = anchor["anchor_id"]
        if anchor_id not in self._observed_arp_anchors:
            anchor["observed_at"] = timestamp
            self._observed_arp_anchors[anchor_id] = anchor
        self._observed_arp_anchors.move_to_end(anchor_id)
        while len(self._observed_arp_anchors) > 128:
            expired_anchor_id, _ = self._observed_arp_anchors.popitem(
                last=False
            )

        if self.counter_mode == GROUP_MODE:
            start_at_epoch = self._startup_start_at_epoch
            if start_at_epoch is None:
                self._note_recognition_rejection(
                    "group startup arm has no shared UTC anchor"
                )
                return True
            if start_at_epoch <= utc_tick_epoch():
                self._note_recognition_rejection(
                    "group startup arm expired before the ARP anchor arrived"
                )
                return True
            start_pointer = {
                "signal_type": "arm",
                "counter_mode": GROUP_MODE,
                "sender_session_id": self._startup_sender_session_id,
                "message_bit_length": self._startup_message_bit_length,
                "start_at_epoch": start_at_epoch,
                "anchor_id": anchor_id,
            }
            self._record_start_pointer(
                start_pointer,
                timestamp,
                start_at_epoch=start_at_epoch,
            )
            return True

        if self._pending_start is not None:
            (
                pointer_record,
                pointer_timestamp,
                start_at_epoch,
            ) = self._pending_start
            if pointer_record.get("anchor_id") == anchor_id:
                self._pending_start = None
                pointer_record["timestamp"] = pointer_timestamp
                self._record_start_pointer(
                    pointer_record,
                    pointer_timestamp,
                    start_at_epoch=start_at_epoch,
                )
        return True

    def _parse_start_at_epoch(self, pointer_record):
        """Validate the shared start epoch carried by a startup pointer."""
        value = pointer_record.get("start_at_epoch")
        try:
            start_at_epoch = int(value)
        except (TypeError, ValueError):
            raise ValueError(
                "startup pointer has no valid start_at_epoch"
            ) from None
        if str(start_at_epoch) != str(value):
            raise ValueError("startup start_at_epoch must be an integer")
        if start_at_epoch <= utc_tick_epoch():
            raise ValueError(
                "UTC startup tick has already started; clocks may be out of sync"
            )
        return start_at_epoch

    def _synthesize_group_metadata(self, history_record):
        """Derive every field from the RECEIVER's own scheduled state.

        A content-free pointer carries no index or bits, so the receiver alone
        decides what this pointer means:

        * the bit value is read from the receiver's OWN local counter sample
          (``history_record``), never from the packet;
        * the window position is the pointer's ARRIVAL ORDER within the group
          (the Nth accepted pointer fills local window N);
        * two pointers landing in the same UTC second are treated as a
          duplicate of one window and the second is ignored.

        Nothing in the packet influences the recorded bit or its position.
        """
        active = self._active_group
        if active is None:
            raise ValueError("data pointer arrived with no active group")
        if self._group_counter_paused:
            raise ValueError(
                "data pointer arrived during the receive buffer, not the "
                "128-second counter window"
            )
        group_start_tick_epoch = self._group_counter_anchor_epoch
        if group_start_tick_epoch is None:
            raise ValueError("receiver has no group counter anchor yet")
        if not isinstance(history_record, dict):
            raise ValueError("data pointer has no current receiver counter")
        try:
            data_tick_epoch = int(history_record["clock_tick_epoch"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("receiver counter has no valid UTC tick") from None
        if not (
            group_start_tick_epoch
            <= data_tick_epoch
            < group_start_tick_epoch + GROUP_COUNTER_SECONDS
        ):
            raise ValueError(
                "receiver counter is outside this group's 128-second window"
            )
        if (
            self._group_last_data_tick is not None
            and data_tick_epoch == self._group_last_data_tick
        ):
            raise ValueError(
                "duplicate data pointer within the same UTC second ignored"
            )
        counter_bits = history_record.get("counter_bits")
        if (
            not isinstance(counter_bits, str)
            or len(counter_bits) != OUTPUT_BITS
            or any(bit not in "01" for bit in counter_bits)
        ):
            raise ValueError("receiver counter bits are invalid")

        local_window_index = self._group_received_window_count
        if local_window_index >= active["group_window_count"]:
            raise ValueError(
                "received more pointers than this group expects"
            )
        message_bit_length = active["message_bit_length"]
        window_index = (
            active["group_index"] * GROUP_WINDOW_COUNT + local_window_index
        )
        width = min(OUTPUT_BITS, message_bit_length - window_index * OUTPUT_BITS)
        if width <= 0:
            raise ValueError("computed window falls outside the message length")
        # The bit is the receiver's own counter, truncated for the final
        # short window. The packet contributed nothing to this value.
        bits = counter_bits[:width]
        return {
            "sender_session_id": active["sender_session_id"],
            "group_index": active["group_index"],
            "group_attempt": active["group_attempt"],
            "group_window_index": local_window_index,
            "group_window_count": active["group_window_count"],
            "window_index": window_index,
            "message_bit_length": message_bit_length,
            "window_bits": bits,
            "group_start_tick_epoch": group_start_tick_epoch,
        }

    def _record_pointer(self, pointer_record, timestamp, capture_epoch=None):
        """Select the receiver's newest counter sample when the pointer arrived."""
        pointer_record["timestamp"] = timestamp
        buffer_snapshot = self.store.newest_first
        history_record = buffer_snapshot[0] if buffer_snapshot else None
        empty_status = "counter_buffer_empty"
        if self.counter_mode in UTC_COUNTER_MODES:
            if capture_epoch is None:
                capture_epoch = time.time()
            if history_record is None:
                empty_status = "counter_buffer_empty"
            elif history_record.get("session_id") != self.session_id:
                history_record = None
                empty_status = "no_counter_sample_for_current_session"
            elif self._utc_start_tick_epoch is None:
                history_record = None
                empty_status = "utc_counter_session_not_started"
            else:
                try:
                    tick_epoch = int(history_record["clock_tick_epoch"])
                except (KeyError, TypeError, ValueError):
                    history_record = None
                    empty_status = "receiver_counter_has_no_valid_utc_tick"
                if history_record is not None and (
                    tick_epoch < self._utc_start_tick_epoch
                ):
                    history_record = None
                    empty_status = "receiver_counter_predates_utc_run_start"
                elif history_record is not None:
                    counter_bits = history_record.get("counter_bits")
                    if (
                        not isinstance(counter_bits, str)
                        or len(counter_bits) != OUTPUT_BITS
                        or any(bit not in "01" for bit in counter_bits)
                    ):
                        history_record = None
                        empty_status = "receiver_counter_bits_are_invalid"
            if history_record is None and self.counter_mode != GROUP_MODE:
                self._note_recognition_rejection(
                    "UTC pointer could not use the current receiver counter: "
                    f"{empty_status}"
                )
        else:
            history_record = self.store.latest

        group_metadata = None
        if self.counter_mode == GROUP_MODE:
            try:
                group_metadata = self._synthesize_group_metadata(
                    history_record,
                )
            except ValueError as exc:
                self._note_recognition_rejection(str(exc))
                return None
        pointer_event = self.secret_bits_store.record_pointer(
            pointer_record,
            history_record,
            buffer_snapshot=buffer_snapshot,
            empty_status=empty_status,
            group_metadata=group_metadata,
        )
        if group_metadata is not None:
            if history_record is not None:
                self._group_received_data = True
            self._active_group = {
                "sender_session_id": group_metadata["sender_session_id"],
                "group_index": group_metadata["group_index"],
                "group_attempt": group_metadata["group_attempt"],
                "group_window_count": group_metadata["group_window_count"],
                "message_bit_length": group_metadata["message_bit_length"],
            }
            self._group_expected_group_index = group_metadata["group_index"]
            self._group_expected_attempt = group_metadata["group_attempt"]
            if history_record is not None:
                # Advance the arrival-order cursor and remember this second so
                # a duplicate pointer in the same second is not double counted.
                self._group_last_data_tick = int(
                    history_record["clock_tick_epoch"]
                )
                self._group_received_window_count += 1
        self.store.append_event({
            "event_type": "pointer",
            "session_id": self.session_id,
            "protocol": "mDNS",
            "timestamp": timestamp,
            **pointer_record,
            "buffer_at_pointer": buffer_snapshot,
            "selected_record": history_record,
            "pointer_no": pointer_event["pointer_no"],
            "status": pointer_event["status"],
            "counter": pointer_event.get("counter"),
            "counter_bits": pointer_event.get("bits"),
        })
        self._last_pointer_sample_count = self.sample_count
        print(
            f"Pointer from "
            f"{pointer_record['src_ip'] or pointer_record['src_mac'] or '?'} "
            f"status={pointer_event['status']}; "
            f"bits={pointer_event.get('bits', '')}; "
            f"secret length="
            f"{self.secret_bits_store.data['bit_length']} bits.",
            flush=True,
        )
        return pointer_event

    def _note_recognition_rejection(self, reason):
        """Count rejected capture candidates and print each reason once."""
        count = self.recognition_rejections.get(reason, 0) + 1
        self.recognition_rejections[reason] = count
        if count == 1:
            print(f"Captured packet ignored: {reason}.", flush=True)

    def _process_packet(
        self,
        packet,
        timestamp,
        capture_epoch=None,
    ):
        """Observe ARP anchors and process startup/data pointers in order."""
        self._emit_due_periodic_values(capture_epoch)
        if self._stop_requested.is_set():
            return
        if self._observe_arp_anchor(packet, timestamp):
            return
        pointer_record, rejection = self.pointer_recognizer.inspect(packet)
        if pointer_record is None:
            self._note_recognition_rejection(rejection)
            return

        self.recognized_pointer_count += 1
        if pointer_record.get("counter_mode") != self.counter_mode:
            self._note_recognition_rejection(
                "pointer counter_mode is "
                f"{pointer_record.get('counter_mode')!r}; expected "
                f"{self.counter_mode!r}"
            )
            return

        signal_type = pointer_record.get("signal_type")
        if signal_type == "arm":
            self._record_arm_pointer(pointer_record, timestamp)
            return

        if signal_type == "start":
            if not self._start_pointer_seen:
                if not self._startup_armed:
                    self._note_recognition_rejection(
                        "startup confirmation arrived before the receiver was armed"
                    )
                    return
                anchor_id = pointer_record.get("anchor_id")
                if not anchor_id:
                    self._note_recognition_rejection(
                        "startup pointer has no ARP anchor id"
                    )
                    return
                try:
                    start_at_epoch = self._parse_start_at_epoch(pointer_record)
                except ValueError as exc:
                    self._note_recognition_rejection(str(exc))
                    return
                if anchor_id not in self._observed_arp_anchors:
                    self._pending_start = (
                        pointer_record,
                        timestamp,
                        start_at_epoch,
                    )
                    print(
                        f"Startup pointer received; waiting to observe its "
                        f"ARP anchor {anchor_id}.",
                        flush=True,
                    )
                    return
                pointer_record["timestamp"] = timestamp
                self._record_start_pointer(
                    pointer_record,
                    timestamp,
                    start_at_epoch=start_at_epoch,
                )
            return
        if not self._start_pointer_seen:
            self._note_recognition_rejection(
                "valid data pointer arrived before the startup pointer"
            )
            return
        pointer_event = self._record_pointer(
            pointer_record, timestamp, capture_epoch
        )

    def _process_loop(self):
        """Proses frame antrean dan timer counter pada satu worker terurut."""
        while True:
            timeout = None
            deadlines = []
            if (
                self.counter_mode in UTC_COUNTER_MODES
                and self._next_utc_tick_epoch is not None
                and not self._stop_requested.is_set()
            ):
                deadlines.append(
                    self._next_utc_tick_epoch
                    + UTC_TICK_PHASE_SECONDS
                )
            if deadlines:
                timeout = max(0.0, min(deadlines) - time.time())
            try:
                item = self._queue.get(timeout=timeout)
            except queue.Empty:
                if not self._stop_requested.is_set():
                    self._emit_due_periodic_values(time.time())
                continue

            try:
                if item is None:
                    break
                packet, timestamp, capture_epoch = item
                try:
                    self._process_packet(
                        packet,
                        timestamp,
                        capture_epoch,
                    )
                except Exception as exc:
                    print(f"Packet processing failed: {exc}", flush=True)
            finally:
                self._queue.task_done()

    def start(self):
        """Sniff ARP anchors and mDNS pointers until capture ends."""
        if self.iface is None:
            print("Sniffing on interface: Scapy default", flush=True)
        else:
            print(
                f"Sniffing on interface: {describe_interface(self.iface)}",
                flush=True,
            )
        counter_schedule = (
            "counter derived from UTC seconds "
            f"(sample phase +{UTC_TICK_PHASE_SECONDS:g} seconds)"
        )
        print(
            f"Counter mode: {self.counter_mode}, {counter_schedule}.",
            flush=True,
        )
        if self.counter_mode == GROUP_MODE:
            print(
                f"Fixed group mode: {GROUP_COUNTER_SECONDS}s counter window "
                f"plus {GROUP_BUFFER_SECONDS}s receive buffer; no group "
                "control pointers or automatic replay.",
                flush=True,
            )
        else:
            print(
                "No-pointer stop threshold: "
                f"{POINTER_IDLE_COUNTER_SAMPLES} counter attempts.",
                flush=True,
            )
        print(f"Capture filter: {CAPTURE_FILTER}", flush=True)
        print(
            f"Pointer source IPv4: {self.pointer_recognizer.sender_ip}",
            flush=True,
        )
        print(
            "Waiting for startup mDNS arm and a broadcast ARP anchor. "
            "UTC counter values follow shared UTC seconds; keep both "
            "system clocks synchronized.",
            flush=True,
        )
        if self.counter_mode == GROUP_MODE:
            print(
                "The initial arm announces the next UTC second-00 anchor "
                "before ARP; no start pointer follows ARP. Each group uses "
                f"{GROUP_COUNTER_SECONDS}s of counter ticks followed by a "
                f"fixed {GROUP_BUFFER_SECONDS}s buffer. Both sides advance "
                f"every {GROUP_SLOT_SECONDS}s from the shared startup anchor; "
                "a group that lacks its full 8 pointers / 32 bits when the "
                "128s counter and 5s buffer close is labeled error_detected "
                "locally before advancing.",
                flush=True,
            )
        print(
            "Extracting counter values; keeping the latest "
            f"{self.store.capacity} in the receiver buffer.",
            flush=True,
        )
        print("Press Ctrl+C to stop sniffing.\n", flush=True)

        self._worker = threading.Thread(target=self._process_loop, daemon=True)
        self._worker.start()
        started = threading.Event()
        sniffer = AsyncSniffer(
            iface=self.iface,
            filter=CAPTURE_FILTER,
            prn=self._on_sniff_packet,
            store=False,
            started_callback=started.set,
        )
        sniffer_started = False
        try:
            sniffer.start()
            sniffer_started = True
            if not started.wait(timeout=5):
                raise RuntimeError("Scapy sniffer did not start within 5 seconds.")
            while sniffer.running and not self._stop_requested.wait(0.1):
                pass
        finally:
            try:
                if sniffer_started:
                    if sniffer.running:
                        sniffer.stop()
                    else:
                        sniffer.join()
            finally:
                self._queue.put(None)
                self._queue.join()
                self._worker.join()

            print(
                f"Capture received {self.captured_packet_count} frame(s); "
                f"{self.sample_count} produced counter values.",
                flush=True,
            )
            print(
                f"Pointer recognition: {self.recognized_pointer_count} valid "
                f"pointer frame(s); {sum(self.recognition_rejections.values())} "
                "rejected candidate(s).",
                flush=True,
            )
            for reason, count in self.recognition_rejections.items():
                print(f"  {count} frame(s): {reason}", flush=True)
            print(f"Latest buffer: {self.store.buffer_path}", flush=True)
            print(f"Append-only log: {self.store.log_path}", flush=True)
            print(f"Secret bits: {self.secret_bits_store.filepath}", flush=True)
