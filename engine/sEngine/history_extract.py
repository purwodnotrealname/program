"""Generate sender history bits from a packet-independent periodic counter."""

import json
import time

from scapy.all import conf, get_if_list

from engine.periodic_counter import (
    GROUP_MODE,
    GROUP_BUFFER_SECONDS,
    GROUP_COUNTER_SECONDS,
    GROUP_SLOT_SECONDS,
    GROUP_WINDOW_COUNT,
    OUTPUT_BITS,
    PERIODIC_COUNTER_INTERVAL_SECONDS,
    UTC_COUNTER_MODES,
    UTC_MAX_SAMPLE_PHASE_SECONDS,
    UTC_MODE,
    UTC_TICK_PHASE_SECONDS,
    counter_for_utc_tick,
    is_utc_minute_anchor_epoch,
    timestamp_now,
    utc_tick_epoch,
)


class ICDExtractor:
    """Run Periodic-B counter samples and match them against message windows."""

    def __init__(
        self,
        iface=None,
        matcher=None,
        on_match=None,
        on_start=None,
        counter_mode=UTC_MODE,
    ):
        if counter_mode not in UTC_COUNTER_MODES:
            raise ValueError("ICDExtractor supports UTC or UTC group mode")
        if not callable(on_start):
            raise ValueError("Periodic-B requires an on_start pointer callback")
        if counter_mode == GROUP_MODE and not callable(on_match):
            raise ValueError("UTC group mode requires a data-pointer callback")

        self.iface = iface
        self.counter_mode = counter_mode
        self.matcher = matcher
        self.on_match = on_match
        self.on_start = on_start
        self.records = []
        self.sample_count = 0
        self.t0_wallclock = None
        self._utc_start_tick_epoch = None

    def _process_periodic_sample(
        self,
        sample_no,
        clock_tick_epoch=None,
        group_info=None,
        display_sample_no=None,
    ):
        if clock_tick_epoch is None or self._utc_start_tick_epoch is None:
            raise RuntimeError("UTC start tick has not been initialized")
        counter_anchor_epoch = self._utc_start_tick_epoch
        if self.counter_mode == GROUP_MODE and group_info is not None:
            counter_anchor_epoch = group_info["group_start_tick_epoch"]
        counter = counter_for_utc_tick(clock_tick_epoch, counter_anchor_epoch)
        record = {
            "sample_no": sample_no,
            "protocol": "PERIODIC",
            "counter_mode": self.counter_mode,
            "timestamp": timestamp_now(),
            "counter": counter,
            "bit_value": counter,
        }
        if clock_tick_epoch is not None:
            record["clock_tick_epoch"] = clock_tick_epoch
        self.records.append(record)
        self.sample_count += 1
        if display_sample_no is None:
            display_sample_no = sample_no

        attempt = None
        match_result = None
        can_match = self.matcher is not None and not self.matcher.is_complete
        if can_match and self.counter_mode == GROUP_MODE and group_info is not None:
            group_start = group_info["group_index"] * GROUP_WINDOW_COUNT
            group_end = group_start + group_info["group_window_count"]
            can_match = group_start <= self.matcher.pointer < group_end
        if can_match:
            attempt = self.matcher.try_match(
                bit_value=counter,
                sample_no=sample_no,
            )
            attempt["counter_mode"] = self.counter_mode
            if group_info is not None:
                attempt.update(group_info)

        print(
            f"[{display_sample_no:04d}] PERIODIC counter={counter:02d} "
            f"- bits={counter:0{OUTPUT_BITS}b}",
            flush=True,
        )

        if attempt is not None:
            window_display = (
                f"{attempt['window_value']:0{attempt['window_width']}b}"
            )
            compared_display = (
                f"{attempt['compared_value']:0{attempt['window_width']}b}"
            )
            print(
                f"       - window {attempt['window_index']:02d} "
                f"[{window_display}] vs [{compared_display}] "
                f"= {attempt['status'].upper()}",
                flush=True,
            )
            if attempt["status"] == "matched" and self.on_match is not None:
                try:
                    match_result = self.on_match(
                        {**attempt, "sample": record}
                    )
                except Exception as exc:
                    print(f"       - pointer signal failed: {exc}", flush=True)
        return match_result

    def _start_grouped_utc(self, start_reference):
        """Run groups on a fixed UTC schedule with a fixed receive buffer."""
        if isinstance(start_reference, bool) or not isinstance(
            start_reference, int
        ) or not is_utc_minute_anchor_epoch(start_reference):
            raise ValueError(
                "UTC group mode requires the shared next-second-00 anchor"
            )
        if self.matcher is None:
            raise ValueError("UTC group mode requires a message matcher")

        self._utc_start_tick_epoch = start_reference
        total_windows = len(self.matcher.windows)
        total_groups = (
            total_windows + GROUP_WINDOW_COUNT - 1
        ) // GROUP_WINDOW_COUNT
        for group_index in range(total_groups):
            group_start = group_index * GROUP_WINDOW_COUNT
            group_end = min(group_start + GROUP_WINDOW_COUNT, total_windows)
            group_window_count = group_end - group_start
            group_start_tick_epoch = (
                start_reference + group_index * GROUP_SLOT_SECONDS
            )
            group_counter_end_epoch = (
                group_start_tick_epoch + GROUP_COUNTER_SECONDS
            )
            group_slot_end_epoch = group_start_tick_epoch + GROUP_SLOT_SECONDS
            self.matcher.reset_to(group_start)
            group_bit_start = group_start * self.matcher.window_size
            group_bit_end = min(
                self.matcher.bit_length,
                group_end * self.matcher.window_size,
            )
            print(
                f"Group {group_index + 1}/{total_groups}: bits "
                f"{group_bit_start + 1}-{group_bit_end} "
                f"({group_bit_end - group_bit_start} bits); fixed slot "
                f"{GROUP_COUNTER_SECONDS}s counter + "
                f"{GROUP_BUFFER_SECONDS}s buffer.",
                flush=True,
            )

            next_tick_epoch = group_start_tick_epoch
            group_display_sample_count = 0
            while next_tick_epoch < group_counter_end_epoch:
                delay = (
                    next_tick_epoch + UTC_TICK_PHASE_SECONDS - time.time()
                )
                if delay > 0:
                    time.sleep(delay)

                now_epoch = time.time()
                due_tick_epoch = utc_tick_epoch(now_epoch)
                if due_tick_epoch < next_tick_epoch:
                    continue
                if due_tick_epoch >= group_counter_end_epoch:
                    break
                if due_tick_epoch > next_tick_epoch:
                    skipped = due_tick_epoch - next_tick_epoch
                    print(
                        f"Skipped {skipped} late UTC counter tick(s).",
                        flush=True,
                    )
                    next_tick_epoch = due_tick_epoch

                phase = now_epoch - int(now_epoch)
                if phase > UTC_MAX_SAMPLE_PHASE_SECONDS:
                    print(
                        f"Skipped late UTC tick {next_tick_epoch}; "
                        f"sample phase was {phase:.3f}s.",
                        flush=True,
                    )
                    next_tick_epoch += 1
                    continue

                group_info = {
                    "group_index": group_index,
                    "group_attempt": 1,
                    "group_window_index": self.matcher.pointer - group_start,
                    "group_window_count": group_window_count,
                    "group_end": self.matcher.pointer + 1 == group_end,
                    "group_start_tick_epoch": group_start_tick_epoch,
                }
                group_display_sample_count += 1
                self._process_periodic_sample(
                    self.sample_count + 1,
                    clock_tick_epoch=next_tick_epoch,
                    group_info=group_info,
                    display_sample_no=group_display_sample_count,
                )
                next_tick_epoch += 1

            if self.matcher.pointer < group_end:
                self.matcher.mark_group_unsolved(group_index)
                print(
                    f"Group {group_index + 1} reached its fixed "
                    f"{GROUP_COUNTER_SECONDS}s deadline with missing "
                    "sender matches.",
                    flush=True,
                )
            else:
                print(
                    f"Group {group_index + 1} sender matching complete; "
                    "keeping the fixed schedule through the buffer.",
                    flush=True,
                )

            while time.time() < group_slot_end_epoch:
                remaining = group_slot_end_epoch - time.time()
                if remaining > 0:
                    time.sleep(min(0.2, remaining))

        print(
            f"All {total_groups} group slot(s) finished on the fixed "
            f"{GROUP_SLOT_SECONDS}s schedule.",
            flush=True,
        )

    def _start_periodic(self, start_reference):
        self.t0_wallclock = timestamp_now()
        if self.iface is None:
            print("Pointer interface: Scapy default", flush=True)
        else:
            print(
                f"Pointer interface: {describe_interface(self.iface)}",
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
        if self.matcher is not None:
            print(
                f"Bit matching active: {len(self.matcher.windows)} window(s).",
                flush=True,
            )
        print("Press Ctrl+C to stop and save results.\n", flush=True)

        if self.counter_mode in UTC_COUNTER_MODES:
            if isinstance(start_reference, bool) or not isinstance(
                start_reference, int
            ):
                raise ValueError(
                    "UTC mode requires the shared startup tick epoch"
                )
            self._utc_start_tick_epoch = start_reference
            if self.counter_mode == GROUP_MODE:
                self._start_grouped_utc(start_reference)
                return
            next_tick_epoch = start_reference
            while self.matcher is None or not self.matcher.is_complete:
                deadline = next_tick_epoch + UTC_TICK_PHASE_SECONDS
                delay = deadline - time.time()
                if delay > 0:
                    time.sleep(delay)

                now_epoch = time.time()
                due_tick_epoch = utc_tick_epoch(now_epoch)
                if due_tick_epoch < next_tick_epoch:
                    continue
                if due_tick_epoch > next_tick_epoch:
                    if self.sample_count == 0:
                        raise RuntimeError(
                            "Shared UTC start tick was missed; restart both "
                            "sender and receiver."
                        )
                    skipped = due_tick_epoch - next_tick_epoch
                    print(
                        f"Skipped {skipped} late UTC counter tick(s).",
                        flush=True,
                    )
                    next_tick_epoch = due_tick_epoch

                phase = now_epoch - int(now_epoch)
                if phase > UTC_MAX_SAMPLE_PHASE_SECONDS:
                    if self.sample_count == 0:
                        raise RuntimeError(
                            "First UTC counter tick was too late; restart both "
                            "sender and receiver."
                        )
                    print(
                        f"Skipped late UTC tick {next_tick_epoch}; "
                        f"sample phase was {phase:.3f}s.",
                        flush=True,
                    )
                    next_tick_epoch += 1
                    continue

                self._process_periodic_sample(
                    self.sample_count + 1,
                    clock_tick_epoch=next_tick_epoch,
                )
                next_tick_epoch += 1
            return

        raise RuntimeError(f"unsupported counter mode: {self.counter_mode!r}")

    def start(self):
        print(
            f"Periodic-B {self.counter_mode} mode: waiting for startup signaling, "
            "then sampling against shared UTC-second ticks. Keep both "
            "system clocks synchronized.",
            flush=True,
        )
        start_reference = self.on_start()
        self._start_periodic(start_reference=start_reference)

    def save_json(self, filepath="history_results.json", verbose=True):
        output = {
            "interface": self.iface,
            "counter_mode": self.counter_mode,
            "counter_interval_seconds": PERIODIC_COUNTER_INTERVAL_SECONDS,
            "initialization_time": self.t0_wallclock,
            "total_packets": None,
            "total_counter_samples": self.sample_count,
            "samples": self.records,
        }
        with open(filepath, "w", encoding="utf-8") as handle:
            json.dump(output, handle, indent=2)
        if verbose:
            print(f"\nSaved {self.sample_count} counter sample(s) to {filepath}")


def list_interfaces():
    return get_if_list()


def describe_interface(interface_name):
    """Return a short adapter name without network address details."""
    try:
        interface = conf.ifaces.dev_from_networkname(interface_name)
    except Exception:
        return "Adapter details unavailable"

    for value in (interface.name, interface.description):
        if value and value != interface_name:
            return value
    return "Windows network adapter"
