import time
from datetime import datetime, timedelta, timezone


# Periodic-B offers two fixed-group counter modes, both 128s counter + 5s
# buffer, start at UTC :00, and content-free pointers:
#   GROUP_MODE ("utc_group")      - option 1: window index = arrival order in
#                                   the group; a lost pointer only lowers the
#                                   count, so the group is flagged but the exact
#                                   missing window is not known.
#   SLOT_MODE  ("utc_group_slot") - option 2: each group's 8 windows are pinned
#                                   to 8 fixed 16-second sub-slots, so window
#                                   index = which 16s slot the pointer arrived
#                                   in; an empty slot pinpoints the exact lost
#                                   window.
PERIODIC_COUNTER_INTERVAL_SECONDS = 1.0
OUTPUT_BITS = 4
GROUP_MODE = "utc_group"
SLOT_MODE = "utc_group_slot"
GROUP_COUNTER_MODES = (GROUP_MODE, SLOT_MODE)
GROUP_WINDOW_COUNT = 8
GROUP_BITS = GROUP_WINDOW_COUNT * OUTPUT_BITS
GROUP_COUNTER_SECONDS = GROUP_WINDOW_COUNT * (2 ** OUTPUT_BITS)
GROUP_BUFFER_SECONDS = 5
GROUP_SLOT_SECONDS = GROUP_COUNTER_SECONDS + GROUP_BUFFER_SECONDS
# Length of one per-window sub-slot in SLOT_MODE: a full 0..15 counter cycle.
WINDOW_SLOT_SECONDS = 2 ** OUTPUT_BITS
PERIODIC_COUNTER_VALUES = tuple(range(2 ** OUTPUT_BITS))
UTC_TICK_PHASE_SECONDS = 0.50
UTC_MAX_SAMPLE_PHASE_SECONDS = 0.65
UTC_POINTER_SEND_MIN_PHASE_SECONDS = 0.30
UTC_POINTER_SEND_MAX_PHASE_SECONDS = 0.70


def next_utc_minute_anchor_epoch(timestamp=None):
    """Return the next UTC wall-clock minute start (seconds field ``00``)."""
    if timestamp is None:
        timestamp = time.time()
    current = datetime.fromtimestamp(timestamp, timezone.utc)
    next_minute = (
        current.replace(second=0, microsecond=0)
        + timedelta(minutes=1)
    )
    return int(next_minute.timestamp())


def is_utc_minute_anchor_epoch(epoch):
    """Return whether an integer epoch represents UTC with seconds ``00``."""
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        return False
    anchor_time = datetime.fromtimestamp(epoch, timezone.utc)
    return anchor_time.second == 0 and anchor_time.microsecond == 0


def utc_tick_epoch(timestamp=None):
    """Return the UTC second currently active after the configured tick phase."""
    if timestamp is None:
        timestamp = time.time()
    return int(timestamp - UTC_TICK_PHASE_SECONDS)


def counter_for_utc_tick(tick_epoch, start_tick_epoch=0):
    """Return the 4-bit value relative to this run's shared start tick."""
    if isinstance(tick_epoch, bool) or not isinstance(tick_epoch, int):
        raise TypeError("tick_epoch must be an integer UTC second")
    if (
        isinstance(start_tick_epoch, bool)
        or not isinstance(start_tick_epoch, int)
    ):
        raise TypeError("start_tick_epoch must be an integer UTC second")
    return (tick_epoch - start_tick_epoch) % len(PERIODIC_COUNTER_VALUES)


def timestamp_now():
    return datetime.now().isoformat(timespec="milliseconds")
