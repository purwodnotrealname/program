import json


def split_message_windows(message_value, bit_length, window_size=4):
    if isinstance(message_value, bool) or not isinstance(message_value, int):
        raise TypeError("message_value must be an integer")
    if message_value < 0:
        raise ValueError("message_value cannot be negative")
    if (isinstance(bit_length, bool) or not isinstance(bit_length, int)
            or bit_length <= 0):
        raise ValueError("bit_length must be a positive integer")
    if message_value.bit_length() > bit_length:
        raise ValueError("message_value does not fit in bit_length bits")
    if (isinstance(window_size, bool) or not isinstance(window_size, int)
            or window_size <= 0):
        raise ValueError("window_size must be a positive integer")

    windows = []
    for start in range(0, bit_length, window_size):
        width = min(window_size, bit_length - start)
        shift = bit_length - start - width
        value = (message_value >> shift) & ((1 << width) - 1)
        windows.append((value, width))
    return windows


class SequentialBitMatcher:
    def __init__(self, message_value, bit_length, window_size=4,
                 input_bit_width=4):
        if (isinstance(input_bit_width, bool)
                or not isinstance(input_bit_width, int)
                or input_bit_width <= 0):
            raise ValueError("input_bit_width must be a positive integer")
        if (isinstance(window_size, bool) or not isinstance(window_size, int)
                or window_size <= 0):
            raise ValueError("window_size must be a positive integer")
        if window_size > input_bit_width:
            raise ValueError("window_size cannot exceed input_bit_width")

        self.message_value = message_value
        self.bit_length = bit_length
        self.window_size = window_size
        self.input_bit_width = input_bit_width
        self.windows = split_message_windows(
            message_value, bit_length, window_size
        )

        self.pointer = 0          # index window 
        self.attempts = []        # history (matched & unmatched)
        self.match_count = 0      # Matched window count
        self._matched_window_indices = set()
        self.unsolved_groups = []

    @property
    def is_complete(self):
        return self.pointer >= len(self.windows)

    @property
    def current_window(self):
        if self.is_complete:
            return None
        return self.windows[self.pointer]

    def try_match(self, bit_value, sample_no):
        if self.is_complete:
            return None
        if isinstance(bit_value, bool) or not isinstance(bit_value, int):
            raise TypeError("bit_value must be an integer")
        if not 0 <= bit_value < (1 << self.input_bit_width):
            raise ValueError(
                f"bit_value must fit in {self.input_bit_width} bits"
            )

        window_value, window_width = self.current_window
        shift = self.input_bit_width - window_width
        candidate = (bit_value >> shift) & ((1 << window_width) - 1)

        matched = candidate == window_value

        attempt = {
            "sample_no": sample_no,
            "counter_value": bit_value,
            "window_index": self.pointer,
            "window_value": window_value,
            "window_width": window_width,
            "compared_value": candidate,
            "status": "matched" if matched else "unmatched",
        }
        self.attempts.append(attempt)

        if matched:
            if self.pointer not in self._matched_window_indices:
                self.match_count += 1
                self._matched_window_indices.add(self.pointer)
            self.pointer += 1

        return attempt

    def try_match_window(self, window_index, bit_value, sample_no):
        """Match a SPECIFIC window (SLOT_MODE), independent of the pointer.

        Unlike ``try_match`` this does not use or advance ``self.pointer``; the
        caller decides which window is active from the fixed 16-second sub-slot.
        """
        if (
            isinstance(window_index, bool)
            or not isinstance(window_index, int)
            or not 0 <= window_index < len(self.windows)
        ):
            return None
        if isinstance(bit_value, bool) or not isinstance(bit_value, int):
            raise TypeError("bit_value must be an integer")
        if not 0 <= bit_value < (1 << self.input_bit_width):
            raise ValueError(
                f"bit_value must fit in {self.input_bit_width} bits"
            )

        window_value, window_width = self.windows[window_index]
        shift = self.input_bit_width - window_width
        candidate = (bit_value >> shift) & ((1 << window_width) - 1)
        matched = candidate == window_value

        attempt = {
            "sample_no": sample_no,
            "counter_value": bit_value,
            "window_index": window_index,
            "window_value": window_value,
            "window_width": window_width,
            "compared_value": candidate,
            "status": "matched" if matched else "unmatched",
        }
        self.attempts.append(attempt)

        if matched and window_index not in self._matched_window_indices:
            self.match_count += 1
            self._matched_window_indices.add(window_index)

        return attempt

    def reset_to(self, window_index):
        """Resume matching at a window boundary, preserving attempt history."""
        if (
            isinstance(window_index, bool)
            or not isinstance(window_index, int)
            or not 0 <= window_index <= len(self.windows)
        ):
            raise ValueError("window_index must identify a message window")
        self.pointer = window_index

    def mark_group_unsolved(self, group_index):
        """Record receiver-declared unsolved groups in the run summary."""
        if (
            isinstance(group_index, bool)
            or not isinstance(group_index, int)
            or group_index < 0
        ):
            raise ValueError("group_index must be a non-negative integer")
        if group_index not in self.unsolved_groups:
            self.unsolved_groups.append(group_index)

    def summary(self):
        return {
            "message_value": self.message_value,
            "message_bit_length": self.bit_length,
            "window_size": self.window_size,
            "total_windows": len(self.windows),
            "windows_matched": self.match_count,
            "current_pointer": self.pointer,
            "is_complete": self.is_complete,
            "unsolved_groups": list(self.unsolved_groups),
            "total_attempts": len(self.attempts),
        }

    def save_json(self, filepath="history_match_results.json", verbose=True):
        output = {
            **self.summary(),
            "attempts": self.attempts,
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
        if verbose:
            print(f"Saved {len(self.attempts)} attempt record(s) to {filepath}")
        return output
