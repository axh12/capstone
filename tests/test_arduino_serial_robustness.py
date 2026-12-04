import time
import unittest

from arduino_anomaly_gateway import PersistentArduino


class FakeSerial:
    """Mimics pyserial read_until(): returns at most `size` bytes per call."""

    def __init__(self, stream):
        self._stream = stream  # callable returning the next chunk
        self.written = b""
        self.out_waiting = 0  # bytes not yet drained to the device

    def write(self, data):
        self.written += data

    def flush(self):
        pass

    def reset_input_buffer(self):
        pass

    def read_until(self, expected=b"\n", size=None):
        return self._stream(size)


def make(stream):
    arduino = PersistentArduino.__new__(PersistentArduino)
    arduino._serial = FakeSerial(stream)
    return arduino


class PersistentArduinoReadTests(unittest.TestCase):
    def test_returns_ack_and_skips_status_lines(self):
        lines = iter([b"Distance: 5 cm\r\n", b"Flow:0.00L/m\r\n", b"ACK: REMOTE ENABLED\r\n"])
        arduino = make(lambda size: next(lines))
        self.assertEqual(arduino._send_and_wait("REMOTE ENABLE"), "ACK: REMOTE ENABLED")
        self.assertEqual(arduino._serial.written, b"REMOTE ENABLE\n")

    def test_nul_flood_raises_clear_error_instead_of_hanging(self):
        arduino = make(lambda size: b"\x00" * size)
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "garbage"):
            arduino._send_and_wait("REMOTE ENABLE", timeout=0.3)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_silent_port_times_out(self):
        arduino = make(lambda size: (time.sleep(0.05), b"")[1])
        with self.assertRaises(TimeoutError):
            arduino._send_and_wait("REMOTE ENABLE", timeout=0.2)

    def test_command_retries_once_after_garbled_reply(self):
        replies = iter([b"ERROR: COMMAND TOO LONG\r\n", b"ACK: REMOTE ENABLED\r\n"])
        arduino = make(lambda size: next(replies))
        self.assertEqual(arduino._command_with_resync("REMOTE ENABLE"), "ACK: REMOTE ENABLED")
        # newline resync before each attempt, then the command itself
        self.assertEqual(arduino._serial.written, b"\nREMOTE ENABLE\n\nREMOTE ENABLE\n")

    def test_blank_line_flood_raises_link_error(self):
        arduino = make(lambda size: b"\n")
        with self.assertRaisesRegex(RuntimeError, "blank/control bytes"):
            arduino._send_and_wait("REMOTE ENABLE", timeout=0.3)

    def test_stuck_output_raises_instead_of_hanging(self):
        arduino = make(lambda size: b"")
        arduino._serial.out_waiting = 8  # never drains
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "write timed out"):
            arduino._resync()
        self.assertLess(time.monotonic() - start, 3.0)


if __name__ == "__main__":
    unittest.main()
