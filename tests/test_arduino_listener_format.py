import re

from arduino_listener import PrettyFormatter

ROW = re.compile(r"^\d\d:\d\d:\d\d \| (.*)$")


def _rows(lines):
    f = PrettyFormatter()
    out = [f.feed(line) for line in lines]
    return [ROW.match(r).group(1) for r in out if r is not None]


def test_tel_lines():
    assert _rows(["TEL,1,0.00,3,83.33,OFF", "TEL,2,0.00,-1,-1.00,OFF", "TEL,3,1.5,105,0.0,ON"]) == [
        "Flow: 0.00 L/min | Distance: 3 cm | Level: 83.3% | Pump: OFF",
        "Flow: 0.00 L/min | Distance: NO ECHO | Level: N/A | Pump: OFF",
        "Flow: 1.50 L/min | Distance: 105 cm | Level: 0.0% | Pump: ON",
    ]


def test_status_reply_marks_cached_values():
    lines = ["TEL,1,0.00,3,83.33,OFF", "Distance: 3 cm*", "Flow:0.0L/m",
             "Control mode: AUTO", "Pump command: OFF"]
    assert _rows(lines)[-1] == "Flow: 0.00 L/min | Distance: 3 cm* | Level: 83.3%* | Pump: OFF"


def test_status_reply_no_echo():
    lines = ["Distance: NO ECHO", "Flow:0.0L/m", "Pump command: OFF"]
    assert _rows(lines) == ["Flow: 0.00 L/min | Distance: NO ECHO | Level: N/A | Pump: OFF"]


def test_v2_status_block_with_level_line():
    lines = ["Distance: 3 cm*", "Flow:0.00L/m", "Level: 83%*", "Distance valid: NO",
             "Echo duration: 0 us", "Control mode: AUTO", "Pump command: OFF",
             "Pump feedback: NOT AVAILABLE",
             "Distance: NO ECHO", "Flow:0.00L/m", "Level: N/A", "Pump command: OFF"]
    assert _rows(lines) == [
        "Flow: 0.00 L/min | Distance: 3 cm* | Level: 83.0%* | Pump: OFF",
        "Flow: 0.00 L/min | Distance: NO ECHO | Level: N/A | Pump: OFF",
    ]
