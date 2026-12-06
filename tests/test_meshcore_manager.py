"""Desktop CPython tests for the parts of MeshCoreManager that need no radio.

Run:  PYTHONPATH=org.fri3d.meshcore python3 tests/test_meshcore_manager.py

The manager imports `machine` and `mpos` when it can and falls back to "simulation mode"
without them, so these run on a desktop.
"""

import time

if not hasattr(time, "ticks_ms"):          # MicroPython API, absent on desktop CPython
    time.ticks_ms = lambda: int(time.time() * 1000)
    time.ticks_diff = lambda a, b: a - b
if not hasattr(time, "sleep_ms"):
    time.sleep_ms = lambda ms: None

import meshcore_manager as mm
from meshcore_manager import MeshCoreManager

M = MeshCoreManager


def _assert(c, m=""):
    if not c:
        raise AssertionError(m)


def _fresh():
    MeshCoreManager._instance = None
    return MeshCoreManager.get_instance()


def test_reinit_waits_for_a_running_bringup():
    m = _fresh()
    m._bringup_in_progress = True          # the radio init thread is configuring the chip
    m._attempt_reinit(10 ** 12)            # far past the rate limit (which is 0 before the first)
    _assert(m._reinit_count == 0, "the watchdog reset the radio under a running bring-up")
    m._bringup_in_progress = False
    m._attempt_reinit(10 ** 12)            # (fails on a desktop: no radio. That is fine)
    _assert(m._reinit_count == 1)
    _assert(m._bringup_in_progress is False, "the flag must be released after a failed re-init")
    m._attempt_reinit(10 ** 12)            # within the back-off window: rate limited
    _assert(m._reinit_count == 1)
    print("re-init vs bring-up: ok")


def test_removing_a_contact_stops_its_pending_dm():
    m = _fresh()
    gone, stays = "ef" * 32, "99" * 32
    m._contacts[gone] = {"pubkey": gone, "name": "gone"}
    m._contacts[stays] = {"pubkey": stays, "name": "stays"}
    msg, msg2 = {"text": "a"}, {"text": "b"}
    rec = {"kind": "dm", "pubkey": gone, "msg": msg, "attempt": 0, "acks": ["aa", "ab"]}
    rec2 = {"kind": "dm", "pubkey": stays, "msg": msg2, "attempt": 0, "acks": ["cc"]}
    m._retries += [rec, rec2]
    m._pending_acks.update({"aa": (gone, msg), "ab": (gone, msg), "cc": (stays, msg2)})
    m._pending_order += ["aa", "ab", "cc"]
    _assert(m.remove_contact(gone))
    _assert(m._retries == [rec2], "the removed contact's DM is still going to be resent")
    _assert(sorted(m._pending_acks) == ["cc"] and m._pending_order == ["cc"])
    _assert(m._mark_delivered(b"\xaa\xaa\xaa\xaa") is False)   # a late ack is ignored
    print("remove contact: ok")


def test_radio_that_never_brought_up_is_retried():
    """At boot the radio init thread could not be created ('can't create thread'), and then
    nothing ever tried again: no radio object, so the watchdog skipped it, and the radio stayed
    off until it was restarted by hand."""
    was = mm.simulation_mode
    mm.simulation_mode = False
    try:
        m = _fresh()
        m._running = True
        _assert(m._radio is None and not m._radio_ready)
        m._rx_watchdog()                      # the worker's idle call
        _assert(m._reinit_count == 1, "the watchdog skipped a manager whose bring-up never ran")
        m._last_reinit_ms = M._now_ms()       # inside the back-off window
        m._rx_watchdog()
        _assert(m._reinit_count == 1, "must stay rate limited")
        m._bringup_in_progress = True         # and must not stack on a running bring-up
        m._last_reinit_ms = 0
        m._rx_watchdog()
        _assert(m._reinit_count == 1)
    finally:
        mm.simulation_mode = was
    print("radio without bring-up is retried: ok")


def test_watchdog_confirms_a_silent_chip_before_resetting():
    class FakeRadio:
        def __init__(self, answers):
            self.answers = list(answers)
            self.reads = 0

        def getStatus(self):
            self.reads += 1
            return self.answers.pop(0) if self.answers else 0x50

        def clearIrqStatus(self):
            pass

        def startReceive(self):
            pass

    was = mm.simulation_mode
    mm.simulation_mode = False
    try:
        m = _fresh()
        m._radio_ready = True
        m._radio = FakeRadio([0x00, 0x50])            # one failed read, then a healthy chip
        m._rx_watchdog()
        _assert(m._reinit_count == 0 and m._spi_glitches == 1)
        _assert(m._last_status_byte == 0x50 and m._radio.reads == 2)
        m = _fresh()
        m._radio_ready = True
        m._radio = FakeRadio([0x00] * 3 + [0x50])     # silent briefly, then fine
        m._rx_watchdog()
        _assert(m._reinit_count == 0 and m._spi_glitches == 1 and m._radio.reads == 4)
        m = _fresh()
        m._radio_ready = True
        m._radio = FakeRadio([0x00] * 6)              # silent for the whole half second
        m._rx_watchdog()
        _assert(m._reinit_count == 1 and m._spi_glitches == 0)
    finally:
        mm.simulation_mode = was
    print("watchdog confirms a silent chip: ok")


def test_no_transmit_to_a_silent_chip():
    """A transmit to a silent chip blocks the worker in the driver for minutes (its SPI command
    timeout), and the watchdog lives in that same thread. So the chip is asked first."""
    class FakeRadio:
        def __init__(self, status):
            self.status = status
            self.sent = []

        def getStatus(self):
            return self.status

        def send(self, raw):
            self.sent.append(raw)
            return (len(raw), 0)

        def clearIrqStatus(self):
            pass

        def startReceive(self):
            pass

    was = mm.simulation_mode
    mm.simulation_mode = False
    try:
        m = _fresh()
        m._radio_ready = True
        r = FakeRadio(0x00)
        m._radio = r
        m._last_reinit_ms = M._now_ms()
        _assert(m._transmit(b"packet") is False)
        _assert(r.sent == [], "a packet was handed to a chip that does not answer")
        _assert(m._last_reinit_ms == 0, "the watchdog should not wait out its back-off now")
        r2 = FakeRadio(0x52)
        m._radio = r2
        m._rf_sw = None
        _assert(m._transmit(b"packet") is True and len(r2.sent) == 1)
    finally:
        mm.simulation_mode = was
    print("no transmit to a silent chip: ok")


if __name__ == "__main__":
    n = 0
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_") and callable(fn):
            fn()
            n += 1
    print("%d/%d tests passed" % (n, n))
