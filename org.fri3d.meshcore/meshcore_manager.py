# MeshCoreManager -- background MeshCore node/radio owner (singleton).
#
# Owns the shared SX1262 and runs passively in the background, independent of any UI, so
# the badge listens (and can send on public channels) even when no MeshCore screen is
# open.  Enabled by an app-local toggle (`service_enabled` pref): MeshCoreBootService starts
# it at boot when enabled, and the Me-tab switch turns it on/off live.  UI activities attach
# as a data source.
#
# Data model (all lvgl-free; UI subscribes via add_subscriber and marshals to LVGL):
#   - nodes     : neighbors/repeaters learned from ADVERT packets (UNVERIFIED -- Ed25519
#                 signatures are not checked; see meshcore_advert.py)
#   - channels  : public group channels (default "Public" + user-added), Channel objects
#   - messages  : per-channel chat history (public group text, decoded)
#   - packets   : raw parsed-packet log (debug)
#
# Radio settings verified against MeshCore source. cr=5 (4/5) matches standard MeshCore
# nodes -- required for interop (both RX decode and TX being decodable by companion/repeater).

try:
    simulation_mode = False
    from machine import Pin
except Exception as e:
    print("MeshCoreManager: simulation mode (no machine.Pin): %s" % e)
    simulation_mode = True

from meshcore_packet import (MeshCorePacket, make_header, encode_path_len,
                             ROUTE_TYPE_FLOOD, ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT,
                             PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH,
                             PAYLOAD_TYPE_ACK)
from meshcore_channel import decode_group_text, encode_group_text, PUBLIC_CHANNEL, Channel
from meshcore_advert import (parse_advert, build_advert_appdata, advert_signed_message,
                             assemble_advert_payload, ADV_TYPE_CHAT, contact_share_uri)
# Import siblings at module load (while the app dir is on sys.path) and reference them by
# attribute later. A lazy `from meshcore_crypto import ...` inside a function runs after the
# app dir has left sys.path and fails on MicroPython ("no module named ..."); an attribute
# access on the already-imported module cannot.
import meshcore_crypto   # noqa: F401
import meshcore_dm       # noqa: F401
import meshcore_radio    # noqa: F401
import meshcore_version  # noqa: F401

MESHCORE_RADIO = dict(
    freq=869.618, bw=62.5, sf=8,
    cr=8,   # 4/8 -- the MeshCore config used in Belgium (must match the local network)
    syncWord=0x12,
    preambleLength=16,
    implicit=False, crcOn=True,
    tcxoVoltage=3.0,
    useRegulatorLDO=False, blocking=True,
    currentLimit=140.0, power=22,
)

class _DummyLock:
    """No-op lock for desktop simulation / ports without _thread."""
    def acquire(self, *a):
        return True

    def release(self):
        pass


MAX_PACKETS = 100       # raw log cap
MAX_MESSAGES = 200      # per-channel history cap
MAX_NODES = 100         # learned-companions cap (RAM; a busy camp adverts many badges)
# Resends. A byte-identical packet is useless: every node keeps a "seen" table of packet
# hashes, so repeaters refuse to re-flood it and the recipient drops it before it can even
# re-ack. MeshCore therefore keeps the MESSAGE identical (same text, so it is not a new
# message) and only varies the bit that feeds the packet hash: the 2-bit `attempt` counter
# in a DM's flags byte, and -- since group messages have neither an attempt field nor an ack
# -- the timestamp of a channel message ("mostly an extra blob to help make packet_hash
# unique", BaseChatMesh.cpp).
RETRY_AFTER_MS = 15000      # no ack (DM) / no repeater echo (channel) within this -> resend
DM_MAX_SENDS = 4            # attempts 0..3 -- MeshCore keeps the attempt in 2 bits
CH_MAX_SENDS = 3

# Radio re-init rate limit. Doubles per consecutive failure, resets once RX is healthy --
# see _attempt_reinit for why an unrecoverable radio must go quiet rather than keep resetting.
REINIT_BACKOFF_MS = 5000
REINIT_BACKOFF_MAX_MS = 60000

# Seeded into every fresh install alongside "Public" -- a hashtag channel, so there is no key
# to hand out: everyone who knows the name derives the same one. Removable like any other.
DEFAULT_CHANNEL = "fri3dcamp"

MESHCORE_APP = "org.fri3d.meshcore"
NICKNAME_PREFS = MESHCORE_APP

# Marks that the one-time "coprocessor too old -> radio service off" migration has run, so
# it cannot fire twice and override a user who re-enables the service deliberately.
COMPAT_AUTODISABLE_PREF = "compat_autodisabled"


class MeshCoreManager:

    _instance = None

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self._radio = None
        self._radio_ready = False   # True only after a full, successful bring-up
        self._running = False
        self._rf_sw = None
        # Serialises all radio SPI (RX poll + TX) across the worker and UI threads. Both
        # talk to the SX1262 over SPI bus 2 (shared with the LCD DMA); without this, a TX
        # from a UI thread could overlap the worker's RX poll and wedge the radio.
        try:
            import _thread
            self._radio_lock = _thread.allocate_lock()
        except Exception:
            self._radio_lock = _DummyLock()
        self._subscribers = []
        self._sim_started = False
        self._rx_queue = []                      # (raw, rssi, snr) awaiting processing
        self._tx_queue = []                      # raw packet bytes awaiting transmit
        self._worker_running = False
        self._last_rx_check_ms = 0               # RX watchdog: last chip-mode check
        self._last_reinit_ms = 0                 # RX watchdog: last full re-init (rate limit)
        self._reinit_backoff_ms = REINIT_BACKOFF_MS   # grows while re-inits keep failing
        self._rx_bad = 0                         # consecutive not-in-RX watchdog checks
        self._count = 0
        self._seq = 0
        self._packets = []                       # raw log strings, most-recent-first
        self._nodes = {}                         # pubkey_hex -> node dict
        self._seen = []                          # recent packet hashes (dedup, FIFO)
        self._seen_set = set()
        self._channels = [PUBLIC_CHANNEL]        # Channel objects
        self._messages = {PUBLIC_CHANNEL.name: []}   # channel name -> [msg dicts]
        self._dm_messages = {}                   # contact pubkey_hex -> [msg dicts] (persisted)
        self._contacts = {}                      # contact pubkey_hex -> contact dict (persisted)
        self._pending_acks = {}                  # ack_hex -> (pubkey_hex, msg) for sent DMs
        self._pending_order = []                 # ack_hex FIFO, to cap _pending_acks
        self._retries = []                       # unconfirmed sends awaiting an ack/echo
        self._repeater_heard = False             # heard a packet that travelled via a repeater
        self._recent = {}                        # (msg key) -> timestamp, to spot resends
        self._recent_order = []                  # key FIFO, to cap _recent
        self._keygen_running = False             # a first-run keygen thread is working
        self._bringup_in_progress = False        # guard: one radio bring-up thread at a time
        self._secrets_thread_running = False     # guard: one contact-secret precompute thread
        self._dirty_history = set()              # contact pubkey_hex with unsaved DM history
        self._unread = {}                        # channel name / contact pubkey_hex -> unread count
        # --- status/diagnostics (stashed by the worker so the UI never does raw radio SPI) ---
        self._last_status_byte = None            # last SX1262 GetStatus byte (worker-read)
        self._last_rx_ms = None                  # ticks_ms of the last received packet
        self._last_tx_ms = None                  # ticks_ms of the last transmit
        self._tx_count = 0                        # packets transmitted this session
        self._reinit_count = 0                    # radio re-inits (wedge recoveries)
        self._ch32_reset_count = 0                # CH32 expander LoRa resets attempted
        self._ch32_reset_fail_count = 0           # ... of which the readback did not confirm
        self._compat_autodisabled = False         # service was force-disabled this boot
        self._spi_glitches = 0                    # silent status reads that were not a wedge
        self._load_channels()
        self._seed_default_channels()
        self._load_contacts()

    def is_running(self):
        return self._running

    # --- status / diagnostics ---------------------------------------------- #
    @staticmethod
    def _now_ms():
        import time
        try:
            return time.ticks_ms()
        except AttributeError:
            return int(time.time() * 1000)

    def _ms_since(self, t):
        if t is None:
            return None
        import time
        now = self._now_ms()
        try:
            return time.ticks_diff(now, t)
        except AttributeError:
            return now - t

    _MODE_NAMES = {0x20: "standby", 0x30: "standby", 0x40: "tuning",
                   0x50: "listening", 0x60: "transmitting"}

    def radio_status(self):
        """lvgl-free status snapshot for the Me-tab diagnostics. Reads only fields the worker
        stashed -- NEVER touches the radio SPI here (unlocked SPI from the UI wedges the chip)."""
        st = self._last_status_byte
        mode = None
        if st is not None:
            mode = self._MODE_NAMES.get(st & 0x70, "stuck")   # 0x00/unknown -> stuck
        return {
            "enabled": self.is_service_enabled(),
            "running": self._running,
            "ready": self._radio_ready,
            "recovering": self._bringup_in_progress,
            "mode": mode,
            "rx_count": self._count,
            "last_rx_ms": self._ms_since(self._last_rx_ms),
            "tx_count": self._tx_count,
            "last_tx_ms": self._ms_since(self._last_tx_ms),
            "tx_pending": len(self._tx_queue),
            "reinits": self._reinit_count,
            "ch32_resets": self._ch32_reset_count,
            "ch32_reset_fails": self._ch32_reset_fail_count,
            "nodes": len(self._nodes),
            "contacts": len(self._contacts),
        }

    @staticmethod
    def coprocessor_status():
        """(version_tuple_or_None, supported_bool) for the CH32 coprocessor.

        Only meaningful on the fri3d_2026 badge: it is the only board with this coprocessor,
        and it is the only board whose LoRa reset line runs through it.  Anywhere else --
        other hardware, desktop simulation -- there is nothing to check and nothing to warn
        about, so report supported.

        See meshcore_version for what the minimum is and why.
        """
        try:
            from mpos import DeviceInfo
            if DeviceInfo.hardware_id != "fri3d_2026":
                return (None, True)
        except Exception:
            return (None, True)
        try:
            import mpos
            exp = getattr(mpos, "io_expander", None)
            if exp is None:
                return (None, True)   # no expander exposed -> nothing we can or should judge
            version = tuple(exp.version)
        except Exception as e:
            # An I2C read that throws is itself a bad sign, but "could not read" is not
            # "too old" -- do not nag on evidence we do not have.
            print("MeshCoreManager: could not read coprocessor version:", repr(e))
            return (None, True)
        return (version, meshcore_version.at_least(version, meshcore_version.MIN_CH32_FW))

    def apply_compat_autodisable(self):
        """Once, on a badge whose coprocessor is too old: turn the radio service off.

        Someone who enabled the service on an earlier version keeps that setting across an
        app update (AppManager.install_mpk replaces apps/<name> but never touches prefs/ --
        only uninstall does), so without this they would go on running the radio, and its
        CH32 reset path, on firmware that can black-screen the badge.  The boot service
        starts headless with no UI, so a dialog cannot cover that case; the pref has to be
        the thing that changes.

        Exactly once, tracked by its own pref.  After that the toggle is the user's again:
        re-enabling it on old firmware is an informed choice (they have seen the dialog) and
        must not be silently undone on every launch.  The flag is only ever set on a badge
        that is actually unsupported, so supported badges are never marked and never touched.

        Returns True if the service was turned off, either now or earlier this boot.
        """
        if self._compat_autodisabled:
            return True
        try:
            from mpos import SharedPreferences
            prefs = SharedPreferences(NICKNAME_PREFS)
            if prefs.get_bool(COMPAT_AUTODISABLE_PREF, False):
                return False        # already applied once; the user's choice stands now
        except Exception as e:
            print("MeshCoreManager: compat autodisable pref read failed:", repr(e))
            return False

        version, supported = self.coprocessor_status()
        if supported:
            return False            # includes non-fri3d hardware and unreadable versions

        was_enabled = self.is_service_enabled()
        try:
            ed = prefs.edit()
            if was_enabled:
                ed.put_bool("service_enabled", False)
            ed.put_bool(COMPAT_AUTODISABLE_PREF, True)
            ed.commit()
        except Exception as e:
            print("MeshCoreManager: compat autodisable write failed:", repr(e))
            return False

        if was_enabled:
            self._compat_autodisabled = True
            print("MeshCoreManager: radio service turned OFF -- coprocessor firmware %s is "
                  "below %s (see MicroPythonOS#224)"
                  % (meshcore_version.format_version(version),
                     meshcore_version.format_version(meshcore_version.MIN_CH32_FW)))
        return was_enabled

    def was_compat_autodisabled(self):
        """True if apply_compat_autodisable turned the service off during this badge boot."""
        return self._compat_autodisabled

    # --- background-service enable toggle (app-local pref, live) ------------ #
    def is_service_enabled(self):
        """Whether the MeshCore radio service should run (persisted, default off)."""
        try:
            from mpos import SharedPreferences
            return SharedPreferences(NICKNAME_PREFS).get_bool("service_enabled", False)
        except Exception:
            return False

    def set_service_enabled(self, on):
        """Persist the toggle and start/stop the radio live (no reboot needed)."""
        on = bool(on)
        try:
            from mpos import SharedPreferences
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_bool("service_enabled", on)
            ed.commit()
        except Exception as e:
            print("MeshCore: set_service_enabled error:", repr(e))
        if on:
            self.start()
        else:
            self.stop()
        self._notify("service", on)

    def nickname(self):
        try:
            from mpos import SharedPreferences
            n = SharedPreferences(NICKNAME_PREFS).get_string("nickname", "")
            if n:
                return n
        except Exception:
            pass
        return self.default_nickname()

    def default_nickname(self):
        """badge_<first 4 hex of the public key>, so two badges are never the same node name.

        The public key is already the node's identity, so its first bytes are as good a
        unique tag as any -- and 'badge_d5e4' matches the node id you see on the air (the
        first byte of that same key)."""
        pub, _ = self.get_identity()
        if pub is None:
            return "badge"
        return "badge_%s" % pub.hex()[:4]

    def set_nickname(self, name):
        name = (name or "").strip()
        if not name:
            return False
        try:
            from mpos import SharedPreferences
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_string("nickname", name)
            ed.commit()
            return True
        except Exception as e:
            print("MeshCore: set_nickname error:", repr(e))
            return False

    # --- identity (Ed25519 keypair) ---------------------------------------- #
    def get_identity(self):
        """Return (pubkey32, prv64) for this node, or (None, None) if not generated."""
        try:
            import binascii
            from mpos import SharedPreferences
            p = SharedPreferences(NICKNAME_PREFS)
            pub = p.get_string("identity_pub", "")
            prv = p.get_string("identity_prv", "")
            if pub and prv:
                # MicroPython's unhexlify needs bytes (CPython also accepts str)
                return binascii.unhexlify(pub.encode()), binascii.unhexlify(prv.encode())
        except Exception as e:
            print("MeshCore: get_identity error:", repr(e))
        return None, None

    def has_identity(self):
        return self.get_identity()[0] is not None

    def node_id(self):
        """The node's 1-byte routing id = first byte of the public key, or None."""
        pub, _ = self.get_identity()
        return pub[0] if pub else None

    def generate_identity(self):
        """Generate + persist a new MeshCore Ed25519 keypair.

        SLOW (pure-Python scalar mult -- seconds on the badge); call off the UI thread.
        Returns the 32-byte public key, or None on failure.
        """
        try:
            pub, prv = meshcore_crypto.generate_keypair()
        except Exception as e:
            print("MeshCore: keygen failed:", repr(e))
            return None
        try:
            import binascii
            from mpos import SharedPreferences
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_string("identity_pub", binascii.hexlify(pub).decode())
            ed.put_string("identity_prv", binascii.hexlify(prv).decode())
            ed.commit()
            print("MeshCore: identity generated, node id 0x%02x" % pub[0])
        except Exception as e:
            print("MeshCore: save identity error:", repr(e))
        self._name_from_identity(pub)
        self._notify("identity", pub)
        return pub

    def _name_from_identity(self, pub):
        """Give an unnamed node a name derived from its brand-new key (badge_d5e4)."""
        try:
            from mpos import SharedPreferences
            current = SharedPreferences(NICKNAME_PREFS).get_string("nickname", "")
        except Exception:
            current = ""
        if current and current != "badge":      # the user picked a name -- leave it alone
            return
        name = "badge_%s" % pub.hex()[:4]
        if self.set_nickname(name):
            print("MeshCore: node named %s" % name)
            self._notify("nickname", name)

    def is_keygen_running(self):
        return self._keygen_running

    def ensure_identity(self):
        """First start with no keypair -> generate one (and a name from it) in the background.

        Pure-Python Ed25519 keygen takes seconds, so it must not block the caller: start()
        is called from the boot service and from the app, and both should just carry on."""
        if self._keygen_running or self.has_identity():
            return False
        self._keygen_running = True
        print("MeshCore: no identity yet -- generating one (first start)")
        try:
            import _thread
            try:
                from mpos import TaskManager
                _thread.stack_size(TaskManager.good_stack_size())
            except Exception:
                pass
            _thread.start_new_thread(self._keygen_thread, ())
        except Exception as e:
            print("MeshCore: could not start keygen thread:", repr(e))
            self._keygen_thread()
        return True

    def _keygen_thread(self):
        try:
            self.generate_identity()
        finally:
            self._keygen_running = False

    def contact_uri(self):
        """meshcore:// contact card for this node, to render as a QR. None if no identity."""
        pub, _ = self.get_identity()
        if pub is None:
            return None
        try:
            import binascii
            return contact_share_uri(self.nickname(), binascii.hexlify(pub).decode(),
                                     ADV_TYPE_CHAT)
        except Exception as e:
            print("MeshCore: contact_uri error:", repr(e))
            return None

    def backup_identity_to_sd(self, path="/sdcard/meshcore_identity.json"):
        """Write the identity (name + keys, hex) to the SD card. Returns (ok, info)."""
        pub, prv = self.get_identity()
        if pub is None:
            return (False, "no identity to back up")
        try:
            import binascii
            import ujson
            from mpos import sdcard
            sdcard.mount_with_optional_format("/sdcard")
            data = {
                "name": self.nickname(),
                "node_id": "%02x" % pub[0],
                "public_key": binascii.hexlify(pub).decode(),
                "private_key": binascii.hexlify(prv).decode(),
            }
            with open(path, "w") as f:
                ujson.dump(data, f)
            print("MeshCore: identity backed up to", path)
            return (True, path)
        except Exception as e:
            print("MeshCore: SD backup error:", repr(e))
            return (False, str(e))

    # --- advertising -------------------------------------------------------- #
    def advertise(self):
        """Build, Ed25519-sign, and flood a self-advert so peers learn our identity/name.

        Requires an identity.  Signing is slow (~2s) but done before touching the radio,
        so RX stays up during it.  Returns (ok, err).
        """
        import time
        pub, prv = self.get_identity()
        if pub is None:
            return (False, "no identity -- generate one first")
        try:
            ts = int(time.time())
            app_data = build_advert_appdata(ADV_TYPE_CHAT, self.nickname())
            message = advert_signed_message(pub, ts, app_data)
            signature = meshcore_crypto.sign(prv, message)     # ~2s, radio still receiving
            payload = assemble_advert_payload(pub, ts, signature, app_data)
        except Exception as e:
            print("MeshCore: advert build failed:", repr(e))
            return (False, str(e))
        if simulation_mode:
            print("MeshCore: SIM advertise (id 0x%02x, %s)" % (pub[0], self.nickname()))
            return (True, None)
        if self._radio is None:
            return (False, "radio not ready")
        pkt = MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT),
                             encode_path_len(0), b"", payload)
        try:
            self._remember(pkt.packet_hash())  # ignore the repeater's echo of our advert
        except Exception:
            pass
        self._enqueue_tx(pkt.to_bytes())   # the worker flushes it in the next RX gap
        print("MeshCore: advert queued (id 0x%02x, name '%s')" % (pub[0], self.nickname()))
        return (True, None)

    # NOTE: advertising is manual only (the "Advertise now" button). There is no periodic
    # auto-advert -- the background worker stays focused on receiving. Sending an advert
    # briefly takes the radio off RX (sign + TX), so we only do it on explicit request.

    # --- channel management ------------------------------------------------- #
    def _load_channels(self):
        try:
            from mpos import SharedPreferences
            saved = SharedPreferences(NICKNAME_PREFS).get_list("channels", []) or []
        except Exception as e:
            print("MeshCore: load channels error:", repr(e))
            saved = []
        for entry in saved:
            try:
                name = entry.get("name")
                psk = entry.get("psk")
                if name and psk and self.get_channel(name) is None:
                    self._channels.append(Channel.from_psk_base64(name, psk))
                    self._messages.setdefault(name, [])
            except Exception as e:
                print("MeshCore: skipping bad saved channel %r: %s" % (entry, e))

    def _seed_default_channels(self):
        """First run: join #fri3dcamp, so every badge is on the camp channel out of the box.

        Guarded by a flag rather than "is it missing?", so that deleting it makes it stay
        deleted instead of coming back on the next boot."""
        try:
            from mpos import SharedPreferences
            p = SharedPreferences(NICKNAME_PREFS)
            if p.get_bool("channels_seeded", False):
                return
        except Exception as e:
            print("MeshCore: seed check error:", repr(e))
            return
        if self.get_channel("#" + DEFAULT_CHANNEL) is None:
            ch = Channel.from_hashtag_name(DEFAULT_CHANNEL)
            self._channels.append(ch)
            self._messages.setdefault(ch.name, [])
            self._save_channels()
            print("MeshCore: joined #%s (default channel)" % DEFAULT_CHANNEL)
        try:
            from mpos import SharedPreferences
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_bool("channels_seeded", True)
            ed.commit()
        except Exception as e:
            print("MeshCore: seed flag error:", repr(e))

    def channel_kind(self, name):
        ch = self.get_channel(name)
        return ch.kind if ch is not None else "hashtag"

    def _save_channels(self):
        try:
            from mpos import SharedPreferences
            custom = [{"name": c.name, "psk": c.psk_b64}
                      for c in self._channels
                      if c.name != PUBLIC_CHANNEL.name and c.psk_b64]
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_list("channels", custom)
            ed.commit()
        except Exception as e:
            print("MeshCore: save channels error:", repr(e))

    def add_channel(self, name, psk_b64=""):
        name = (name or "").strip()
        psk_b64 = (psk_b64 or "").strip()
        if not name:
            return (False, "empty name")
        try:
            if psk_b64:
                # explicit shared key -> private channel
                ch = Channel.from_psk_base64(name, psk_b64)
            else:
                # bare name -> public hashtag channel with a name-derived key, so it
                # interoperates with other nodes' "#<name>" channel (MeshCore convention)
                ch = Channel.from_hashtag_name(name)
        except Exception as e:
            return (False, "invalid channel (%s)" % e)
        if self.get_channel(ch.name) is not None:
            return (False, "channel '%s' already exists" % ch.name)
        self._channels.append(ch)
        self._messages.setdefault(ch.name, [])
        self._save_channels()
        self._notify("channels", None)
        return (True, None)

    def remove_channel(self, name):
        if name == PUBLIC_CHANNEL.name:
            return False  # the default public channel is not removable
        if self.get_channel(name) is None:
            return False
        self._channels = [c for c in self._channels if c.name != name]
        self._messages.pop(name, None)
        self._unread.pop(name, None)
        self._save_channels()
        self._notify("channels", None)
        return True

    # --- lifecycle ---------------------------------------------------------- #
    def start(self):
        if self._running:
            print("MeshCoreManager: already running")
            return
        self._running = True
        self.ensure_identity()     # first start: mint a keypair + a name, off-thread
        if simulation_mode:
            self._ensure_worker()
            self._start_simulation()
            return
        self._ensure_worker()
        self._spawn_radio_init()

    def _spawn_radio_init(self):
        """Start a radio bring-up thread, but only ONE at a time -- double-tapping the service
        toggle / Restart radio must not stack two threads hitting the shared SX1262 concurrently."""
        if self._bringup_in_progress:
            print("MeshCoreManager: radio bring-up already in progress, ignoring")
            return
        self._bringup_in_progress = True
        try:
            import _thread
            from mpos import TaskManager
            _thread.stack_size(TaskManager.good_stack_size())
            _thread.start_new_thread(self._radio_init_thread, ())
        except Exception as e:
            self._bringup_in_progress = False
            print("MeshCoreManager: could not start radio init:", repr(e))

    def _reset_lora_via_ch32(self):
        """Hardware-reset the SX1262 via the CH32 expander (config reg 0x16): hold LoRa in
        reset then release, keeping LCD/aux powered.  The driver's own reset() toggles a
        dummy GPIO, so this is the only way to get a guaranteed-clean radio.

        Two consecutive writes to this register is a pattern the CH32 mishandles, in two
        distinct ways (MicroPythonOS#224):

          * If an LVGL expander read (buttons/joystick, 20-60Hz) lands between the two
            writes, the second is silently dropped ~4% of the time -- leaving the radio
            stuck in reset.  Pausing LVGL's timer handler removes the interleaved read.
          * If the two writes land too close together in time, coprocessor firmware v2.0.1
            can crash outright: black screen, ENODEV on all further I2C, hard power-cycle
            to recover.  Fixed in coprocessor firmware v2.0.2; wide spacing mitigates it.

        So: pause the task handler, and space the writes generously.  Measured upstream at
        0/150 failed toggles with this shape versus 6/150 without.  Returns True when the
        release was verified by reading the config register back.

        The 200ms *before* the first write is not padding: disable() only stops the handler
        being scheduled again, it does not interrupt a run already in flight on the main
        thread (we are on the worker thread here), so the sleep is what lets an in-progress
        expander read finish before we start writing.  The cost is a ~600ms UI freeze per
        recovery, which is the right trade against a black screen.
        """
        # Post-MicroPythonOS#231 the framework owns this; inherit it rather than racing it.
        try:
            from mpos import LoRaManager
            fn = getattr(LoRaManager, "reset_chip", None)
            if fn is not None:
                return self._log_ch32_reset(bool(fn()), "LoRaManager.reset_chip")
        except Exception as e:
            print("MeshCoreManager: LoRaManager.reset_chip failed, falling back:", repr(e))

        task_handler = None
        try:
            import time
            import mpos
            exp = getattr(mpos, "io_expander", None)
            if exp is None:
                return False    # no expander (other board / simulation): nothing to reset
            task_handler = getattr(getattr(mpos, "ui", None), "task_handler", None)
            if task_handler is not None:
                task_handler.disable()
            time.sleep_ms(200)
            exp.config = 0x03   # LoRa held in reset, LCD on, aux on
            time.sleep_ms(200)
            exp.config = 0x13   # LoRa released, LCD on, aux on
            time.sleep_ms(200)
            # config reads back as (lora_reset, remap, reboot, lcd_reset, aux_power);
            # lora_reset high means the chip is out of reset, i.e. 0x13 landed.
            return self._log_ch32_reset(bool(exp.config[0]), "CH32 expander")
        except Exception as e:
            print("MeshCoreManager: CH32 LoRa reset error:", repr(e))
            return self._log_ch32_reset(False, "CH32 expander (threw)")
        finally:
            if task_handler is not None:
                try:
                    task_handler.enable()
                except Exception as e:
                    print("MeshCoreManager: task_handler.enable failed:", repr(e))

    def _log_ch32_reset(self, ok, via):
        """Count and log one CH32 reset; returns `ok` so callers can `return` this directly.

        Counting lives here, in the single place every reset path ends up, so a fallback
        after LoRaManager.reset_chip throws cannot double-count the same attempt.  The line
        carries a timestamp and the running counts because fri3d-meshcore#7 wants reset
        frequency compared across OS versions, and a serial capture is the only way to get
        that number off a badge."""
        self._ch32_reset_count += 1
        if not ok:
            self._ch32_reset_fail_count += 1
        print("MeshCoreManager: CH32 LoRa reset %s via %s (t=%d, resets=%d, failed=%d)"
              % ("ok" if ok else "NOT VERIFIED", via, self._now_ms(),
                 self._ch32_reset_count, self._ch32_reset_fail_count))
        return ok

    def _bring_up_radio(self):
        """Reset + configure the radio for continuous RX. Returns True on success."""
        import time
        from mpos import LoRaManager, DeviceInfo
        fri3d = DeviceInfo.hardware_id == "fri3d_2026"
        # Not ready until setBlockingCallback below succeeds. Assigning self._radio during
        # begin() is not enough: if begin() throws on a wedged radio, the chip never gets
        # setBlockingCallback and send() then fails with "'SX1262' has no attribute
        # 'blocking'". TX/RX guard on this flag so they never touch a half-configured radio.
        self._radio_ready = False
        state = None
        # Claim the shared SX1262 before touching it. On an OS that arbitrates the radio
        # (MicroPythonOS#229) this is what stops us and lora_chat from driving the same chip
        # at once; on 0.17.x nothing arbitrates and it always succeeds. Bail out *before*
        # the CH32 reset -- resetting a radio another app is mid-transaction on is exactly
        # the collision the lock exists to prevent.
        if not meshcore_radio.lock_acquire("meshcore"):
            print("MeshCoreManager: LoRa held by %s, not starting radio"
                  % (meshcore_radio.lock_holder(),))
            return False
        # One CH32 reset per bring-up, not one per attempt. Every reset is two consecutive
        # writes to the coprocessor's config register, which is the pattern that can crash
        # it (see _reset_lora_via_ch32) -- so a failed begin() gets a second begin(), not a
        # second reset. Only a bring-up that still fails after that resets again, and
        # _attempt_reinit's backoff keeps those far apart.
        self._reset_lora_via_ch32()
        for attempt in (1, 2):
            if fri3d:
                self._rf_sw = Pin(46, Pin.OUT)
                self._rf_sw.value(1); print("RF_SW set to HIGH")
            # adapt(): the board decides which driver class radioChip is, and the upstream
            # one (MicroPythonOS#229) renames every method. Returns it untouched on the
            # driver 0.17.x ships, so this costs nothing today.
            self._radio = meshcore_radio.adapt(LoRaManager.radioChip)
            state = self._radio.begin(**MESHCORE_RADIO)
            print("MeshCoreManager: begin state=%s (attempt %d)" % (state, attempt))
            if state == 0:
                break
            time.sleep_ms(200)  # bad begin -> settle and retry once
        # Configure RX regardless of the reported begin state (best effort).
        try:
            # Non-blocking RX, but NO DIO1 interrupt handler (callback=None -> the driver
            # arms continuous receive and calls clearDio1Action). We poll DIO1/IRQ from the
            # worker thread instead (_poll_radio_rx): the soft pin IRQ ran in the main VM
            # thread and got starved by another app's LVGL/LCD-DMA when backgrounded, which
            # dropped packets. The worker thread runs regardless of the foreground app.
            self._radio.setBlockingCallback(False, None)
            if fri3d:
                self._radio.setDio2AsRfSwitch(False)
                self._rf_sw.value(1); print("RF_SW set to HIGH")
            self._radio_ready = True
            print("MeshCoreManager: passive receive started, worker-polled (begin state=%s)" % state)
            return True
        except Exception as e:
            print("MeshCoreManager: RX setup failed:", repr(e))
            return False

    def _radio_init_thread(self):
        import time
        time.sleep(1)
        ok = False
        try:
            ok = self._bring_up_radio()
            if not ok:
                self._running = False
        except Exception as e:
            print("MeshCoreManager: radio init failed:", repr(e))
            self._running = False
        finally:
            self._bringup_in_progress = False
            # A bring-up that failed clears _running directly, so stop() early-returns and
            # would never hand the radio back -- give it up here instead, or a badge that
            # cannot start its radio would hold the claim against every other LoRa app.
            # Harmless when we never got the claim: release() ignores a non-holder.
            if not ok:
                meshcore_radio.lock_release("meshcore")
        # warm per-contact shared secrets off the UI/RX path (avoids the first-DM freeze/stall)
        self._spawn_secret_precompute()

    def restart(self):
        """Recover a wedged radio: stop, reset via CH32, and re-init (from the UI)."""
        print("MeshCoreManager: restart requested")
        self._running = False
        self._radio_ready = False    # block TX/RX until bring-up re-completes
        # An explicit "Restart radio" is the user telling us to try again now, so drop any
        # backoff the watchdog had built up rather than making them wait it out.
        self._reinit_backoff_ms = REINIT_BACKOFF_MS
        if simulation_mode:
            self._running = True
            return
        self._running = True
        self._ensure_worker()
        self._spawn_radio_init()

    def stop(self):
        if not self._running:
            return
        self._running = False
        self._radio_ready = False
        if not simulation_mode and self._radio is not None:
            # hold the radio lock so we never sleep the chip while the worker is mid-SPI
            self._radio_lock.acquire()
            try:
                self._radio.sleep(retainConfig=False)
            except Exception as e:
                print("MeshCoreManager: stop/sleep error:", repr(e))
            finally:
                self._radio_lock.release()
            # Hand the chip back to the framework only after our own worker has let go of
            # it: this is the cross-app claim from _bring_up_radio, not the intra-app
            # _radio_lock above, and releasing it early would let another app start driving
            # the radio while we were still sleeping it.
            meshcore_radio.lock_release("meshcore")
        self._flush_dirty_history()   # persist any coalesced DM history before going idle
        print("MeshCoreManager: stopped")

    # --- per-contact shared-secret precompute (keep ECDH off UI/RX threads) - #
    def _spawn_secret_precompute(self):
        """Warm each contact's X25519 shared secret on a background thread so the ~0.6s ECDH
        never runs on the UI thread (send_dm) or the RX worker (decode). MicroPython round-robins
        threads, so this doesn't block RX polling. Only one such thread runs at a time."""
        if simulation_mode or self._secrets_thread_running or not self.has_identity():
            return
        if not any(c.get("secret") is None for c in self._contacts.values()):
            return
        self._secrets_thread_running = True
        try:
            import _thread
            from mpos import TaskManager
            _thread.stack_size(TaskManager.good_stack_size())
            _thread.start_new_thread(self._secret_precompute_thread, ())
        except Exception as e:
            self._secrets_thread_running = False
            print("MeshCoreManager: could not start secret precompute:", repr(e))

    def _secret_precompute_thread(self):
        try:
            for contact in list(self._contacts.values()):
                if not self._running:
                    break   # service turned off -> stop precomputing
                if contact.get("secret") is None:
                    self._node_secret(contact)   # computes + caches on the contact dict
        except Exception as e:
            print("MeshCoreManager: secret precompute error:", repr(e))
        finally:
            self._secrets_thread_running = False

    # --- receive path ------------------------------------------------------- #
    def _poll_radio_rx(self):
        """Poll for a received packet from the WORKER thread and enqueue it.

        RX is serviced here rather than from a DIO1 pin interrupt: the soft IRQ ran via
        micropython.schedule in the main VM thread and was starved whenever another app
        held the CPU (its LVGL loop / LCD DMA on the shared SPI bus 2), so backgrounded RX
        dropped most packets. The dedicated worker thread runs regardless of which app is
        foreground. DIO1 is mapped to RX_DONE only, so a cheap GPIO read gates the (SPI)
        status read. The lock serialises this against TX (both do SPI on bus 2).

        Returns True if a packet was received and queued.
        """
        if not self._radio_ready or self._radio is None:
            return False
        try:
            if not self._radio.irq.value():   # DIO1 low -> nothing pending (no SPI needed)
                return False
        except Exception:
            pass  # pin read unavailable -> fall through to the SPI status check
        rc = meshcore_radio.consts(self._radio)
        got = False
        self._radio_lock.acquire()
        try:
            events = self._radio.getIrqStatus()
            if events & rc.RX_DONE:
                rssi = self._radio.getRSSI()
                snr = self._radio.getSNR()
                msg, err = self._radio.recv()   # re-arms RX + clears IRQ (via _readData)
                if err == 0 and msg and len(msg) > 0:
                    self._rx_queue.append((bytes(msg), rssi, snr))
                    self._last_rx_ms = self._now_ms()
                    got = True
                else:
                    print("MeshCoreManager: recv err=%s"
                          % meshcore_radio.status_name(self._radio, err))
            else:
                # DIO1 high but no RX_DONE (unexpected): clear and re-arm so we don't spin.
                self._radio.clearIrqStatus()
                self._radio.startReceive()
        except Exception as e:
            # recv may have thrown before re-arming -> force RX back on so we don't stall.
            print("MeshCoreManager: rx poll exception:", repr(e))
            try:
                self._radio.startReceive()
            except Exception as e2:
                print("MeshCoreManager: re-arm failed:", repr(e2))
        finally:
            self._radio_lock.release()
        return got

    def _rx_pending(self):
        """True if a packet is waiting in the radio (DIO1 high) -- don't TX over it."""
        if simulation_mode or self._radio is None:
            return False
        try:
            return bool(self._radio.irq.value())
        except Exception:
            return False

    def _enqueue_tx(self, raw):
        """Queue an outgoing packet; the worker transmits it in the next RX gap. All TX flows
        through here so the worker thread is the SOLE owner of the radio (no cross-thread SPI)."""
        self._tx_queue.append(bytes(raw))

    def _rx_watchdog(self):
        """Periodically (~2s) make sure the radio is still in continuous RX, and recover it
        if not.

        In continuous mode the SX1262 shouldn't leave RX on its own, but a TX that overran or
        an SPI glitch on the LCD-shared bus can drop it to STANDBY (DIO1 never rises -> silently
        deaf) or wedge it entirely (GetStatus returns 0x00 = unresponsive on SPI). A standby
        gets a light re-arm; a hard wedge (0x00) or a persistent problem gets a full re-init."""
        if simulation_mode:
            return
        import time
        now = time.ticks_ms()
        if self._radio is None:
            # The bring-up never ran. Seen at every boot of a Fri3d 2026 badge on
            # MicroPythonOS 0.23.1: "could not start radio init: can't create thread" (the OS
            # starts several services at once, and thread stacks are not all there yet).
            # Nothing retried it, so the radio stayed off until it was restarted by hand.
            # Do the bring-up from here instead, rate limited like any other re-init.
            if not self._bringup_in_progress:
                self._attempt_reinit(now)
            return
        if time.ticks_diff(now, self._last_rx_check_ms) < 2000:
            return
        self._last_rx_check_ms = now
        # Bring-up never completed / a previous re-init failed -> recovery is the only option,
        # unless a bring-up is running right now. The worker starts before the init thread has
        # configured the chip, and _last_reinit_ms is 0: more than 5s after boot the rate limiter
        # no longer holds, so the watchdog reset and reconfigured the radio from its own thread
        # while the init thread was doing the same. Two bring-ups, two CH32 resets per start.
        if not self._radio_ready:
            if self._bringup_in_progress:
                return
            self._attempt_reinit(now)
            return
        reinit = False
        if not self._radio_lock.acquire(0):
            return  # bus busy (mid RX/TX) -> check again next tick
        try:
            st = self._radio.getStatus()
            if st == 0x00:
                # The chip did not answer. Ask a few more times before believing it is wedged:
                # believing it means a CH32 reset and a second of deafness, and a read that
                # collides with the LCD's traffic on the shared SPI bus reads zeros too.
                # (Measured on two badges so far: no silence cleared within 1.5 s either.)
                for _ in range(5):
                    time.sleep_ms(100)
                    st = self._radio.getStatus()
                    if st != 0x00:
                        break
                if st != 0x00:
                    self._spi_glitches += 1
                    print("MeshCoreManager: chip silent briefly, then 0x%02x (no reset needed)" % st)
            self._last_status_byte = st          # stash for the UI diagnostics (no SPI there)
            # chip mode = status bits [6:4]; 0x50 = RX (healthy).
            if (st & 0x70) == 0x50:
                if self._rx_bad:
                    print("MeshCoreManager: RX recovered")
                self._rx_bad = 0
                self._reinit_backoff_ms = REINIT_BACKOFF_MS   # healthy again -> forget the backoff
            else:
                self._rx_bad += 1
                if self._rx_bad == 1:   # log the transition once, not every 2s
                    print("MeshCoreManager: RX watchdog -- not in RX (status 0x%02x)" % st)
                # 0x00 = chip not answering SPI (hard wedge): a startReceive can't fix it.
                if st == 0x00 or self._rx_bad >= 3:
                    reinit = True
                else:
                    self._radio.clearIrqStatus()
                    self._radio.startReceive()
        except Exception as e:
            print("MeshCoreManager: RX watchdog error:", repr(e))
            reinit = True
        finally:
            self._radio_lock.release()
        if reinit:
            self._attempt_reinit(now)

    def _attempt_reinit(self, now):
        """Recover a wedged radio via a full re-init (CH32 reset + begin + setBlockingCallback).

        Rate-limited so a radio that's momentarily un-recoverable (e.g. the LCD is mid
        app-switch and hammering the shared SPI bus) doesn't thrash the CH32/SPI or flood the
        serial -- but it keeps retrying, so it self-heals as soon as the bus goes quiet.

        The delay doubles on each consecutive failure (5s -> 60s cap) and resets as soon as
        the watchdog sees RX again.  A flat 5s meant a radio that could not be recovered at
        all -- a dead module, or a coprocessor already wedged -- kept writing the CH32 config
        register every 5s forever, which is exactly the traffic that firmware v2.0.1 crashes
        on.  Backing off turns an unrecoverable radio into a quiet one instead of a badge
        that black-screens itself."""
        import time
        if self._bringup_in_progress:
            return      # the init thread (or Restart radio) is mid bring-up; look again next tick
        if time.ticks_diff(now, self._last_reinit_ms) < self._reinit_backoff_ms:
            return
        self._last_reinit_ms = now
        self._rx_bad = 0
        self._reinit_count += 1
        print("MeshCoreManager: radio re-init (recovering wedged radio, backoff=%dms)"
              % self._reinit_backoff_ms)
        self._bringup_in_progress = True   # keeps restart() and the watchdog out while we reset
        try:
            self._bring_up_radio()   # sets _radio_ready True on success
        except Exception as e:
            print("MeshCoreManager: re-init failed:", repr(e))
        finally:
            self._bringup_in_progress = False
        # Grow unconditionally. _bring_up_radio reports success as soon as setBlockingCallback
        # returns -- deliberately, since it configures RX best-effort even on a bad begin() --
        # so its return value does not mean the radio is actually hearing anything. Only the
        # watchdog seeing chip mode RX proves that, and that is where the backoff is cleared.
        self._reinit_backoff_ms = min(self._reinit_backoff_ms * 2, REINIT_BACKOFF_MAX_MS)

    def _ensure_worker(self):
        if self._worker_running:
            return
        self._worker_running = True
        try:
            import _thread
            try:
                from mpos import TaskManager
                _thread.stack_size(TaskManager.good_stack_size())
            except Exception:
                pass  # stack sizing is device-only; fine to skip off-badge
            _thread.start_new_thread(self._process_loop, ())
        except Exception as e:
            self._worker_running = False
            print("MeshCoreManager: could not start worker:", repr(e))

    def _process_loop(self):
        import time
        while self._running:
            # 1) Service the radio first (fast: DIO1 gate + recv into the queue).
            did_rx = False
            if not simulation_mode:
                try:
                    did_rx = self._poll_radio_rx()
                except Exception as e:
                    print("MeshCoreManager: rx poll error:", repr(e))
            # 2) Process at most one queued packet (AES decode / UI notify -- CPU work that
            #    must NOT sit between recv and the next poll for long).
            did_proc = False
            if self._rx_queue:
                try:
                    raw, rssi, snr = self._rx_queue.pop(0)
                    self._ingest(raw, rssi=rssi, snr=snr)
                    did_proc = True
                except Exception as e:
                    print("MeshCoreManager: process exception:", repr(e))
            # 3) Transmit one queued outgoing packet -- but only in a gap: not right after an
            #    RX and only when no packet is mid-reception (DIO1 low). The worker is the SOLE
            #    owner of the radio, so all TX happens here (never from a UI thread).
            did_tx = False
            if (self._tx_queue and (simulation_mode or self._radio_ready)
                    and not did_rx and not self._rx_pending()):
                raw = self._tx_queue.pop(0)
                try:
                    self._transmit(raw)
                except Exception as e:
                    print("MeshCoreManager: tx drain error:", repr(e))
                did_tx = True
            # 4) The RX watchdog, every iteration (it limits itself to once per 2 s). It used
            # to run only when there was nothing to do, so a queue that kept the loop busy kept
            # a wedged radio wedged.
            self._rx_watchdog()
            # 5) Idle: retries and flushing the histories.
            if not did_rx and not did_proc and not did_tx:
                if self._retries:
                    try:
                        self._retry_tick()
                    except Exception as e:
                        print("MeshCoreManager: retry error:", repr(e))
                if self._dirty_history:
                    self._flush_dirty_history()
                time.sleep(0.02)   # portable (MicroPython + CPython)
            else:
                time.sleep_ms(2)   # never spin: the badge has other threads to run
        self._worker_running = False
        self._flush_dirty_history()   # persist anything pending as the worker exits

    @staticmethod
    def _meta(rssi, snr):
        parts = []
        if rssi is not None:
            parts.append("RSSI=%s" % rssi)
        if snr is not None:
            parts.append("SNR=%s" % snr)
        return " ".join(parts)

    def _ingest(self, msg, rssi=None, snr=None):
        self._count += 1
        try:
            pkt = MeshCorePacket.parse(msg)
        except ValueError as e:
            print("MeshCore unparseable #%d: %s  hex=%s" % (self._count, e, msg.hex()))
            self._log("#%d UNPARSEABLE (%s) %dB %s" % (self._count, e, len(msg), msg.hex()))
            return

        pkt.rssi = rssi
        pkt.snr = snr
        meta = self._meta(rssi, snr)

        # De-duplicate flooded copies (direct + via repeater carry the same payload).
        try:
            h = pkt.packet_hash()
        except Exception:
            h = None
        if h is not None and not self._remember(h):
            self._note_echo(h)      # one of OUR packets, re-flooded by a repeater
            return
        if pkt.path_hash_count():   # this copy travelled through at least one repeater
            self._repeater_heard = True

        if pkt.payload_type == PAYLOAD_TYPE_ADVERT:
            self._handle_advert(pkt, rssi, snr, meta)
        elif pkt.payload_type == PAYLOAD_TYPE_GRP_TXT and self._handle_group_text(pkt, rssi, meta):
            pass
        elif pkt.payload_type == PAYLOAD_TYPE_TXT_MSG and self._handle_dm(pkt, rssi, meta):
            pass
        elif pkt.payload_type == PAYLOAD_TYPE_PATH and self._handle_path(pkt):
            pass
        elif pkt.payload_type == PAYLOAD_TYPE_ACK and self._handle_ack(pkt):
            pass
        else:
            summary = pkt.summary()
            print("MeshCore packet #%d: %s  hex=%s" % (self._count, summary, msg.hex()))
        # always keep a raw log line
        self._log("#%d %s" % (self._count, pkt.summary()))

    def _dup_message(self, key, ts, window=0):
        """True if this message was already shown -- i.e. it is a RESEND of one.

        The packet-hash de-dup above cannot catch a resend: a resend is deliberately a
        different packet (that is the only way the mesh will re-flood it), so without this
        the same message would appear twice in the chat. A DM's attempts all carry the same
        timestamp (window=0). A channel's attempts step it by one (ts, ts+1, ts+2), so a
        small window catches those while still letting someone genuinely repeat themselves
        a few seconds later."""
        prev = self._recent.get(key)
        if prev is not None:
            if abs(ts - prev) <= window:
                return True
            self._recent[key] = ts       # same text, but a new message
            return False
        self._recent[key] = ts
        self._recent_order.append(key)
        while len(self._recent_order) > 64:
            self._recent.pop(self._recent_order.pop(0), None)
        return False

    def _remember(self, h):
        """Record a packet hash; returns False if it was already seen."""
        if h in self._seen_set:
            return False
        self._seen.append(h)
        self._seen_set.add(h)
        if len(self._seen) > 64:
            self._seen_set.discard(self._seen.pop(0))
        return True

    def _handle_advert(self, pkt, rssi, snr, meta):
        try:
            adv = parse_advert(pkt.payload)
        except ValueError as e:
            print("MeshCore: advert parse error:", e)
            return
        # ignore our own advert (echoed back by a repeater)
        pub, _ = self.get_identity()
        if pub is not None and adv["pubkey"] == pub.hex():
            return
        # The badge only chats with companions -- ignore repeaters/rooms/sensors entirely.
        if adv.get("type") != ADV_TYPE_CHAT:
            return
        self._seq += 1
        node = self._nodes.get(adv["pubkey"], {})
        new_node = not node
        node.update(adv)
        node["rssi"] = rssi
        node["snr"] = snr
        node["seq"] = self._seq
        self._nodes[adv["pubkey"]] = node
        # cap learned companions (RAM): evict the least-recently-heard non-contact
        if new_node and len(self._nodes) > MAX_NODES:
            self._evict_oldest_node()
        # if this companion is already a contact, refresh its live signal / last-heard
        # (contact *details* are persisted separately; live radio info stays in RAM).
        c = self._contacts.get(adv["pubkey"])
        if c is not None:
            c["rssi"] = rssi
            c["seq"] = self._seq
            # a contact's name tracks its advertised name (same pubkey) -> auto-rename on change
            new_name = adv.get("name")
            if new_name and new_name != c.get("name"):
                print("MeshCore: contact %s renamed '%s' -> '%s'" % (
                    adv["pubkey"][:8], c.get("name"), new_name))
                c["name"] = new_name
                self._save_contacts()   # persist the new name
        print("MeshCore companion: %s id=%s %s [UNVERIFIED]" % (
            node.get("name") or "?", node.get("id"), meta))
        self._notify("node", node)

    def _evict_oldest_node(self):
        """Drop the least-recently-heard learned companion to bound RAM. Contacts keep their
        own persisted record in self._contacts, so evicting them from the learned list is safe."""
        try:
            oldest = min(self._nodes, key=lambda k: self._nodes[k].get("seq", 0))
            del self._nodes[oldest]
        except Exception:
            pass

    def _handle_group_text(self, pkt, rssi, meta):
        try:
            decoded = decode_group_text(pkt.payload, tuple(self._channels))
        except Exception as e:
            print("MeshCore: group decode error:", repr(e))
            decoded = None
        if not decoded:
            return False
        msg = {
            "ts": decoded["timestamp"],
            "sender": decoded["sender"] or "?",
            "text": decoded["text"],
            "rssi": rssi,
            "incoming": True,
        }
        if self._dup_message(("ch", decoded["channel"], msg["sender"], msg["text"]),
                             msg["ts"], window=CH_MAX_SENDS):
            print("MeshCore [%s] %s: (resend, already shown)" % (decoded["channel"], msg["sender"]))
            return True
        print("MeshCore [%s] %s: %s  (%s)" % (decoded["channel"], msg["sender"], msg["text"], meta))
        self._add_message(decoded["channel"], msg)
        self._bump_unread(decoded["channel"])
        self._notify("message", (decoded["channel"], msg))
        self._post_notification(decoded["channel"], msg)
        return True

    # --- unread counters (channel name / contact pubkey_hex) ---------------- #
    def _bump_unread(self, key):
        self._unread[key] = self._unread.get(key, 0) + 1

    def get_unread(self, key):
        return self._unread.get(key, 0)

    def clear_unread(self, key):
        """Called by a chat screen when it shows the messages (opened / new msg while open)."""
        if self._unread.pop(key, 0):
            self._notify("unread", key)

    # --- direct messages (1:1, X25519) ------------------------------------- #
    def _node_secret(self, node):
        """Return (and cache on the node) the 32-byte X25519 shared secret with a node.

        Needs our identity's private key and the node's public key (learned from its
        advert).  ECDH is ~0.6s on the badge, so the result is cached per node."""
        sec = node.get("secret")
        if sec is not None:
            return sec
        pub_hex = node.get("pubkey")
        _, prv = self.get_identity()
        if not prv or not pub_hex:
            return None
        try:
            import binascii
            pub = binascii.unhexlify(pub_hex.encode())
            sec = meshcore_crypto.shared_secret(prv, pub)
            node["secret"] = sec
            return sec
        except Exception as e:
            print("MeshCore: shared_secret error:", repr(e))
            return None

    def _handle_dm(self, pkt, rssi, meta):
        """Decode an incoming TXT_MSG addressed to us -- only from an added contact.

        You must add a companion to your contact list before you can exchange DMs with
        them, so we only try to decrypt against saved contacts (never random nodes)."""
        self_hash = self.node_id()
        if self_hash is None or len(pkt.payload) < 2:
            return False
        if pkt.payload[0] != (self_hash & 0xFF):
            return False  # not addressed to us -- cheap reject before any ECDH
        src_hash = pkt.payload[1]
        candidates = self._contact_candidates(src_hash)
        if not candidates:
            return False  # sender isn't a contact -> ignore (add them first to chat)
        try:
            got = meshcore_dm.decode_dm(pkt.payload, self_hash, candidates)
        except Exception as e:
            print("MeshCore: dm decode error:", repr(e))
            return False
        if not got:
            return False
        pub_hex = got["pubkey"].hex()
        contact = self._contacts.get(pub_hex, {})
        name = contact.get("name") or ("%02x" % got["src_hash"])
        msg = {"ts": got["timestamp"], "sender": name, "text": got["text"],
               "rssi": rssi, "incoming": True}
        # A resend must still be ACKED -- they are resending precisely because our ack was
        # lost -- but it must not show up in the chat a second time.
        dup = self._dup_message(("dm", pub_hex, got["text"]), msg["ts"])
        if dup:
            print("MeshCore DM <%s>: (resend, already shown -- re-acking)" % name)
        else:
            print("MeshCore DM <%s>: %s  (%s)" % (name, msg["text"], meta))
            self._add_dm(pub_hex, msg)
            self._bump_unread(pub_hex)
            self._notify("dm", (pub_hex, msg))
            self._post_dm_notification(pub_hex, name, msg)
        try:
            self._send_ack(got, pkt)
        except Exception as e:
            print("MeshCore: send ack error:", repr(e))
        return True

    def _contact_candidates(self, src_hash):
        """(pubkey_bytes, shared_secret) for each contact whose hash matches src_hash."""
        out = []
        try:
            import binascii
            for pub_hex, contact in self._contacts.items():
                if int(pub_hex[0:2], 16) != src_hash:
                    continue
                sec = self._node_secret(contact)
                if sec is not None:
                    out.append((binascii.unhexlify(pub_hex.encode()), sec))
        except Exception as e:
            print("MeshCore: candidate error:", repr(e))
        return out

    @staticmethod
    def _unhex(s):
        if not s:
            return None
        try:
            import binascii
            return binascii.unhexlify(s.encode())
        except Exception:
            return None

    @staticmethod
    def _rand_byte():
        try:
            import os
            return os.urandom(1)[0]
        except Exception:
            import time
            return int(time.time()) & 0xFF

    def _send_ack(self, got, pkt):
        """Acknowledge a received DM.

        A DM that reached us by FLOOD gets a PATH-return carrying the ack: that is what
        teaches the sender the route to us, so their next message can come direct. One that
        already arrived DIRECT needs no route lesson, so it gets a plain ACK -- sent back
        along the route we learned from them, or flooded if we have not learned one."""
        if pkt.route_type == ROUTE_TYPE_FLOOD or not self._contacts.get(
                got["pubkey"].hex(), {}).get("path"):
            self._send_path_ack(got, pkt)
        else:
            self._send_bare_ack(got)

    def _send_bare_ack(self, got):
        contact = self._contacts.get(got["pubkey"].hex())
        route, path_raw, path = self._route(contact)
        ack6 = bytes(got["ack_hash"]) + bytes([0, self._rand_byte()])
        out = MeshCorePacket(make_header(route, PAYLOAD_TYPE_ACK), path_raw, path, ack6)
        try:
            self._remember(out.packet_hash())
        except Exception:
            pass
        self._enqueue_tx(out.to_bytes())

    def _send_path_ack(self, got, pkt):
        """Reply to a received DM with a flood PATH-return embedding its ack hash."""
        pub, _ = self.get_identity()
        if pub is None:
            return
        contact = self._contacts.get(got["pubkey"].hex())
        if contact is None:
            return
        secret = self._node_secret(contact)
        if secret is None:
            return
        ack6 = bytes(got["ack_hash"]) + bytes([0, self._rand_byte()])
        payload = meshcore_dm.build_path_ack(secret, got["src_hash"], pub[0],
                                             pkt.path, pkt.path_len_raw, ack6)
        out = MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_PATH),
                             encode_path_len(0), b"", payload)
        try:
            self._remember(out.packet_hash())   # de-dupe the repeater's echo of our ack
        except Exception:
            pass
        self._enqueue_tx(out.to_bytes())

    def _handle_path(self, pkt):
        """A PATH-return addressed to us may carry the ACK for a DM we sent -> mark delivered."""
        self_hash = self.node_id()
        if self_hash is None or len(pkt.payload) < 2:
            return False
        if pkt.payload[0] != (self_hash & 0xFF):
            return False
        candidates = self._contact_candidates(pkt.payload[1])
        if not candidates:
            return False
        try:
            dec = meshcore_dm.decode_path(pkt.payload, self_hash, candidates)
        except Exception as e:
            print("MeshCore: path decode error:", repr(e))
            return False
        if not dec:
            return False
        self._learn_path(dec)
        if dec.get("ack_hash"):
            self._mark_delivered(dec["ack_hash"])
        return True

    def _learn_path(self, dec):
        """A contact told us the route back to them -- send DIRECT from now on.

        This is the path our flood took to reach them, recorded hop by hop, and it is used
        verbatim: path[0] is the next hop, and each repeater that matches it pops itself off
        and forwards (Mesh.cpp). Direct routing costs a fraction of a flood's airtime, which
        on a shared channel is the difference between a resend getting through and not."""
        pub_hex = dec["pubkey"].hex()
        contact = self._contacts.get(pub_hex)
        if contact is None:
            return
        path = dec.get("path") or b""
        if contact.get("path") == path:
            return
        contact["path"] = path
        contact["path_raw"] = dec.get("path_len_raw", len(path))
        hops = dec.get("path_len_raw", 0) & 63
        print("MeshCore: learned route to %s (%d hop%s) -- sending direct from now on"
              % (contact.get("name") or pub_hex[:2], hops, "" if hops == 1 else "s"))
        self._save_contacts()

    def _reset_path(self, pubkey_hex):
        """The direct route stopped working -- forget it and flood again (resetPathTo)."""
        contact = self._contacts.get(pubkey_hex)
        if contact is None or not contact.get("path"):
            return
        contact["path"] = None
        contact["path_raw"] = 0
        print("MeshCore: direct route to %s failed -- back to flooding"
              % (contact.get("name") or pubkey_hex[:2]))
        self._save_contacts()

    @staticmethod
    def _route(contact):
        """(route_type, path_len_raw, path) for a packet to this contact."""
        path = (contact or {}).get("path")
        if path:
            return (ROUTE_TYPE_DIRECT, (contact.get("path_raw") or len(path)), path)
        return (ROUTE_TYPE_FLOOD, encode_path_len(0), b"")

    def _handle_ack(self, pkt):
        """A bare ACK packet (direct-routed) -> mark the matching sent DM delivered."""
        ack = meshcore_dm.decode_ack(pkt.payload)
        if ack is None:
            return False
        return self._mark_delivered(ack)

    def _note_echo(self, h):
        """We heard one of our own packets come back: a repeater re-flooded it. For a channel
        message that IS the delivery proof (channels have no ack), so stop retrying it. A DM
        echo proves nothing about the recipient, so those keep waiting for the real ack."""
        for rec in self._retries:
            if rec["kind"] == "ch" and rec.get("hash") == h:
                rec["msg"]["confirmed"] = True
                self._retries.remove(rec)
                print("MeshCore: channel message relayed by a repeater")
                self._notify("message", (rec["channel"], rec["msg"]))
                return

    def _retry_tick(self):
        """Resend anything that wasn't acked (DM) or relayed (channel) within RETRY_AFTER_MS."""
        for rec in list(self._retries):
            if self._ms_since(rec.get("sent_ms")) < RETRY_AFTER_MS:
                continue
            msg = rec["msg"]
            if rec["kind"] == "ch":
                if not self._repeater_heard:
                    # No repeater is relaying around here, so there is nothing that could have
                    # confirmed it -- and a resend would only hand the neighbours who already
                    # heard it a second copy. Leave the message unmarked rather than spam.
                    self._retries.remove(rec)
                    continue
                if rec["attempt"] + 1 >= CH_MAX_SENDS:
                    self._give_up(rec)
                    continue
                rec["attempt"] += 1
                msg["attempt"] = rec["attempt"]
                self._tx_group(rec)
                print("MeshCore: no repeater echo, resending to #%s (attempt %d)"
                      % (rec["channel"], rec["attempt"] + 1))
                self._notify("message", (rec["channel"], msg))
            else:
                if rec.get("direct"):
                    # It went out on the learned route and was not acked, so that route is
                    # stale (a repeater moved/died). Forget it: the resend floods and the
                    # contact will teach us the new route with its next PATH return.
                    self._reset_path(rec["pubkey"])
                if rec["attempt"] + 1 >= DM_MAX_SENDS:
                    self._give_up(rec)
                    continue
                rec["attempt"] += 1
                msg["attempt"] = rec["attempt"]
                self._tx_dm(rec)
                print("MeshCore: no ack, resending DM (attempt %d)" % (rec["attempt"] + 1))
                self._notify("dm", (rec["pubkey"], msg))

    def _give_up(self, rec):
        """Out of attempts -- mark the message failed so the chat can show it."""
        rec["msg"]["failed"] = True
        try:
            self._retries.remove(rec)
        except ValueError:
            pass
        if rec["kind"] == "ch":
            print("MeshCore: giving up on the #%s message" % rec["channel"])
            self._notify("message", (rec["channel"], rec["msg"]))
        else:
            print("MeshCore: giving up on the DM (no ack after %d sends)" % DM_MAX_SENDS)
            self._save_history(rec["pubkey"])
            self._notify("dm", (rec["pubkey"], rec["msg"]))

    def _cancel_retry(self, msg):
        for rec in list(self._retries):
            if rec["msg"] is msg:
                self._retries.remove(rec)
                for a in rec.get("acks", ()):        # drop the other attempts' pending acks
                    self._pending_acks.pop(a, None)
                return

    def _register_pending(self, ack_hex, pubkey_hex, msg):
        self._pending_acks[ack_hex] = (pubkey_hex, msg)
        self._pending_order.append(ack_hex)
        while len(self._pending_order) > 32:
            self._pending_acks.pop(self._pending_order.pop(0), None)

    def _mark_delivered(self, ack4):
        key = ack4.hex() if hasattr(ack4, "hex") else ack4
        entry = self._pending_acks.pop(key, None)
        if not entry:
            return False
        try:
            self._pending_order.remove(key)
        except ValueError:
            pass
        pub_hex, msg = entry
        msg["delivered"] = True
        self._cancel_retry(msg)      # acked (possibly for an earlier attempt) -> stop resending
        print("MeshCore: DM delivered (ack %s)" % key)
        self._save_history(pub_hex)
        self._notify("dm", (pub_hex, msg))
        return True

    def send_dm(self, pubkey_hex, text):
        """Encrypt + flood a direct text message to a contact. Returns (ok, err)."""
        text = (text or "").strip()
        if not text:
            return (False, "empty message")
        pub, prv = self.get_identity()
        if pub is None:
            return (False, "no identity -- generate one first")
        contact = self._contacts.get(pubkey_hex)
        if contact is None:
            return (False, "not a contact -- add them first")
        secret = self._node_secret(contact)
        if secret is None:
            return (False, "no shared secret")
        try:
            import binascii
            import time
            ts = int(time.time())
            dst_hash = binascii.unhexlify(pubkey_hex.encode())[0]
        except Exception as e:
            print("MeshCore: dm encode error:", repr(e))
            return (False, str(e))
        msg = {"ts": ts, "sender": self.nickname(), "text": text, "rssi": None,
               "incoming": False, "ack": None, "delivered": False,
               "attempt": 0, "failed": False}
        rec = {"kind": "dm", "pubkey": pubkey_hex, "msg": msg, "text": text, "ts": ts,
               "secret": secret, "pub": pub, "dst_hash": dst_hash, "attempt": 0, "acks": []}
        try:
            self._tx_dm(rec)
        except Exception as e:
            print("MeshCore: dm encode error:", repr(e))
            return (False, str(e))
        self._add_dm(pubkey_hex, msg)
        self._retries.append(rec)          # resent by _retry_tick if no ACK comes back
        self._notify("dm", (pubkey_hex, msg))
        return (True, None)

    def _tx_dm(self, rec):
        """Build and queue one attempt of a DM. Same text and same timestamp every time --
        only the 2-bit attempt counter differs, which is what makes the packet hash (and the
        expected ack, which is hashed over the flags byte) fresh, so repeaters will actually
        re-flood it. Every attempt's ack stays registered: a late ack for an earlier attempt
        still proves delivery."""
        payload, expected_ack = meshcore_dm.encode_dm(
            rec["secret"], rec["pub"], rec["dst_hash"], rec["text"], rec["ts"],
            attempt=rec["attempt"])
        route, path_raw, path = self._route(self._contacts.get(rec["pubkey"]))
        rec["direct"] = (route == ROUTE_TYPE_DIRECT)
        pkt = MeshCorePacket(make_header(route, PAYLOAD_TYPE_TXT_MSG),
                             path_raw, path, payload)
        try:
            self._remember(pkt.packet_hash())   # de-dupe the repeater's echo of our own DM
        except Exception:
            pass
        ack_hex = expected_ack.hex()
        rec["acks"].append(ack_hex)
        rec["msg"]["ack"] = ack_hex
        self._register_pending(ack_hex, rec["pubkey"], rec["msg"])
        self._enqueue_tx(pkt.to_bytes())   # worker transmits in the next RX gap
        rec["sent_ms"] = self._now_ms()

    def _add_dm(self, pubkey_hex, msg):
        lst = self._dm_messages.setdefault(pubkey_hex, [])
        lst.append(msg)
        if len(lst) > MAX_MESSAGES:
            del lst[0]
        self._save_history(pubkey_hex)   # persist per-contact chat history

    def get_dm_messages(self, pubkey_hex):
        return list(self._dm_messages.get(pubkey_hex, []))

    # --- contacts (persisted) ---------------------------------------------- #
    def get_contacts(self):
        """The saved contact list -- the ONLY nodes we can chat with."""
        return sorted(self._contacts.values(),
                      key=lambda c: (c.get("seq", 0), c.get("name") or ""), reverse=True)

    def get_contact(self, pubkey_hex):
        return self._contacts.get(pubkey_hex)

    def is_contact(self, pubkey_hex):
        return pubkey_hex in self._contacts

    def get_learned_companions(self):
        """Companions heard via advert this session (RAM only). Add one -> it becomes a
        persisted contact you can chat with."""
        return sorted(self._nodes.values(), key=lambda n: n.get("seq", 0), reverse=True)

    def add_contact(self, pubkey_hex, name=None, node_type=ADV_TYPE_CHAT):
        """Add a learned companion (or explicit pubkey) to the saved contact list."""
        if not pubkey_hex or len(pubkey_hex) != 64:
            return (False, "invalid public key")
        if pubkey_hex in self._contacts:
            return (True, None)  # already a contact
        node = self._nodes.get(pubkey_hex, {})
        if not name:
            name = node.get("name") or pubkey_hex[0:2]
        self._contacts[pubkey_hex] = {
            "pubkey": pubkey_hex,
            "id": pubkey_hex[0:2],
            "name": name,
            "type": node_type,
            "type_name": "chat",
            "secret": None,
            "rssi": node.get("rssi"),
            "seq": node.get("seq", 0),
        }
        self._dm_messages.setdefault(pubkey_hex, [])
        self._save_contacts()
        self._spawn_secret_precompute()   # derive the X25519 secret off the UI thread
        self._notify("contacts", None)
        return (True, None)

    def _forget_dm(self, pubkey_hex):
        """Stop everything still in flight for a contact: its unacked sends and the acks they
        are waiting for. Without this a removed contact's DM stayed in the retry list and kept
        being resent until it ran out of attempts."""
        for rec in list(self._retries):
            if rec["kind"] == "dm" and rec["pubkey"] == pubkey_hex:
                self._retries.remove(rec)
        for ack_hex in [a for a, (p, _) in self._pending_acks.items() if p == pubkey_hex]:
            self._pending_acks.pop(ack_hex, None)
            try:
                self._pending_order.remove(ack_hex)
            except ValueError:
                pass

    def remove_contact(self, pubkey_hex):
        if pubkey_hex not in self._contacts:
            return False
        del self._contacts[pubkey_hex]
        self._dm_messages.pop(pubkey_hex, None)
        self._unread.pop(pubkey_hex, None)
        self._forget_dm(pubkey_hex)    # a DM still waiting for its ack must not be resent
        self._save_contacts()
        self._delete_history(pubkey_hex)   # drop the stored chat history too
        self._notify("contacts", None)
        return True

    # --- contact / history persistence (SharedPreferences) ----------------- #
    def _load_contacts(self):
        try:
            from mpos import SharedPreferences
            p = SharedPreferences(NICKNAME_PREFS)
            saved = p.get_dict("contacts", {}) or {}
            histories = p.get_dict("dm_history", {}) or {}
        except Exception as e:
            print("MeshCore: load contacts error:", repr(e))
            saved, histories = {}, {}
        for pub_hex, entry in saved.items():
            try:
                self._contacts[pub_hex] = {
                    "pubkey": pub_hex,
                    "id": pub_hex[0:2],
                    "name": entry.get("name") or pub_hex[0:2],
                    "type": entry.get("type", ADV_TYPE_CHAT),
                    "type_name": "chat",
                    "secret": None,
                    "rssi": None,
                    "seq": 0,
                    "path": self._unhex(entry.get("path")),
                    "path_raw": entry.get("path_raw", 0),
                }
                self._dm_messages[pub_hex] = list(histories.get(pub_hex, []))
            except Exception as e:
                print("MeshCore: skipping bad contact %r: %s" % (pub_hex, e))

    def _save_contacts(self):
        try:
            from mpos import SharedPreferences
            data = {}
            for h, c in self._contacts.items():
                entry = {"name": c["name"], "type": c.get("type", ADV_TYPE_CHAT)}
                path = c.get("path")
                if path:                                  # the learned direct route
                    entry["path"] = path.hex()
                    entry["path_raw"] = c.get("path_raw") or len(path)
                data[h] = entry
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.put_dict("contacts", data)
            ed.commit()
        except Exception as e:
            print("MeshCore: save contacts error:", repr(e))

    def _save_history(self, pubkey_hex):
        """Mark a contact's DM history dirty; the worker coalesces the flash write (see
        _flush_dirty_history). Avoids an O(n) full-list commit on every message AND its ACK,
        and reduces flash wear. Writes immediately if there's no worker to coalesce."""
        if pubkey_hex not in self._contacts:
            return  # only contacts' history is stored
        self._dirty_history.add(pubkey_hex)
        if not self._worker_running:
            self._flush_dirty_history()

    def _flush_dirty_history(self):
        """Persist any contacts whose DM history changed since the last flush."""
        if not self._dirty_history:
            return
        pending = list(self._dirty_history)
        self._dirty_history.clear()
        for pub_hex in pending:
            if pub_hex not in self._contacts:
                continue
            try:
                from mpos import SharedPreferences
                ed = SharedPreferences(NICKNAME_PREFS).edit()
                ed.put_dict_item("dm_history", pub_hex, self._dm_messages.get(pub_hex, []))
                ed.commit()
            except Exception as e:
                print("MeshCore: save history error:", repr(e))

    def _delete_history(self, pubkey_hex):
        self._dirty_history.discard(pubkey_hex)
        try:
            from mpos import SharedPreferences
            ed = SharedPreferences(NICKNAME_PREFS).edit()
            ed.remove_dict_item("dm_history", pubkey_hex)
            ed.commit()
        except Exception as e:
            print("MeshCore: delete history error:", repr(e))

    def _post_dm_notification(self, pubkey_hex, name, msg):
        """Notify for an incoming DM unless the app is foreground (mirrors channels)."""
        try:
            from mpos import Notification, NotificationManager, get_foreground_app
        except Exception:
            return
        try:
            if get_foreground_app() == MESHCORE_APP:
                return
            intent = None
            try:
                from mpos import Intent
                from meshcore import DMChatActivity
                intent = Intent(activity_class=DMChatActivity, extras={"pubkey": pubkey_hex})
            except Exception:
                intent = None
            text = msg.get("text", "")
            if len(text) > 80:
                text = text[:77] + "..."
            NotificationManager.notify(Notification(
                notification_id="meshcore-dm:%s" % pubkey_hex,
                title="DM %s" % name,
                text=text,
                intent=intent,
                app_fullname=MESHCORE_APP,
            ))
        except Exception as e:
            print("MeshCore: dm notify error:", repr(e))

    def _post_notification(self, channel_name, msg):
        """Raise a system notification for an incoming message, unless the MeshCore app
        is currently in the foreground.  This is what surfaces messages received in the
        background (app closed / on the home screen) so they aren't missed."""
        try:
            from mpos import Notification, NotificationManager, get_foreground_app
        except Exception as e:
            print("MeshCore: notifications unavailable:", repr(e))
            return
        try:
            if get_foreground_app() == MESHCORE_APP:
                return  # user is already in the app; the chat view updates live
            # Best-effort tap-to-open the channel; falls back to no intent if the UI
            # module isn't importable yet (e.g. app never opened this session).
            intent = None
            try:
                from mpos import Intent
                from meshcore import ChannelChatActivity
                intent = Intent(activity_class=ChannelChatActivity,
                                extras={"channel": channel_name})
            except Exception:
                intent = None
            text = "%s: %s" % (msg.get("sender", "?"), msg.get("text", ""))
            if len(text) > 80:
                text = text[:77] + "..."
            NotificationManager.notify(Notification(
                notification_id="meshcore:%s" % channel_name,
                title="# %s" % channel_name,
                text=text,
                intent=intent,
                app_fullname=MESHCORE_APP,
            ))
        except Exception as e:
            print("MeshCore: notify error:", repr(e))

    def _log(self, record):
        self._packets.insert(0, record)
        if len(self._packets) > MAX_PACKETS:
            self._packets.pop()
        self._notify("packet", record)

    def _add_message(self, channel_name, msg):
        lst = self._messages.setdefault(channel_name, [])
        lst.append(msg)
        if len(lst) > MAX_MESSAGES:
            del lst[0]

    # --- send --------------------------------------------------------------- #
    def send_group_text(self, channel_name, text):
        ch = self.get_channel(channel_name)
        if ch is None or not text:
            return False
        try:
            import time
            ts = int(time.time())
        except Exception:
            ts = 0
        # reflect our own message locally right away (the actual TX happens shortly)
        msg = {"ts": ts, "sender": self.nickname(), "text": text, "rssi": None,
               "incoming": False, "attempt": 0, "confirmed": False, "failed": False}
        rec = {"kind": "ch", "channel": channel_name, "ch": ch, "msg": msg, "text": text,
               "ts": ts, "attempt": 0}
        self._tx_group(rec)
        self._add_message(channel_name, msg)
        self._retries.append(rec)          # resent by _retry_tick if no repeater echoes it
        self._notify("message", (channel_name, msg))
        return True

    def _tx_group(self, rec):
        """Build and queue one attempt of a channel message. Group messages have no attempt
        field and no ack, so a resend varies the timestamp instead -- MeshCore calls it
        "mostly an extra blob to help make packet_hash unique". The text is untouched, so it
        stays the same message. We remember our own packet hash: hearing it come back means a
        repeater re-flooded it, which is the only delivery proof a channel offers."""
        payload = encode_group_text(rec["ch"], self.nickname(), rec["text"],
                                    rec["ts"] + rec["attempt"])
        pkt = MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT),
                             encode_path_len(0), b"", payload)
        try:
            rec["hash"] = pkt.packet_hash()
            self._remember(rec["hash"])
        except Exception:
            rec["hash"] = None
        self._enqueue_tx(pkt.to_bytes())   # worker transmits in the next RX gap
        rec["sent_ms"] = self._now_ms()

    def _time_on_air_ms(self, payload_len):
        """LoRa time-on-air (ms) for our fixed PHY: SF8, BW 62.5 kHz, CR 4/8, 16-symbol
        preamble, explicit header, CRC on.  Used to blind-wait a TX to completion without
        touching SPI (see _transmit)."""
        sf = 8
        bw = 62500.0
        cr = 4          # coding rate 4/(4+cr) -> 4/8
        n_pre = 16
        crc = 1
        ih = 0          # explicit header
        de = 0          # low-data-rate optimise off (T_sym < 16 ms)
        t_sym = (1 << sf) / bw
        t_pre = (n_pre + 4.25) * t_sym
        num = 8 * payload_len - 4 * sf + 28 + 16 * crc - 20 * ih
        den = 4 * (sf - 2 * de)
        n_payload = 8 + max(((num + den - 1) // den) * (cr + 4), 0)  # ceil(num/den)*(cr+4)
        return int((t_pre + n_payload * t_sym) * 1000)

    def _transmit(self, raw):
        if simulation_mode:
            print("MeshCoreManager: SIM TX %s" % raw.hex())
            return True
        if not self._radio_ready or self._radio is None:
            # Guard: send() needs the radio in non-blocking mode (setBlockingCallback ran);
            # transmitting before bring-up completes fails with "no attribute 'blocking'".
            print("MeshCoreManager: cannot TX, radio not ready")
            return False
        import time
        # Is the chip there? A transmit to a silent chip does not fail fast: the driver blocks
        # in its SPI command timeout, minutes long, with this thread (and so the watchdog, which
        # lives here) stuck inside. Measured on a badge: two packets queued, the radio deaf for
        # minutes, then ERR_SPI_CMD_TIMEOUT. So ask first, and leave the packet queued.
        self._radio_lock.acquire()
        silent = True
        try:
            silent = (self._radio.getStatus() == 0x00)
        except Exception:
            silent = True                  # no answer at all
        finally:
            self._radio_lock.release()
        if silent:
            print("MeshCoreManager: chip silent, packet left queued (%d)" % len(self._tx_queue))
            # Tell the watchdog now rather than on its next round, without waiting out a
            # back-off grown by earlier failures: a queued packet is waiting for this radio.
            self._rx_bad = max(self._rx_bad, 1)
            self._last_reinit_ms = 0
            return False
        ok = False
        self._radio_lock.acquire()
        try:
            # RF switch: GPIO46 HIGH = RX path, LOW = TX path. Route the antenna to the
            # PA for the duration of the transmit, or nothing radiates.
            if self._rf_sw is not None:
                self._rf_sw.value(0)
            _, result = self._radio.send(raw)   # non-blocking: returns immediately
            print("MeshCoreManager: TX result %s"
                  % meshcore_radio.status_name(self._radio, result))
            # Wait out the airtime with NO SPI whatsoever. send() is non-blocking, so we must
            # wait before re-arming RX -- but polling getIrqStatus() during TX collides with
            # the LCD's DMA on the shared SPI bus 2 and WEDGES the radio (GetStatus -> 0x00).
            # So we blind-sleep the computed time-on-air (a fixed 900 ms was too short for long
            # packets like adverts, which then re-armed RX mid-TX -> standby/deaf).
            time.sleep_ms(self._time_on_air_ms(len(raw)) + 120)
            ok = (result == 0)
            if ok:
                self._last_tx_ms = self._now_ms()
                self._tx_count += 1
        except Exception as e:
            print("MeshCoreManager: TX exception:", repr(e))
        finally:
            # Antenna back to the RX path, clear any latched IRQ, then re-arm receive.
            if self._rf_sw is not None:
                self._rf_sw.value(1)
            try:
                self._radio.clearIrqStatus()
            except Exception:
                pass
            try:
                self._radio.startReceive()
            except Exception:
                pass
            self._radio_lock.release()
        return ok

    # --- accessors (UI) ----------------------------------------------------- #
    def get_nodes(self):
        # most-recently-heard first
        return sorted(self._nodes.values(), key=lambda n: n.get("seq", 0), reverse=True)

    def get_node(self, pubkey_hex):
        return self._nodes.get(pubkey_hex)

    def get_channels(self):
        return list(self._channels)

    def get_channel_names(self):
        return [c.name for c in self._channels]

    def get_channel(self, name):
        for c in self._channels:
            if c.name == name:
                return c
        return None

    def get_messages(self, channel_name):
        return list(self._messages.get(channel_name, []))

    def get_packets(self):
        return list(self._packets)

    def clear(self):
        self._packets = []
        self._count = 0

    # --- subscribers -------------------------------------------------------- #
    def add_subscriber(self, cb):
        if cb not in self._subscribers:
            self._subscribers.append(cb)

    def remove_subscriber(self, cb):
        try:
            self._subscribers.remove(cb)
        except ValueError:
            pass

    def _notify(self, event, data):
        for cb in list(self._subscribers):
            try:
                cb(event, data)
            except Exception as e:
                print("MeshCoreManager: subscriber error:", repr(e))

    # --- simulation (desktop) ---------------------------------------------- #
    def _start_simulation(self):
        if self._sim_started:
            return
        self._sim_started = True
        try:
            import _thread
            _thread.start_new_thread(self._sim_loop, ())
        except Exception:
            self._sim_feed()

    def _sim_loop(self):
        import time
        time.sleep(1)
        self._sim_feed()

    def _sim_feed(self):
        import struct
        # a chat node advert + a repeater advert + a public message
        def advert(pk0, flags, name):
            pk = bytes([pk0]) + bytes(range(31))
            return pk + struct.pack("<I", 0x662d5a10) + b"\x00" * 64 + bytes([flags]) + name
        from meshcore_advert import ADV_TYPE_CHAT, ADV_TYPE_REPEATER, ADV_NAME_MASK
        self._ingest(MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT),
                                    encode_path_len(0), b"",
                                    advert(0xa1, ADV_TYPE_CHAT | ADV_NAME_MASK, b"SimChat")).to_bytes(),
                     rssi=-80, snr=8.0)
        self._ingest(MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT),
                                    encode_path_len(0), b"",
                                    advert(0xb2, ADV_TYPE_REPEATER | ADV_NAME_MASK, b"RoofRepeater")).to_bytes(),
                     rssi=-95, snr=5.5)
        grp = encode_group_text(PUBLIC_CHANNEL, "SimChat", "hello from sim", 0x662d5a10)
        self._ingest(MeshCorePacket(make_header(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT),
                                    encode_path_len(0), b"", grp).to_bytes(),
                     rssi=-80, snr=8.0)
