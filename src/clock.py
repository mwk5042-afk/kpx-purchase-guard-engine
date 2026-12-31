"""Controllable UTC wall clock and monotonic clock for deterministic offline testing."""
import datetime as dt


class ControllableClock:
    """Provides controllable UTC wall time and independent monotonic time.

    Supports simulating normal passage of time, macOS sleep (wall advances more
    than monotonic), and NTP/manual wall-clock jumps (forward or backward).
    """

    def __init__(self, start_utc: str = "2026-12-31T01:00:00Z", start_mono: float = 1000.0):
        self._wall = parse_utc(start_utc)
        self._mono = float(start_mono)

    def now_utc(self) -> dt.datetime:
        return self._wall

    def now_iso(self) -> str:
        return format_utc(self._wall)

    def monotonic(self) -> float:
        return self._mono

    def advance(self, seconds: float) -> None:
        """Advance both wall clock and monotonic clock together (normal runtime)."""
        self._wall += dt.timedelta(seconds=seconds)
        self._mono += float(seconds)

    def simulate_sleep(self, sleep_seconds: float, active_mono_seconds: float = 0.0) -> None:
        """Simulate macOS host sleep: wall time advances by sleep_seconds while
        monotonic active execution time advances only by active_mono_seconds."""
        self._wall += dt.timedelta(seconds=sleep_seconds)
        self._mono += float(active_mono_seconds)

    def jump_wall(self, delta_seconds: float) -> None:
        """Simulate an abrupt wall-clock jump (forward or backward) without monotonic advance."""
        self._wall += dt.timedelta(seconds=delta_seconds)

    def set_utc(self, iso_str: str) -> None:
        self._wall = parse_utc(iso_str)


def parse_utc(ts: str) -> dt.datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("empty timestamp")
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        raise ValueError("timestamp missing timezone")
    return parsed.astimezone(dt.timezone.utc)


def format_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
