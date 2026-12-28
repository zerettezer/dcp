"""Human readable numbers for the screen. The API keeps the raw numbers."""

_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")


def human_size(n) -> str:
    """1753382199 -> 1.63 GiB"""
    value = float(n or 0)
    if value < 1024:
        return "%d B" % value
    for unit in _UNITS[1:]:
        value /= 1024
        if value < 1024 or unit == _UNITS[-1]:
            digits = 2 if value < 10 else 1 if value < 100 else 0
            return "%.*f %s" % (digits, value, unit)


def human_speed(bytes_per_second) -> str:
    return human_size(bytes_per_second) + "/s"


def human_time(seconds) -> str:
    """75 -> 1:15, 3700 -> 1:01:40"""
    seconds = max(0, int(seconds))
    if seconds >= 3600:
        return "%d:%02d:%02d" % (seconds // 3600, seconds % 3600 // 60, seconds % 60)
    return "%d:%02d" % (seconds // 60, seconds % 60)


def human_eta(seconds) -> str:
    if seconds is None or seconds != seconds or seconds == float("inf"):
        return "--:--"
    if seconds >= 86400:
        return ">1 day"
    return human_time(seconds)


def bar(fraction: float, width: int = 20) -> str:
    """[########------] in plain ASCII, so every terminal draws it."""
    fraction = min(1.0, max(0.0, fraction))
    filled = int(round(fraction * width))
    return "[" + "#" * filled + "-" * (width - filled) + "]"
