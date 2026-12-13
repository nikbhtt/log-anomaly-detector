"""Find suspicious activity in SSH auth logs and web access logs."""

from .alerts import Alert
from .parsers import Event, parse_auth_line, parse_web_line, read_events

__all__ = ["Alert", "Event", "parse_auth_line", "parse_web_line", "read_events"]
__version__ = "0.1.0"
