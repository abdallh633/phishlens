"""Email parsing: ``.eml`` → :class:`phishlens.models.ParsedEmail`."""

from phishlens.parser.loader import PhishLensParseError, load_eml, parse_email, parse_message

__all__ = ["PhishLensParseError", "load_eml", "parse_email", "parse_message"]
