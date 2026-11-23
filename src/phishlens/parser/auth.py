"""SPF / DKIM / DMARC results from Authentication-Results, ARC and Received-SPF headers.

Which header do we trust?
    Every MTA on the path may prepend its own ``Authentication-Results``. Headers are
    prepended, so the **topmost** one was added by the final receiving server — the one
    the recipient's organisation controls. Anything lower down may have been forged by
    the sender. We therefore take each method (spf / dkim / dmarc) from the topmost
    ``Authentication-Results`` header that reports it, then fall back to
    ``ARC-Authentication-Results`` (again topmost first), and finally to
    ``Received-SPF`` for SPF only.

    When a header carries several ``dkim=`` results (multiple signatures), a ``pass``
    wins over other values; its ``header.d`` becomes ``dkim_domain``. Alignment against
    the From domain is a detector concern (Phase 2), not a parser one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from phishlens.models import AuthResults
from phishlens.parser.headers import domain_of

_METHODS = ("spf", "dkim", "dmarc")
_COMMENT_RE = re.compile(r"\([^()]*\)")
_RESULT_RE = re.compile(r"^\s*([a-z][a-z0-9_-]*)\s*=\s*([a-z]+)", re.IGNORECASE)
_PROP_RE = re.compile(r"\b([a-z]+)\.([a-z0-9_-]+)\s*=\s*\"?([^\s;\"]+)\"?", re.IGNORECASE)
_RSPF_RE = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)
_KV_RE = re.compile(r"\b([a-z-]+)\s*=\s*\"?([^\s;\"]+)\"?", re.IGNORECASE)


@dataclass
class MethodResult:
    method: str
    result: str
    props: dict[str, str] = field(default_factory=dict)


def _strip_comments(value: str) -> str:
    # Remove (possibly nested) comments by repeatedly stripping innermost ones.
    prev = None
    while prev != value:
        prev, value = value, _COMMENT_RE.sub(" ", value)
    return value


def parse_authentication_results_header(value: str) -> list[MethodResult]:
    """Parse one ``Authentication-Results`` value into its method results.

    >>> [r.result for r in parse_authentication_results_header(
    ...     "mx.example.net; spf=pass smtp.mailfrom=a.com; dkim=fail header.d=a.com")]
    ['pass', 'fail']
    """
    results: list[MethodResult] = []
    for segment in _strip_comments(value).split(";"):
        m = _RESULT_RE.match(segment)
        if not m:
            continue  # authserv-id, "i=1" (ARC instance), or junk
        method = m.group(1).lower()
        if method not in _METHODS and method not in {"arc", "auth", "iprev", "bimi"}:
            continue
        props = {f"{p.lower()}.{k.lower()}": v for p, k, v in _PROP_RE.findall(segment)}
        results.append(MethodResult(method=method, result=m.group(2).lower(), props=props))
    return results


def parse_received_spf(value: str) -> tuple[str | None, str | None]:
    """``Received-SPF: softfail (...) ... envelope-from=x@evil.com;`` → (result, domain)."""
    m = _RSPF_RE.match(value)
    result = m.group(1).lower() if m else None
    domain: str | None = None
    for key, val in _KV_RE.findall(_strip_comments(value)):
        key = key.lower()
        if key == "envelope-from" or (key == "helo" and domain is None):
            domain = domain_of(val)
            if key == "envelope-from":
                break
    return result, domain


def _pick(results: list[MethodResult], method: str) -> MethodResult | None:
    matching = [r for r in results if r.method == method]
    if not matching:
        return None
    if method == "dkim":
        for r in matching:
            if r.result == "pass":
                return r
    return matching[0]


def _spf_domain(r: MethodResult) -> str | None:
    return domain_of(r.props.get("smtp.mailfrom") or r.props.get("smtp.helo"))


def _dkim_domain(r: MethodResult) -> str | None:
    return domain_of(r.props.get("header.d") or r.props.get("header.i"))


def parse_auth_results(headers: dict[str, list[str]]) -> AuthResults:
    """Build :class:`AuthResults` from the lower-cased header multi-dict."""
    ar = headers.get("authentication-results", [])
    arc = headers.get("arc-authentication-results", [])
    rspf = headers.get("received-spf", [])

    auth = AuthResults(
        spf=None,
        dkim=None,
        dmarc=None,
        spf_domain=None,
        dkim_domain=None,
        raw=[*ar, *arc, *rspf],
    )

    sources: list[tuple[str, list[MethodResult]]] = [
        ("authentication-results", parse_authentication_results_header(v)) for v in ar
    ] + [("arc-authentication-results", parse_authentication_results_header(v)) for v in arc]

    chosen_source: str | None = None
    for method in _METHODS:
        for source_name, results in sources:
            picked = _pick(results, method)
            if picked is None:
                continue
            chosen_source = chosen_source or source_name
            if method == "spf":
                auth.spf, auth.spf_domain = picked.result, _spf_domain(picked)
            elif method == "dkim":
                auth.dkim, auth.dkim_domain = picked.result, _dkim_domain(picked)
            else:
                auth.dmarc = picked.result
                auth.dmarc_domain = domain_of(picked.props.get("header.from"))
            break

    if auth.spf is None and rspf:
        auth.spf, auth.spf_domain = parse_received_spf(rspf[0])
        chosen_source = chosen_source or "received-spf"

    auth.source = chosen_source or "none"
    return auth


def verify_dkim(raw_bytes: bytes) -> bool | None:  # pragma: no cover - needs DNS + dkimpy
    """Cryptographically verify the DKIM signature with dkimpy (optional, off by default).

    Requires the ``full`` extra and live DNS, so it is never called by default.
    Returns None when dkimpy is not installed or verification could not run.
    """
    try:
        import dkim
    except ImportError:
        return None
    try:
        return bool(dkim.verify(raw_bytes))
    except Exception:
        return None
