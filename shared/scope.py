"""
Authorization scope guard for the ICS assessment tooling.

Every active network operation in this project must go through a Scope.
There is deliberately **no default scope**: the operator has to state, at
runtime, exactly which network(s) the tool is allowed to touch, and has to
acknowledge that they are authorized to assess them. Anything outside the
declared scope is refused before a single packet is sent.

This is the single safety gate that keeps a company asset-assessment tool
from ever wandering onto a network it was not authorized to test.
"""
from __future__ import annotations

import ipaddress
import os
from typing import Iterable, Iterator, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# A scope wider than this many addresses is refused unless the operator
# explicitly opts in with allow_large=True. Stops a mistyped CIDR
# (e.g. 10.0.0.0/8) from turning into an accidental internet-scale sweep.
MAX_HOSTS_DEFAULT = 65536  # a /16

AUTH_ENV_VAR = "ICS_SCAN_AUTHORIZED"
SCOPE_ENV_VAR = "ICS_SCAN_SCOPE"


class ScopeError(Exception):
    """Raised when scope is missing, invalid, too large, or out of bounds."""


class Scope:
    """An explicit, operator-declared set of in-bounds networks."""

    def __init__(self, networks: Iterable[IPNetwork]):
        self.networks: list[IPNetwork] = list(networks)
        if not self.networks:
            raise ScopeError("scope is empty")

    @classmethod
    def parse(cls, spec: Union[str, Iterable[str]], *, allow_large: bool = False) -> "Scope":
        """Build a Scope from CIDR/host strings.

        Accepts a comma/space-separated string or an iterable of strings.
        Each entry may be a CIDR ("10.20.30.0/24") or a single host
        ("10.20.30.5", normalized to a /32). Raises ScopeError on anything
        unparseable or — unless allow_large — on an over-wide scope.
        """
        if isinstance(spec, str):
            tokens = [t for t in spec.replace(",", " ").split() if t]
        else:
            tokens = [t.strip() for t in spec if t and t.strip()]
        if not tokens:
            raise ScopeError("no scope provided")

        networks: list[IPNetwork] = []
        for token in tokens:
            try:
                networks.append(ipaddress.ip_network(token, strict=False))
            except ValueError as exc:
                raise ScopeError(f"invalid scope entry {token!r}: {exc}") from exc

        scope = cls(networks)
        total = scope.size()
        if not allow_large and total > MAX_HOSTS_DEFAULT:
            raise ScopeError(
                f"scope covers {total} addresses (> {MAX_HOSTS_DEFAULT}). "
                "Narrow it, or pass allow_large=True / --allow-large-scope "
                "if you really intend a scan this size."
            )
        return scope

    def size(self) -> int:
        return sum(net.num_addresses for net in self.networks)

    def contains(self, ip: Union[str, IPAddress]) -> bool:
        addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        return any(addr in net for net in self.networks)

    def require(self, ip: Union[str, IPAddress]) -> None:
        """Raise ScopeError if ip is out of scope. Call before touching a host."""
        if not self.contains(ip):
            raise ScopeError(f"target {ip} is outside the authorized scope ({self})")

    def hosts(self) -> Iterator[IPAddress]:
        """Yield every addressable host in scope (usable addresses only)."""
        for net in self.networks:
            if net.num_addresses <= 2:
                # /31, /32: no network/broadcast reservation to skip.
                yield from net
            else:
                yield from net.hosts()

    def __str__(self) -> str:
        return ", ".join(str(net) for net in self.networks)


def is_authorized(explicit_flag: bool = False) -> bool:
    """True if the operator asserted authorization (flag or env var)."""
    if explicit_flag:
        return True
    return os.environ.get(AUTH_ENV_VAR, "").strip().lower() in {"1", "true", "yes"}


def resolve_scope(
    cli_scope: Union[str, None],
    *,
    authorized: bool = False,
    allow_large: bool = False,
) -> Scope:
    """Resolve and validate scope from the CLI flag or the env var.

    Enforces both gates: an authorization acknowledgment AND an explicit
    scope. Raises ScopeError (with an actionable message) if either is
    missing. There is no fallback/default target by design.
    """
    if not is_authorized(authorized):
        raise ScopeError(
            "Refusing to run: authorization not acknowledged. Pass "
            f"--i-am-authorized (or set {AUTH_ENV_VAR}=1) to confirm you are "
            "authorized to assess the target network."
        )
    spec = cli_scope if cli_scope else os.environ.get(SCOPE_ENV_VAR)
    if not spec:
        raise ScopeError(
            "Refusing to run: no scope set. Pass --scope <CIDR[,CIDR...]> "
            f"(or set {SCOPE_ENV_VAR}). There is no default target."
        )
    return Scope.parse(spec, allow_large=allow_large)
