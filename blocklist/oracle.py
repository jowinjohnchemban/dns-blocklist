"""Second opinions from public filtering DNS resolvers.

No blocklist maintainer has ground truth, but operators of public filtering resolvers curate their
own lists and fix reports quickly. For a name we block, "does an independent resolver block it
too?" is useful evidence. This module asks them with plain DNS over UDP (standard library only).

How a verdict is made, per name and resolver:

* ask an UNFILTERED resolver first. No address back (NXDOMAIN, no A record, timeout) means the
  name is dead or unreachable: nobody is harmed by blocking it, and there is nothing to compare;
* ask the filtering resolver. NXDOMAIN, or the sinkhole address 0.0.0.0, while the unfiltered
  resolver returned real addresses, means it blocks the name.

An unreachable resolver gives no opinion; it never counts as agreement or disagreement.
"""

from __future__ import annotations

import random
import socket
import struct
import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor

Answer = tuple[int, list[str]]  # (rcode, IPv4 addresses)
_NXDOMAIN = 3
_SINKHOLE = "0.0.0.0"  # noqa: S104  a DNS answer, not a bind address


class DnsOracle:
    """Asks an unfiltered baseline resolver and several filtering resolvers about names."""

    # Free filtering resolvers run by established operators, with different curation on purpose:
    # AdGuard and Control D (ads, trackers, malware), Cloudflare, Quad9, CleanBrowsing, Comodo,
    # DNS0.eu and Cisco OpenDNS (malware and phishing). A resolver that does not pass the canary
    # check below is ignored for that run, so a wrong or retired address does no harm.
    DEFAULT_BASELINE = "1.1.1.1"
    DEFAULT_FILTERS: Mapping[str, str] = {
        "adguard": "94.140.14.14",
        "controld": "76.76.2.2",
        "cloudflare-security": "1.1.1.2",
        "quad9": "9.9.9.9",
        "cleanbrowsing-security": "185.228.168.9",
        "comodo": "8.26.56.26",
        "dns0": "193.110.81.0",
        "opendns": "208.67.222.222",
    }
    CANARY = "example.com"  # must resolve normally through any usable resolver

    def __init__(
        self,
        baseline: str = DEFAULT_BASELINE,
        filters: Mapping[str, str] | None = None,
        timeout: float = 2.0,
        tries: int = 1,
        workers: int = 8,  # modest: public resolvers rate-limit one address that asks too fast
        budget_seconds: float = 420.0,  # hard limit for a whole verdicts_many() run
        max_silent: int = 20,  # consecutive silences after which a resolver is benched for the run
    ) -> None:
        self._baseline = baseline
        self._filters = dict(self.DEFAULT_FILTERS if filters is None else filters)
        self._timeout = timeout
        self._tries = tries
        self._workers = workers
        self._usable: dict[str, str] | None = None
        self._budget = budget_seconds
        self._max_silent = max_silent
        self._deadline: float | None = None
        self._silent: dict[str, int] = {}
        self._lock = threading.Lock()

    # --- DNS wire format ---------------------------------------------------------------------

    @staticmethod
    def build_query(name: str, qid: int) -> bytes:
        header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # recursion desired, one question
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
        return header + qname + struct.pack(">HH", 1, 1)  # type A, class IN

    @staticmethod
    def _skip_name(msg: bytes, pos: int) -> int:
        while True:
            length = msg[pos]
            if length == 0:
                return pos + 1
            if length & 0xC0 == 0xC0:  # compression pointer ends the name
                return pos + 2
            pos += 1 + length

    @classmethod
    def parse_response(cls, msg: bytes) -> Answer:
        if len(msg) < 12:
            raise ValueError("short DNS message")
        _, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", msg[:12])
        pos = 12
        for _ in range(qdcount):
            pos = cls._skip_name(msg, pos) + 4
        addrs: list[str] = []
        for _ in range(ancount):
            pos = cls._skip_name(msg, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", msg[pos : pos + 10])
            pos += 10
            if rtype == 1 and rdlen == 4:
                addrs.append(".".join(str(b) for b in msg[pos : pos + 4]))
            pos += rdlen
        return flags & 0xF, addrs

    # --- queries -----------------------------------------------------------------------------

    def _ask(self, server: str, name: str) -> Answer | None:
        """One A query over UDP; None if the server did not answer usefully."""
        for _ in range(self._tries):
            qid = random.randrange(65536)  # noqa: S311 (query id, not a secret)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self._timeout)
                try:
                    sock.sendto(self.build_query(name, qid), (server, 53))
                    data, _ = sock.recvfrom(4096)
                except OSError:
                    continue
            if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid:
                try:
                    return self.parse_response(data)
                except (ValueError, struct.error, IndexError):
                    continue
        return None

    @staticmethod
    def is_sinkholed(answer: Answer | None) -> bool:
        """True if a filtering resolver refused the name (NXDOMAIN or a 0.0.0.0 answer)."""
        if answer is None:
            return False
        rcode, addrs = answer
        return rcode == _NXDOMAIN or (rcode == 0 and bool(addrs) and all(a == _SINKHOLE for a in addrs))

    def usable_filters(self) -> dict[str, str]:
        """The filtering resolvers that passed the canary check today (computed once per run)."""
        if self._usable is None:
            usable: dict[str, str] = {}  # built locally and assigned once: safe to call from threads
            for label, addr in self._filters.items():
                answer = self._ask(addr, self.CANARY) or self._ask(addr, self.CANARY)  # one retry
                if answer is not None and answer[0] == 0 and answer[1] and not self.is_sinkholed(answer):
                    usable[label] = addr
            self._usable = usable
        return self._usable

    def _spent(self) -> bool:
        return self._deadline is not None and time.monotonic() > self._deadline

    def _record(self, label: str, answered: bool) -> None:
        with self._lock:
            self._silent[label] = 0 if answered else self._silent.get(label, 0) + 1

    def _benched(self, label: str) -> bool:
        """A resolver that keeps going silent (rate limiting, outage) is left alone for the rest of the run
        instead of making every remaining name wait for its timeout."""
        with self._lock:
            return self._silent.get(label, 0) >= self._max_silent

    def verdicts(self, name: str) -> dict[str, bool | None] | None:
        """What each usable resolver says about ``name``: True blocks it, False answers normally,
        None gave no answer (a timeout, a rate limit, a benched resolver, or the time budget is spent).

        Returns None when the name does not resolve normally (dead) or there is nothing to compare with
        (no usable resolver, or the unfiltered resolver is silent). Asking stops at the first resolver
        that blocks the name: one independent block is all the confirmation needed.
        """
        filters = self.usable_filters()
        if not filters:
            return None
        if self._spent():
            return dict.fromkeys(filters)  # out of time: no opinions
        base = self._ask(self._baseline, name)
        if base is None or base[0] != 0 or not base[1] or all(a == _SINKHOLE for a in base[1]):
            return None
        verdict: dict[str, bool | None] = {}
        for label, addr in filters.items():
            if self._benched(label) or self._spent():
                verdict[label] = None
                continue
            answer = self._ask(addr, name)
            self._record(label, answer is not None)
            verdict[label] = None if answer is None else self.is_sinkholed(answer)
            if verdict[label]:
                break
        return verdict

    def verdicts_many(self, names: list[str]) -> dict[str, dict[str, bool | None] | None]:
        self.usable_filters()  # run the canary checks once, before the worker threads start
        self._deadline = time.monotonic() + self._budget
        with ThreadPoolExecutor(max_workers=self._workers) as pool:
            return dict(zip(names, pool.map(self.verdicts, names), strict=True))
