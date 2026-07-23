"""NEF client — resolves UE IP -> subscriber identity (IMSI/SUPI/policy).

Talks the 3GPP-shaped REST contract exposed by mocks/nef_mock.py. To target a
real Open5GS NEF, change NEF_BASE_URL and, if needed, the response mapping in
_parse(). Results are cached per IP with a TTL to mirror how an AF would hold a
NEF subscription rather than querying per-packet.

Falls back to a local subscriber lookup if the NEF is unreachable, so the
pipeline degrades gracefully (identity still resolved, flagged as 'local').
"""
from __future__ import annotations

import time
import urllib.parse
import urllib.request
import json
from typing import Dict, Optional

from ..config import NEF_BASE_URL, NEF_CACHE_TTL


class SubscriberIdentity:
    __slots__ = ("imsi", "supi", "name", "policy", "source")

    def __init__(self, imsi, supi, name, policy, source):
        self.imsi = imsi
        self.supi = supi
        self.name = name
        self.policy = policy
        self.source = source  # "nef" | "local" | "unknown"


class NefClient:
    def __init__(self, base_url: str = NEF_BASE_URL, ttl: float = NEF_CACHE_TTL):
        self.base_url = base_url.rstrip("/")
        self.ttl = ttl
        self._cache: Dict[str, tuple] = {}  # ip -> (identity, expiry)

    def resolve(self, ue_ip: str) -> Optional[SubscriberIdentity]:
        now = time.time()
        hit = self._cache.get(ue_ip)
        if hit and hit[1] > now:
            return hit[0]

        identity = self._query_nef(ue_ip)
        if identity is None:
            identity = self._local_fallback(ue_ip)
        if identity is not None:
            self._cache[ue_ip] = (identity, now + self.ttl)
        return identity

    def _query_nef(self, ue_ip: str) -> Optional[SubscriberIdentity]:
        q = urllib.parse.urlencode({"ipv4Addr": ue_ip})
        url = f"{self.base_url}/nnef-ueid/v1/ue-identity?{q}"
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status != 200:
                    return None
                data = json.loads(resp.read().decode())
            return self._parse(data)
        except Exception:
            return None

    @staticmethod
    def _parse(data: dict) -> SubscriberIdentity:
        return SubscriberIdentity(
            imsi=data.get("imsi"),
            supi=data.get("supi"),
            name=data.get("subscriberName"),
            policy=data.get("policyGroup", "standard"),
            source="nef")

    @staticmethod
    def _local_fallback(ue_ip: str) -> Optional[SubscriberIdentity]:
        try:
            from mocks.subscribers import lookup
        except Exception:
            return None
        sub = lookup(ue_ip)
        if not sub:
            return None
        return SubscriberIdentity(sub["imsi"], sub["supi"], sub["name"],
                                  sub["policy"], "local")

    def cache_size(self) -> int:
        return len(self._cache)
