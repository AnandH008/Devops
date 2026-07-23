"""Pick a capture source by name so the pipeline stays datapath-agnostic."""
from __future__ import annotations

from .base import Source


def make_source(kind: str = "synthetic", **kwargs) -> Source:
    kind = kind.lower()
    if kind == "synthetic":
        from .synthetic import SyntheticSource
        return SyntheticSource(**kwargs)
    if kind == "pcap":
        from .pcap_source import PcapSource
        return PcapSource(**kwargs)
    if kind == "ebpf":
        from .ebpf_source import EbpfSource
        return EbpfSource(**kwargs)
    raise ValueError(f"unknown source kind: {kind!r} "
                     "(expected synthetic|pcap|ebpf)")
