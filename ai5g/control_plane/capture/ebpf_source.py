"""eBPF/XDP capture source — the production N6 datapath reader.

Loads datapath/n6_dpi.bpf.o, attaches the XDP program to the N6 interface, and
streams per-packet records from the kernel ring buffer as PacketMeta. Uses the
`libbpf`/`bcc` Python bindings when available.

This module is intentionally optional: it raises a clear, actionable error if
the eBPF toolchain/object or Linux privileges are missing, and the platform
falls back to the PCAP/synthetic sources. TLS SNI is not parsed in-kernel here
(the XDP program emits L3/L4 metadata only); on a real deployment SNI/JA3 come
from a userspace flow-payload tap or from nDPI. For the demo the synthetic and
PCAP sources carry SNI.
"""
from __future__ import annotations

import ctypes as ct
import struct
from pathlib import Path
from typing import Iterator

from ..platform.models import PacketMeta

_OBJ = Path(__file__).resolve().parent.parent.parent / "datapath" / "n6_dpi.bpf.o"

# struct pkt_record layout (see datapath/n6_dpi.bpf.c). Little-endian, packed.
_REC_FMT = "<QIIHHHBB"
_REC_SIZE = struct.calcsize(_REC_FMT)


def _ip_to_str(v: int) -> str:
    return ".".join(str((v >> (8 * i)) & 0xFF) for i in range(4))


class EbpfSource:
    def __init__(self, iface: str = "n6"):
        self.iface = iface
        self._closed = False
        self._link = None
        self._skel = None

    def close(self) -> None:
        self._closed = True

    def _require(self):
        if not _OBJ.exists():
            raise RuntimeError(
                f"eBPF object not built: {_OBJ}. Run `make -C datapath` on a "
                "Linux host with clang + libbpf, or use --source synthetic/pcap.")
        try:
            from bcc import BPF  # type: ignore  # noqa: F401
        except Exception as exc:  # pragma: no cover - environment dependent
            raise RuntimeError(
                "eBPF source needs the bcc/libbpf Python bindings and root "
                "privileges. Install bcc, or use --source synthetic/pcap. "
                f"(import error: {exc})")

    def packets(self) -> Iterator[PacketMeta]:  # pragma: no cover - needs kernel
        self._require()
        from bcc import BPF  # type: ignore

        # Load the precompiled object and attach XDP to the N6 interface.
        b = BPF(src_file=str(
            _OBJ.with_suffix("").with_suffix(".bpf.c")))
        fn = b.load_func("n6_dpi", BPF.XDP)
        b.attach_xdp(self.iface, fn, 0)
        self._skel = b

        records: list = []

        def _cb(ctx, data, size):
            raw = ct.string_at(data, _REC_SIZE)
            ts_ns, sip, dip, sp, dp, length, proto, flags = struct.unpack(
                _REC_FMT, raw)
            proto_s = {6: "TCP", 17: "UDP"}.get(proto, "OTHER")
            records.append(PacketMeta(
                ts_ns / 1e9, _ip_to_str(sip), _ip_to_str(dip), sp, dp,
                proto_s, length, tcp_flags=flags))

        b["pkt_ringbuf"].open_ring_buffer(_cb)
        try:
            while not self._closed:
                b.ring_buffer_poll(timeout=100)
                while records:
                    yield records.pop(0)
        finally:
            b.remove_xdp(self.iface, 0)
