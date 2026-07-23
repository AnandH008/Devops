"""Mock NEF (Network Exposure Function) — 3GPP-shaped IP->IMSI exposure.

Emulates the northbound API an Application Function uses to resolve a UE IP
address to a subscriber identity. Endpoint naming mirrors the 3GPP
Nnef service style so control_plane/nef/client.py can be repointed at a real
Open5GS NEF with minimal change.

Run standalone:  python -m mocks.nef_mock   (serves on :8091)
"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .subscribers import lookup

app = FastAPI(title="Mock NEF", version="0.1.0")


class UeIdentityResponse(BaseModel):
    ipv4Addr: str
    supi: str
    imsi: str
    subscriberName: str
    policyGroup: str


@app.get("/health")
def health():
    return {"status": "ok", "service": "nef-mock"}


# 3GPP-style: resolve UE identity from an IP. (Nnef_UEId / AF query analogue.)
@app.get("/nnef-ueid/v1/ue-identity", response_model=UeIdentityResponse)
def ue_identity(ipv4Addr: str):
    sub = lookup(ipv4Addr)
    if not sub:
        raise HTTPException(status_code=404,
                            detail=f"no subscriber for IP {ipv4Addr}")
    return UeIdentityResponse(
        ipv4Addr=ipv4Addr, supi=sub["supi"], imsi=sub["imsi"],
        subscriberName=sub["name"], policyGroup=sub["policy"])


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8091, log_level="warning")
