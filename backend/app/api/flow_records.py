from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter
from pydantic import BaseModel

from app.store import store
from app.flow_collector import FLOW_RETENTION_MINUTES, NETFLOW_V5_PORT, SFLOW_V5_PORT

router = APIRouter(prefix="/flow-records", tags=["flow-records"])


class FlowRecordResponse(BaseModel):
    exporter_ip: str
    device_id: str | None
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    bytes_count: int
    packets_count: int


@router.get("", response_model=list[FlowRecordResponse])
def search_flow_records(
    device_id: str | None = None, src_ip: str | None = None, dst_ip: str | None = None,
    since_minutes: int = FLOW_RETENTION_MINUTES, limit: int = 200,
):
    """Real flow data passively received from NetFlow/sFlow-exporting
    devices -- see app/flow_collector.py. This is not polled or
    queried from a device; it's whatever InfraOS has actually received
    on its NetFlow (:2055) and sFlow (:6343) listeners in the
    retention window. If a device isn't exporting flow data, this
    returns nothing for it -- not an error, just no evidence yet."""
    since = datetime.utcnow() - timedelta(minutes=since_minutes)
    records = store.search_flow_records(device_id=device_id, src_ip=src_ip, dst_ip=dst_ip, since=since, limit=limit)
    return [
        FlowRecordResponse(
            exporter_ip=r.exporter_ip, device_id=r.device_id, timestamp=r.timestamp.isoformat(),
            src_ip=r.src_ip, dst_ip=r.dst_ip, src_port=r.src_port, dst_port=r.dst_port,
            protocol=r.protocol, bytes_count=r.bytes_count, packets_count=r.packets_count,
        )
        for r in records
    ]


@router.get("/collector-status")
def collector_status():
    """Where to point a device's flow export configuration -- and a
    reminder that InfraOS never enables this on a device itself; it's
    a listener waiting for devices already configured to export."""
    return {
        "netflow_v5_port": NETFLOW_V5_PORT,
        "sflow_v5_port": SFLOW_V5_PORT,
        "retention_minutes": FLOW_RETENTION_MINUTES,
        "note": "Configure your devices to export NetFlow v5 or sFlow v5 to this InfraOS host on the listed ports. InfraOS only listens -- it doesn't push export configuration to devices.",
    }
