from datetime import datetime

from fastapi.testclient import TestClient

from app.main import app
from app.models import FlowRecord
from app.store import store

client = TestClient(app)


def setup_function():
    store.clear_all_for_tests()


def test_search_flow_records_returns_stored_data():
    store.add_flow_records([
        FlowRecord(exporter_ip="10.0.0.5", device_id=None, timestamp=datetime.utcnow(),
                   src_ip="10.1.1.5", dst_ip="8.8.8.8", src_port=1234, dst_port=53,
                   protocol="udp", bytes_count=128, packets_count=2),
    ])
    resp = client.get("/flow-records", params={"src_ip": "10.1.1.5"})
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    assert body[0]["dst_ip"] == "8.8.8.8"
    assert body[0]["protocol"] == "udp"


def test_search_flow_records_empty_when_nothing_received():
    resp = client.get("/flow-records", params={"src_ip": "10.9.9.9"})
    assert resp.status_code == 200
    assert resp.json() == []


def test_collector_status_reports_real_ports():
    resp = client.get("/flow-records/collector-status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["netflow_v5_port"] == 2055
    assert body["sflow_v5_port"] == 6343
