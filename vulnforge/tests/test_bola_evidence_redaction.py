import json
import sqlite3

from vulnforge.core.store import Store


def test_bola_exchange_bodies_are_never_persisted(tmp_path):
    db = tmp_path / "bola-evidence.db"
    store = Store(str(db))
    store.start_scan_record("scan-bola-redact", "https://app.example.test", "safe-active", 1.0)
    for index, module in enumerate((
        "authorization-test-baseline",
        "authorization-test-cross-account",
        "authorization-test-repeat",
    )):
        store.record_exchange("scan-bola-redact", {
            "exchange_id": f"ex-{index}",
            "method": "GET",
            "url": "https://app.example.test/api/orders/123",
            "module": module,
            "request_headers": {"Authorization": "Bearer test-secret"},
            "response_headers": {"content-type": "application/json"},
            "response_body": json.dumps({"owner": "alice", "email": "private@example.test", "id": 123}),
            "status": 200,
        })
    with sqlite3.connect(db) as con:
        rows = con.execute("SELECT data_json FROM exchanges ORDER BY exchange_id").fetchall()
    assert len(rows) == 3
    for (raw,) in rows:
        record = json.loads(raw)
        assert record["response_body"] == ""
        assert record["request_body"] == ""
        assert record["authorization_bodies_stored"] is False
        assert "test-secret" not in raw
        assert "private@example.test" not in raw
