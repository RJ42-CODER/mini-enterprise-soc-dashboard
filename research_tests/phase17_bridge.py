"""Run only from an isolated candidate containing both apps and no environment files."""
import json

from pathlib import Path
from unittest.mock import patch

import pytest
from werkzeug.datastructures import MultiDict


@pytest.fixture
def clients(tmp_path, monkeypatch):
    assert not Path(".env").exists()
    monkeypatch.setenv("WAF_MODE", "MONITOR")
    monkeypatch.setenv("CN_SERVER_IP", "192.0.2.10")
    monkeypatch.setenv("SOC_URL", "http://invalid.test")
    monkeypatch.setenv("SOC_API_KEY", "fixture-agent-only")
    import app as portal
    import soc_backend as soc

    monkeypatch.setattr(portal.detector.waf.config, "mode", "MONITOR")
    portal.detector.clear_all_trackers()
    path = str(tmp_path / "fixture.db")
    for key, value in dict(TESTING=True, SOC_DB_PATH=path, SOC_AGENT_TOKEN="fixture-agent-only",
                           ANALYST_TOKEN="fixture-analyst-only").items():
        monkeypatch.setitem(soc.app.config, key, value)
    soc.init_db(path)
    with patch.object(portal.detector.client, "_flush_spool_quietly"), patch("requests.post") as post:
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"status": "success"}
        yield portal.app.test_client(), post, soc.app.test_client(), soc


@pytest.mark.parametrize("signature,query", [
    ("SQL_INJECTION", "id=1+UNION+SELECT+1,2,3"),
    ("PATH_TRAVERSAL", "view=../../../../etc/passwd"),
    ("COMMAND_INJECTION", "action=test;%20whoami"),
    ("CROSS_SITE_SCRIPTING", "comment=<script></script>"),
    ("CROSS_SITE_SCRIPTING", None),
])
def test_monitor_to_alert(clients, signature, query):
    portal, post, dashboard, soc = clients
    peer = {"REMOTE_ADDR": "192.0.2.44"}
    if query is None:
        portal.post("/fixture", data=MultiDict([("field", "ok"), ("field", "<script></script>")]),
                    environ_overrides=peer)
    else:
        assert portal.get("/?" + query, environ_overrides=peer).status_code == 200
    events = [call.kwargs for call in post.call_args_list if call.kwargs["json"]["signature"] == signature]
    assert len(events) == 1
    event = events[0]["json"]
    assert event["source_ip"] == peer["REMOTE_ADDR"]
    headers = events[0]["headers"]
    for attempt in range(2):
        response = dashboard.post("/api/events", headers=headers, json=event)
        assert response.status_code in (200, 201, 202)
        if attempt:
            assert response.status_code == 202 and response.json["event_id"] == event["event_id"]
    result = dashboard.get("/api/soc/alerts", headers={"Authorization": "Bearer fixture-analyst-only"})
    row, = result.json["alerts"]
    assert row["event_id"] == event["event_id"]
    assert row["signature"] == signature and row["incident_id"]
    assert row["http_method"] == ("POST" if query is None else "GET")
    assert row["requested_path"] == ("/fixture" if query is None else "/")
    assert row["response_status"] is None
    with soc.db() as conn:
        assert conn.execute("SELECT 1 FROM ingestion_telemetry WHERE event_id=? AND source_ip=? "
                            "AND status='SUCCESS' AND error_reason IS NULL",
                            (row["event_id"], peer["REMOTE_ADDR"])).fetchone()
        assert conn.execute("SELECT count(*) FROM ingestion_telemetry WHERE event_id=? "
                            "AND status='DEDUPLICATED'", (row["event_id"],)).fetchone()[0] == 1


def test_legacy_and_priority(clients):
    _, _, dashboard, _ = clients
    headers = {"Authorization": "Bearer fixture-agent-only"}
    for index, subtype in enumerate(("CROSS_SITE_SCRIPTING", "COMMAND_INJECTION")):
        event = dict(event_id=f"legacy-{index}", source_ip="192.0.2.45", signature="COMMAND_INJECTION",
                     method="HEAD", path="/observed", metadata=dict(attack_type=subtype,
                     http_method="POST", requested_path="/nested", response_status=400))
        result = dashboard.post("/api/events", headers=headers, json=event)
        assert result.json["signature"] == subtype
    rows = dashboard.get("/api/soc/alerts", headers={"Authorization": "Bearer fixture-analyst-only"}).json["alerts"]
    assert len(rows) == 2 and rows[0]["incident_id"] != rows[1]["incident_id"]
    assert all(r["requested_path"] == "/observed" and r["http_method"] == "HEAD" for r in rows)
    assert all(r["response_status"] is None for r in rows)


def test_json_privacy_and_clean_control(clients):
    portal, post, _, _ = clients
    assert portal.get("/").status_code == 200
    post.assert_not_called()
    portal.post("/fixture", json={"comment": "<script></script>", "note": "private-fixture-value"})
    payloads = [call.kwargs["json"] for call in post.call_args_list]
    assert any(p["signature"] == "CROSS_SITE_SCRIPTING" for p in payloads)
    assert "private-fixture-value" not in json.dumps(payloads)
