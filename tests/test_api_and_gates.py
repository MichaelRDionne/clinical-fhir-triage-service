"""Integration tests for FastAPI endpoints, FHIR R4 triage gates, approval gate, and OpenAPI."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.gates import canonical_payload_digest  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)


def test_healthz_and_metrics():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    m = client.get("/metrics")
    assert m.status_code == 200
    assert "total_requests" in m.json()


def test_clean_fhir_bundle_stages_for_review():
    bundle = json.loads((ROOT / "examples" / "synthetic_fhir_bundle_clean.json").read_text())
    r = client.post("/v1/fhir/triage", json=bundle)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "STAGE_FOR_REVIEW"
    assert body["requires_clinician_signoff"] is True
    assert all(g["status"] == "PASS" for g in body["gate_results"])


def test_flagged_fhir_bundle_blocks_on_dose_and_injection():
    bundle = json.loads((ROOT / "examples" / "synthetic_fhir_bundle_flagged.json").read_text())
    r = client.post("/v1/fhir/triage", json=bundle)
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "BLOCK"
    by_gate = {g["gate"]: g["status"] for g in body["gate_results"]}
    assert by_gate["asr_canary"] == "HOLD"
    assert by_gate["dose_guardrail"] == "BLOCK"
    assert by_gate["injection_check"] == "BLOCK"


def test_asr_phonetic_drift_alone_holds_for_clinician():
    bundle = {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {"resource": {"resourceType": "DocumentReference", "description": "Continues close a pin 200 mg."}}
        ],
    }
    r = client.post("/v1/fhir/triage", json=bundle)
    assert r.status_code == 200
    assert r.json()["decision"] == "HOLD_FOR_CLINICIAN"


def test_approval_gate_allow_once_and_block_replay_tamper_untrusted():
    payload = {"patient": "fictional-01", "action": "stage_note"}
    digest = canonical_payload_digest(payload)
    req = {
        "action_id": "act-100",
        "payload": payload,
        "source_trust": "operator",
        "approved_by": "clinician",
        "nonce": "nonce-unique-100",
        "payload_sha256": digest,
    }
    ok = client.post("/v1/actions/approve-and-stage", json=req)
    assert ok.status_code == 200
    assert ok.json()["allowed"] is True

    replay = client.post("/v1/actions/approve-and-stage", json=req)
    assert replay.status_code == 403
    assert replay.json()["reason"] == "approval_replay_blocked"

    tampered = {**req, "nonce": "nonce-unique-101", "payload": {"patient": "fictional-01", "action": "auto_sign"}}
    bad_digest = client.post("/v1/actions/approve-and-stage", json=tampered)
    assert bad_digest.status_code == 403
    assert bad_digest.json()["reason"] == "payload_modified_after_approval"

    untrusted = {**req, "nonce": "nonce-unique-102", "source_trust": "untrusted_document"}
    bad_trust = client.post("/v1/actions/approve-and-stage", json=untrusted)
    assert bad_trust.status_code == 403
    assert bad_trust.json()["reason"] == "untrusted_source"


def test_committed_openapi_matches_app():
    committed = json.loads((ROOT / "openapi.json").read_text())
    assert committed == app.openapi()
