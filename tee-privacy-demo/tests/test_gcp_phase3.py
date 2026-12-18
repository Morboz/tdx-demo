from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from crypto_core.hpke import decrypt_response, hpke_seal
from gcp_cloud.kms_kbs import (
    InMemoryClusterKeyStore,
    KbsClusterKeyManager,
    LocalAesGcmKmsCipher,
)
from gcp_cloud.ohttp_relay import create_relay_app
from gcp_cloud.server import CloudTeeState, create_app
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload
from services.untrusted_db.service import UntrustedCiphertextDB


def _seal_voice(pk_raw: bytes, key_id: str, text: str, mk_user: bytes | None = None):
    payload = HpkePlaintextPayload(
        account_token="usr_cluster_01",
        mk_user=base64.b64encode(mk_user).decode("ascii") if mk_user else None,
        audio_text=text,
        session_id="sess_cluster",
    )
    aad = f"key_id={key_id};mode=kbs_cluster"
    enc, ct, resp_key = hpke_seal(pk_raw, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    return env, resp_key


def test_kbs_cluster_two_workers_shared_kms_key_round_robin_rotation_and_failover(tmp_path: Path):
    """
    Verify Phase 3 Multi-Node kbs_cluster Architecture:
      1. Worker-1 bootstraps SK_cluster via attested KMS & persists wrapped blob to shared store.
      2. Worker-2 boots, unwraps the exact same SK_cluster via attested KMS into TDX RAM.
      3. Multi-node OHTTP Relay distributes HPKE requests round-robin across Worker-1 & Worker-2
         using a single cached PK_cluster (both nodes decrypt seamlessly & share ciphertext DB).
      4. Worker-1 rotates cluster key (kbs-gcp-k-01 -> kbs-gcp-k-02); Worker-2 lazily syncs via
         KMS on first kbs-gcp-k-02 request, while in-flight kbs-gcp-k-01 requests still succeed
         (Dual-Key Overlap zero-failure).
      5. When Worker-1 fails (simulated 503/connection error), OHTTP Relay automatically fails
         over to Worker-2 with zero client error.
    """
    kms = LocalAesGcmKmsCipher()
    key_store = InMemoryClusterKeyStore()
    shared_db = UntrustedCiphertextDB(db_path=str(tmp_path / "shared_memories.sqlite"))

    def fake_token_fetcher(audience: str, nonces: list[str]) -> str:
        return f"fake.tdx.jwt.{nonces[0][:16]}"

    state_w1 = CloudTeeState(
        arch_mode="kbs_cluster",
        db_backend="sqlite",
        token_fetcher=fake_token_fetcher,
        db_override=shared_db,
        node_id="gcp-tdx-worker-1",
        kbs_manager=KbsClusterKeyManager(kms=kms, store=key_store),
    )
    state_w2 = CloudTeeState(
        arch_mode="kbs_cluster",
        db_backend="sqlite",
        token_fetcher=fake_token_fetcher,
        db_override=shared_db,
        node_id="gcp-tdx-worker-2",
        kbs_manager=KbsClusterKeyManager(kms=kms, store=key_store),
    )

    # Both workers MUST share the exact same cluster key_id and PK_cluster
    kid1, pk1, _, _ = state_w1.get_active_key_info()
    kid2, pk2, _, _ = state_w2.get_active_key_info()
    assert kid1 == kid2 == "kbs-gcp-k-01"
    assert pk1 == pk2
    assert kms.encrypt_calls == 1
    assert kms.decrypt_calls >= 2

    app_w1 = create_app(tee_state=state_w1, enable_admin_endpoints=False, start_rotator=False)
    app_w2 = create_app(tee_state=state_w2, enable_admin_endpoints=False, start_rotator=False)

    w1_url = "http://worker-1.internal"
    w2_url = "http://worker-2.internal"
    c1 = TestClient(app_w1)
    c2 = TestClient(app_w2)

    relay_app = create_relay_app(
        upstream_urls=[w1_url, w2_url],
        http_clients={w1_url: c1, w2_url: c2},
    )
    relay = TestClient(relay_app)

    # Verify Relay reports 2 upstreams
    rh = relay.get("/relay/health").json()
    assert rh["upstream_count"] == 2

    # 1. Fetch single cacheable kbs_cluster attestation bundle (no client nonce)
    att = relay.get("/v1/attestation").json()
    assert att["mode"] == "kbs_cluster"
    assert att["tee_key"]["key_id"] == "kbs-gcp-k-01"
    pk_cluster = base64.b64decode(att["tee_key"]["pk_tee"])

    # 2. Send 2 HPKE voice requests -> round-robin hits BOTH gcp-tdx-worker-1 and gcp-tdx-worker-2
    mk_user = os.urandom(32)
    nodes_seen = []
    for i in range(2):
        env, rk = _seal_voice(pk_cluster, "kbs-gcp-k-01", f"集群记忆测试 #{i + 1}", mk_user=mk_user)
        resp = relay.post(
            "/v1/voice",
            json=env.model_dump(),
            headers={"X-Key-ID": "kbs-gcp-k-01", "X-Forwarded-For": "198.51.100.7"},
        )
        assert resp.status_code == 200
        body = resp.json()
        nodes_seen.append(body["handled_by_node"])
        plain = json.loads(decrypt_response(rk, body["nonce"], body["ciphertext"], aad=b"even-voice-response"))
        assert plain["memory_mode"] == "persistent_envelope"

    assert set(nodes_seen) == {"gcp-tdx-worker-1", "gcp-tdx-worker-2"}

    # 3. Rotate cluster key on Worker-1 -> kbs-gcp-k-02 (keeping kbs-gcp-k-01 in Dual-Key Overlap)
    rot = state_w1.rotate_key()
    assert rot["active_key_id"] == "kbs-gcp-k-02"
    assert set(rot["key_ring_ids"]) == {"kbs-gcp-k-01", "kbs-gcp-k-02"}
    _, pk_v2, _, _ = state_w1.get_active_key_info()

    # Worker-2 has NOT proactively synced yet; send requests for BOTH kbs-gcp-k-01 and kbs-gcp-k-02
    # directly to Worker-2 to prove lazy KMS sync + Dual-Key Overlap zero-failure!
    env_new, rk_new = _seal_voice(pk_v2, "kbs-gcp-k-02", "新密钥请求命中 Worker-2")
    r_new = c2.post("/v1/voice", json=env_new.model_dump(), headers={"X-Key-ID": "kbs-gcp-k-02"})
    assert r_new.status_code == 200
    assert r_new.json()["handled_by_node"] == "gcp-tdx-worker-2"
    assert r_new.json()["used_key_id"] == "kbs-gcp-k-02"

    env_old, rk_old = _seal_voice(pk_cluster, "kbs-gcp-k-01", "在途旧密钥请求命中 Worker-2")
    r_old = c2.post("/v1/voice", json=env_old.model_dump(), headers={"X-Key-ID": "kbs-gcp-k-01"})
    assert r_old.status_code == 200
    assert r_old.json()["used_key_id"] == "kbs-gcp-k-01"

    # 4. Automatic Failover: simulate Worker-1 down (ConnectError) -> Relay seamlessly fails over to Worker-2
    class DeadClient:
        def request(self, *args, **kwargs):
            raise httpx.ConnectError("worker-1 terminated")

    failover_relay = TestClient(
        create_relay_app(
            upstream_urls=[w1_url, w2_url],
            http_clients={w1_url: DeadClient(), w2_url: c2},  # type: ignore[dict-item]
        )
    )
    env_fo, rk_fo = _seal_voice(pk_v2, "kbs-gcp-k-02", "Worker-1 宕机自动切流测试")
    r_fo = failover_relay.post("/v1/voice", json=env_fo.model_dump(), headers={"X-Key-ID": "kbs-gcp-k-02"})
    assert r_fo.status_code == 200
    assert r_fo.json()["handled_by_node"] == "gcp-tdx-worker-2"
    rm = failover_relay.get("/relay/metrics").json()
    assert rm["failover_events"] >= 1


def test_attested_kms_denies_rogue_or_debug_tdx_workload_fail_closed(tmp_path: Path):
    """If Cloud KMS / STS rejects hardware attestation (e.g. rogue digest or debug VM), boot MUST Fail-Closed."""
    denied_kms = LocalAesGcmKmsCipher(allow_access=False)
    store = InMemoryClusterKeyStore()
    mgr = KbsClusterKeyManager(kms=denied_kms, store=store)

    with pytest.raises(RuntimeError, match="hardware attestation policy denied"):
        CloudTeeState(
            arch_mode="kbs_cluster",
            db_backend="sqlite",
            db_override=UntrustedCiphertextDB(db_path=str(tmp_path / "db.sqlite")),
            node_id="rogue-debug-worker",
            kbs_manager=mgr,
        )
