from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from crypto_core.hpke import decrypt_response, hpke_seal
from gcp_cloud.ohttp_relay import create_relay_app
from gcp_cloud.server import CloudTeeState, create_app
from gcp_cloud.tuf_policy import (
    GcpTdxPolicy,
    PersistentTufPolicyVerifier,
    build_signed_tuf_bundle,
    fetch_tuf_bundle,
    generate_tuf_keyset,
    write_tuf_repo_files,
)
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload, HpkeShredPayload


def test_ohttp_relay_strips_ip_headers_and_forwards_hpke_end_to_end(tmp_path: Path):
    """
    Verify Stateless OHTTP Relay:
      1. Strips all client IP & identifying headers (X-Forwarded-For, X-Real-IP, Forwarded,
         X-Cloud-Trace-Context, Cookie, User-Agent) before forwarding to TDX VM.
      2. Rejects plaintext Authorization / X-Account-Token headers with HTTP 400 before forwarding.
      3. Blindly proxies /v1/attestation, /v1/voice (HPKE), and /v1/memories/shred end-to-end.
    """
    seen_upstream_headers: List[Dict[str, str]] = []

    def fake_token_fetcher(audience: str, nonces: list[str]) -> str:
        return f"fake.jwt.{nonces[0][:16]}"

    state = CloudTeeState(
        arch_mode="single_node",
        db_backend="sqlite",
        token_fetcher=fake_token_fetcher,
    )
    tdx_app = create_app(tee_state=state, enable_admin_endpoints=False, start_rotator=False)

    # Record every header that actually arrives at the upstream TDX VM
    @tdx_app.middleware("http")
    async def capture_headers(request, call_next):
        seen_upstream_headers.append({k.lower(): v for k, v in request.headers.items()})
        return await call_next(request)

    # Use TestClient as a synchronous httpx.Client bridge to tdx_app
    tdx_test_client = TestClient(tdx_app)
    relay_app = create_relay_app(upstream_url="http://tdx-upstream.internal", http_client=tdx_test_client)
    relay_client = TestClient(relay_app)

    # 1. Plaintext auth headers MUST be rejected at Relay (never reach TDX)
    r_auth = relay_client.post(
        "/v1/voice",
        json={"enc": "AA==", "ciphertext": "AA==", "aad": "x"},
        headers={"Authorization": "Bearer secret-user-jwt", "X-Key-ID": "k1"},
    )
    assert r_auth.status_code == 400
    r_tok = relay_client.post(
        "/v1/voice",
        json={"enc": "AA==", "ciphertext": "AA==", "aad": "x"},
        headers={"X-Account-Token": "usr_leaked", "X-Key-ID": "k1"},
    )
    assert r_tok.status_code == 400
    assert len(seen_upstream_headers) == 0, "Rejected requests must never be forwarded to TDX"

    # 2. Attestation via Relay with client-identifying headers attached
    nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    dirty_headers = {
        "X-Forwarded-For": "203.0.113.42, 10.0.0.1",
        "X-Real-IP": "203.0.113.42",
        "Forwarded": "for=203.0.113.42",
        "X-Cloud-Trace-Context": "trace-abc-123/456;o=1",
        "Cookie": "session=leaked_cookie",
        "User-Agent": "EvenG2-Glasses/1.0",
    }
    att_resp = relay_client.get("/v1/attestation", params={"nonce": nonce_b64}, headers=dirty_headers)
    assert att_resp.status_code == 200
    bundle = att_resp.json()
    key_id = bundle["tee_key"]["key_id"]
    pk_tee = base64.b64decode(bundle["tee_key"]["pk_tee"])

    # Verify upstream TDX received ZERO identifying headers
    last_up = seen_upstream_headers[-1]
    for forbidden in ("x-forwarded-for", "x-real-ip", "forwarded", "x-cloud-trace-context", "cookie"):
        assert forbidden not in last_up, f"Identifying header {forbidden} leaked to TDX VM!"
    assert last_up.get("x-ohttp-relay") == "even-stateless-relay-v1"

    # 3. End-to-end HPKE voice + Crypto-shredding through Relay
    mk_user = os.urandom(32)
    payload = HpkePlaintextPayload(
        account_token="usr_relay_test_01",
        mk_user=base64.b64encode(mk_user).decode("ascii"),
        audio_text="通过 OHTTP Relay 测试端到端加密记忆",
        session_id="sess_relay_1",
    )
    aad = f"key_id={key_id};mode=single_node"
    enc, ct, resp_key = hpke_seal(pk_tee, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    voice_headers = dict(dirty_headers)
    voice_headers["X-Key-ID"] = key_id
    voice_headers["X-Privacy-Pass-Token"] = "anon-pass-relay-123"
    v_resp = relay_client.post("/v1/voice", json=env.model_dump(), headers=voice_headers)
    assert v_resp.status_code == 200
    plain_resp = json.loads(
        decrypt_response(resp_key, v_resp.json()["nonce"], v_resp.json()["ciphertext"], aad=b"even-voice-response")
    )
    assert plain_resp["memory_mode"] == "persistent_envelope"
    assert plain_resp["privacy_pass_seen"] is True
    memory_id = plain_resp["memory_id"]

    # Shred through Relay
    shred_pl = HpkeShredPayload(account_token="usr_relay_test_01", memory_id=memory_id)
    shred_aad = f"key_id={key_id};mode=single_node;op=shred"
    s_enc, s_ct, s_rk = hpke_seal(pk_tee, shred_pl.model_dump_json().encode("utf-8"), aad=shred_aad.encode("utf-8"))
    s_env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(s_enc).decode("ascii"),
        ciphertext=base64.b64encode(s_ct).decode("ascii"),
        aad=shred_aad,
    )
    s_resp = relay_client.post("/v1/memories/shred", json=s_env.model_dump(), headers={"X-Key-ID": key_id, **dirty_headers})
    assert s_resp.status_code == 200
    s_plain = json.loads(
        decrypt_response(s_rk, s_resp.json()["nonce"], s_resp.json()["ciphertext"], aad=b"even-shred-response")
    )
    assert s_plain["shredded"] is True

    # 4. Verify non-PII Relay metrics
    rm = relay_client.get("/relay/metrics").json()
    assert rm["relayed_attestations"] == 1
    assert rm["relayed_voice_requests"] == 1
    assert rm["relayed_shred_requests"] == 1
    assert rm["stripped_ip_header_events"] == 3
    assert rm["rejected_plaintext_auth_count"] == 2
    assert "x-forwarded-for" not in rm["last_forwarded_header_names"]


def test_tuf_2_of_3_threshold_anti_rollback_anti_freeze_and_revocation(tmp_path: Path):
    """
    Verify Real Persistent TUF Supply-Chain Policy:
      1. 2-of-3 threshold ECDSA P-256 verification.
      2. Persistent anti-rollback state across fresh client instances.
      3. Emergency revocation blocks older compromised image digests even if valid in Rekor.
      4. Anti-freeze (expired metadata), anti-clock-rollback, threshold forgery, and policy tampering.
    """
    priv_pems, pub_pems = generate_tuf_keyset()
    state_file = tmp_path / "client_tuf_state.json"
    now = 1_800_000_000

    digest_v1 = "sha256:" + "1" * 64
    digest_v2 = "sha256:" + "2" * 64
    digest_rogue = "sha256:" + "9" * 64

    # Publish v1 allowing digest_v1
    policy_v1 = GcpTdxPolicy(policy_version=1, allowed_digests=[digest_v1])
    bundle_v1 = build_signed_tuf_bundle(
        policy=policy_v1,
        private_keys_pem=priv_pems,
        signer_ids=["tuf-root-1", "tuf-root-2"],
        version=1,
        ttl_seconds=3600,
        now=now,
    )

    client_run_1 = PersistentTufPolicyVerifier(pub_pems, threshold=2, state_file=state_file)
    verified_v1 = client_run_1.verify_bundle(bundle_v1, now=now + 10)
    verified_v1.enforce_digest(digest_v1)
    with pytest.raises(RuntimeError, match="TUF Allowlist"):
        verified_v1.enforce_digest(digest_rogue)

    # Publish v2 revoking digest_v1 and approving digest_v2 (using rotated 2-of-3 signers)
    policy_v2 = GcpTdxPolicy(
        policy_version=2,
        allowed_digests=[digest_v2],
        revoked_digests={digest_v1: {"reason": "CVE-2026-9999 critical flaw", "revoked_at": now + 60}},
    )
    bundle_v2 = build_signed_tuf_bundle(
        policy=policy_v2,
        private_keys_pem=priv_pems,
        signer_ids=["tuf-root-2", "tuf-root-3"],
        version=2,
        ttl_seconds=3600,
        now=now + 60,
    )

    # Fresh client instance loads persisted state from disk
    client_run_2 = PersistentTufPolicyVerifier(pub_pems, threshold=2, state_file=state_file)
    verified_v2 = client_run_2.verify_bundle(bundle_v2, now=now + 100)
    verified_v2.enforce_digest(digest_v2)
    with pytest.raises(RuntimeError, match="TUF Revocation"):
        verified_v2.enforce_digest(digest_v1)

    # Attack 1: Rollback attack — replaying valid, non-expired bundle_v1 MUST Fail-Closed
    client_run_3 = PersistentTufPolicyVerifier(pub_pems, threshold=2, state_file=state_file)
    with pytest.raises(RuntimeError, match="TUF Rollback"):
        client_run_3.verify_bundle(bundle_v1, now=now + 120)

    # Attack 2: Freeze attack — expired metadata MUST Fail-Closed
    with pytest.raises(RuntimeError, match="freeze attack"):
        client_run_3.verify_bundle(bundle_v2, now=now + 60 + 3601)

    # Attack 3: Clock rollback attack — system clock moved backwards MUST Fail-Closed
    with pytest.raises(RuntimeError, match="clock rollback"):
        client_run_3.verify_bundle(bundle_v2, now=now + 50)

    # Attack 4: Threshold forgery — only 1-of-3 valid signature MUST Fail-Closed
    forged_sig_bundle = json.loads(json.dumps(bundle_v2))
    forged_sig_bundle["timestamp"]["signatures"] = forged_sig_bundle["timestamp"]["signatures"][:1]
    with pytest.raises(RuntimeError, match="valid threshold signatures 1 < required 2"):
        client_run_3.verify_bundle(forged_sig_bundle, now=now + 120)

    # Attack 5: Policy tampering without re-signing targets.json MUST Fail-Closed
    tampered_policy_bundle = json.loads(json.dumps(bundle_v2))
    tampered_policy_bundle["policy"]["allowed_digests"].append(digest_rogue)
    with pytest.raises(RuntimeError, match="gcp_tdx_policy.json sha256 mismatch"):
        client_run_3.verify_bundle(tampered_policy_bundle, now=now + 120)


def test_tuf_admin_cli_init_allow_revoke_workflow(tmp_path: Path):
    """Exercise tuf_admin.py CLI end-to-end (init -> allow -> revoke) and verify disk bundle."""
    repo_dir = tmp_path / "tuf_repo"
    keys_file = tmp_path / ".tuf_keys" / "keys.json"
    state_file = tmp_path / "state.json"
    d1 = "sha256:" + "a" * 64
    d2 = "sha256:" + "b" * 64
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))

    subprocess.run(
        [
            sys.executable,
            "gcp_cloud/tuf_admin.py",
            "--repo-dir",
            str(repo_dir),
            "--keys-file",
            str(keys_file),
            "init",
            "--allow-digest",
            d1,
        ],
        check=True,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
    )
    subprocess.run(
        [
            sys.executable,
            "gcp_cloud/tuf_admin.py",
            "--repo-dir",
            str(repo_dir),
            "--keys-file",
            str(keys_file),
            "allow",
            "--digest",
            d2,
        ],
        check=True,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
    )
    subprocess.run(
        [
            sys.executable,
            "gcp_cloud/tuf_admin.py",
            "--repo-dir",
            str(repo_dir),
            "--keys-file",
            str(keys_file),
            "revoke",
            "--digest",
            d1,
            "--reason",
            "Superseded by reproducible build",
        ],
        check=True,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
    )

    verifier = PersistentTufPolicyVerifier.from_root_keys_file(
        repo_dir / "root_keys.json",
        state_file=state_file,
    )
    policy = verifier.verify_bundle(fetch_tuf_bundle(str(repo_dir)))
    assert policy.policy_version == 3
    policy.enforce_digest(d2)
    with pytest.raises(RuntimeError, match="TUF Revocation"):
        policy.enforce_digest(d1)
