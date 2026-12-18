from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from crypto_core.hpke import decrypt_response, hpke_seal
from crypto_core.sigstore import DEFAULT_OIDC_ISSUER
from gcp_cloud.rekor_verify import (
    FULCIO_OIDC_ISSUER_V1_OID,
    verify_rekor_entry,
)
from gcp_cloud.server import CloudTeeState, create_app
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload, HpkeShredPayload
from services.untrusted_db.service import UntrustedCiphertextDB


def _make_mock_token_fetcher():
    calls = []

    def _fetch(audience: str, nonces: list[str]) -> str:
        calls.append((audience, list(nonces)))
        payload = base64.urlsafe_b64encode(
            json.dumps({"aud": audience, "eat_nonce": nonces}).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        return f"eyJhbGciOiJSUzI1NiJ9.{payload}.sig"

    return _fetch, calls


def _hpke_post_voice(
    client: TestClient,
    key_id: str,
    pk_tee_raw: bytes,
    mode: str,
    account_token: str,
    audio_text: str,
    mk_user: bytes | None,
) -> dict:
    payload = HpkePlaintextPayload(
        account_token=account_token,
        mk_user=base64.b64encode(mk_user).decode("ascii") if mk_user is not None else None,
        audio_text=audio_text,
        session_id="test_sess",
    )
    aad = f"key_id={key_id};mode={mode}"
    enc, ct, resp_key = hpke_seal(pk_tee_raw, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    r = client.post("/v1/voice", json=env.model_dump(), headers={"X-Key-ID": key_id})
    assert r.status_code == 200, r.text
    enc_resp = r.json()
    plain = decrypt_response(resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"even-voice-response")
    return json.loads(plain.decode("utf-8"))


def _hpke_post_shred(
    client: TestClient,
    key_id: str,
    pk_tee_raw: bytes,
    mode: str,
    account_token: str,
    memory_id: str,
):
    payload = HpkeShredPayload(account_token=account_token, memory_id=memory_id)
    aad = f"key_id={key_id};mode={mode};op=shred"
    enc, ct, resp_key = hpke_seal(pk_tee_raw, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    r = client.post("/v1/memories/shred", json=env.model_dump(), headers={"X-Key-ID": key_id})
    return r, resp_key


def test_production_disables_admin_endpoints_and_exposes_whitelisted_metrics():
    fetcher, _ = _make_mock_token_fetcher()
    state = CloudTeeState(
        arch_mode="single_node",
        db_backend="sqlite",
        token_fetcher=fetcher,
        db_override=UntrustedCiphertextDB(":memory:"),
    )
    app = create_app(tee_state=state, enable_admin_endpoints=False, start_rotator=False)
    client = TestClient(app)

    assert client.get("/admin/db-dump").status_code == 404
    assert client.post("/admin/rotate-key").status_code == 404

    m = client.get("/v1/metrics")
    assert m.status_code == 200
    assert m.json()["handled_requests"] == 0
    assert m.json()["db_backend"] == "sqlite"


def test_attestation_mode_semantics_and_cluster_caching():
    fetcher_a, calls_a = _make_mock_token_fetcher()
    state_a = CloudTeeState(
        arch_mode="single_node",
        db_backend="sqlite",
        token_fetcher=fetcher_a,
        db_override=UntrustedCiphertextDB(":memory:"),
    )
    client_a = TestClient(create_app(tee_state=state_a, enable_admin_endpoints=False, start_rotator=False))
    assert client_a.get("/v1/attestation").status_code == 400

    n1 = base64.b64encode(os.urandom(32)).decode("ascii")
    r1 = client_a.get("/v1/attestation", params={"nonce": n1})
    assert r1.status_code == 200
    assert r1.json()["cached"] is False
    assert len(calls_a) == 1

    fetcher_b, calls_b = _make_mock_token_fetcher()
    state_b = CloudTeeState(
        arch_mode="kbs_cluster",
        db_backend="sqlite",
        token_fetcher=fetcher_b,
        db_override=UntrustedCiphertextDB(":memory:"),
    )
    client_b = TestClient(create_app(tee_state=state_b, enable_admin_endpoints=False, start_rotator=False))
    b1 = client_b.get("/v1/attestation")
    b2 = client_b.get("/v1/attestation")
    assert b1.status_code == 200 and b2.status_code == 200
    assert b1.json()["cached"] is False
    assert b2.json()["cached"] is True
    assert len(calls_b) == 1


def test_on_demand_mk_user_and_authenticated_hpke_crypto_shredding():
    fetcher, _ = _make_mock_token_fetcher()
    db = UntrustedCiphertextDB(":memory:")
    state = CloudTeeState(arch_mode="single_node", db_backend="sqlite", token_fetcher=fetcher, db_override=db)
    client = TestClient(create_app(tee_state=state, enable_admin_endpoints=False, start_rotator=False))

    kid, pk_raw, _, _ = state.get_active_key_info()
    mk_user = os.urandom(32)

    res_eph = _hpke_post_voice(client, kid, pk_raw, "single_node", "usr_alice", "查一下天气", mk_user=None)
    assert res_eph["memory_mode"] == "ephemeral"
    assert res_eph["memory_id"] is None
    assert db.dump_raw_records() == []

    res_mem = _hpke_post_voice(client, kid, pk_raw, "single_node", "usr_alice", "秘密接头暗号42", mk_user=mk_user)
    assert res_mem["memory_mode"] == "persistent_envelope"
    mem_id = res_mem["memory_id"]
    assert mem_id is not None
    assert "秘密接头暗号42" not in db.dump_all_raw_text()

    r_forbid, _ = _hpke_post_shred(client, kid, pk_raw, "single_node", "usr_mallory", mem_id)
    assert r_forbid.status_code == 403

    r_ok, shred_resp_key = _hpke_post_shred(client, kid, pk_raw, "single_node", "usr_alice", mem_id)
    assert r_ok.status_code == 200
    dec = json.loads(
        decrypt_response(shred_resp_key, r_ok.json()["nonce"], r_ok.json()["ciphertext"], aad=b"even-shred-response")
    )
    assert dec == {"memory_id": mem_id, "shredded": True}

    rec = db.get_memory(mem_id)
    assert rec is not None and rec.ciphertext_mem != "" and rec.wrapped_dek is None


def test_rekor_offline_inclusion_and_fulcio_oidc_policy_verification():
    priv = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    san_uri = "urn:workflow:even-realities/even-privacy-demo/build-sign-tdx-image.yml@refs/heads/main"
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fulcio-test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fulcio-ca")]))
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(minutes=10))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san_uri)]), critical=False)
        .add_extension(
            x509.UnrecognizedExtension(FULCIO_OIDC_ISSUER_V1_OID, DEFAULT_OIDC_ISSUER.encode("utf-8")),
            critical=False,
        )
        .sign(priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    digest_hex = "a" * 64
    image_digest = f"sha256:{digest_hex}"
    body_obj = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": digest_hex}},
            "signature": {"publicKey": {"content": base64.b64encode(cert_pem).decode("ascii")}},
        },
    }
    leaf_bytes = json.dumps(body_obj).encode("utf-8")
    root_hash = hashlib.sha256(b"\x00" + leaf_bytes).hexdigest()

    entry_data = {
        "body": base64.b64encode(leaf_bytes).decode("ascii"),
        "integratedTime": int(now.timestamp()),
        "verification": {
            "inclusionProof": {
                "logIndex": 0,
                "treeSize": 1,
                "rootHash": root_hash,
                "hashes": [],
            }
        },
    }

    res = verify_rekor_entry(
        entry_uuid="uuid-1",
        entry_data=entry_data,
        expected_image_digest=image_digest,
        expected_oidc_issuer=DEFAULT_OIDC_ISSUER,
        expected_oidc_san_regex=r"^urn:workflow:even-realities/",
    )
    assert res.log_index == 0
    assert res.oidc_san_uri == san_uri

    with pytest.raises(RuntimeError, match="Fulcio SAN"):
        verify_rekor_entry(
            entry_uuid="uuid-1",
            entry_data=entry_data,
            expected_image_digest=image_digest,
            expected_oidc_issuer=DEFAULT_OIDC_ISSUER,
            expected_oidc_san_regex=r"^urn:workflow:other-org/",
        )
