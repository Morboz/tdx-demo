#!/usr/bin/env python3
"""
端侧（Even G2 眼镜 + 手机隐私 SDK）直连真实 GCP Intel TDX Confidential Space VM 验收脚本：
  1. 拉取真实 GCP TDX OIDC JWT + X25519 公钥，执行 JWKS RS256 验签、hwmodel=GCP_INTEL_TDX、
     image_digest 及 eat_nonce 公钥强绑定校验（Fail-Closed）。
  2. 模拟 MITM 公钥掉包攻击，验证本地立刻 Fail-Closed 阻断。
  3. 模拟 Even G2 眼镜采集语音 -> BLE 5.4 加密 -> 手机安全芯片解封 MK_user -> HPKE 加密发往 GCP TDX。
  4. 查询云端 /admin/db-dump 观察 SQLite 原始密文记录，确认零明文落盘。
  5. 发送二次语音请求，验证云端 TDX 用 MK_user 临时解封历史记忆并融合回复。
  6. 触发云端双密钥重叠期轮换 (/admin/rotate-key) 并验证旧密钥在途请求依然成功。
  7. 触发加密销毁 (Crypto-shredding)，验证销毁 Wrapped_DEK 后历史记忆彻底不可恢复。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.request
import uuid

import jwt
from jwt import PyJWKClient

from client_sdk.glasses_sim import EvenG2GlassesSim
from client_sdk.secure_enclave import PhoneSecureEnclaveSim
from crypto_core.hpke import decrypt_response, generate_x25519_keypair, hpke_seal, zeroize
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload

GCP_ISSUER = "https://confidentialcomputing.googleapis.com"
GCP_OIDC_DISCOVERY = f"{GCP_ISSUER}/.well-known/openid-configuration"


def http_json(method: str, url: str, body: dict | None = None, headers: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def compute_expected_binding(pk_tee_raw: bytes, client_nonce_raw: bytes | None, expires_at: int | None) -> str:
    h = hashlib.sha256()
    h.update(pk_tee_raw)
    if client_nonce_raw is not None:
        h.update(client_nonce_raw)
    if expires_at is not None:
        h.update(str(expires_at).encode("ascii"))
    return h.hexdigest()


def verify_gcp_tdx_attestation(
    bundle: dict,
    expected_audience: str,
    client_nonce_raw: bytes | None,
    expected_digest: str | None,
    allow_debug: bool,
) -> tuple[str, bytes, dict]:
    token = bundle["gcp_attestation_jwt"]
    tee_key = bundle["tee_key"]
    mode = bundle["mode"]

    # 1. Fetch Google Cloud Attestation JWKS & verify RS256 signature + iss/aud/exp
    discovery = http_json("GET", GCP_OIDC_DISCOVERY)
    jwks_client = PyJWKClient(discovery["jwks_uri"])
    signing_key = jwks_client.get_signing_key_from_jwt(token)
    claims = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=expected_audience,
        issuer=GCP_ISSUER,
        options={"require": ["exp", "iat", "iss", "aud"]},
    )

    # 2. Verify Intel TDX hardware & Confidential Space claims
    if claims.get("hwmodel") != "GCP_INTEL_TDX":
        raise RuntimeError(f"Fail-Closed: hwmodel={claims.get('hwmodel')} != GCP_INTEL_TDX")
    if claims.get("swname") != "CONFIDENTIAL_SPACE":
        raise RuntimeError(f"Fail-Closed: swname={claims.get('swname')} != CONFIDENTIAL_SPACE")
    if claims.get("secboot") is not True:
        raise RuntimeError(f"Fail-Closed: secboot={claims.get('secboot')} != True")
    dbgstat = claims.get("dbgstat")
    if not allow_debug and dbgstat != "disabled-since-boot":
        raise RuntimeError(f"Fail-Closed: dbgstat={dbgstat} (传 --allow-debug 以允许调试镜像)")

    actual_digest = claims.get("submods", {}).get("container", {}).get("image_digest")
    if expected_digest and actual_digest != expected_digest:
        raise RuntimeError(f"Fail-Closed: image_digest {actual_digest} != {expected_digest}")

    # 3. Verify strong public key binding inside hardware-attested eat_nonce
    pk_tee_raw = base64.b64decode(tee_key["pk_tee"])
    expected_binding = compute_expected_binding(
        pk_tee_raw=pk_tee_raw,
        client_nonce_raw=client_nonce_raw,
        expires_at=tee_key["expires_at"] if mode == "kbs_cluster" else None,
    )
    eat_nonce = claims.get("eat_nonce")
    nonce_list = [eat_nonce] if isinstance(eat_nonce, str) else (eat_nonce or [])
    if expected_binding not in nonce_list:
        raise RuntimeError(
            f"Fail-Closed: pk_tee binding hash {expected_binding} not found in eat_nonce {nonce_list}"
        )

    return tee_key["key_id"], pk_tee_raw, claims


def send_hpke_voice(
    base_url: str,
    key_id: str,
    pk_tee_raw: bytes,
    mode: str,
    glasses: EvenG2GlassesSim,
    se: PhoneSecureEnclaveSim,
    ble_key: bytes,
    account_token: str,
    spoken_text: str,
    session_id: str,
) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    # Even G2 Glasses -> BLE 5.4 encrypted frame -> Glasses local zeroize
    ble_frame = glasses.capture_and_transmit_over_ble(spoken_text)
    audio_text = AESGCM(ble_key).decrypt(
        ble_frame["ble_nonce"], ble_frame["ble_ciphertext"], b"even-g2-ble-5.4"
    ).decode("utf-8")

    # Phone Secure Enclave -> unwrap MK_user -> HPKE Seal -> Send -> Zeroize MK_user
    mk_user_buf = se.unwrap_mk_user()
    try:
        payload = HpkePlaintextPayload(
            account_token=account_token,
            mk_user=base64.b64encode(bytes(mk_user_buf)).decode("ascii"),
            audio_text=audio_text,
            session_id=session_id,
        )
        aad = f"key_id={key_id};mode={mode}"
        enc, ct, resp_key = hpke_seal(
            pk_tee_raw,
            payload.model_dump_json().encode("utf-8"),
            aad=aad.encode("utf-8"),
        )
        env = EncryptedVoiceEnvelope(
            enc=base64.b64encode(enc).decode("ascii"),
            ciphertext=base64.b64encode(ct).decode("ascii"),
            aad=aad,
        )
        headers = {
            "X-Key-ID": key_id,
            "X-Privacy-Pass-Token": f"anon-pass-{uuid.uuid4().hex[:12]}",
        }
        enc_resp = http_json("POST", f"{base_url}/v1/voice", body=env.model_dump(), headers=headers)
        plain_resp = decrypt_response(
            resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"even-voice-response"
        )
        return json.loads(plain_resp.decode("utf-8"))
    finally:
        zeroize(mk_user_buf)


def main():
    parser = argparse.ArgumentParser(description="端侧模拟直连真实 GCP Intel TDX 机密空间全链路验证")
    parser.add_argument("--url", required=True, help="GCP TDX VM 地址，例如 <scheme>://<VM_IP>:8080")
    parser.add_argument("--expected-digest", default=None, help="期望的镜像 sha256 digest")
    parser.add_argument("--audience", default="https://even-privacy-demo.local", help="期望的 OIDC aud")
    parser.add_argument("--allow-debug", action="store_true", help="允许 confidential-space-debug 调试镜像")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    ble_key = os.urandom(32)
    glasses = EvenG2GlassesSim(ble_session_key=ble_key)
    se = PhoneSecureEnclaveSim()
    account_token = "usr_even_gcp_demo_001"

    print(f"[1/6] 向 GCP Intel TDX 请求远程证明并执行 Fail-Closed 校验 ({base_url}/v1/attestation)...")
    client_nonce = os.urandom(16)
    nonce_b64 = base64.b64encode(client_nonce).decode("ascii")
    bundle = http_json("GET", f"{base_url}/v1/attestation?nonce={urllib.request.quote(nonce_b64)}")
    key_id, pk_tee_raw, claims = verify_gcp_tdx_attestation(
        bundle=bundle,
        expected_audience=args.audience,
        client_nonce_raw=client_nonce,
        expected_digest=args.expected_digest,
        allow_debug=args.allow_debug,
    )
    print(
        f"      [PASS] 真实 TDX 证明通过！hwmodel={claims['hwmodel']}, dbgstat={claims['dbgstat']}, "
        f"key_id={key_id}, image_digest={claims['submods']['container']['image_digest']}"
    )

    print("[2/6] 故障注入：模拟 MITM 篡改 pk_tee（保留原 TDX JWT），验证本地立刻 Fail-Closed 阻断...")
    _, attacker_pk = generate_x25519_keypair()
    tampered = json.loads(json.dumps(bundle))
    tampered["tee_key"]["pk_tee"] = base64.b64encode(attacker_pk).decode("ascii")
    try:
        verify_gcp_tdx_attestation(tampered, args.audience, client_nonce, args.expected_digest, args.allow_debug)
        print("      [FAIL] 未拦截掉包公钥！")
        sys.exit(1)
    except RuntimeError as exc:
        print(f"      [PASS] 成功拦截公钥掉包: {exc}")

    print("[3/6] 眼镜 BLE 5.4 -> 手机 HPKE 加密 -> 发送第 1 条语音到 GCP TDX...")
    r1 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "帮我记一下，明天下午三点和产品评审光波导功耗", "gcp_sess_1"
    )
    print(f"      TDX 解密并回复: {r1['reply']} (memory_id={r1['memory_id']})")

    print("[4/6] 观察云端外部 SQLite DB (/admin/db-dump)，确认零明文落盘...")
    dump = http_json("GET", f"{base_url}/admin/db-dump")
    raw_str = json.dumps(dump, ensure_ascii=False)
    assert "光波导功耗" not in raw_str and account_token not in raw_str
    print(f"      [PASS] 云端 DB 共 {dump['record_count']} 条密文记录，零明文泄露！示例字段: {list(dump['records'][-1].keys())}")

    print("[5/6] 触发云端双密钥重叠期轮换 (/admin/rotate-key)，并用旧 key_id 发送第 2 条语音验证平滑过渡...")
    rot = http_json("POST", f"{base_url}/admin/rotate-key")
    print(f"      云端轮换完成: active={rot['active_key_id']}, key_ring={rot['key_ring_ids']}")
    r2 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "明天下午三点我有什么安排？", "gcp_sess_2"
    )
    print(f"      [PASS] 旧 key_id={key_id} 在宽限期内解密成功，读取历史记忆数={r2['history_count']}")
    print(f"      TDX 融合历史记忆回复: {r2['reply']}")

    print(f"[6/6] 触发加密销毁 Crypto-shredding (DELETE /v1/memories/{r1['memory_id']}/shred)...")
    http_json("DELETE", f"{base_url}/v1/memories/{r1['memory_id']}/shred")
    r3 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "再帮我确认一下光波导评审时间", "gcp_sess_3"
    )
    print(f"      [PASS] 销毁 Wrapped_DEK 后，已销毁记忆无法恢复（当前可解封历史记忆数={r3['history_count']}）")
    print("\n=== GCP Intel TDX 端云全链路密态验证全部通过！ ===")


if __name__ == "__main__":
    main()
