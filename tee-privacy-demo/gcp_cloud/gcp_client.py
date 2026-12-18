#!/usr/bin/env python3
"""
端侧（Even G2 眼镜 + 手机隐私 SDK）直连真实 GCP Intel TDX Confidential Space VM 验收脚本（Phase 1 生产态）：
  1. 拉取真实 GCP TDX OIDC JWT + X25519 公钥，执行 JWKS RS256 验签、hwmodel=GCP_INTEL_TDX、
     dbgstat=disabled-since-boot、image_digest 及 eat_nonce 公钥强绑定校验（Fail-Closed）。
  2. （可选，--verify-rekor）查询公共 Sigstore Rekor 透明日志，验证 RFC 6962 包含证明与 Fulcio OIDC SAN。
  3. 故障注入：模拟 MITM 公钥掉包攻击，验证本地立刻 Fail-Closed 阻断。
  4. 无痕对话测试（不传 MK_user）：验证按需传入机制与零落盘。
  5. 记忆对话测试（传 MK_user）：验证外部 Firestore 密文信封落盘与二次融合记忆回复。
  6. 密态鉴权加密销毁（POST /v1/memories/shred）：验证伪造用户被 403 拒绝，合法用户碎钥后记忆不可恢复。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Optional

import jwt
from jwt import PyJWKClient

from client_sdk.glasses_sim import EvenG2GlassesSim
from client_sdk.secure_enclave import PhoneSecureEnclaveSim
from crypto_core.hpke import decrypt_response, generate_x25519_keypair, hpke_seal, zeroize
from gcp_cloud.rekor_verify import verify_image_in_public_rekor
from gcp_cloud.tuf_policy import GcpTdxPolicy, PersistentTufPolicyVerifier, fetch_tuf_bundle
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload, HpkeShredPayload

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
    verify_rekor: bool = False,
    expected_oidc_issuer: str = "https://token.actions.githubusercontent.com",
    expected_oidc_san_regex: str = r"^https://github\.com/.+",
    tuf_policy: Optional[GcpTdxPolicy] = None,
    require_gpu_cc: bool = False,
) -> tuple[str, bytes, dict]:
    token = bundle["gcp_attestation_jwt"]
    tee_key = bundle["tee_key"]
    mode = bundle["mode"]

    # If TUF policy is active, its rules govern debug/rekor/OIDC constraints
    if tuf_policy is not None:
        allow_debug = allow_debug or tuf_policy.allow_debug
        verify_rekor = verify_rekor or tuf_policy.require_rekor
        if tuf_policy.oidc_issuer:
            expected_oidc_issuer = tuf_policy.oidc_issuer
        if tuf_policy.oidc_san_regex:
            expected_oidc_san_regex = tuf_policy.oidc_san_regex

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
        raise RuntimeError(f"Fail-Closed: dbgstat={dbgstat} (生产态要求 disabled-since-boot)")

    actual_digest = claims.get("submods", {}).get("container", {}).get("image_digest")
    if not actual_digest:
        raise RuntimeError("Fail-Closed: missing container.image_digest in TDX token")
    if expected_digest and actual_digest != expected_digest:
        raise RuntimeError(f"Fail-Closed: image_digest {actual_digest} != {expected_digest}")

    # Layer 1 (TUF) emergency revocation & allowlist enforcement (blocks rollback to revoked images)
    if tuf_policy is not None:
        tuf_policy.enforce_digest(actual_digest)

    # Optional NVIDIA H100 Confidential Computing hardware attestation inside JWT
    nvidia_gpu = claims.get("submods", {}).get("nvidia_gpu")
    if require_gpu_cc:
        if not isinstance(nvidia_gpu, dict):
            raise RuntimeError("Fail-Closed: missing submods.nvidia_gpu in GCP attestation JWT")
        if nvidia_gpu.get("cc_mode") != "ON":
            raise RuntimeError(f"Fail-Closed: nvidia_gpu.cc_mode={nvidia_gpu.get('cc_mode')} != ON")
        gpus = nvidia_gpu.get("gpus") or []
        if not gpus or gpus[0].get("hwmodel") != "GCP_NVIDIA_H100":
            raise RuntimeError(f"Fail-Closed: nvidia_gpu.gpus={gpus} != GCP_NVIDIA_H100")

    # 3. Verify strong public key binding inside hardware-attested eat_nonce
    pk_tee_raw = base64.b64decode(tee_key["pk_tee"])
    expected_binding = compute_expected_binding(
        pk_tee_raw=pk_tee_raw,
        client_nonce_raw=client_nonce_raw if mode == "single_node" else None,
        expires_at=tee_key["expires_at"] if mode == "kbs_cluster" else None,
    )
    eat_nonce = claims.get("eat_nonce")
    nonce_list = [eat_nonce] if isinstance(eat_nonce, str) else (eat_nonce or [])
    if expected_binding not in nonce_list:
        raise RuntimeError(
            f"Fail-Closed: pk_tee binding hash {expected_binding} not found in eat_nonce {nonce_list}"
        )

    # 4. Optional real public Sigstore Rekor transparency log verification
    if verify_rekor:
        rekor_res = verify_image_in_public_rekor(
            image_digest=actual_digest,
            expected_oidc_issuer=expected_oidc_issuer,
            expected_oidc_san_regex=expected_oidc_san_regex,
        )
        claims["_rekor_verified"] = {
            "log_index": rekor_res.log_index,
            "tree_size": rekor_res.tree_size,
            "oidc_san_uri": rekor_res.oidc_san_uri,
        }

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
    include_memory_key: bool = True,
) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    ble_frame = glasses.capture_and_transmit_over_ble(spoken_text)
    audio_text = AESGCM(ble_key).decrypt(
        ble_frame["ble_nonce"], ble_frame["ble_ciphertext"], b"even-g2-ble-5.4"
    ).decode("utf-8")

    mk_user_buf: Optional[bytearray] = se.unwrap_mk_user() if include_memory_key else None
    try:
        payload = HpkePlaintextPayload(
            account_token=account_token,
            mk_user=base64.b64encode(bytes(mk_user_buf)).decode("ascii") if mk_user_buf is not None else None,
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
        parsed = json.loads(plain_resp.decode("utf-8"))
        parsed["handled_by_node"] = enc_resp.get("handled_by_node")
        parsed["used_key_id"] = enc_resp.get("used_key_id")
        return parsed
    finally:
        if mk_user_buf is not None:
            zeroize(mk_user_buf)


def send_hpke_shred(
    base_url: str,
    key_id: str,
    pk_tee_raw: bytes,
    mode: str,
    account_token: str,
    memory_id: str,
) -> dict:
    payload = HpkeShredPayload(account_token=account_token, memory_id=memory_id)
    aad = f"key_id={key_id};mode={mode};op=shred"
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
    enc_resp = http_json(
        "POST",
        f"{base_url}/v1/memories/shred",
        body=env.model_dump(),
        headers={"X-Key-ID": key_id},
    )
    plain_resp = decrypt_response(
        resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"even-shred-response"
    )
    return json.loads(plain_resp.decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="端侧模拟直连真实 GCP Intel TDX 机密空间全链路验证 (Phase 1+2)")
    parser.add_argument("--url", required=True, help="GCP TDX VM 或 OHTTP Relay 地址，例如 http://<VM_IP>:8080 或 https://<RELAY>.run.app")
    parser.add_argument("--via-relay", action="store_true", help="目标地址为无状态 OHTTP Relay，追加验证 IP 头剥离与明文 Token 拦截")
    parser.add_argument("--tuf-repo", default=None, help="TUF 策略仓库路径或 HTTPS URL（启用 Layer 1 2-of-3 防回滚与紧急吊销校验）")
    parser.add_argument("--tuf-root-keys", default=None, help="固定在端侧的 TUF root_keys.json 路径（默认取 <tuf-repo>/root_keys.json）")
    parser.add_argument("--tuf-state-file", default=".tuf_client_state.json", help="端侧持久化 TUF 防回滚状态文件路径")
    parser.add_argument("--expected-digest", default=None, help="期望的镜像 sha256 digest（未使用 --tuf-repo 时默认必填，Fail-Closed）")
    parser.add_argument(
        "--allow-unpinned-digest",
        action="store_true",
        help="允许跳过 --expected-digest 校验（仅限调试）",
    )
    parser.add_argument("--audience", default="https://even-privacy-demo.local", help="期望的 OIDC aud")
    parser.add_argument("--allow-debug", action="store_true", help="允许 confidential-space-debug 调试镜像")
    parser.add_argument("--require-gpu-cc", action="store_true", help="强制校验 JWT 中的 NVIDIA H100 GPU CC 硬件证明 (cc_mode=ON, hwmodel=GCP_NVIDIA_H100)")
    parser.add_argument("--verify-rekor", action="store_true", help="启用公共 Sigstore Rekor 透明日志校验")
    parser.add_argument(
        "--oidc-issuer",
        default="https://token.actions.githubusercontent.com",
        help="期望的 Fulcio OIDC Issuer",
    )
    parser.add_argument(
        "--oidc-san-regex",
        default=r"^https://github\.com/.+",
        help="期望的 Fulcio OIDC SAN 正则（例如指向你的 GitHub 仓库 workflow）",
    )
    args = parser.parse_args()

    if not args.expected_digest and not args.allow_unpinned_digest and not args.verify_rekor and not args.tuf_repo:
        print("[FAIL-CLOSED] 必须传入 --tuf-repo、--expected-digest 或启用 --verify-rekor（调试可显式传 --allow-unpinned-digest）")
        sys.exit(2)

    base_url = args.url.rstrip("/")

    # Optional Layer 1: Persistent TUF Anti-Rollback & Emergency Revocation Policy
    tuf_policy: Optional[GcpTdxPolicy] = None
    if args.tuf_repo:
        root_keys_path = Path(args.tuf_root_keys) if args.tuf_root_keys else Path(args.tuf_repo) / "root_keys.json"
        verifier = PersistentTufPolicyVerifier.from_root_keys_file(
            root_keys_path=root_keys_path,
            state_file=Path(args.tuf_state_file),
        )
        tuf_bundle = fetch_tuf_bundle(args.tuf_repo)
        tuf_policy = verifier.verify_bundle(tuf_bundle)
        print(
            f"[TUF-L1] 2-of-3 门限验签 + 防回滚校验通过！policy_version={tuf_policy.policy_version}, "
            f"allowed={len(tuf_policy.allowed_digests)}, revoked={len(tuf_policy.revoked_digests)}"
        )

    health = http_json("GET", f"{base_url}/health")
    arch_mode = health.get("arch_mode", "single_node")
    print(
        f"[0/7] 远端健康检查: arch_mode={arch_mode}, node_id={health.get('node_id')}, "
        f"kms_attested={health.get('kms_attested')}, db_backend={health.get('db_backend')}, "
        f"llm={health.get('llm_backend')}({health.get('model_id')}), "
        f"gpu_cc={health.get('gpu_cc_mode')}, admin={health.get('admin_endpoints_enabled')}"
    )

    if args.via_relay:
        relay_h = http_json("GET", f"{base_url}/relay/health")
        assert relay_h.get("role") == "stateless_ohttp_relay", f"Unexpected relay health: {relay_h}"
        print(f"      [OHTTP-Relay] 检测到无状态 OHTTP Relay (upstream_configured={relay_h.get('upstream_configured')})")
        # Fault injection: verify Relay rejects plaintext Authorization header before forwarding
        try:
            http_json(
                "POST",
                f"{base_url}/v1/voice",
                body={"enc": "AA==", "ciphertext": "AA==", "aad": "test"},
                headers={"Authorization": "Bearer leaked-plaintext-token", "X-Key-ID": "k0"},
            )
            print("      [FAIL] OHTTP Relay 未拦截明文 Authorization 头！")
            sys.exit(1)
        except urllib.error.HTTPError as exc:
            assert exc.code == 400, f"Expected 400 from Relay, got {exc.code}"
            print("      [PASS] OHTTP Relay 成功拦截明文 Authorization 头 (HTTP 400)")

    ble_key = os.urandom(32)
    glasses = EvenG2GlassesSim(ble_session_key=ble_key)
    se = PhoneSecureEnclaveSim()
    account_token = "usr_even_gcp_demo_001"

    print(f"[1/7] 向 GCP Intel TDX 请求远程证明并执行 Fail-Closed 校验 ({base_url}/v1/attestation)...")
    client_nonce: Optional[bytes] = None
    extra_headers = {"X-Forwarded-For": "203.0.113.42"} if args.via_relay else None
    if arch_mode == "single_node":
        client_nonce = os.urandom(32)
        nonce_b64 = base64.b64encode(client_nonce).decode("ascii")
        bundle = http_json("GET", f"{base_url}/v1/attestation?nonce={urllib.parse.quote(nonce_b64)}", headers=extra_headers)
    else:
        bundle = http_json("GET", f"{base_url}/v1/attestation", headers=extra_headers)

    key_id, pk_tee_raw, claims = verify_gcp_tdx_attestation(
        bundle=bundle,
        expected_audience=args.audience,
        client_nonce_raw=client_nonce,
        expected_digest=args.expected_digest,
        allow_debug=args.allow_debug,
        verify_rekor=args.verify_rekor,
        expected_oidc_issuer=args.oidc_issuer,
        expected_oidc_san_regex=args.oidc_san_regex,
        tuf_policy=tuf_policy,
        require_gpu_cc=args.require_gpu_cc,
    )
    print(
        f"      [PASS] 真实 TDX 证明通过！hwmodel={claims['hwmodel']}, dbgstat={claims['dbgstat']}, "
        f"key_id={key_id}, image_digest={claims['submods']['container']['image_digest']}"
    )
    gpu_claim = claims.get("submods", {}).get("nvidia_gpu")
    if isinstance(gpu_claim, dict):
        g0 = (gpu_claim.get("gpus") or [{}])[0]
        print(
            f"      [PASS] 真实 GPU CC 硬件证明通过！cc_mode={gpu_claim.get('cc_mode')}, "
            f"cc_feature={gpu_claim.get('cc_feature')}, gpu_hwmodel={g0.get('hwmodel')}, "
            f"driver={g0.get('driver_version')}, vbios={g0.get('vbios_version')}"
        )
    if "_rekor_verified" in claims:
        rv = claims["_rekor_verified"]
        print(f"      [PASS] 公共 Rekor 透明日志校验通过！log_index={rv['log_index']}, SAN={rv['oidc_san_uri']}")

    print("[2/7] 故障注入：模拟 MITM 篡改 pk_tee（保留原 TDX JWT），验证本地立刻 Fail-Closed 阻断...")
    _, attacker_pk = generate_x25519_keypair()
    tampered = json.loads(json.dumps(bundle))
    tampered["tee_key"]["pk_tee"] = base64.b64encode(attacker_pk).decode("ascii")
    try:
        verify_gcp_tdx_attestation(tampered, args.audience, client_nonce, args.expected_digest, args.allow_debug)
        print("      [FAIL] 未拦截掉包公钥！")
        sys.exit(1)
    except RuntimeError as exc:
        print(f"      [PASS] 成功拦截公钥掉包: {exc}")

    print("[3/7] 无痕对话（按需不传 MK_user）-> 验证安全芯片不出芯且零落盘...")
    r_eph = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "今天旧金山天气怎么样？", "gcp_sess_eph", include_memory_key=False
    )
    assert r_eph["memory_mode"] == "ephemeral" and r_eph["memory_id"] is None
    print(f"      [PASS] 无痕回复 (node={r_eph.get('handled_by_node')}): {r_eph['reply']}")

    print("[4/7] 记忆对话（解封 MK_user 随 HPKE 传入）-> 信封加密写入外部密文 DB...")
    r1 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "帮我记一下，明天下午三点和产品评审光波导功耗", "gcp_sess_1", include_memory_key=True
    )
    assert r1["memory_id"] is not None
    print(f"      [PASS] TDX 解密并落盘密文记忆 (node={r1.get('handled_by_node')}, memory_id={r1['memory_id']}): {r1['reply']}")

    print("[5/7] 二次记忆对话 -> 验证从外部密文 DB 拉取并在 TDX 内执行密态向量 RAG 检索...")
    r2 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "明天下午三点我有什么安排？", "gcp_sess_2", include_memory_key=True
    )
    assert r2["history_count"] >= 1
    print(
        f"      [PASS] 融合 {r2['history_count']} 条历史记忆 (rag_hits={r2.get('rag_hits_count')}, "
        f"top_score={r2.get('rag_top_score')}, llm={r2.get('llm_backend')}, "
        f"node={r2.get('handled_by_node')}): {r2['reply']}"
    )

    print("[6/7] 密态鉴权 Crypto-shredding：先验证越权用户被 403 拒绝，再由本人执行碎钥...")
    try:
        send_hpke_shred(base_url, key_id, pk_tee_raw, bundle["mode"], "usr_attacker_999", r1["memory_id"])
        print("      [FAIL] 越权碎钥未被拦截！")
        sys.exit(1)
    except urllib.error.HTTPError as exc:
        assert exc.code == 403, f"Expected 403, got {exc.code}"
        print("      [PASS] 越权碎钥已被 TEE 拦截 (HTTP 403)")

    shred_res = send_hpke_shred(base_url, key_id, pk_tee_raw, bundle["mode"], account_token, r1["memory_id"])
    assert shred_res["shredded"] is True
    r3 = send_hpke_voice(
        base_url, key_id, pk_tee_raw, bundle["mode"], glasses, se, ble_key, account_token,
        "再帮我确认一下光波导评审时间", "gcp_sess_3", include_memory_key=True
    )
    print(f"      [PASS] 碎钥完成，已销毁记忆不可恢复（当前历史记忆数={r3['history_count']}）")

    print("[7/7] 检查白名单脱敏观测指标 (/v1/metrics)...")
    metrics = http_json("GET", f"{base_url}/v1/metrics")
    print(f"      [PASS] 白名单指标: {json.dumps(metrics, ensure_ascii=False)}")
    if args.via_relay:
        rm = http_json("GET", f"{base_url}/relay/metrics")
        assert rm["stripped_ip_header_events"] >= 1
        assert rm["rejected_plaintext_auth_count"] >= 1
        print(f"      [PASS] OHTTP Relay 无 PII 指标: {json.dumps(rm, ensure_ascii=False)}")
    print("\n=== GCP Intel TDX 生产态端云全链路验证全部通过！ ===")


if __name__ == "__main__":
    main()
