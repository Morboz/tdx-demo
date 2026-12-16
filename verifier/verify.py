#!/usr/bin/env python3
"""
Relying Party (验证方) 脚本：
1. 生成随机 nonce，向 TDX Confidential Space VM 请求远程证明令牌 (OIDC JWT)
2. 从 Google Cloud Attestation 的 OIDC Discovery 端点获取公钥 (JWKS)
3. 验证 JWT 签名、签发者、受众、有效期、nonce 防重放
4. 校验 Intel TDX 硬件模型、Secure Boot、调试状态及容器镜像 Digest
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import urllib.request

import jwt
from jwt import PyJWKClient

ISSUER = "https://confidentialcomputing.googleapis.com"
OIDC_DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"


def fetch_json(url: str, timeout: int = 15) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_tdx_attestation(
    endpoint: str,
    expected_audience: str,
    expected_digest: str | None,
    allow_debug: bool,
):
    # 1. 生成防重放随机 nonce（32 字节，符合 10-74 字节要求）
    nonce = secrets.token_hex(16)
    attest_url = f"{endpoint.rstrip('/')}/attest?nonce={nonce}"
    print(f"[1/4] 请求远程证明: {attest_url}")
    data = fetch_json(attest_url)
    token = data.get("attestation_token")
    if not token:
        raise RuntimeError(f"响应中缺少 attestation_token: {data}")
    print(f"      业务响应: {data.get('message')}")

    # 2. 从 Google Cloud Attestation Discovery 获取 JWKS URI
    print(f"[2/4] 获取 Google Cloud Attestation 公钥 (JWKS): {OIDC_DISCOVERY_URL}")
    discovery = fetch_json(OIDC_DISCOVERY_URL)
    jwks_uri = discovery["jwks_uri"]
    print(f"      jwks_uri = {jwks_uri}")

    # 3. 密码学验签（RS256）+ 标准 OIDC 字段校验 (iss, aud, exp, nbf)
    print("[3/4] 校验 JWT 密码学签名与标准声明...")
    jwks_client = PyJWKClient(jwks_uri)
    signing_key = jwks_client.get_signing_key_from_jwt(token)

    claims = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=expected_audience,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "iss", "aud"]},
    )
    print("      [PASS] JWT 签名有效，签发者与受众匹配")

    # 4. 校验 TEE / Intel TDX 安全策略声明
    print("[4/4] 校验 Intel TDX 与工作负载度量声明...")
    failures = []

    # 4a. Nonce 防重放
    eat_nonce = claims.get("eat_nonce")
    if isinstance(eat_nonce, str):
        nonce_ok = eat_nonce == nonce
    elif isinstance(eat_nonce, list):
        nonce_ok = nonce in eat_nonce
    else:
        nonce_ok = False
    print(f"      eat_nonce   = {eat_nonce} -> {'PASS' if nonce_ok else 'FAIL'}")
    if not nonce_ok:
        failures.append(f"nonce 不匹配，期望 {nonce}")

    # 4b. 硬件平台必须是 Intel TDX
    hwmodel = claims.get("hwmodel")
    hw_ok = hwmodel == "GCP_INTEL_TDX"
    print(f"      hwmodel     = {hwmodel} -> {'PASS' if hw_ok else 'FAIL'}")
    if not hw_ok:
        failures.append(f"hwmodel 不是 GCP_INTEL_TDX (实际: {hwmodel})")

    # 4c. 操作系统必须是 Confidential Space
    swname = claims.get("swname")
    sw_ok = swname == "CONFIDENTIAL_SPACE"
    print(f"      swname      = {swname} (version={claims.get('swversion')}) -> {'PASS' if sw_ok else 'FAIL'}")
    if not sw_ok:
        failures.append(f"swname 不是 CONFIDENTIAL_SPACE (实际: {swname})")

    # 4d. Secure Boot 必须开启
    secboot = claims.get("secboot")
    sb_ok = secboot is True
    print(f"      secboot     = {secboot} -> {'PASS' if sb_ok else 'FAIL'}")
    if not sb_ok:
        failures.append(f"secboot 未开启 (实际: {secboot})")

    # 4e. 调试模式检查（生产镜像为 disabled-since-boot，调试镜像为 enabled）
    dbgstat = claims.get("dbgstat")
    if allow_debug:
        dbg_ok = dbgstat in ("disabled-since-boot", "enabled")
    else:
        dbg_ok = dbgstat == "disabled-since-boot"
    print(f"      dbgstat     = {dbgstat} -> {'PASS' if dbg_ok else 'FAIL'}")
    if not dbg_ok:
        failures.append(
            f"dbgstat={dbgstat}（非生产安全状态；若你正在使用 confidential-space-debug 镜像，请加 --allow-debug）"
        )

    # 4f. 容器镜像 Digest 度量值检查
    container = claims.get("submods", {}).get("container", {})
    actual_digest = container.get("image_digest")
    image_ref = container.get("image_reference")
    print(f"      image_ref   = {image_ref}")
    if expected_digest:
        digest_ok = actual_digest == expected_digest
        print(f"      image_digest= {actual_digest} -> {'PASS' if digest_ok else 'FAIL'}")
        if not digest_ok:
            failures.append(f"镜像 digest 不匹配！期望 {expected_digest}，实际 {actual_digest}")
    else:
        print(f"      image_digest= {actual_digest} (未传入 --expected-digest，跳过比对)")

    print("\n--- 完整解码后的 Attestation Claims ---")
    print(json.dumps(claims, indent=2, ensure_ascii=False))

    if failures:
        print("\n[RESULT] 验证失败:")
        for item in failures:
            print(f"  - {item}")
        sys.exit(1)

    print("\n[RESULT] 远程证明验证全部通过！目标服务确运行在受保护的 Intel TDX Confidential Space 中。")


def main():
    parser = argparse.ArgumentParser(description="验证 GCP Intel TDX Confidential Space 远程证明令牌")
    parser.add_argument("--url", required=True, help="VM 服务地址，例如 <scheme>://<VM_EXTERNAL_IP>:8080")
    parser.add_argument("--audience", default="https://tdx-demo.local", help="期望的 aud 值")
    parser.add_argument("--expected-digest", default=None, help="期望的镜像 sha256 digest（例如 sha256:...）")
    parser.add_argument("--allow-debug", action="store_true", help="允许 confidential-space-debug 调试镜像")
    args = parser.parse_args()

    verify_tdx_attestation(
        endpoint=args.url,
        expected_audience=args.audience,
        expected_digest=args.expected_digest,
        allow_debug=args.allow_debug,
    )


if __name__ == "__main__":
    main()
