from __future__ import annotations

import base64
import concurrent.futures
import os
import time
import pytest

from client_sdk.privacy_sdk import FailClosedSecurityError
from cluster_env import (
    ALLOWED_WORKER_DIGESTS,
    TIER1_MRTD,
    TIER1_RTMR3,
    build_demo_cluster,
)
from crypto_core.envelope import envelope_decrypt_memory
from crypto_core.hpke import generate_x25519_keypair, zeroize
from crypto_core.sigstore import DEFAULT_OIDC_ISSUER
from proto.schemas import ReleaseManifest, TlogEntry, TlogValidFor, TrustedRoot
from services.ingress_lb.service import IngressError


# ==============================================================================
# 场景 1：双模式正常端云闭环（single_node & kbs_cluster）
# ==============================================================================
@pytest.mark.parametrize("arch_mode", ["single_node", "kbs_cluster"])
def test_scenario_1_dual_mode_end_to_end_encrypted_flow(arch_mode: str):
    cluster = build_demo_cluster(arch_mode=arch_mode)  # type: ignore[arg-type]

    # 1. 端侧 4 层 Fail-Closed 校验
    if arch_mode == "kbs_cluster":
        vk = cluster.sdk.attest_cluster()
        assert vk.mode == "kbs_cluster"
    else:
        vk1 = cluster.sdk.attest_node("node-1")
        assert vk1.mode == "single_node"

    # 2. 眼镜采集 -> BLE 5.4 加密 -> 本地无存储
    secret_utterance = "帮我记一下，明天下午三点和产品评审光波导功耗"
    ble_frame_1 = cluster.glasses.capture_and_transmit_over_ble(secret_utterance)
    assert cluster.glasses.local_storage == []

    # 3. 首次端云密态请求
    resp1 = cluster.sdk.send_voice_from_glasses(ble_frame_1, session_id="sess_001")
    assert resp1["history_count"] == 0
    assert "光波导功耗" in resp1["reply"]
    assert cluster.kms_verifier.released_k_model_count == 1  # Tier 2 通过护照模式领到了 K_model

    # 4. OHTTP Relay 已剥离客户端 IP 且未泄露用户明文 Token
    lb_seen_headers = cluster.ingress_lb.observed_headers_log[-1]
    assert "X-Forwarded-For" not in lb_seen_headers
    assert "Authorization" not in lb_seen_headers
    assert "X-Privacy-Pass-Token" in lb_seen_headers

    # 5. 不可信外部 DB 中严禁出现任何明文（语音、账户 Token、记忆原文）
    raw_db_dump = cluster.untrusted_db.dump_all_raw_text()
    assert "光波导功耗" not in raw_db_dump
    assert "usr_opaque_token_123" not in raw_db_dump
    assert len(cluster.untrusted_db.list_memories(
        cluster.untrusted_db.get_memory(resp1["memory_id"]).user_id_hash  # type: ignore[union-attr]
    )) == 1

    # 6. 二次请求能够从 DB 拉取密文并在 Tier 1 TEE 内存用 MK_user 解封历史记忆
    ble_frame_2 = cluster.glasses.capture_and_transmit_over_ble("明天下午三点我有什么安排？")
    resp2 = cluster.sdk.send_voice_from_glasses(ble_frame_2, session_id="sess_002")
    assert resp2["history_count"] == 1
    assert "光波导功耗" in resp2["reply"]


# ==============================================================================
# 场景 2：防公钥掉包 — 篡改 report_data / pk_tee
# ==============================================================================
def test_scenario_2_reject_tampered_pk_tee_report_data():
    cluster = build_demo_cluster(arch_mode="kbs_cluster")
    legit_bundle = cluster.ohttp_relay.relay_attestation()

    # 中间人生成恶意 X25519 公钥并替换 Bundle 中的 pk_tee，但保留原硬件 cpu_quote
    _, attacker_pk = generate_x25519_keypair()
    tampered_bundle = legit_bundle.model_copy(deep=True)
    tampered_bundle.tee_key.pk_tee = base64.b64encode(attacker_pk).decode("ascii")

    with pytest.raises(FailClosedSecurityError, match="Layer 3 FAIL"):
        cluster.sdk.verify_attestation_bundle(tampered_bundle)


# ==============================================================================
# 场景 3：防内部特供后门 — 未上透明日志（非法 RTMR3 / 伪造非官方 OIDC SAN）
# ==============================================================================
def test_scenario_3_reject_rogue_rtmr3_and_forged_oidc_san():
    cluster = build_demo_cluster(arch_mode="single_node")

    # 3a: 运行非法 RTMR3 的 Worker（硬件 Quote 合法，但与透明日志 manifest 不一致）
    rogue_worker = cluster.workers[0]
    rogue_worker.rtmr3 = "ff" * 48  # 非法特供固件/容器度量
    with pytest.raises(FailClosedSecurityError, match="Layer 4 FAIL: RTMR3 mismatch"):
        cluster.sdk.attest_node("node-1")

    # 3b: 伪造非官方 GitHub OIDC SAN 的 Fulcio 证书
    cluster_b = build_demo_cluster(arch_mode="single_node")
    forged_manifest = ReleaseManifest(
        image_digest=ALLOWED_WORKER_DIGESTS[0],
        git_commit="deadbeef",
        expected_mrtd=TIER1_MRTD,
        expected_rtmr3=TIER1_RTMR3,
        allowed_worker_digests=ALLOWED_WORKER_DIGESTS,
    )
    forged_proof = cluster_b.sigstore.publish_release(
        manifest=forged_manifest,
        oidc_issuer=DEFAULT_OIDC_ISSUER,
        oidc_san_uri="urn:workflow:evil-insider/backdoor-repo/release.yml@refs/tags/v9.9.9",
    )
    cluster_b.workers[0]._transparency_proof = forged_proof

    with pytest.raises(FailClosedSecurityError, match="Layer 4 FAIL: Fulcio SAN"):
        cluster_b.sdk.attest_node("node-1")


# ==============================================================================
# 场景 4：TUF 防回滚与应急吊销（2-of-3 门限签名截断旧 Rekor 公钥）
# ==============================================================================
def test_scenario_4_tuf_anti_rollback_and_emergency_revocation():
    cluster = build_demo_cluster(arch_mode="kbs_cluster")
    now = int(time.time())

    # 1. 客户端正常同步 TUF v1 并通过首次证明，保存 v1 快照用于稍后模拟回滚攻击
    v1_tuf_bundle = cluster.tuf_repo.export_bundle()
    old_attestation_bundle = cluster.ohttp_relay.relay_attestation()
    cluster.sdk.verify_attestation_bundle(old_attestation_bundle, now=now)
    assert cluster.sdk.tuf_verifier.last_timestamp_version == 1

    # 2. 通过 2-of-3 门限签名发布 TUF v2：截断旧 Rekor 公钥的 valid_for.end（应急吊销）
    revoked_root = TrustedRoot(
        version=2,
        tlogs=[
            TlogEntry(
                log_id=cluster.sigstore.log_id,
                public_key_pem=cluster.sigstore.rekor_public_key_pem,
                valid_for=TlogValidFor(
                    start=now - 3600,
                    end=old_attestation_bundle.transparency_proof.integrated_time - 10,  # 截断有效期
                ),
            )
        ],
        certificate_authorities=cluster.tuf_repo.trusted_root.certificate_authorities,
        oidc_policy=cluster.tuf_repo.trusted_root.oidc_policy,
    )
    cluster.tuf_repo.publish_trusted_root(revoked_root, now=now + 1, signer_ids=["tuf-key-2", "tuf-key-3"])

    # 3. 客户端自动同步 TUF v2 后，必须拒收旧 Rekor 公钥签发的旧 Bundle
    with pytest.raises(FailClosedSecurityError, match="key revoked/expired"):
        cluster.sdk.verify_attestation_bundle(old_attestation_bundle, now=now + 2)
    assert cluster.sdk.tuf_verifier.last_timestamp_version == 2

    # 4. 攻击者尝试向客户端下发低版本号 v1 的 timestamp.json -> SDK 必须拒绝回滚
    with pytest.raises(FailClosedSecurityError, match="rollback detected"):
        cluster.sdk.sync_tuf_root(tuf_bundle_override=v1_tuf_bundle, now=now + 3)


# ==============================================================================
# 场景 5：模式 B 扩容与密钥平滑轮换零失败（Dual-Key Overlap）
# ==============================================================================
def test_scenario_5_kbs_scale_out_and_dual_key_rotation_zero_failure():
    cluster = build_demo_cluster(arch_mode="kbs_cluster", rotation_period_sec=0.3, grace_period_sec=0.5)
    assert cluster.kbs_tee is not None
    cluster.sdk.attest_cluster()

    errors = []
    successes = []

    def worker_task(idx: int):
        try:
            # 一半请求主动刷新最新公钥，一半模拟在途/缓存旧公钥请求
            if idx % 3 == 0:
                cluster.sdk.attest_cluster()
            frame = cluster.glasses.capture_and_transmit_over_ble(f"并发语音测试 #{idx}")
            res = cluster.sdk.send_voice_from_glasses(frame, session_id=f"conc_{idx}")
            successes.append(res)
        except Exception as exc:
            errors.append(exc)

    # 启动并发流量，同时动态扩容 node-3 并执行 2 次 SK_cluster 平滑轮换
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = []
        for i in range(12):
            futures.append(pool.submit(worker_task, i))
            if i == 3:
                # 第 1 次平滑轮换（保留 SK_old 在宽限期内）
                _, old_k1 = cluster.kbs_tee.rotate_now(pre_distribute_delay_sec=0.02)
                assert old_k1 is not None
            if i == 6:
                # 动态扩容 1 台新 Tier 1 Worker，自动领取 active + grace 双密钥
                cluster.scale_out_worker("node-3")
            if i == 9:
                # 第 2 次平滑轮换
                _, old_k2 = cluster.kbs_tee.rotate_now(pre_distribute_delay_sec=0.02)
                assert old_k2 is not None
            time.sleep(0.01)

        for f in futures:
            f.result()

    # 1. 全程 0% 解密失败率
    assert errors == [], f"Unexpected decryption failures during rotation/scale-out: {errors}"
    assert len(successes) == 12
    assert cluster.kbs_tee.rotation_count >= 3  # 初始 + 2 次轮换

    # 2. 扩容节点 node-3 正常分担流量
    handled_nodes = {r["handled_by_node"] for r in successes}
    assert "node-3" in handled_nodes

    # 3. 宽限期结束后销毁旧密钥，确认旧密钥已从 Worker 内存中清零移除
    cluster.kbs_tee.evict_expired_key(old_k1)
    for w in cluster.workers:
        assert old_k1 not in w.active_key_ids()
        assert w.zeroized_secrets_count > 0


# ==============================================================================
# 场景 6：模式 A 定向路由与节点下线自动重选 + 重加密重试
# ==============================================================================
def test_scenario_6_single_node_failover_and_reencrypt():
    cluster = build_demo_cluster(arch_mode="single_node")
    cluster.sdk.attest_node("node-1")
    cluster.sdk.attest_node("node-2")

    # 模拟缩容/故障：杀掉 node-1
    cluster.workers[0].alive = False

    # 验证直接请求 node-1 时，Ingress LB 返回特定错误码 TARGET_NODE_UNAVAILABLE (503)
    with pytest.raises(IngressError) as exc_info:
        cluster.ingress_lb.get_attestation(
            nonce_b64=base64.b64encode(os.urandom(32)).decode("ascii"),
            node_id="node-1",
        )
    assert exc_info.value.status_code == 503
    assert exc_info.value.error_code == "TARGET_NODE_UNAVAILABLE"

    # 客户端优先选 node-1 -> 收到 TARGET_NODE_UNAVAILABLE -> 自动切换至本地已验签的 node-2 重新 HPKE 加密并成功
    frame = cluster.glasses.capture_and_transmit_over_ble("测试节点下线自动切换重加密")
    resp = cluster.sdk.send_voice_from_glasses(frame, session_id="sess_failover", preferred_node_id="node-1")
    assert resp["handled_by_node"] == "node-2"
    assert resp["failover_attempts"] == 1
    assert "自动切换重加密" in resp["reply"]


# ==============================================================================
# 场景 7：加密销毁（Crypto-shredding）
# ==============================================================================
def test_scenario_7_crypto_shredding():
    cluster = build_demo_cluster(arch_mode="kbs_cluster")
    cluster.sdk.attest_cluster()

    # 1. 写入一条敏感记忆
    frame1 = cluster.glasses.capture_and_transmit_over_ble("我的银行卡备用暗号是 9527")
    resp1 = cluster.sdk.send_voice_from_glasses(frame1, session_id="sess_shred_1")
    mem_id = resp1["memory_id"]

    # 2. 执行加密销毁：销毁 DB 中的 Wrapped_DEK，但保留历史快照中的 Ciphertext_Mem
    shredded = cluster.untrusted_db.shred_memory(mem_id)
    assert shredded is True

    rec = cluster.untrusted_db.get_memory(mem_id)
    assert rec is not None
    assert rec.ciphertext_mem != ""  # 冷备/快照中的密文依然保留
    assert rec.wrapped_dek is None
    assert rec.dek_nonce is None

    # 3. 即便持有用户真实的 MK_user，也无法再解封恢复该条历史记忆
    mk_user_buf = cluster.sdk.secure_enclave.unwrap_mk_user()
    try:
        with pytest.raises(ValueError, match="Crypto-shredded"):
            envelope_decrypt_memory(
                rec.ciphertext_mem,
                rec.mem_nonce,
                rec.wrapped_dek,
                rec.dek_nonce,
                mk_user_buf,
            )
    finally:
        zeroize(mk_user_buf)

    # 4. 后续业务请求也无法恢复已销毁的历史记忆
    frame2 = cluster.glasses.capture_and_transmit_over_ble("我之前的暗号是什么？")
    resp2 = cluster.sdk.send_voice_from_glasses(frame2, session_id="sess_shred_2")
    assert resp2["history_count"] == 0
    assert "9527" not in resp2["reply"]
