"""Phase 4 端到端验收测试：
  1. 外部加密模型托管（Model Vault）：4 MiB 分块 AES-256-GCM 加密 + Cloud KMS 硬件证明解封 DEK_model +
     RAM tmpfs 流式解密 + SHA-256 完整性校验 + 篡改密文/哈希不匹配 Fail-Closed 阻断 + shutdown 零覆写清理。
  2. TDX 机密内存密态向量 RAG：文本+向量联合装入信封加密落盘（外部 DB 零明文向量泄露）+
     多记忆余弦相似度 Top-K 精准召回 + 兼容 Phase 1-3 旧版明文字符串记忆 + 碎钥同步销毁文本与向量。
  3. GPU CC 硬件强门禁（REQUIRE_GPU_CC=true）：当 GPU CC 非 ON（如 CPU-only 或 CC=OFF）时启动阶段立刻 Fail-Closed 拒绝；
     当 GPU CC=ON 时正常加载加密模型并通过 `/health`、`/v1/metrics`、`/v1/voice` 透出非 PII 推理元数据。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from crypto_core.hpke import decrypt_response, hpke_seal
from gcp_cloud.confidential_llm import GpuCcStatus
from gcp_cloud.encrypted_rag import (
    compute_bilingual_embedding,
    cosine_similarity,
    pack_memory_with_embedding,
    rank_decrypted_memories,
    unpack_memory_with_embedding,
)
from gcp_cloud.kms_kbs import LocalAesGcmKmsCipher
from gcp_cloud.model_vault import AttestedModelLoader, encrypt_model_file
from gcp_cloud.server import CloudTeeState, create_app
from proto.schemas import EncryptedVoiceEnvelope, HpkePlaintextPayload, HpkeShredPayload
from services.untrusted_db.service import UntrustedCiphertextDB


def _fake_token_fetcher(audience: str, nonces: list[str]) -> str:
    return "header.payload.sig"


def _send_voice(
    client: TestClient,
    kid: str,
    pk_raw: bytes,
    account_token: str,
    mk_user: bytes | None,
    text: str,
    session_id: str,
) -> dict:
    payload = HpkePlaintextPayload(
        account_token=account_token,
        mk_user=base64.b64encode(mk_user).decode("ascii") if mk_user is not None else None,
        audio_text=text,
        session_id=session_id,
    )
    aad = f"key_id={kid};mode=single_node"
    enc, ct, resp_key = hpke_seal(pk_raw, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    r = client.post("/v1/voice", json=env.model_dump(), headers={"X-Key-ID": kid})
    assert r.status_code == 200, r.text
    enc_resp = r.json()
    plain = decrypt_response(resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"even-voice-response")
    return json.loads(plain.decode("utf-8"))


def _send_shred(
    client: TestClient,
    kid: str,
    pk_raw: bytes,
    account_token: str,
    memory_id: str,
) -> dict:
    payload = HpkeShredPayload(account_token=account_token, memory_id=memory_id)
    aad = f"key_id={kid};mode=single_node;op=shred"
    enc, ct, resp_key = hpke_seal(pk_raw, payload.model_dump_json().encode("utf-8"), aad=aad.encode("utf-8"))
    env = EncryptedVoiceEnvelope(
        enc=base64.b64encode(enc).decode("ascii"),
        ciphertext=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )
    r = client.post("/v1/memories/shred", json=env.model_dump(), headers={"X-Key-ID": kid})
    assert r.status_code == 200, r.text
    enc_resp = r.json()
    plain = decrypt_response(resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"even-shred-response")
    return json.loads(plain.decode("utf-8"))


def test_encrypted_model_vault_kms_unwrap_integrity_and_tamper_fail_closed(tmp_path: Path):
    """验证模型权重分块加密托管、KMS 解封流式解密到 RAM、篡改阻断与安全擦除。"""
    kms = LocalAesGcmKmsCipher()
    raw_weights = os.urandom(300_000)  # 模拟多 chunk 模型权重
    plain_path = tmp_path / "qwen2.5-3b-q4.gguf"
    plain_path.write_bytes(raw_weights)
    expected_sha = hashlib.sha256(raw_weights).hexdigest()

    enc_path = tmp_path / "qwen2.5-3b-q4.gguf.enc"
    manifest = encrypt_model_file(
        plaintext_path=plain_path,
        encrypted_out_path=enc_path,
        kms=kms,
        model_id="qwen2.5-3b-instruct-q4",
        encrypted_weights_uri=str(enc_path),
        chunk_size=64 * 1024,
    )
    manifest_path = tmp_path / "model_manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    # 1. 正常校验 + 解密加载
    loader = AttestedModelLoader(kms=kms, ram_dir=tmp_path / "ram_tmpfs")
    handle = loader.load_verified_model(str(manifest_path), expected_sha256=expected_sha)
    assert handle.model_id == "qwen2.5-3b-instruct-q4"
    assert handle.plaintext_sha256 == expected_sha
    assert handle.decrypted_bytes == len(raw_weights)
    assert handle.ram_path.read_bytes() == raw_weights

    # 2. 清理后解密文件被彻底擦除删除
    handle.cleanup()
    assert not handle.ram_path.exists()

    # 3. 期望 SHA-256 不匹配 -> Fail-Closed 阻断
    wrong_sha = "0" * 64
    with pytest.raises(RuntimeError, match="manifest SHA-256"):
        loader.load_verified_model(str(manifest_path), expected_sha256=wrong_sha)

    # 4. 密文被外部存储篡改哪怕 1 bit -> AES-GCM 认证标签立刻 Fail-Closed 阻断且不留残余文件
    tampered = bytearray(enc_path.read_bytes())
    tampered[-10] ^= 0xFF
    enc_path.write_bytes(bytes(tampered))
    with pytest.raises(RuntimeError, match="AES-GCM auth tag failed"):
        loader.load_verified_model(str(manifest_path), expected_sha256=expected_sha)
    assert list((tmp_path / "ram_tmpfs").glob("*.gguf")) == []


def test_encrypted_vector_rag_ranking_backward_compat_and_shredding(tmp_path: Path):
    """验证密态向量 RAG 精准召回、零明文向量落盘、旧版 v1 记忆兼容以及碎钥销毁。"""
    # 单元测试：打包/解包与旧版 v1 兼容
    packed = pack_memory_with_embedding("用户记录：明天下午三点和产品评审光波导功耗")
    t_v2, e_v2 = unpack_memory_with_embedding(packed)
    assert "光波导功耗" in t_v2 and len(e_v2) == 256
    t_v1, e_v1 = unpack_memory_with_embedding("用户记录：旧版纯文本记忆")
    assert t_v1 == "用户记录：旧版纯文本记忆" and len(e_v1) == 256
    assert cosine_similarity(compute_bilingual_embedding("光波导功耗"), e_v2) > 0.3

    # 端到端 FastAPI Server 密态 RAG 验证
    db = UntrustedCiphertextDB(db_path=str(tmp_path / "rag.sqlite"))
    state = CloudTeeState(
        arch_mode="single_node",
        db_backend="sqlite",
        token_fetcher=_fake_token_fetcher,
        db_override=db,
        rag_top_k=2,
    )
    app = create_app(tee_state=state, enable_admin_endpoints=True, start_rotator=False)
    client = TestClient(app)
    kid, pk_raw, _, _ = state.get_active_key_info()
    mk_user = os.urandom(32)
    account = "usr_phase4_rag_001"

    # 写入 3 条不同主题记忆
    m_optics = _send_voice(client, kid, pk_raw, account, mk_user, "明天下午三点和产品团队评审光波导功耗指标", "s1")
    _send_voice(client, kid, pk_raw, account, mk_user, "周末去浦东世纪公园踢五人制足球", "s2")
    _send_voice(client, kid, pk_raw, account, mk_user, "周五晚上要给猫买冻干猫粮和猫砂", "s3")

    # 确认外部不可信 DB 中既没有明文文本，也没有明文 embedding 向量字段
    raw_dump = client.get("/admin/db-dump").json()
    raw_blob = json.dumps(raw_dump, ensure_ascii=False)
    assert "光波导" not in raw_blob
    assert "embedding" not in raw_blob
    assert "足球" not in raw_blob

    # 发起针对光波导的查询 -> 密态 RAG 应精准命中光波导记忆作为 Top-1（而不是最近的猫粮记忆！）
    q_res = _send_voice(client, kid, pk_raw, account, mk_user, "光波导功耗评审是什么时候？", "s4")
    assert q_res["rag_hits_count"] >= 1
    assert q_res["rag_top_score"] > 0.2
    assert "光波导" in q_res["reply"]
    assert "猫粮" not in q_res["reply"]

    # 对光波导记忆执行 Crypto-shredding -> 同时销毁文本与向量
    shred_out = _send_shred(client, kid, pk_raw, account, m_optics["memory_id"])
    assert shred_out["shredded"] is True

    # 再次验证 m_optics 已从 DB 解密池彻底消失（仅有后续写入记录，不再命中原记忆）
    remaining = db.list_memories(db.dump_raw_records()[0]["user_id_hash"])
    shredded_rec = [r for r in remaining if r.memory_id == m_optics["memory_id"]]
    assert shredded_rec == [] or shredded_rec[0].wrapped_dek is None


def test_gpu_cc_fail_closed_gate_and_attested_model_boot(tmp_path: Path):
    """验证 REQUIRE_GPU_CC=true 的硬件门禁与开机 KMS 解密模型全链路。"""
    db = UntrustedCiphertextDB(db_path=str(tmp_path / "gpu.sqlite"))

    # 1. GPU CC 未开启时，REQUIRE_GPU_CC=true 必须立刻 Fail-Closed 拒绝启动
    with pytest.raises(RuntimeError, match="Fail-Closed \\(GPU CC\\)"):
        CloudTeeState(
            arch_mode="single_node",
            db_backend="sqlite",
            token_fetcher=_fake_token_fetcher,
            db_override=db,
            require_gpu_cc=True,
            gpu_cc_probe=lambda: GpuCcStatus(False, "CPU_TDX_ONLY", "none", "none"),
        )

    with pytest.raises(RuntimeError, match="Fail-Closed \\(GPU CC\\)"):
        CloudTeeState(
            arch_mode="single_node",
            db_backend="sqlite",
            token_fetcher=_fake_token_fetcher,
            db_override=db,
            require_gpu_cc=True,
            gpu_cc_probe=lambda: GpuCcStatus(True, "OFF", "NVIDIA H100 80GB HBM3", "550.90"),
        )

    # 2. GPU CC=ON + 加密模型清单 -> 正常通过门禁并加载至 RAM tmpfs，关闭时自动零覆写
    kms = LocalAesGcmKmsCipher()
    plain_weights = b"GGUF-MOCK-WEIGHTS-" + os.urandom(4096)
    plain_path = tmp_path / "mini.gguf"
    plain_path.write_bytes(plain_weights)
    expected_sha = hashlib.sha256(plain_weights).hexdigest()
    enc_path = tmp_path / "mini.gguf.enc"
    manifest = encrypt_model_file(
        plaintext_path=plain_path,
        encrypted_out_path=enc_path,
        kms=kms,
        model_id="qwen2.5-0.5b-cc",
        encrypted_weights_uri=str(enc_path),
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    state = CloudTeeState(
        arch_mode="single_node",
        db_backend="sqlite",
        token_fetcher=_fake_token_fetcher,
        db_override=db,
        llm_backend="mock",
        model_manifest_uri=str(manifest_path),
        expected_model_sha256=expected_sha,
        require_gpu_cc=True,
        gpu_cc_probe=lambda: GpuCcStatus(True, "ON", "NVIDIA H100 80GB HBM3", "550.90"),
        model_kms=kms,
    )
    app = create_app(tee_state=state, start_rotator=False)
    client = TestClient(app)

    health = client.get("/health").json()
    assert health["gpu_cc_mode"] == "ON"
    assert health["gpu_name"] == "NVIDIA H100 80GB HBM3"
    assert health["model_id"] == "qwen2.5-0.5b-cc"
    assert health["model_sha256"] == expected_sha

    ram_file = state.llm_engine._handle.ram_path
    assert ram_file.exists()
    state.close()
    assert not ram_file.exists()
