#!/usr/bin/env python3
from __future__ import annotations

import os
import sys

from cluster_env import build_demo_cluster


def run_mode_demo(arch_mode: str) -> None:
    print(f"\n==================== ARCH_MODE={arch_mode} ====================")
    cluster = build_demo_cluster(arch_mode=arch_mode)  # type: ignore[arg-type]

    print("[1] 端侧 4 层 Fail-Closed 远程证明校验...")
    if arch_mode == "kbs_cluster":
        vk = cluster.sdk.attest_cluster()
        print(f"    PASS: 获得集群共享公钥 key_id={vk.key_id}, expires_at={vk.expires_at}")
    else:
        vk1 = cluster.sdk.attest_node("node-1")
        vk2 = cluster.sdk.attest_node("node-2")
        print(f"    PASS: 已验签 node-1 ({vk1.key_id}) 和 node-2 ({vk2.key_id})")

    print("[2] Even G2 眼镜采集语音 -> BLE 5.4 加密传输 -> 眼镜本地清零...")
    utterance_1 = "帮我记一下，明天下午三点和产品评审光波导功耗"
    ble_frame_1 = cluster.glasses.capture_and_transmit_over_ble(utterance_1)
    assert len(cluster.glasses.local_storage) == 0

    print("[3] 手机 SDK HPKE 加密 -> OHTTP Relay 剥离 IP -> LB -> Tier 1 TEE -> Mutual RA-TLS -> Tier 2 GPU...")
    resp_1 = cluster.sdk.send_voice_from_glasses(ble_frame_1, session_id="sess_001")
    print(f"    回复: {resp_1['reply']}")
    print(f"    处理节点: Tier1={resp_1['tier1_node']} / Tier2={resp_1['tier2_node']} | memory_id={resp_1['memory_id']}")

    print("[4] 检查不可信外部 DB（零明文验证）...")
    raw_db = cluster.untrusted_db.dump_all_raw_text()
    assert "光波导功耗" not in raw_db and "usr_opaque_token_123" not in raw_db
    print("    PASS: 外部 DB 中仅含 Ciphertext_Mem 与 Wrapped_DEK，零明文泄露！")

    print("[5] 二次语音请求（验证从 DB 拉取密文并临时用 MK_user 解封历史记忆）...")
    ble_frame_2 = cluster.glasses.capture_and_transmit_over_ble("明天下午三点我有什么安排？")
    resp_2 = cluster.sdk.send_voice_from_glasses(ble_frame_2, session_id="sess_002")
    print(f"    回复: {resp_2['reply']} (读取历史记忆数: {resp_2['history_count']})")

    print("[6] 验证 OHTTP Relay 剥离客户端 IP...")
    lb_headers = cluster.ingress_lb.observed_headers_log[-1]
    assert "X-Forwarded-For" not in lb_headers
    print(f"    PASS: Ingress LB 仅见匿名头: {list(lb_headers.keys())}")


def main() -> None:
    mode = os.environ.get("ARCH_MODE", "both")
    if mode == "both":
        run_mode_demo("single_node")
        run_mode_demo("kbs_cluster")
    elif mode in ("single_node", "kbs_cluster"):
        run_mode_demo(mode)
    else:
        print(f"不支持的 ARCH_MODE={mode}，请使用 single_node / kbs_cluster / both")
        sys.exit(1)


if __name__ == "__main__":
    main()
