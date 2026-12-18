# AI 眼镜端云隐私计算架构 Demo（单节点 & KBS+LB 横向扩展）

严格按照《AI 眼镜端云隐私计算架构 Demo 工程规格书》实现的端云全链路密态原型，同时支持 **模式 A（`single_node` / Apple PCC 模式）** 与 **模式 B（`kbs_cluster` / KBS TEE + 标准 LB 横向扩展）**。

## 目录结构

```text
even-privacy-demo/
├── proto/schemas.py              # 冻结的数据结构 (AttestationBundle, TUF, HPKE Payload, DB Schema)
├── crypto_core/
│   ├── hpke.py                   # 真实 RFC 9180 HPKE (X25519 + HKDF-SHA256 + AES-256-GCM) + zeroize
│   ├── quote.py                  # 真实 Chip Root CA -> PCK -> TDX Quote ECDSA 验签与 64B report_data
│   ├── merkle.py                 # 真实 RFC 6962 Merkle Tree 构造与离线包含证明重算
│   ├── sigstore.py               # 真实 Fulcio 10分钟短时效证书 (OIDC SAN/OID) + DSSE + Rekor Checkpoint
│   ├── tuf.py                    # 真实 TUF 2-of-3 门限签名链、防回滚、防冻结与应急吊销
│   └── envelope.py               # 真实 CSPRNG DEK + AES-256-GCM 应用层信封加密与加密销毁
├── services/
│   ├── pccs/service.py           # 内网 PCCS 证书与 TCB 缓存
│   ├── kms_verifier/service.py   # 护照模式 Verifier (签发 JWT) + 第三方 KMS (释放 K_model)
│   ├── kbs_tee/service.py        # 模式 B：KBS TEE 密钥代理 + 双密钥重叠期 (Dual-Key Overlap) 轮换
│   ├── relay_ohttp/service.py    # 第三方 OHTTP 中继（显式剥离客户端 IP、盲透传密文）
│   ├── ingress_lb/service.py     # 入口网关（模式 A 按 X-Target-Node-ID 定向；模式 B 轮询 + CDN）
│   ├── tier1_worker/service.py   # Tier 1 接入编排池（内存 key_ring、解封记忆、信封落盘与内存清零）
│   ├── tier2_gpu/service.py      # Tier 2 推理温池（启动领 K_model、Mutual RA-TLS、模拟 ASR+LLM）
│   └── untrusted_db/service.py   # 不可信外部 SQLite 密文 DB（仅存 Ciphertext_Mem + Wrapped_DEK）
├── client_sdk/
│   ├── glasses_sim.py            # Even G2 眼镜模拟（BLE 5.4 加密传输 + 本地立即丢弃）
│   ├── secure_enclave.py         # 手机安全芯片模拟（KEK_user 锁死、按需解封 MK_user）
│   └── privacy_sdk.py            # 手机隐私 SDK（4 层 Fail-Closed 校验链 + HPKE + 模式 A 故障转移）
├── cluster_env.py                # 双模式集群工厂（支持动态扩容 Tier 1 Worker）
├── demo_cli.py                   # 一键运行双模式全链路密态流转演示
└── tests/test_acceptance.py      # 7 个必过自动化验收与故障注入测试套件
```

## 快速运行与验收

```bash
cd /Users/fudata/work/tdx-demo/even-privacy-demo

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. 一键跑通全部 7 个自动化验收与故障注入场景
pytest -v tests/test_acceptance.py

# 2. 分别体验模式 A / 模式 B 端云全链路密态流转
ARCH_MODE=single_node python3 demo_cli.py
ARCH_MODE=kbs_cluster python3 demo_cli.py
```

## 架构图

端云全链路隐私计算架构网络拓扑（双端远程证明闭环：端侧前置校验 Fail-Closed + 云端机密计算 + 信任/密钥辅助平面），见 [docs/architecture-topology.svg](docs/architecture-topology.svg)。
