# GCP Intel TDX Confidential Space 极简体验 Demo

在 GCP Confidential Space (Intel TDX) 上部署一个零外部依赖的 Python 业务镜像，完整体验 **TDX 启动 → 远程证明令牌生成 → 本地验证方密码学验签与度量值校验** 闭环。

## 目录结构

- `workload/server.py`：运行在 TDX Confidential Space 内的极简 HTTP 服务，通过 Unix Socket `/run/container_launcher/teeserver.sock` 向 Launcher 请求 Google Cloud Attestation OIDC JWT 令牌。
- `workload/Dockerfile`：构建业务镜像，包含 `tee.launch_policy.log_redirect=always` 启动策略标签。
- `verifier/verify.py`：本地验证方（Relying Party）脚本，生成随机 `nonce` 发起请求，拉取 Google JWKS 验签并校验 `hwmodel=GCP_INTEL_TDX`、`secboot`、`dbgstat` 和容器 `image_digest`。
- `scripts/deploy.sh`：一键启用 API、创建 Service Account 与 Artifact Registry、构建推送 `linux/amd64` 镜像并启动 `c3-standard-4` TDX VM。
- `scripts/cleanup.sh`：清理 VM 与防火墙规则，避免产生闲置费用。

## 快速开始

### 1. 准备本地环境

确保已登录 `gcloud` 并安装了 `docker`（若不想在本地构建，部署时可指定 `BUILD_MODE=cloudbuild`）：

```bash
gcloud auth login
export PROJECT_ID="你的-gcp-project-id"
```

### 2. 部署到 Intel TDX Confidential Space

默认使用 `confidential-space-debug` 镜像方便观察串口日志；若想体验严格生产态（`dbgstat=disabled-since-boot`），可加 `IMAGE_FAMILY=confidential-space`：

```bash
./scripts/deploy.sh
# 若无本地 Docker，可改用云端构建：
# BUILD_MODE=cloudbuild ./scripts/deploy.sh
```

### 3. 观察 TDX 与容器启动过程

部署完成后等待约 60–90 秒，查看串口日志中的 Launcher 证明与容器启动自检输出：

```bash
gcloud compute instances get-serial-port-output tdx-demo-vm --zone=us-central1-c --project=$PROJECT_ID
```

### 4. 执行本地远程证明验证

```bash
python3 -m pip install -r verifier/requirements.txt
python3 verifier/verify.py \
  --url "http://<VM_EXTERNAL_IP>:8080" \
  --expected-digest "<deploy.sh 输出的 sha256:...>" \
  --allow-debug
```

若使用生产镜像（`IMAGE_FAMILY=confidential-space`），去掉 `--allow-debug` 即可严格校验 `dbgstat == "disabled-since-boot"`。

### 5. 清理资源

```bash
./scripts/cleanup.sh
```
