#!/usr/bin/env bash
# Phase 4: 部署 GCP Confidential Space GPU (Intel TDX + 1x NVIDIA H100 80GB CC) Spot VM
# 严格遵循 GCP 官方 Confidential Space GPU 规范：
#   - 机型: a3-highgpu-1g（Spot 预配，需 Compute Engine PREEMPTIBLE_NVIDIA_H100_GPUS 配额 >= 1）
#   - 支持 Zone: us-central1-a / us-east5-a / europe-west4-c（默认 us-central1-a）
#   - 必须开启 tee-install-gpu-driver=true 与 --boot-disk-size=50G
#   - 必须调大 tee-dev-shm-size-kb=4194304 (4 GiB) 以便在加密内存 tmpfs 中流式解密 GGUF 权重
#   - 强制开启 REQUIRE_GPU_CC=true：启动校验 H100 CC 模式为 ON，否则 Fail-Closed 拒绝启动
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-a}"
REPO_NAME="${REPO_NAME:-tdx-demo-repo}"
IMAGE_NAME="${IMAGE_NAME:-even-privacy-tdx-gpu}"
INSTANCE_NAME="${INSTANCE_NAME:-even-privacy-gpu-cc-vm}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-even-tdx-workload-sa@${PROJECT_ID}.iam.gserviceaccount.com}"

# 必填：外部加密模型清单 URI 与期望明文 SHA-256（来自 model_publish.py）
MODEL_MANIFEST_URI="${MODEL_MANIFEST_URI:-}"
EXPECTED_MODEL_SHA256="${EXPECTED_MODEL_SHA256:-}"
KMS_KEY_NAME="${KMS_KEY_NAME:-}"
KMS_WIF_AUDIENCE="${KMS_WIF_AUDIENCE:-}"
IMAGE_REF="${IMAGE_REF:-}"
DEV_SHM_KB="${DEV_SHM_KB:-4194304}"  # 默认 4 GiB RAM tmpfs

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID"
  exit 1
fi
if [[ -z "${MODEL_MANIFEST_URI}" || -z "${EXPECTED_MODEL_SHA256}" ]]; then
  echo "请先设置 MODEL_MANIFEST_URI 与 EXPECTED_MODEL_SHA256（使用 gcp_cloud/model_publish.py 加密上传 GGUF 模型后获取）"
  exit 1
fi
if [[ -z "${KMS_KEY_NAME}" || -z "${KMS_WIF_AUDIENCE}" ]]; then
  echo "请先设置 KMS_KEY_NAME 与 KMS_WIF_AUDIENCE（来自 gcp_cloud/setup_kms_policy.sh）"
  exit 1
fi
if [[ -z "${IMAGE_REF}" ]]; then
  IMAGE_REF="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${IMAGE_NAME}:latest"
fi

echo "================================================================"
echo "Phase 4: 启动 GCP Intel TDX + NVIDIA H100 80GB Confidential GPU"
echo "  VM Name:      ${INSTANCE_NAME} (a3-highgpu-1g, Spot)"
echo "  Zone:         ${ZONE}"
echo "  Image:        ${IMAGE_REF}"
echo "  Model URI:    ${MODEL_MANIFEST_URI}"
echo "  Model SHA256: ${EXPECTED_MODEL_SHA256}"
echo "  /dev/shm:     ${DEV_SHM_KB} KB (RAM-only tmpfs)"
echo "================================================================"

if ! gcloud compute firewall-rules describe allow-even-privacy-8080 --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute firewall-rules create allow-even-privacy-8080 \
    --project="${PROJECT_ID}" \
    --allow=tcp:8080 \
    --target-tags=even-privacy-tdx
fi

gcloud compute instances create "${INSTANCE_NAME}" \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --machine-type=a3-highgpu-1g \
  --provisioning-model=SPOT \
  --instance-termination-action=STOP \
  --confidential-compute-type=TDX \
  --shielded-secure-boot \
  --maintenance-policy=TERMINATE \
  --boot-disk-size=50G \
  --scopes=cloud-platform \
  --service-account="${SERVICE_ACCOUNT}" \
  --tags=even-privacy-tdx \
  --image-project=confidential-space-images \
  --image-family=confidential-space \
  --metadata="^~^tee-image-reference=${IMAGE_REF}~tee-install-gpu-driver=true~tee-dev-shm-size-kb=${DEV_SHM_KB}~tee-container-log-redirect=false~tee-env-ARCH_MODE=kbs_cluster~tee-env-NODE_ID=gcp-h100-cc-worker-1~tee-env-DB_BACKEND=firestore~tee-env-GCP_PROJECT=${PROJECT_ID}~tee-env-KMS_KEY_NAME=${KMS_KEY_NAME}~tee-env-KMS_WIF_AUDIENCE=${KMS_WIF_AUDIENCE}~tee-env-LLM_BACKEND=llama_cpp~tee-env-MODEL_MANIFEST_URI=${MODEL_MANIFEST_URI}~tee-env-EXPECTED_MODEL_SHA256=${EXPECTED_MODEL_SHA256}~tee-env-REQUIRE_GPU_CC=true~tee-env-RAG_TOP_K=3"

EXTERNAL_IP=$(gcloud compute instances describe "${INSTANCE_NAME}" \
  --zone="${ZONE}" --project="${PROJECT_ID}" \
  --format='get(networkInterfaces[0].accessConfigs[0].natIP)')

echo ""
echo ">>> Confidential GPU VM 已创建: http://${EXTERNAL_IP}:8080"
echo ">>> 首次拉取 CUDA 镜像 + 安装 H100 CC 驱动 + 解密模型约需 3~5 分钟。"
echo ">>> 测试完成后请立即执行清理避免产生费用: bash gcp_cloud/cleanup_gcp.sh"
