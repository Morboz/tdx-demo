#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Phase 3: 部署 2 节点 Intel TDX kbs_cluster 集群 + 多节点轮询 Cloud Run OHTTP Relay
#   - worker-1 (even-privacy-tdx-vm-1) & worker-2 (even-privacy-tdx-vm-2)
#   - 两个节点均在 ARCH_MODE=kbs_cluster 下通过硬件证明向 Cloud KMS 解封同一份 SK_cluster
#   - Cloud Run OHTTP Relay 配置 UPSTREAM_TDX_URLS 轮询双节点并支持故障自动转移
# ==============================================================================
PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-c}"
REPO_NAME="${REPO_NAME:-tdx-demo-repo}"
IMAGE_NAME="${IMAGE_NAME:-even-privacy-tdx}"
SA_NAME="${SA_NAME:-tdx-demo-sa}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
RELAY_SERVICE="${RELAY_SERVICE:-even-ohttp-relay}"

KMS_KEY_NAME="${KMS_KEY_NAME:-}"
KMS_WIF_AUDIENCE="${KMS_WIF_AUDIENCE:-}"
IMAGE_URI="${IMAGE_URI:-${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${IMAGE_NAME}:latest}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "ERROR: 请先设置 PROJECT_ID"
  exit 1
fi
if [[ -z "${KMS_KEY_NAME}" || -z "${KMS_WIF_AUDIENCE}" ]]; then
  echo "ERROR: 请先运行 setup_kms_wif.sh 并传入 KMS_KEY_NAME 与 KMS_WIF_AUDIENCE"
  exit 1
fi

echo ">>> [1/3] 确保防火墙规则 allow-even-privacy-8080 存在..."
if ! gcloud compute firewall-rules describe allow-even-privacy-8080 --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute firewall-rules create allow-even-privacy-8080 \
    --project="${PROJECT_ID}" \
    --allow=tcp:8080 \
    --target-tags=even-privacy-tdx \
    --description="Allow HTTPS/HTTP traffic to Even Privacy TDX Demo port 8080"
fi

launch_worker() {
  local idx="$1"
  local vm_name="even-privacy-tdx-vm-${idx}"
  local node_id="gcp-tdx-worker-${idx}"

  if gcloud compute instances describe "${vm_name}" --zone="${ZONE}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo ">>> 删除旧节点 ${vm_name}..."
    gcloud compute instances delete "${vm_name}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet
  fi

  echo ">>> 启动 Intel TDX Confidential Space 节点 ${vm_name} (NODE_ID=${node_id})..."
  gcloud compute instances create "${vm_name}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --machine-type=c3-standard-4 \
    --confidential-compute-type=TDX \
    --maintenance-policy=TERMINATE \
    --shielded-secure-boot \
    --scopes=cloud-platform \
    --service-account="${SA_EMAIL}" \
    --tags=even-privacy-tdx \
    --image-project=confidential-space-images \
    --image-family=confidential-space \
    --metadata="\
tee-image-reference=${IMAGE_URI},\
tee-env-ARCH_MODE=kbs_cluster,\
tee-env-NODE_ID=${node_id},\
tee-env-DB_BACKEND=firestore,\
tee-env-GCP_PROJECT=${PROJECT_ID},\
tee-env-FIRESTORE_COLLECTION=even_untrusted_memories,\
tee-env-KBS_FIRESTORE_COLLECTION=even_kbs_cluster_keys,\
tee-env-KMS_KEY_NAME=${KMS_KEY_NAME},\
tee-env-KMS_WIF_AUDIENCE=${KMS_WIF_AUDIENCE},\
tee-env-ENABLE_ADMIN_ENDPOINTS=false"
}

echo ">>> [2/3] 启动双节点 TDX kbs_cluster 集群..."
launch_worker 1
launch_worker 2

IP1="$(gcloud compute instances describe even-privacy-tdx-vm-1 --zone="${ZONE}" --project="${PROJECT_ID}" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')"
IP2="$(gcloud compute instances describe even-privacy-tdx-vm-2 --zone="${ZONE}" --project="${PROJECT_ID}" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')"
UPSTREAM_URLS="http://${IP1}:8080,http://${IP2}:8080"

echo ">>> [3/3] 重新构建并部署 Cloud Run OHTTP Relay 指向双节点轮询 (${UPSTREAM_URLS})..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ID="${PROJECT_ID}" \
REGION="${REGION}" \
RELAY_SERVICE="${RELAY_SERVICE}" \
UPSTREAM_TDX_URLS="${UPSTREAM_URLS}" \
  "${SCRIPT_DIR}/deploy_relay.sh"

RELAY_URL="$(gcloud run services describe "${RELAY_SERVICE}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"

echo ""
echo "============================================================"
echo "Phase 3 双节点 TDX kbs_cluster 集群部署完成！"
echo "  Worker-1:  http://${IP1}:8080  (gcp-tdx-worker-1)"
echo "  Worker-2:  http://${IP2}:8080  (gcp-tdx-worker-2)"
echo "  Relay URL: ${RELAY_URL}  (Round-Robin + Auto-Failover)"
echo ""
echo "等待 ~90 秒两台 TDX VM 拉取镜像并通过 KMS 硬件证明解封 SK_cluster 后运行："
echo "  PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py \\"
echo "    --url ${RELAY_URL} \\"
echo "    --via-relay \\"
echo "    --tuf-repo ./tuf_repo"
echo ""
echo "测完务必运行 cleanup_gcp.sh 同时销毁两台 TDX VM 停表计费！"
echo "============================================================"
