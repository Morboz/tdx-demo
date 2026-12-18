#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-c}"
REPO_NAME="${REPO_NAME:-tdx-demo-repo}"
IMAGE_NAME="${IMAGE_NAME:-even-privacy-tdx}"
SA_NAME="${SA_NAME:-tdx-demo-sa}"
INSTANCE_NAME="${INSTANCE_NAME:-even-privacy-tdx-vm}"
MACHINE_TYPE="${MACHINE_TYPE:-c3-standard-4}"
# Phase 1 生产默认：confidential-space (dbgstat=disabled-since-boot) + single_node + Firestore 免费层
IMAGE_FAMILY="${IMAGE_FAMILY:-confidential-space}"
ARCH_MODE="${ARCH_MODE:-single_node}"
DB_BACKEND="${DB_BACKEND:-firestore}"
FIRESTORE_COLLECTION="${FIRESTORE_COLLECTION:-even_untrusted_memories}"
ENABLE_ADMIN_ENDPOINTS="${ENABLE_ADMIN_ENDPOINTS:-false}"
BUILD_MODE="${BUILD_MODE:-docker}"
# 若已通过 GitHub Actions + Cosign 签名推送镜像，可直接传 IMAGE_URI 跳过本地构建
SKIP_BUILD="${SKIP_BUILD:-false}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID，例如: export PROJECT_ID=your-gcp-project-id"
  exit 1
fi

SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
IMAGE_URI="${IMAGE_URI:-${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${IMAGE_NAME}:latest}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${SCRIPT_DIR}/.."

echo ">>> 项目: ${PROJECT_ID} | 可用区: ${ZONE} | 镜像系列: ${IMAGE_FAMILY}"
echo ">>> ARCH_MODE: ${ARCH_MODE} | DB_BACKEND: ${DB_BACKEND} | ADMIN_ENDPOINTS: ${ENABLE_ADMIN_ENDPOINTS}"

echo ">>> [1/7] 启用所需 GCP API..."
gcloud services enable \
  compute.googleapis.com \
  confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com \
  firestore.googleapis.com \
  logging.googleapis.com \
  --project="${PROJECT_ID}"

echo ">>> [2/7] 确保工作负载服务账号及最小权限存在 (${SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TDX Confidential Space Demo SA" \
    --project="${PROJECT_ID}"
fi

for ROLE in \
  "roles/confidentialcomputing.workloadUser" \
  "roles/artifactregistry.reader" \
  "roles/datastore.user" \
  "roles/logging.logWriter"; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="${ROLE}" \
    --quiet >/dev/null
done

if [[ "${DB_BACKEND}" == "firestore" ]]; then
  echo ">>> [3/7] 确保默认 Firestore Native 数据库存在（享有永久免费额度）..."
  if ! gcloud firestore databases describe --database="(default)" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud firestore databases create \
      --database="(default)" \
      --location="${REGION}" \
      --type=firestore-native \
      --project="${PROJECT_ID}"
  fi
else
  echo ">>> [3/7] 跳过 Firestore 初始化 (DB_BACKEND=${DB_BACKEND})"
fi

echo ">>> [4/7] 确保 Artifact Registry 仓库与 2 版本保留策略存在（控制在 0.5 GiB 免费额度内）..."
if ! gcloud artifacts repositories describe "${REPO_NAME}" \
  --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${REPO_NAME}" \
    --repository-format=docker \
    --location="${REGION}" \
    --project="${PROJECT_ID}"
fi

POLICY_FILE="$(mktemp)"
cat > "${POLICY_FILE}" <<'EOF'
[
  {
    "name": "keep-latest-2-versions",
    "action": {"type": "Keep"},
    "mostRecentVersions": {"keepCount": 2}
  }
]
EOF
gcloud artifacts repositories set-cleanup-policies "${REPO_NAME}" \
  --location="${REGION}" \
  --project="${PROJECT_ID}" \
  --policy="${POLICY_FILE}" \
  --no-dry-run >/dev/null 2>&1 || true
rm -f "${POLICY_FILE}"

if [[ "${SKIP_BUILD}" != "true" ]]; then
  echo ">>> [5/7] 构建并推送 linux/amd64 镜像 (${IMAGE_URI})..."
  if [[ "${BUILD_MODE}" == "cloudbuild" ]]; then
    gcloud services enable cloudbuild.googleapis.com --project="${PROJECT_ID}"
    cp "${SCRIPT_DIR}/Dockerfile" "${PROJECT_ROOT}/Dockerfile"
    trap 'rm -f "${PROJECT_ROOT}/Dockerfile"' EXIT
    gcloud builds submit "${PROJECT_ROOT}" \
      --tag="${IMAGE_URI}" \
      --project="${PROJECT_ID}" \
      --quiet
  else
    gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
    docker build --platform linux/amd64 -f "${SCRIPT_DIR}/Dockerfile" -t "${IMAGE_URI}" "${PROJECT_ROOT}"
    docker push "${IMAGE_URI}"
  fi
else
  echo ">>> [5/7] 跳过构建，直接使用已签名镜像: ${IMAGE_URI}"
fi

IMAGE_DIGEST=$(gcloud artifacts docker images describe "${IMAGE_URI}" \
  --project="${PROJECT_ID}" \
  --format='value(image_summary.digest)')
echo ">>> 镜像 Digest: ${IMAGE_DIGEST}"

echo ">>> [6/7] 配置防火墙规则（放行 8080 端口）..."
if ! gcloud compute firewall-rules describe allow-even-privacy-8080 \
  --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute firewall-rules create allow-even-privacy-8080 \
    --network=default \
    --allow=tcp:8080 \
    --target-tags=even-privacy-tdx \
    --source-ranges=0.0.0.0/0 \
    --project="${PROJECT_ID}"
fi

echo ">>> [7/7] 创建 Intel TDX Confidential Space VM (${INSTANCE_NAME})..."
METADATA="tee-image-reference=${IMAGE_URI}"
METADATA="${METADATA}~tee-env-ARCH_MODE=${ARCH_MODE}"
METADATA="${METADATA}~tee-env-DB_BACKEND=${DB_BACKEND}"
METADATA="${METADATA}~tee-env-GCP_PROJECT=${PROJECT_ID}"
METADATA="${METADATA}~tee-env-FIRESTORE_COLLECTION=${FIRESTORE_COLLECTION}"
METADATA="${METADATA}~tee-env-ENABLE_ADMIN_ENDPOINTS=${ENABLE_ADMIN_ENDPOINTS}"

# 仅在显式使用 debug 镜像时才开启容器日志重定向
if [[ "${IMAGE_FAMILY}" == "confidential-space-debug" ]]; then
  METADATA="${METADATA}~tee-container-log-redirect=true"
fi

gcloud compute instances create "${INSTANCE_NAME}" \
  --confidential-compute-type=TDX \
  --machine-type="${MACHINE_TYPE}" \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot \
  --image-project=confidential-space-images \
  --image-family="${IMAGE_FAMILY}" \
  --metadata="^~^${METADATA}" \
  --service-account="${SA_EMAIL}" \
  --scopes=cloud-platform \
  --tags=even-privacy-tdx \
  --zone="${ZONE}" \
  --project="${PROJECT_ID}"

EXTERNAL_IP=$(gcloud compute instances describe "${INSTANCE_NAME}" \
  --zone="${ZONE}" \
  --project="${PROJECT_ID}" \
  --format='get(networkInterfaces[0].accessConfigs[0].natIP)')

echo ""
echo "============================================================"
echo "Phase 1 部署完成！请等待约 60-90 秒让 Confidential Space 拉取并启动容器。"
echo "VM 外部 IP   : ${EXTERNAL_IP}"
echo "镜像系列     : ${IMAGE_FAMILY}"
echo "镜像 Digest  : ${IMAGE_DIGEST}"
echo "外部密文库   : ${DB_BACKEND} (collection=${FIRESTORE_COLLECTION})"
echo ""
echo "1. 本机执行端云全链路密态验收:"
if [[ "${IMAGE_FAMILY}" == "confidential-space-debug" ]]; then
  echo "   PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py --url http://${EXTERNAL_IP}:8080 --expected-digest ${IMAGE_DIGEST} --allow-debug"
else
  echo "   PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py --url http://${EXTERNAL_IP}:8080 --expected-digest ${IMAGE_DIGEST}"
fi
echo ""
echo "2. 如镜像已由 GitHub Actions + Cosign 写入公共 Rekor，可追加透明日志验签:"
echo "   PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py --url http://${EXTERNAL_IP}:8080 --expected-digest ${IMAGE_DIGEST} --verify-rekor --oidc-san-regex '^https://github\.com/<你的GitHub组织或用户名>/'"
echo ""
echo "3. 观察外部 Firestore 密文记录（确认零明文）:"
echo "   打开 GCP Console -> Firestore -> 集合 ${FIRESTORE_COLLECTION}"
echo ""
echo "4. 演示完毕立即销毁 VM（避免持续按小时计费）:"
echo "   ./gcp_cloud/cleanup_gcp.sh"
echo "============================================================"
