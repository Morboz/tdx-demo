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
IMAGE_FAMILY="${IMAGE_FAMILY:-confidential-space-debug}"
ARCH_MODE="${ARCH_MODE:-kbs_cluster}"
BUILD_MODE="${BUILD_MODE:-docker}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID，例如: export PROJECT_ID=your-gcp-project-id"
  exit 1
fi

SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${IMAGE_NAME}:latest"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${SCRIPT_DIR}/.."

echo ">>> 项目: ${PROJECT_ID} | 可用区: ${ZONE} | 镜像系列: ${IMAGE_FAMILY} | ARCH_MODE: ${ARCH_MODE}"

echo ">>> [1/6] 启用所需 GCP API..."
gcloud services enable \
  compute.googleapis.com \
  confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com \
  logging.googleapis.com \
  --project="${PROJECT_ID}"

echo ">>> [2/6] 确保工作负载服务账号及最小权限存在 (${SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TDX Confidential Space Demo SA" \
    --project="${PROJECT_ID}"
fi

for ROLE in \
  "roles/confidentialcomputing.workloadUser" \
  "roles/artifactregistry.reader" \
  "roles/logging.logWriter"; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="${ROLE}" \
    --quiet >/dev/null
done

echo ">>> [3/6] 确保 Artifact Registry 仓库存在 (${REPO_NAME})..."
if ! gcloud artifacts repositories describe "${REPO_NAME}" \
  --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${REPO_NAME}" \
    --repository-format=docker \
    --location="${REGION}" \
    --project="${PROJECT_ID}"
fi

echo ">>> [4/6] 构建并推送 linux/amd64 镜像 (${IMAGE_URI})..."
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

IMAGE_DIGEST=$(gcloud artifacts docker images describe "${IMAGE_URI}" \
  --project="${PROJECT_ID}" \
  --format='value(image_summary.digest)')
echo ">>> 镜像 Digest: ${IMAGE_DIGEST}"

echo ">>> [5/6] 配置防火墙规则（放行 8080 端口）..."
if ! gcloud compute firewall-rules describe allow-even-privacy-8080 \
  --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud compute firewall-rules create allow-even-privacy-8080 \
    --network=default \
    --allow=tcp:8080 \
    --target-tags=even-privacy-tdx \
    --source-ranges=0.0.0.0/0 \
    --project="${PROJECT_ID}"
fi

echo ">>> [6/6] 创建 Intel TDX Confidential Space VM (${INSTANCE_NAME})..."
gcloud compute instances create "${INSTANCE_NAME}" \
  --confidential-compute-type=TDX \
  --machine-type="${MACHINE_TYPE}" \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot \
  --image-project=confidential-space-images \
  --image-family="${IMAGE_FAMILY}" \
  --metadata="^~^tee-image-reference=${IMAGE_URI}~tee-container-log-redirect=true~tee-env-ARCH_MODE=${ARCH_MODE}" \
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
echo "部署完成！请等待约 60-90 秒让 Confidential Space 拉取并启动容器。"
echo "VM 外部 IP   : ${EXTERNAL_IP}"
echo "镜像 Digest  : ${IMAGE_DIGEST}"
echo ""
echo "1. 观察 TDX 串口启动与证明日志:"
echo "   gcloud compute instances get-serial-port-output ${INSTANCE_NAME} --zone=${ZONE} --project=${PROJECT_ID}"
echo ""
echo "2. 在本机执行端云全链路密态验收:"
if [[ "${IMAGE_FAMILY}" == "confidential-space-debug" ]]; then
  echo "   PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py --url http://${EXTERNAL_IP}:8080 --expected-digest ${IMAGE_DIGEST} --allow-debug"
else
  echo "   PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py --url http://${EXTERNAL_IP}:8080 --expected-digest ${IMAGE_DIGEST}"
fi
echo ""
echo "3. 体验完成后清理资源:"
echo "   ./gcp_cloud/cleanup_gcp.sh"
echo "============================================================"
