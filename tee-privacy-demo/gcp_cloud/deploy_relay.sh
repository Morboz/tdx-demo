#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Phase 2: 部署无状态 OHTTP Relay 到 GCP Cloud Run（永久免费额度 + 按需缩零 $0 闲置）
# ==============================================================================
PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
REPO_NAME="${REPO_NAME:-tdx-demo-repo}"
RELAY_SERVICE="${RELAY_SERVICE:-even-ohttp-relay}"
UPSTREAM_TDX_URL="${UPSTREAM_TDX_URL:-}"
UPSTREAM_TDX_URLS="${UPSTREAM_TDX_URLS:-}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "ERROR: 请先设置 PROJECT_ID，例如: export PROJECT_ID=project-64079295-eb8e-40f5-ac9"
  exit 1
fi
if [[ -z "${UPSTREAM_TDX_URL}" && -z "${UPSTREAM_TDX_URLS}" ]]; then
  echo "ERROR: 请传入上游 TDX VM 地址，例如: UPSTREAM_TDX_URL=http://<TDX_VM_IP>:8080 ./gcp_cloud/deploy_relay.sh"
  exit 1
fi

RELAY_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/${RELAY_SERVICE}:latest"

echo ">>> 项目: ${PROJECT_ID} | 区域: ${REGION} | 服务: ${RELAY_SERVICE}"
echo ">>> 上游 TDX: ${UPSTREAM_TDX_URLS:-${UPSTREAM_TDX_URL}}"

echo ">>> [1/3] 启用 Cloud Run 与 Cloud Build API..."
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  --project="${PROJECT_ID}"

echo ">>> [2/3] 构建 OHTTP Relay 轻量镜像 (${RELAY_IMAGE})..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cat > /tmp/cloudbuild-relay.yaml <<EOF
steps:
  - name: 'gcr.io/cloud-builders/docker'
    args: ['build', '-f', 'gcp_cloud/Dockerfile.relay', '-t', '${RELAY_IMAGE}', '.']
images:
  - '${RELAY_IMAGE}'
EOF
gcloud builds submit "${APP_ROOT}" \
  --config=/tmp/cloudbuild-relay.yaml \
  --project="${PROJECT_ID}"

echo ">>> [3/3] 部署到 Cloud Run（min-instances=0 零闲置成本）..."
if [[ -n "${UPSTREAM_TDX_URLS}" ]]; then
  ENV_ARG="^@^UPSTREAM_TDX_URLS=${UPSTREAM_TDX_URLS}"
else
  ENV_ARG="UPSTREAM_TDX_URL=${UPSTREAM_TDX_URL}"
fi
gcloud run deploy "${RELAY_SERVICE}" \
  --image="${RELAY_IMAGE}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --platform=managed \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=2 \
  --memory=256Mi \
  --cpu=1 \
  --set-env-vars="${ENV_ARG}"

RELAY_URL="$(gcloud run services describe "${RELAY_SERVICE}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --format='value(status.url)')"

echo ""
echo "============================================================"
echo "OHTTP Relay 部署完成！（闲置自动缩容到 0，无计费）"
echo "RELAY_URL=${RELAY_URL}"
echo ""
echo "端侧经由 OHTTP Relay 验证命令："
echo "  PYTHONPATH=. .venv/bin/python gcp_cloud/gcp_client.py \\"
echo "    --url ${RELAY_URL} \\"
echo "    --via-relay \\"
echo "    --tuf-repo ./tuf_repo"
echo "============================================================"
