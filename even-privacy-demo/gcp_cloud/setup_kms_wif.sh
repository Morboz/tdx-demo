#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Phase 3: 配置 GCP Cloud KMS + Confidential Space 硬件证明 WIF 策略
#
# 安全核心：
#   - 普通 VM Service Account 没有任何 Cloud KMS 解密权限；
#   - 只有运行在真实 Intel TDX Confidential Space 生产镜像上、开启 Secure Boot、
#     关闭调试 (dbgstat=disabled-since-boot)、且容器 Digest 精确匹配 APPROVED_DIGEST
#     的机密容器，才能通过 STS 换取短期令牌并调用 Cloud KMS :encrypt/:decrypt 解封 SK_cluster。
# ==============================================================================
PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
KMS_KEYRING="${KMS_KEYRING:-even-tdx-kbs-ring}"
KMS_KEY="${KMS_KEY:-cluster-sk-kek}"
WIP_NAME="${WIP_NAME:-tdx-kms-pool}"
WIP_PROVIDER="${WIP_PROVIDER:-tdx-attestation-provider}"
APPROVED_DIGEST="${APPROVED_DIGEST:-}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "ERROR: 请先设置 PROJECT_ID，例如: export PROJECT_ID=project-64079295-eb8e-40f5-ac9"
  exit 1
fi
if [[ -z "${APPROVED_DIGEST}" ]]; then
  echo "ERROR: 请传入精确的镜像 Digest，例如: APPROVED_DIGEST=sha256:... ./gcp_cloud/setup_kms_wif.sh"
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"

echo ">>> 项目: ${PROJECT_ID} (${PROJECT_NUMBER}) | 区域: ${REGION}"
echo ">>> 硬件证明策略仅放行镜像: ${APPROVED_DIGEST}"

echo ">>> [1/5] 启用 Cloud KMS、STS、IAM Credentials API..."
gcloud services enable \
  cloudkms.googleapis.com \
  sts.googleapis.com \
  iamcredentials.googleapis.com \
  --project="${PROJECT_ID}"

echo ">>> [2/5] 创建 Cloud KMS KeyRing (${KMS_KEYRING}) 与对称 KEK (${KMS_KEY})..."
if ! gcloud kms keyrings describe "${KMS_KEYRING}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud kms keyrings create "${KMS_KEYRING}" --location="${REGION}" --project="${PROJECT_ID}"
fi
if ! gcloud kms keys describe "${KMS_KEY}" --keyring="${KMS_KEYRING}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud kms keys create "${KMS_KEY}" \
    --keyring="${KMS_KEYRING}" \
    --location="${REGION}" \
    --purpose="encryption" \
    --protection-level="software" \
    --default-algorithm="google-symmetric-encryption" \
    --project="${PROJECT_ID}"
fi

echo ">>> [3/5] 创建 Confidential Space Workload Identity Pool (${WIP_NAME})..."
if ! gcloud iam workload-identity-pools describe "${WIP_NAME}" --location=global --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools create "${WIP_NAME}" \
    --location=global \
    --display-name="TDX Confidential Space KMS Pool" \
    --project="${PROJECT_ID}"
fi

ATTR_COND="assertion.swname == 'CONFIDENTIAL_SPACE' && assertion.hwmodel == 'GCP_INTEL_TDX' && assertion.dbgstat == 'disabled-since-boot' && assertion.secboot == true && assertion.submods.container.image_digest == '${APPROVED_DIGEST}'"
ATTR_MAP='google.subject="gcpcs::"+assertion.submods.container.image_digest+"::"+assertion.submods.gce.instance_id,attribute.image_digest=assertion.submods.container.image_digest'

echo ">>> [4/5] 创建/更新 TDX 硬件证明 OIDC Provider (${WIP_PROVIDER})..."
if ! gcloud iam workload-identity-pools providers describe "${WIP_PROVIDER}" \
  --workload-identity-pool="${WIP_NAME}" --location=global --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers create-oidc "${WIP_PROVIDER}" \
    --location=global \
    --workload-identity-pool="${WIP_NAME}" \
    --issuer-uri="https://confidentialcomputing.googleapis.com/" \
    --allowed-audiences="https://sts.googleapis.com" \
    --attribute-mapping="${ATTR_MAP}" \
    --attribute-condition="${ATTR_COND}" \
    --project="${PROJECT_ID}"
else
  gcloud iam workload-identity-pools providers update-oidc "${WIP_PROVIDER}" \
    --location=global \
    --workload-identity-pool="${WIP_NAME}" \
    --attribute-mapping="${ATTR_MAP}" \
    --attribute-condition="${ATTR_COND}" \
    --project="${PROJECT_ID}"
fi

echo ">>> [5/5] 仅向通过硬件证明的镜像 Digest principalSet 授予 Cloud KMS 加解密权限..."
MEMBER="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIP_NAME}/attribute.image_digest/${APPROVED_DIGEST}"
gcloud kms keys add-iam-policy-binding "${KMS_KEY}" \
  --keyring="${KMS_KEYRING}" \
  --location="${REGION}" \
  --member="${MEMBER}" \
  --role="roles/cloudkms.cryptoKeyEncrypterDecrypter" \
  --project="${PROJECT_ID}" >/dev/null

KMS_KEY_NAME="projects/${PROJECT_ID}/locations/${REGION}/keyRings/${KMS_KEYRING}/cryptoKeys/${KMS_KEY}"
KMS_WIF_AUDIENCE="//iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIP_NAME}/providers/${WIP_PROVIDER}"

echo ""
echo "============================================================"
echo "Cloud KMS + TDX 硬件证明策略配置完成！"
echo "  KMS_KEY_NAME     = ${KMS_KEY_NAME}"
echo "  KMS_WIF_AUDIENCE = ${KMS_WIF_AUDIENCE}"
echo ""
echo "下一步：启动 2 节点 kbs_cluster 集群 + 多节点 OHTTP Relay："
echo "  PROJECT_ID=${PROJECT_ID} \\"
echo "  KMS_KEY_NAME=${KMS_KEY_NAME} \\"
echo "  KMS_WIF_AUDIENCE=${KMS_WIF_AUDIENCE} \\"
echo "  ./gcp_cloud/deploy_cluster.sh"
echo "============================================================"
