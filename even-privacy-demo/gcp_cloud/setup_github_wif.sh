#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
GITHUB_REPO="${GITHUB_REPO:-Morboz/tdx-demo}"
POOL_ID="${POOL_ID:-github-actions-pool}"
PROVIDER_ID="${PROVIDER_ID:-github-oidc-provider}"
SA_NAME="${SA_NAME:-github-builder-sa}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID，例如: export PROJECT_ID=project-64079295-eb8e-40f5-ac9"
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo ">>> 项目: ${PROJECT_ID} (${PROJECT_NUMBER}) | 绑定 GitHub 仓库: ${GITHUB_REPO}"

echo ">>> [1/5] 启用 IAM Credentials 与 STS API..."
gcloud services enable \
  iam.googleapis.com \
  iamcredentials.googleapis.com \
  sts.googleapis.com \
  --project="${PROJECT_ID}"

echo ">>> [2/5] 创建最小权限构建服务账号 (${SA_EMAIL})..."
if ! gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="GitHub Actions Artifact Registry Builder" \
    --project="${PROJECT_ID}"
fi

gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/artifactregistry.writer" \
  --quiet >/dev/null

echo ">>> [3/5] 创建 Workload Identity Pool (${POOL_ID})..."
if ! gcloud iam workload-identity-pools describe "${POOL_ID}" \
  --location="global" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools create "${POOL_ID}" \
    --location="global" \
    --display-name="GitHub Actions Pool" \
    --project="${PROJECT_ID}"
fi

echo ">>> [4/5] 创建 GitHub OIDC Provider (${PROVIDER_ID})，仅放行 ${GITHUB_REPO}..."
if ! gcloud iam workload-identity-pools providers describe "${PROVIDER_ID}" \
  --location="global" \
  --workload-identity-pool="${POOL_ID}" \
  --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers create-oidc "${PROVIDER_ID}" \
    --location="global" \
    --workload-identity-pool="${POOL_ID}" \
    --display-name="GitHub OIDC Provider" \
    --issuer-uri="https://token.actions.githubusercontent.com" \
    --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
    --attribute-condition="assertion.repository == '${GITHUB_REPO}'" \
    --project="${PROJECT_ID}"
fi

echo ">>> [5/5] 授权 ${GITHUB_REPO} 通过 WIF 换取 ${SA_EMAIL} 短期凭据..."
gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
  --project="${PROJECT_ID}" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${GITHUB_REPO}" \
  --quiet >/dev/null

WIF_PROVIDER="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

echo ""
echo "============================================================"
echo "GCP WIF 配置完成！请将以下 3 个 Secret 配置到 GitHub 仓库:"
echo "  https://github.com/${GITHUB_REPO}/settings/secrets/actions"
echo ""
echo "  GCP_PROJECT_ID     = ${PROJECT_ID}"
echo "  GCP_WIF_PROVIDER   = ${WIF_PROVIDER}"
echo "  GCP_BUILD_SA_EMAIL = ${SA_EMAIL}"
echo ""
echo "（若本机已登录 gh CLI，可直接复制以下 3 行一键写入 Secret）"
echo "  gh secret set GCP_PROJECT_ID     --repo ${GITHUB_REPO} --body '${PROJECT_ID}'"
echo "  gh secret set GCP_WIF_PROVIDER   --repo ${GITHUB_REPO} --body '${WIF_PROVIDER}'"
echo "  gh secret set GCP_BUILD_SA_EMAIL --repo ${GITHUB_REPO} --body '${SA_EMAIL}'"
echo "============================================================"
