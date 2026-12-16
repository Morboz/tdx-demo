#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
ZONE="${ZONE:-us-central1-c}"
INSTANCE_NAME="${INSTANCE_NAME:-even-privacy-tdx-vm}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID，例如: export PROJECT_ID=your-gcp-project-id"
  exit 1
fi

echo ">>> 删除 VM 实例 ${INSTANCE_NAME}..."
gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true

echo ">>> 删除防火墙规则 allow-even-privacy-8080..."
gcloud compute firewall-rules delete allow-even-privacy-8080 --project="${PROJECT_ID}" --quiet || true

echo ">>> 清理完成。"
