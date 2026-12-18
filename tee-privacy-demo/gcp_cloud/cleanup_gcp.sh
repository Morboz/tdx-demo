#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
ZONE="${ZONE:-us-central1-c}"
INSTANCE_NAME="${INSTANCE_NAME:-even-privacy-tdx-vm}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "请先设置 PROJECT_ID，例如: export PROJECT_ID=your-gcp-project-id"
  exit 1
fi

for vm in "${INSTANCE_NAME}" "${INSTANCE_NAME}-1" "${INSTANCE_NAME}-2"; do
  if gcloud compute instances describe "${vm}" --zone="${ZONE}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo ">>> 删除 VM 实例 ${vm} (${ZONE})..."
    gcloud compute instances delete "${vm}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true
  fi
done

for gpu_zone in "us-central1-a" "${ZONE}"; do
  if gcloud compute instances describe "even-privacy-gpu-cc-vm" --zone="${gpu_zone}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo ">>> 删除 GPU CC VM 实例 even-privacy-gpu-cc-vm (${gpu_zone})..."
    gcloud compute instances delete "even-privacy-gpu-cc-vm" --zone="${gpu_zone}" --project="${PROJECT_ID}" --quiet || true
  fi
done

echo ">>> 删除防火墙规则 allow-even-privacy-8080..."
gcloud compute firewall-rules delete allow-even-privacy-8080 --project="${PROJECT_ID}" --quiet || true

if [[ "${DELETE_RELAY:-false}" == "true" ]]; then
  REGION="${REGION:-us-central1}"
  RELAY_SERVICE="${RELAY_SERVICE:-even-ohttp-relay}"
  echo ">>> 删除 Cloud Run OHTTP Relay (${RELAY_SERVICE})..."
  gcloud run services delete "${RELAY_SERVICE}" --region="${REGION}" --project="${PROJECT_ID}" --quiet || true
else
  echo ">>> 提示: Cloud Run OHTTP Relay 默认缩零无闲置费用；如需一并删除请传 DELETE_RELAY=true。"
fi

echo ">>> 清理完成。"
