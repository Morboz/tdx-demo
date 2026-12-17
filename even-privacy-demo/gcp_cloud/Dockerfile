FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
COPY gcp_cloud/requirements-gcp.txt /app/gcp_cloud/requirements-gcp.txt
RUN pip install --no-cache-dir -r /app/requirements.txt -r /app/gcp_cloud/requirements-gcp.txt

COPY proto /app/proto
COPY crypto_core /app/crypto_core
COPY services /app/services
COPY gcp_cloud /app/gcp_cloud

# Confidential Space 生产启动策略：
# - log_redirect=debugonly: 生产镜像 (confidential-space) 严禁重定向容器 stdout，防日志侧信道泄露
# - allow_env_override: 仅放行必要的非敏感运行参数
LABEL "tee.launch_policy.log_redirect"="debugonly"
LABEL "tee.launch_policy.allow_env_override"="ARCH_MODE,ATTEST_AUDIENCE,DB_BACKEND,GCP_PROJECT,FIRESTORE_COLLECTION,ENABLE_ADMIN_ENDPOINTS,KEY_ROTATION_INTERVAL_SEC"

EXPOSE 8080

ENTRYPOINT ["uvicorn", "gcp_cloud.server:app", "--host", "0.0.0.0", "--port", "8080"]
