# 锁定基础镜像精确 SHA-256 Digest，保证跨机器、跨时间比特级可复现构建
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# 固定构建时间戳与 Python 确定性环境变量（配合 BuildKit rewrite-timestamp=true 使用）
ARG SOURCE_DATE_EPOCH=1700000000
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0

WORKDIR /app

# 全量锁定依赖版本与 PyPI 官方 wheel SHA-256 哈希，禁止编译 .pyc 与隐式传递依赖解析
COPY gcp_cloud/requirements.lock /app/gcp_cloud/requirements.lock
RUN pip install \
    --no-cache-dir \
    --no-compile \
    --no-deps \
    --require-hashes \
    --only-binary=:all: \
    -r /app/gcp_cloud/requirements.lock

COPY proto /app/proto
COPY crypto_core /app/crypto_core
COPY services /app/services
COPY gcp_cloud /app/gcp_cloud

# Confidential Space 生产启动策略：
# - log_redirect=debugonly: 生产镜像 (confidential-space) 严禁重定向容器 stdout，防日志侧信道泄露
# - allow_env_override: 仅放行必要的非敏感运行参数
LABEL "tee.launch_policy.log_redirect"="debugonly"
LABEL "tee.launch_policy.allow_env_override"="ARCH_MODE,NODE_ID,ATTEST_AUDIENCE,DB_BACKEND,GCP_PROJECT,FIRESTORE_COLLECTION,KBS_FIRESTORE_COLLECTION,KMS_KEY_NAME,KMS_WIF_AUDIENCE,ENABLE_ADMIN_ENDPOINTS,KEY_ROTATION_INTERVAL_SEC,LLM_BACKEND,MODEL_MANIFEST_URI,EXPECTED_MODEL_SHA256,RAG_TOP_K,REQUIRE_GPU_CC"

EXPOSE 8080

ENTRYPOINT ["uvicorn", "gcp_cloud.server:app", "--host", "0.0.0.0", "--port", "8080"]
