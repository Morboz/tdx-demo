FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY proto /app/proto
COPY crypto_core /app/crypto_core
COPY services /app/services
COPY gcp_cloud /app/gcp_cloud

# Confidential Space 启动策略：允许日志输出到串口与 Cloud Logging，允许通过元数据切换 ARCH_MODE
LABEL "tee.launch_policy.log_redirect"="always"
LABEL "tee.launch_policy.allow_env_override"="ARCH_MODE,ATTEST_AUDIENCE"

EXPOSE 8080

ENTRYPOINT ["uvicorn", "gcp_cloud.server:app", "--host", "0.0.0.0", "--port", "8080"]
