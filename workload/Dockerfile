FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py

# Confidential Space 启动策略：允许将容器日志重定向到串口控制台和 Cloud Logging
LABEL "tee.launch_policy.log_redirect"="always"

EXPOSE 8080

ENTRYPOINT ["python3", "-u", "/app/server.py"]
