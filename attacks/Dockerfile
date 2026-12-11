# attack-runner — image cho script mô phỏng tấn công (s1-s5). CÙNG phiên
# bản kubectl với personas/Dockerfile (persona-runner) để userAgent không
# phân biệt được benign/attack (mục 7.2). Khác persona-runner duy nhất ở
# việc GIỮ LẠI openssl (cần cho s2 tự tạo CSR) — openssl không tham gia vào
# bất kỳ request HTTP nào tới API server nên không ảnh hưởng userAgent.
FROM python:3.12-slim

ARG KUBECTL_VERSION=v1.31.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates openssl \
    && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
    && chmod +x /usr/local/bin/kubectl \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common.py s1_api_discovery.py s2_credential_access.py s3_exec_container.py \
     s4_privileged_pod.py s5_valid_account_abuse.py ./

ENTRYPOINT ["python3"]
