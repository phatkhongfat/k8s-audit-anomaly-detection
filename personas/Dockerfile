# persona-runner — image chung cho mọi container persona (mục 6.1: "Một image
# persona-runner... Mỗi persona chạy một container trên mạng lab-users").
# Benign và attack dùng CÙNG image/kubectl/thư viện Python để userAgent không
# phân biệt được hai bên (mục 6.2).
FROM python:3.12-slim

ARG KUBECTL_VERSION=v1.31.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
    && chmod +x /usr/local/bin/kubectl \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY run_persona.py personas.yaml ./

ENTRYPOINT ["python3", "run_persona.py"]
