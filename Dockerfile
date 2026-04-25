FROM python:3.11-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
      fastapi==0.115.0 \
      "uvicorn[standard]==0.30.6" \
      loguru==0.7.2

COPY app.py /app/app.py

EXPOSE 8080
ENTRYPOINT ["python", "/app/app.py"]
