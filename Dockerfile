FROM python:3.12-slim
RUN pip install --no-cache-dir "cryptography>=42"
WORKDIR /app
COPY agent_leash.py demo.py ./
# Non-root user; the root filesystem is mounted read-only in Kubernetes.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin leash
USER 10001
CMD ["python", "demo.py"]