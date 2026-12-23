# syntax=docker/dockerfile:1.7
# One image, two uses: the pack's MCP tool servers and the simulator.
FROM python:3.11-slim
WORKDIR /pack

# Optional corporate CA, appended before the first network call (see certs/README.md).
COPY certs/ /usr/local/share/ca-certificates/extra/
RUN if find /usr/local/share/ca-certificates/extra -name '*.crt' 2>/dev/null | grep -q .; then \
      cat /usr/local/share/ca-certificates/extra/*.crt >> /etc/ssl/certs/ca-certificates.crt; \
    fi
ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt

COPY pyproject.toml README.md ./
COPY aiops_pack ./aiops_pack
RUN --mount=type=cache,target=/root/.cache/pip pip install --default-timeout=100 --retries 5 ".[servers]"
COPY catalog ./catalog
COPY config ./config
ENV AIOPS_CATALOG_DIR=/pack/catalog AIOPS_CLUSTERS_FILE=/pack/config/clusters.yaml

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --home-dir /home/appuser --create-home --shell /usr/sbin/nologin appuser
USER appuser
EXPOSE 8200
CMD ["python3", "-m", "uvicorn", "aiops_pack.mcp_servers.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8200"]
