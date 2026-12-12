# mcpot image: the trap by default, the dashboard with `dashboard ...`.
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t mcpot:local .
# deploy/docker-compose.yml adds the runtime hardening (read-only root,
# dropped capabilities, resource limits, no outbound network).

ARG PYTHON_VERSION=3.13

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY mcpot ./mcpot
COPY rules ./rules
RUN python -m venv /opt/mcpot && /opt/mcpot/bin/pip install ".[agent-trap]"

FROM python:${PYTHON_VERSION}-slim
ENV PATH=/opt/mcpot/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCPOT_DATA_DIR=/data
RUN groupadd --system --gid 10001 mcpot \
    && useradd --system --uid 10001 --gid mcpot --no-create-home \
       --home-dir /nonexistent --shell /usr/sbin/nologin mcpot \
    && mkdir /data /rules \
    && chown mcpot:mcpot /data /rules \
    && chmod 0700 /data
COPY --from=build /opt/mcpot /opt/mcpot
USER 10001:10001
# /rules exists in the image so that a new named volume mounted there (the
# dashboard's, in docker-compose.yml) starts owned by mcpot, not by root.
VOLUME ["/data"]
# 8080 the trap, 8081 the dashboard.
EXPOSE 8080 8081
# A bare TCP connect: it never reaches the HTTP layer, so it is not logged as a visitor.
# docker-compose.yml points the dashboard's check at 8081.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8080), 2).close()"]
ENTRYPOINT ["mcpot"]
CMD ["trap", "serve", "--host", "0.0.0.0", "--port", "8080"]
