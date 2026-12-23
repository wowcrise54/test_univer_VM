FROM node:26-alpine AS frontend

ARG NPM_REGISTRY=http://nexus.utmn.ru/repository/npm-proxy/

WORKDIR /app
COPY package.json package-lock.json* vite.config.js index.html ./
COPY src ./src
RUN npm config set registry "${NPM_REGISTRY}" \
    && npm ci \
    && npm run build

FROM python:3.14-slim

RUN sed -i \
    -e 's|^URIs: http://deb.debian.org/debian-security$|URIs: https://nexus.utmn.ru/repository/apt_proxy_debian_security/|' \
    -e 's|^URIs: http://deb.debian.org/debian$|URIs: https://nexus.utmn.ru/repository/apt_proxy_debian/|' \
    /etc/apt/sources.list.d/debian.sources

RUN apt-get update && apt-get install -y --no-install-recommends rpm && rm -rf /var/lib/apt/lists/*

ARG PIP_INDEX_URL=https://nexus.utmn.ru/repository/pypi-proxy/simple

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt requirements-mcp.txt ./
RUN pip install --no-cache-dir --index-url "${PIP_INDEX_URL}" -r requirements.txt -r requirements-mcp.txt

COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
COPY app ./app
COPY scripts/preview_passport_links.py ./scripts/
COPY mcp_server ./mcp_server
COPY --from=frontend /app/app/static ./app/static
COPY host_software_vulnerabilities_10.104.103.0_24.csv ./host_software_vulnerabilities_10.104.103.0_24.csv

RUN mkdir -p data exports

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/live', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
