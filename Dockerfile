FROM python:3.15-slim AS build
ENV UV_PYTHON=/usr/local/bin/python3 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
RUN pip install --no-cache-dir uv
WORKDIR /app
COPY tools ./tools
RUN python tools/fetch_assets.py /assets
COPY pyproject.toml uv.lock README.md ./
COPY decoypress ./decoypress
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.15-slim
COPY --from=build /app/.venv /app/.venv
COPY --from=build /assets /assets
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DECOYPRESS_CONFIG=/config.toml DECOYPRESS_DATA=/data DECOYPRESS_ASSETS=/assets
USER 10001:10001
ENTRYPOINT ["decoypress"]
CMD ["serve", "--uds", "/run/decoypress/decoypress.sock"]
