# FlaskBlog lab image, used for both 2.8.0 and 3.0.0. Runs on this machine only.
# The app source comes from the read-only named build context "src" (lab/targets/flaskblog-<version>).
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca

RUN useradd --create-home --uid 1000 lab && install -d -o lab -g lab /app /lab
USER lab
WORKDIR /app

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    UV_NO_CACHE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

# 3.0.0 ships uv.lock, so install exactly that. 2.8.0 only declares minimum versions, so resolve
# them as they stood just after its release (2025-06-30).
ARG DEPS_BEFORE=2025-07-01T00:00:00Z
COPY --from=src --chown=lab:lab app/pyproject.toml app/uv.lock* ./
RUN if [ -f uv.lock ]; then uv sync --frozen --no-dev; \
    else uv sync --no-dev --exclude-newer "$DEPS_BEFORE"; fi

COPY --from=src --chown=lab:lab app/ ./

# Start with empty databases instead of the demo ones shipped in the repo.
RUN rm -f db/*.db instance/*.db*

# 3.0.0 reads its settings from the environment. 2.8.0 ignores these and is handled by configure.py.
# 0.0.0.0 is inside the container only; the published port stays on 127.0.0.1.
ENV APP_HOST=0.0.0.0 APP_PORT=1283 DEBUG_MODE=False DEFAULT_ADMIN=False \
    SMTP_SERVER=127.0.0.1 SMTP_PORT=1 SMTP_MAIL=lab@example.invalid SMTP_PASSWORD=

COPY --chown=lab:lab configure.py /lab/configure.py
RUN python -I /lab/configure.py /app

ARG VERSION
LABEL idorlab.app=flaskblog idorlab.version=$VERSION

EXPOSE 1283
CMD ["/app/.venv/bin/python", "app.py"]
