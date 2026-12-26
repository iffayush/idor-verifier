# BookLogr API only (no web frontend).
# Build context is the untouched source folder: lab/targets/booklogr-<version>.
# Mirrors the app's own Dockerfile, with these differences:
#   - slim base image, so the compiler and libpq headers for psycopg2 are added
#   - every Python package is held to the version in the app's own poetry.lock
#   - runs as an unprivileged user
#   - a random AUTH_SECRET_KEY is made each time the container starts
# No application code is patched.
FROM python:3.12-slim

ARG BOOKLOGR_VERSION
LABEL idorlab.app="booklogr" idorlab.version="${BOOKLOGR_VERSION}"

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY README.md pyproject.toml poetry.lock entrypoint.sh ./
COPY migrations ./migrations
COPY api ./api

# Turn poetry.lock into a pip constraints file, and stop if the folder is not the version asked for.
RUN python -c "import tomllib; \
v = tomllib.load(open('pyproject.toml','rb'))['tool']['poetry']['version']; \
assert v == '${BOOKLOGR_VERSION}', f'source is {v}, expected ${BOOKLOGR_VERSION}'; \
print('\n'.join(p['name']+'=='+p['version'] for p in tomllib.load(open('poetry.lock','rb'))['package']))" \
    > /tmp/constraints.txt \
 && pip install --no-cache-dir -c /tmp/constraints.txt .

RUN chmod +x entrypoint.sh \
 && useradd --system --home-dir /app lab \
 && mkdir -p instance export_data profile_pictures \
 && chown -R lab /app
USER lab

ENV FLASK_APP=api.app FLASK_ENV=production PYTHONUNBUFFERED=1

EXPOSE 5000
ENTRYPOINT ["/bin/sh", "-c", "AUTH_SECRET_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))'); export AUTH_SECRET_KEY; exec /app/entrypoint.sh"]
