# Lab image for I Hate Money. Build context is the lab/ folder:
#   docker build -f docker/ihatemoney/Dockerfile --build-arg VERSION=4.1.4 -t idorlab-ihatemoney:4.1.4 .
# VERSION is 4.1.4 (vulnerable to CVE-2020-15120) or 4.1.5 (fixed).
FROM python:3.7-slim

ARG VERSION
RUN test -n "$VERSION"

# Exact 2020-era versions, see constraints.txt.
COPY docker/ihatemoney/constraints.txt /build/constraints.txt
COPY targets/ihatemoney-${VERSION} /build/src
RUN pip install --no-cache-dir --disable-pip-version-check \
        -c /build/constraints.txt gunicorn /build/src

COPY docker/ihatemoney/ihatemoney.cfg /etc/ihatemoney/ihatemoney.cfg
RUN useradd --no-create-home lab && mkdir /data && chown lab /data
USER lab
WORKDIR /data
EXPOSE 8000

# One worker: the app migrates its database and makes its secret key at start-up.
CMD ["gunicorn", "ihatemoney.wsgi:application", "--bind", "0.0.0.0:8000", \
     "--workers", "1", "--threads", "4", "--worker-tmp-dir", "/dev/shm"]
