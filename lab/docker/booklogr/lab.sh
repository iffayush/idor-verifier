#!/usr/bin/env bash
# Build, start or remove the four BookLogr lab containers. Touches nothing else in Docker.
#   lab.sh build    build all four images in parallel
#   lab.sh up       (re)create all four containers with empty databases
#   lab.sh down     remove the four containers and their network
set -euo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
targets="$(cd "$here/../../targets" && pwd)"
if command -v cygpath >/dev/null; then
  here="$(cygpath -m "$here")"
  targets="$(cygpath -m "$targets")"
fi
net=idorlab-booklogr-net

# container name | version | port on 127.0.0.1
apps="idorlab-booklogr-notes-vuln|1.8.0|18201
idorlab-booklogr-notes-fixed|1.9.0|18202
idorlab-booklogr-tasks-vuln|1.11.1|18203
idorlab-booklogr-tasks-fixed|1.12.0|18204"

build() {
  local pids=() name ver port
  while IFS='|' read -r name ver port; do
    docker build -q -f "$here/Dockerfile" --build-arg "BOOKLOGR_VERSION=$ver" \
      -t "idorlab-booklogr:$ver" "$targets/booklogr-$ver" &
    pids+=($!)
  done <<<"$apps"
  for p in "${pids[@]}"; do wait "$p"; done
}

up() {
  docker network inspect "$net" >/dev/null 2>&1 || docker network create "$net" >/dev/null
  while IFS='|' read -r name ver port; do
    docker rm -f "$name" >/dev/null 2>&1 || true
    # No working DNS and a dead proxy: every outside service in the app's code is reached by
    # host name through `requests`, so all of them fail. Raw IP addresses are not blocked.
    docker run -d --name "$name" --network "$net" --dns 127.0.0.1 \
      -e HTTP_PROXY=http://127.0.0.1:9 -e HTTPS_PROXY=http://127.0.0.1:9 \
      -p "127.0.0.1:$port:5000" \
      --cap-drop ALL --security-opt no-new-privileges --memory 512m \
      "idorlab-booklogr:$ver" </dev/null
  done <<<"$apps"
}

down() {
  while IFS='|' read -r name ver port; do
    docker rm -f "$name" </dev/null || true
  done <<<"$apps"
  docker network rm "$net" || true
}

case "${1:-}" in
  build|up|down) "$1" ;;
  *) echo "usage: lab.sh build|up|down" >&2; exit 2 ;;
esac
