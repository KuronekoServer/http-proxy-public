#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

work=$(mktemp -d)
version=ci-smoke
image="kproxy:ci-${work##*/}"
container=
image_built=

cleanup() {
  local status=$?
  if [[ -n $container ]]; then
    if (( status != 0 )); then
      docker logs "$container" >&2 || status=1
    fi
    docker rm -f "$container" >/dev/null || status=1
  fi
  if [[ -n $image_built ]]; then
    docker image rm "$image" >/dev/null || status=1
  fi
  sudo rm -rf -- "$work" || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker build --build-arg "VERSION=$version" --tag "$image" .
image_built=1
printf 'kproxy %s\n' "$version" > "$work/version.expected"
docker run --rm "$image" version > "$work/version.actual"
diff -u "$work/version.expected" "$work/version.actual"

# Connections forwarded from the runner arrive via the Docker bridge.
gateway=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
cat > "$work/config.yaml" <<EOF
server:
  timezone: UTC
listen:
  http: [":8080"]
acl:
  allow_client_cidrs: ["127.0.0.1/32", "$gateway/32"]
  deny_private_destinations: true
log:
  dir: logs
  hash_chain: true
EOF
chmod 0644 "$work/config.yaml"
sudo install -d -m 0755 -o 65532 -g 65532 "$work/state"

hardening=(--read-only --cap-drop=ALL --security-opt=no-new-privileges --ulimit nofile=1048576:1048576)
config_mount="type=bind,src=$work/config.yaml,dst=/etc/kproxy/config.yaml,readonly"
state_mount="type=bind,src=$work/state,dst=/var/lib/kproxy"
container=$(docker create "${hardening[@]}" --publish 127.0.0.1::8080/tcp \
  --mount "$config_mount" --mount "$state_mount" "$image")

# Inspect the shipped binary without requiring tools inside the runtime image.
go_version=$(sed -n 's/^ARG GO_VERSION=//p' Dockerfile)
docker cp "$container:/usr/local/bin/kproxy" "$work/kproxy"
build_version=$(GOTOOLCHAIN=local go version "$work/kproxy")
if [[ -z $go_version || $build_version != "$work/kproxy: go$go_version" ]]; then
  printf 'Expected image binary built with go%s, got %s\n' "$go_version" "$build_version" >&2
  exit 1
fi

docker start "$container"
proxy=$(docker port "$container" 8080/tcp)
[[ $proxy =~ ^127\.0\.0\.1:[0-9]+$ ]]
curl_status=(curl --disable --silent --show-error --connect-timeout 1 --max-time 2 --output /dev/null --write-out '%{http_code}')
ready_status=
ready=0
for (( attempt = 0; attempt < 30; attempt++ )); do
  if ready_status=$("${curl_status[@]}" --noproxy '*' --header 'Host: proxy.example.com' "http://$proxy/robots.txt") && [[ $ready_status == 200 ]]; then
    ready=1
    break
  fi
  sleep 1
done
if (( ! ready )); then
  printf 'Proxy did not become ready (HTTP %s)\n' "$ready_status" >&2
  exit 1
fi

# Use a loopback address distinct from the container's own interface address.
target=http://127.0.0.2/docker-smoke
status=$("${curl_status[@]}" --noproxy '' --proxy "http://$proxy" "$target")
if [[ $status != 403 ]]; then
  printf 'Expected HTTP 403 for %s, got %s\n' "$target" "$status" >&2
  exit 1
fi

[[ $(docker inspect --format '{{.State.Running}}' "$container") == true ]]
docker stop --time 20 "$container"
exit_code=$(docker inspect --format '{{.State.ExitCode}}' "$container")
if [[ $exit_code != 0 ]]; then
  printf 'Expected exit code 0 after docker stop, got %s\n' "$exit_code" >&2
  exit 1
fi

# Access logs are private to UID 65532 and flushed when the proxy stops.
sudo find "$work/state/logs" -name 'access-*.jsonl' -type f -exec cat {} + \
  | jq -es --arg url "$target" 'map(select(.method == "GET" and .url == $url and .status == 403 and .result == "DENIED_DEST_IP")) | first // error("missing matching access log record")'
docker run --rm "${hardening[@]}" --network none \
  --mount "$config_mount" --mount "$state_mount,readonly" "$image" \
  logs verify -config /etc/kproxy/config.yaml
