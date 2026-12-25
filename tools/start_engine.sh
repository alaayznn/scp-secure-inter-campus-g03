#!/usr/bin/env bash
# For the independent SCP-G03-Lab WSL distribution only.
set -euo pipefail
[[ ${WSL_DISTRO_NAME:-} == SCP-G03-Lab && $EUID == 0 ]] || exit 2
if ! docker info >/dev/null 2>&1; then
    modprobe xt_policy
    modprobe esp4
    modprobe xfrm_user
    nohup dockerd --bridge=none --host=unix:///run/docker.sock --data-root=/var/lib/scp-docker >/tmp/engine.log 2>&1 </dev/null &
    for i in {1..40}; do
        if docker info >/dev/null 2>&1; then break; fi
        sleep 1
    done
fi
docker info --format '{{.ServerVersion}}'
