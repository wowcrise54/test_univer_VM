#!/bin/sh
# The worker publishes the validity window in nanoseconds using TIMING.warning.
node_file=${1:-/tmp/mpvm-runtime-node}
ready=${2:-/tmp/mpvm-background-ready}
[ -f "$node_file" ] && [ -f "$ready" ] || exit 1
read -r node < "$node_file" || exit 1
read -r owner confirmed expires extra < "$ready" || exit 1
[ "$owner" = "$node" ] && [ -z "$extra" ] || exit 1
case "$node" in
    ????????-????-????-????-????????????) ;;
    *) exit 1 ;;
esac
case "$confirmed$expires" in
    *[!0-9]*) exit 1 ;;
esac
now=$(date +%s%N) || exit 1
[ "$confirmed" -le "$now" ] && [ "$now" -lt "$expires" ] || exit 1
