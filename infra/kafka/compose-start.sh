#!/bin/bash
# Broker entrypoint for compose: format the storage once, bootstrapping the
# SCRAM users from tools/setup.ts, then run the secured broker.
set -euo pipefail

config=/secrets/server.compose.properties
if [ ! -f /var/lib/kafka/data/meta.properties ]; then
  args=()
  while IFS= read -r line; do
    [ -n "$line" ] && args+=(--add-scram "$line")
  done < /secrets/scram.txt
  /opt/kafka/bin/kafka-storage.sh format -t "$(cat /secrets/cluster-id)" -c "$config" "${args[@]}"
fi
exec /opt/kafka/bin/kafka-server-start.sh "$config"
