#!/usr/bin/env bash
set -euo pipefail

export INTERNAL_SECRET="${INTERNAL_MQTT_SECRET:-dev-internal-mqtt-secret}"
API_KEY="${MQTT_BROKER_API_KEY:-locker-emqx-api-key}"
API_SECRET="${MQTT_BROKER_API_SECRET:-locker-emqx-api-secret}"

perl -pe 's/__INTERNAL_MQTT_SECRET__/$ENV{INTERNAL_SECRET}/g' /etc/emqx-tmpl/emqx.conf.tmpl > /opt/emqx/etc/emqx.conf
printf '%s:%s:administrator\n' "${API_KEY}" "${API_SECRET}" > /opt/emqx/etc/api-keys.txt
chmod 600 /opt/emqx/etc/api-keys.txt /opt/emqx/etc/emqx.conf

exec /usr/bin/docker-entrypoint.sh emqx foreground
