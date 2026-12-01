#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${ROOT_DIR}"

read_env_var() {
  local key="$1"
  local file="${ROOT_DIR}/.env"
  [ -f "${file}" ] || return 0
  local line
  line="$(grep -E "^[[:space:]]*${key}=" "${file}" | tail -n1 || true)"
  [ -n "${line}" ] || return 0
  local val="${line#*=}"
  val="${val%$'\r'}"
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  if [[ "${val}" =~ ^\"(.*)\"$ ]]; then
    val="${BASH_REMATCH[1]}"
  elif [[ "${val}" =~ ^\'(.*)\'$ ]]; then
    val="${BASH_REMATCH[1]}"
  fi
  printf '%s' "${val}"
}

resolve_health_url() {
  local explicit
  explicit="$(read_env_var UPDATE_HEALTH_URL)"
  if [ -n "${explicit}" ]; then
    printf '%s' "${explicit}"
    return 0
  fi

  local http_addr host port
  http_addr="$(read_env_var HTTP_ADDR)"
  if [ -z "${http_addr}" ]; then
    printf 'http://127.0.0.1:8080/healthz'
    return 0
  fi

  port="${http_addr##*:}"
  if [[ "${http_addr}" == *:* ]]; then
    host="${http_addr%:*}"
  else
    host=""
  fi
  if ! [[ "${port}" =~ ^[0-9]+$ ]]; then
    port="8080"
  fi
  case "${host}" in
    ""|"0.0.0.0"|"*"|"[::]"|"::")
      host="127.0.0.1"
      ;;
  esac
  printf 'http://%s:%s/healthz' "${host}" "${port}"
}

usage() {
  cat <<EOF
Usage: $0 [OPTIONS]

Launch the LockerBackend container stack using a shared Compose project name.

Options:
  --with-authentik   Also start bundled Authentik services (compose.authentik.yaml)
  --no-build         Start using existing images without rebuilding backend
  -p, --project NAME Override Compose project name (default: COMPOSE_PROJECT_NAME or "locker")
  -h, --help         Show this help message
EOF
}

WITH_AUTHENTIK=false
DO_BUILD=true
PROJECT_NAME="$(read_env_var COMPOSE_PROJECT_NAME)"
PROJECT_NAME="${PROJECT_NAME:-locker}"

while [ $# -gt 0 ]; do
  case "$1" in
    --with-authentik)
      WITH_AUTHENTIK=true
      shift
      ;;
    --no-build)
      DO_BUILD=false
      shift
      ;;
    -p|--project)
      PROJECT_NAME="${2:?--project requires a name}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ ! -f "${ROOT_DIR}/.env" ]; then
  echo "Missing .env file. Copy .env.example to .env and fill in your configuration first:" >&2
  echo "  cp .env.example .env" >&2
  exit 1
fi

for cert_file in ca.crt broker.crt broker.key backend.crt backend.key; do
  if [ ! -f "${ROOT_DIR}/.deploy/cert/${cert_file}" ]; then
    echo "Missing certificate: .deploy/cert/${cert_file}" >&2
    echo "Run ./scripts/gen-certs.sh ./.deploy/cert first." >&2
    exit 1
  fi
done

mkdir -p "${ROOT_DIR}/.deploy/data" "${ROOT_DIR}/.deploy/redis" "${ROOT_DIR}/.deploy/emqx"
if [ "${WITH_AUTHENTIK}" = "true" ]; then
  mkdir -p "${ROOT_DIR}/.deploy/authentik/pg" "${ROOT_DIR}/.deploy/authentik/media" "${ROOT_DIR}/.deploy/authentik/templates"
fi

if command -v podman-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(podman-compose)
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(podman compose)
elif command -v uvx >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then
  COMPOSE_CMD=(uvx podman-compose)
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
else
  echo "No supported Compose tool found (podman-compose, uvx podman-compose, or docker compose)." >&2
  exit 1
fi

COMPOSE_ARGS=(--env-file "${ROOT_DIR}/.env" -f "${SCRIPT_DIR}/compose.yaml")
if [ "${WITH_AUTHENTIK}" = "true" ]; then
  COMPOSE_ARGS+=(-f "${SCRIPT_DIR}/compose.authentik.yaml")
fi

UP_FLAGS=(-d)
if [ "${DO_BUILD}" = "true" ]; then
  UP_FLAGS+=(--build)
else
  UP_FLAGS+=(--no-build)
fi

echo "[launch] Project: ${PROJECT_NAME}"
echo "[launch] Using: ${COMPOSE_CMD[*]}"
"${COMPOSE_CMD[@]}" -p "${PROJECT_NAME}" "${COMPOSE_ARGS[@]}" up "${UP_FLAGS[@]}"

HEALTH_URL="$(resolve_health_url)"

if command -v curl >/dev/null 2>&1; then
  echo "[launch] Waiting for backend health check (${HEALTH_URL})..."
  for _ in $(seq 1 30); do
    if curl -fsS "${HEALTH_URL}" >/dev/null 2>&1; then
      echo "[launch] Stack is up and healthy."
      exit 0
    fi
    sleep 1
  done
  echo "[launch] Warning: backend did not respond healthy within 30s; check container logs." >&2
  exit 1
fi

echo "[launch] Stack started."
