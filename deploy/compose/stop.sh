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

usage() {
  cat <<EOF
Usage: $0 [OPTIONS]

Stop and tear down the LockerBackend container stack (preserving ./.deploy/ data).

Options:
  --with-authentik   Also stop bundled Authentik services (compose.authentik.yaml)
  --keep-containers  Stop containers without removing them (runs 'stop' instead of 'down')
  --remove-orphans   Remove containers for services not defined in the Compose file
  -p, --project NAME Override Compose project name (default: COMPOSE_PROJECT_NAME or "locker")
  -h, --help         Show this help message
EOF
}

WITH_AUTHENTIK=false
KEEP_CONTAINERS=false
REMOVE_ORPHANS=false
PROJECT_NAME="$(read_env_var COMPOSE_PROJECT_NAME)"
PROJECT_NAME="${PROJECT_NAME:-locker}"

while [ $# -gt 0 ]; do
  case "$1" in
    --with-authentik)
      WITH_AUTHENTIK=true
      shift
      ;;
    --keep-containers)
      KEEP_CONTAINERS=true
      shift
      ;;
    --remove-orphans)
      REMOVE_ORPHANS=true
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

if [ "${KEEP_CONTAINERS}" = "true" ] && [ "${REMOVE_ORPHANS}" = "true" ]; then
  echo "Options --keep-containers and --remove-orphans cannot be used together." >&2
  exit 1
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

COMPOSE_ARGS=(-f "${SCRIPT_DIR}/compose.yaml")
if [ -f "${ROOT_DIR}/.env" ]; then
  COMPOSE_ARGS+=(--env-file "${ROOT_DIR}/.env")
fi
if [ "${WITH_AUTHENTIK}" = "true" ]; then
  COMPOSE_ARGS+=(-f "${SCRIPT_DIR}/compose.authentik.yaml")
fi

echo "[stop] Project: ${PROJECT_NAME}"
echo "[stop] Using: ${COMPOSE_CMD[*]}"

if [ "${KEEP_CONTAINERS}" = "true" ]; then
  "${COMPOSE_CMD[@]}" -p "${PROJECT_NAME}" "${COMPOSE_ARGS[@]}" stop
  echo "[stop] Containers stopped (preserved)."
else
  DOWN_FLAGS=()
  if [ "${REMOVE_ORPHANS}" = "true" ]; then
    DOWN_FLAGS+=(--remove-orphans)
  fi
  "${COMPOSE_CMD[@]}" -p "${PROJECT_NAME}" "${COMPOSE_ARGS[@]}" down "${DOWN_FLAGS[@]}"
  echo "[stop] Stack stopped and removed (./.deploy/ data preserved)."
fi
