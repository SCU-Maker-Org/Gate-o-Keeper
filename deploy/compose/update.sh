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

Build the updated backend image while the current container stays online,
then perform a fast container switch with automatic rollback on health-check failure.

Options:
  --check            Fetch remote commits and report if updates are available
  --force            Rebuild and switch backend even when already at latest commit
  -b, --branch NAME  Override git branch (default: UPDATE_GIT_BRANCH or current branch)
  -p, --project NAME Override Compose project name (default: COMPOSE_PROJECT_NAME or "locker")
  -h, --help         Show this help message
EOF
}

CHECK_ONLY=false
FORCE=false
BRANCH_OVERRIDE=""
PROJECT_NAME="$(read_env_var COMPOSE_PROJECT_NAME)"
PROJECT_NAME="${PROJECT_NAME:-locker}"

while [ $# -gt 0 ]; do
  case "$1" in
    --check)
      CHECK_ONLY=true
      shift
      ;;
    --force)
      FORCE=true
      shift
      ;;
    -b|--branch)
      BRANCH_OVERRIDE="${2:?--branch requires a branch name}"
      shift 2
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

mkdir -p "${ROOT_DIR}/.deploy"
exec 9>"${ROOT_DIR}/.deploy/.update.lock"
if ! flock -n 9; then
  echo "[update] Another update is already running." >&2
  exit 1
fi

if command -v podman-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(podman-compose)
  ENGINE="podman"
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(podman compose)
  ENGINE="podman"
elif command -v uvx >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then
  COMPOSE_CMD=(uvx podman-compose)
  ENGINE="podman"
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
  ENGINE="docker"
else
  echo "No supported Compose tool found (podman-compose, uvx podman-compose, or docker compose)." >&2
  exit 1
fi

find_backend_cid() {
  local cid
  cid="$("${ENGINE}" ps -q \
    --filter "label=com.docker.compose.project=${PROJECT_NAME}" \
    --filter "label=com.docker.compose.service=backend" | head -n1 || true)"
  if [ -z "${cid}" ]; then
    cid="$("${ENGINE}" ps -q \
      --filter "name=^/?${PROJECT_NAME}[_-]backend([_-]1)?$" | head -n1 || true)"
  fi
  printf '%s' "${cid}"
}

wait_for_health() {
  local health_url="$1"
  local cid=""
  for _ in $(seq 1 30); do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS "${health_url}" >/dev/null 2>&1; then
        return 0
      fi
    else
      cid="$(find_backend_cid)"
      if [ -n "${cid}" ]; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

GIT_URL="$(read_env_var UPDATE_GIT_URL)"
REMOTE_REF="${GIT_URL:-origin}"
BRANCH="${BRANCH_OVERRIDE:-$(read_env_var UPDATE_GIT_BRANCH)}"
if [ -z "${BRANCH}" ]; then
  BRANCH="$(git rev-parse --abbrev-ref HEAD)"
fi
if [ "${BRANCH}" = "HEAD" ] || [ -z "${BRANCH}" ]; then
  BRANCH="main"
fi

HEALTH_URL="$(resolve_health_url)"

echo "[update] Project: ${PROJECT_NAME} (engine: ${ENGINE})"
echo "[update] Fetching branch '${BRANCH}'..."
git fetch --quiet "${REMOTE_REF}" "${BRANCH}"

LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git rev-parse FETCH_HEAD)"
NEEDS_PULL=false

if [ "${LOCAL_SHA}" = "${REMOTE_SHA}" ]; then
  if [ "${CHECK_ONLY}" = "true" ]; then
    echo "[update] Up to date (${LOCAL_SHA:0:7})."
    exit 0
  fi
  if [ "${FORCE}" != "true" ]; then
    echo "[update] Already up to date (${LOCAL_SHA:0:7}). Use --force to rebuild anyway."
    exit 0
  fi
elif git merge-base --is-ancestor "${REMOTE_SHA}" "${LOCAL_SHA}"; then
  if [ "${CHECK_ONLY}" = "true" ]; then
    echo "[update] Up to date (local ${LOCAL_SHA:0:7} is ahead of remote ${REMOTE_SHA:0:7})."
    exit 0
  fi
  if [ "${FORCE}" != "true" ]; then
    echo "[update] Local branch (${LOCAL_SHA:0:7}) is already ahead of remote (${REMOTE_SHA:0:7}). Use --force to rebuild anyway."
    exit 0
  fi
elif git merge-base --is-ancestor "${LOCAL_SHA}" "${REMOTE_SHA}"; then
  NEEDS_PULL=true
  if [ "${CHECK_ONLY}" = "true" ]; then
    echo "[update] Update available: ${LOCAL_SHA:0:7} -> ${REMOTE_SHA:0:7}"
    git log --oneline "${LOCAL_SHA}..${REMOTE_SHA}"
    exit 0
  fi
else
  echo "[update] Local (${LOCAL_SHA:0:7}) and remote (${REMOTE_SHA:0:7}) have diverged; cannot fast-forward." >&2
  exit 1
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "[update] Tracked files have uncommitted changes. Commit or stash them before updating." >&2
  exit 1
fi

PREV_CID="$(find_backend_cid)"
PREV_IMAGE_ID=""
PREV_IMAGE_NAME=""
ROLLBACK_TAG="localhost/${PROJECT_NAME}-backend:prev"

if [ -n "${PREV_CID}" ]; then
  PREV_IMAGE_ID="$("${ENGINE}" inspect --format '{{.Image}}' "${PREV_CID}" 2>/dev/null || true)"
  PREV_IMAGE_NAME="$("${ENGINE}" inspect --format '{{.Config.Image}}' "${PREV_CID}" 2>/dev/null || true)"
  if [ -n "${PREV_IMAGE_ID}" ]; then
    "${ENGINE}" tag "${PREV_IMAGE_ID}" "${ROLLBACK_TAG}" >/dev/null 2>&1 || true
    echo "[update] Backed up running image (${PREV_IMAGE_ID:0:12}) -> ${ROLLBACK_TAG}"
  fi
else
  echo "[update] Note: no running backend container found for project '${PROJECT_NAME}'; will start after build."
fi

if [ "${NEEDS_PULL}" = "true" ]; then
  echo "[update] Fast-forwarding ${LOCAL_SHA:0:7} -> ${REMOTE_SHA:0:7}..."
  git merge --ff-only FETCH_HEAD
fi

COMPOSE_ARGS=(-p "${PROJECT_NAME}" -f "${SCRIPT_DIR}/compose.yaml")
if [ -f "${ROOT_DIR}/.env" ]; then
  COMPOSE_ARGS+=(--env-file "${ROOT_DIR}/.env")
fi

echo "[update] Building new backend image while current container remains online..."
if ! "${COMPOSE_CMD[@]}" "${COMPOSE_ARGS[@]}" build backend; then
  echo "[update] Build failed; restoring git HEAD to ${LOCAL_SHA:0:7} (running container untouched)." >&2
  if [ "${NEEDS_PULL}" = "true" ]; then
    git reset --hard "${LOCAL_SHA}" >/dev/null
  fi
  exit 1
fi

echo "[update] Build succeeded. Switching backend container..."
"${COMPOSE_CMD[@]}" "${COMPOSE_ARGS[@]}" up -d --no-deps --no-build --force-recreate backend

if wait_for_health "${HEALTH_URL}"; then
  echo "[update] Backend is healthy! (${LOCAL_SHA:0:7} -> ${REMOTE_SHA:0:7})"
  exit 0
fi

echo "[update] Health check failed after switch!" >&2
if [ -n "${PREV_IMAGE_ID}" ]; then
  NEW_CID="$(find_backend_cid)"
  TARGET_IMAGE="${PREV_IMAGE_NAME}"
  if [ -n "${NEW_CID}" ]; then
    NEW_IMAGE_NAME="$("${ENGINE}" inspect --format '{{.Config.Image}}' "${NEW_CID}" 2>/dev/null || true)"
    if [ -n "${NEW_IMAGE_NAME}" ]; then
      TARGET_IMAGE="${NEW_IMAGE_NAME}"
    fi
  fi
  if [ -n "${TARGET_IMAGE}" ]; then
    echo "[update] Rolling back ${TARGET_IMAGE} to ${ROLLBACK_TAG}..." >&2
    "${ENGINE}" tag "${ROLLBACK_TAG}" "${TARGET_IMAGE}" >/dev/null 2>&1 || true
    "${COMPOSE_CMD[@]}" "${COMPOSE_ARGS[@]}" up -d --no-deps --no-build --force-recreate backend || true
  fi
fi

if [ "${NEEDS_PULL}" = "true" ]; then
  git reset --hard "${LOCAL_SHA}" >/dev/null || true
fi
echo "[update] Update failed and rolled back to ${LOCAL_SHA:0:7}." >&2
exit 1
