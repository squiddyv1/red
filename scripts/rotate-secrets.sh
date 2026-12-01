#!/usr/bin/env bash
# Atomically rotate the server's jwt.key and secret.key, re-encrypting the
# secrets stored in PostgreSQL and invalidating every active session.
#
# Usage:
#   scripts/rotate-secrets.sh [--key-dir DIR] [--dsn DSN] [--artex-bin PATH] [--files-only]
#
# Environment:
#   ARTEX_JWT_KEY_DIR  key directory holding jwt.key and secret.key (default: ./keys)
#   ARTEX_PG_DSN       PostgreSQL DSN, for the atomic database re-encryption
#   ARTEX_PG_HOST …    or the component variables Docker Compose sets (HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE)
#   ARTEX_BIN          path to the artex binary (default: auto-detected, else `go run ./cmd/artex`)
#
# Guarantees:
#   1. Keys are staged in the key directory with umask 077 (mode 0600).
#   2. With a database DSN (and without --files-only), every sealed column and
#      setting is decrypted with the old secret.key, re-encrypted with the new
#      one, and auth.password_version is bumped in ONE PostgreSQL transaction
#      BEFORE secret.key is moved into place. If that step fails, neither key
#      file is replaced.
#   3. jwt.key and secret.key are replaced by POSIX atomic rename (mv in place).
#   4. Every existing JWT session is invalidated (new signing key + bumped
#      auth.password_version). Restart the server afterwards so it reloads both.
set -euo pipefail
umask 077

KEY_DIR="${ARTEX_JWT_KEY_DIR:-./keys}"
DSN="${ARTEX_PG_DSN:-}"
ARTEX_BIN="${ARTEX_BIN:-}"
FILES_ONLY=0

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --key-dir)    KEY_DIR="$2"; shift 2 ;;
    --dsn)        DSN="$2"; shift 2 ;;
    --artex-bin)  ARTEX_BIN="$2"; shift 2 ;;
    --files-only) FILES_ONLY=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "rotate-secrets.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "$KEY_DIR"
chmod 0700 "$KEY_DIR"

JWT_PATH="$KEY_DIR/jwt.key"
SECRET_PATH="$KEY_DIR/secret.key"
TMP_JWT="$KEY_DIR/.jwt.key.new.$$"
TMP_SECRET="$KEY_DIR/.secret.key.new.$$"

cleanup() {
  rm -f "$TMP_JWT" "$TMP_SECRET"
}
trap cleanup EXIT

gen_jwt_key() {
  # 32 bytes hex = 64 characters; loadOrCreateJWTKey only requires >= 32 bytes.
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

gen_secret_key() {
  # 32 random bytes base64-encoded, as db.ParseSecretKey / loadSecretKey expect.
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32
  else
    python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode("ascii"))'
  fi
}

# Stage the new keys next to their targets so the final rename(2) is atomic.
gen_jwt_key > "$TMP_JWT"
chmod 0600 "$TMP_JWT"

gen_secret_key > "$TMP_SECRET"
chmod 0600 "$TMP_SECRET"

# The database is reachable through an explicit DSN or through the component
# variables Docker Compose sets (ARTEX_PG_HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE);
# the artex binary resolves either through config.PostgresDSN.
if [ -n "$DSN" ]; then
  export ARTEX_PG_DSN="$DSN"
fi
if [ "$FILES_ONLY" -eq 0 ] && { [ -n "$DSN" ] || [ -n "${ARTEX_PG_HOST:-}" ]; }; then
  if [ -f "$SECRET_PATH" ]; then
    OLD_SECRET_FOR_DB="$SECRET_PATH"
  else
    # A database that never got a key file: rotating the staged key as both old
    # and new still seals its plaintext rows and invalidates sessions atomically.
    OLD_SECRET_FOR_DB="$TMP_SECRET"
  fi
  if [ -n "$ARTEX_BIN" ]; then
    "$ARTEX_BIN" -rotate-secrets \
      -rotate-old-secret-file "$OLD_SECRET_FOR_DB" \
      -rotate-new-secret-file "$TMP_SECRET"
  elif command -v artex >/dev/null 2>&1; then
    artex -rotate-secrets \
      -rotate-old-secret-file "$OLD_SECRET_FOR_DB" \
      -rotate-new-secret-file "$TMP_SECRET"
  else
    REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
    ( cd "$REPO_ROOT" && go run ./cmd/artex -rotate-secrets \
      -rotate-old-secret-file "$OLD_SECRET_FOR_DB" \
      -rotate-new-secret-file "$TMP_SECRET" )
  fi
elif [ "$FILES_ONLY" -eq 0 ] && [ -f "$SECRET_PATH" ]; then
  echo "[rotate-secrets] WARN: no database connection (--dsn / ARTEX_PG_DSN / ARTEX_PG_HOST); rotating the key files only." >&2
  echo "[rotate-secrets] WARN: if PostgreSQL holds enc:v1:* values sealed with the old secret.key, re-run with --dsn or restore the old secret.key before starting the server." >&2
fi

# Atomic replace, then sync the directory entry if python3 is available.
mv -f "$TMP_SECRET" "$SECRET_PATH"
mv -f "$TMP_JWT" "$JWT_PATH"
chmod 0600 "$SECRET_PATH" "$JWT_PATH"
chmod 0700 "$KEY_DIR"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$KEY_DIR" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
fi

echo "[rotate-secrets] rotated $JWT_PATH and $SECRET_PATH (mode 0600 in a 0700 directory)."
echo "[rotate-secrets] every existing session is invalidated; restart ARTEX to load the new keys."
