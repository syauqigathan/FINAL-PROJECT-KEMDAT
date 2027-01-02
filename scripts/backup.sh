#!/bin/sh
# TASK B1 — take a backup of the database.  Run with:  make backup
#
set -eu
BACKUP_DIR="${BACKUP_DIR:-backups}"
umask 077   
sum256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

NAME="backup_$(date +%Y%m%d_%H%M%S).sql.gz"
while [ -e "$BACKUP_DIR/$NAME" ]; do   
  sleep 1
  NAME="backup_$(date +%Y%m%d_%H%M%S).sql.gz"
done
FILE="$BACKUP_DIR/$NAME"
PART="$FILE.part"
trap 'rm -f "$PART"' EXIT

if ! docker compose exec -T db sh -c \
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --no-privileges' \
  | gzip > "$PART"; then
  echo "backup FAILED: pg_dump or gzip returned an error" >&2
  exit 1
fi

if ! gzip -t "$PART" 2>/dev/null; then
  echo "backup FAILED: the file is not a valid gzip file" >&2
  exit 1
fi
if ! gunzip -c "$PART" | grep -q "CREATE TABLE"; then
  echo "backup FAILED: the dump is empty (no CREATE TABLE)" >&2
  exit 1
fi
if ! gunzip -c "$PART" | grep -q "PostgreSQL database dump complete"; then
  echo "backup FAILED: the dump is incomplete" >&2
  exit 1
fi
mv "$PART" "$FILE"

( cd "$BACKUP_DIR" && sum256 "$NAME" > "$NAME.sha256" )
chmod 600 "$FILE" "$FILE.sha256"

KEEP="$(go run ./cmd/policy retention_count)"
ls -1 "$BACKUP_DIR" | grep -E '^backup_[0-9]{8}_[0-9]{6}\.sql\.gz$' | sort -r \
  | tail -n +"$((KEEP + 1))" | while read -r OLD; do
      rm -f "$BACKUP_DIR/$OLD" "$BACKUP_DIR/$OLD.sha256"
      echo "retention: removed old backup $OLD"
    done

SIZE="$(wc -c < "$FILE" | tr -d ' ')"
COUNT="$(ls -1 "$BACKUP_DIR" | grep -cE '^backup_[0-9]{8}_[0-9]{6}\.sql\.gz$' || true)"
echo "backup OK: $FILE ($SIZE bytes), checksum $FILE.sha256, $COUNT of max $KEEP backups kept"
