#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="/opt/teamclaw-backups"
RETENTION_DAYS=14
STAMP="$(date +%Y%m%d-%H%M%S)"

umask 077
mkdir -p "$BACKUP_DIR"
trap 'echo "$(date -Is) backup FAILED (line $LINENO)" >> "$BACKUP_DIR/backup.log"' ERR

docker exec teamclaw-postgres pg_dump -U teamclaw -d teamclaw -Fc > "$BACKUP_DIR/teamclaw-db-$STAMP.dump"
test -s "$BACKUP_DIR/teamclaw-db-$STAMP.dump"

tar czf "$BACKUP_DIR/teamclaw-data-$STAMP.tar.gz" -C /opt/teamclaw-data .
tar czf "$BACKUP_DIR/teamclaw-env-$STAMP.tar.gz" -C /opt/teamclaw .env .step02_credentials

find "$BACKUP_DIR" -maxdepth 1 -type f -mtime +"$RETENTION_DAYS" ! -name 'backup.log' -delete
echo "$(date -Is) backup ok: $STAMP" >> "$BACKUP_DIR/backup.log"
