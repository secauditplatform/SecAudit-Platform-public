#!/bin/sh
# archive_timeout 300s: a committed transaction reaches the WAL volume within 5 minutes.
set -eu
mkdir -p /var/lib/postgresql/wal_archive
chown postgres:postgres /var/lib/postgresql/wal_archive
chmod 700 /var/lib/postgresql/wal_archive
exec docker-entrypoint.sh postgres \
  -c archive_mode=on \
  -c archive_timeout=300 \
  -c "archive_command=test ! -f /var/lib/postgresql/wal_archive/%f && cp %p /var/lib/postgresql/wal_archive/%f"
