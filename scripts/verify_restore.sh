#!/bin/sh
# Run only in a disposable postgres container. Never restore into an existing cluster.
set -eu
umask 077
work=$(mktemp -d /tmp/mpvm-restore.XXXXXXXX)
export PGHOST="$work" PGUSER=postgres PGDATABASE=postgres PGPORT=55476 PGCONNECT_TIMEOUT=5 PGTZ=UTC
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS
signature() {
  psql -X -A -t -v ON_ERROR_STOP=1 "$@" <<'SQL'
SELECT version_num FROM alembic_version;
SELECT format('SELECT %L, count(*), coalesce(bit_xor(hashtextextended(row_to_json(x)::text, 0)),0) FROM %I x', t, t)
FROM unnest(ARRAY['asset_cards','asset_card_history','asset_card_vulnerabilities','vulnerability_passports',
    'asset_card_vulnerability_passports','operations','operation_events','external_operations','runtime_jobs',
    'runtime_outbox','remediation_cases','remediation_case_events','app_auth_audit_events','app_roles',
    'app_role_permissions','app_user_roles','app_users']) AS names(t)
ORDER BY t
\gexec
SQL
}

case "${1:-}" in
  --test-fixture)
    # This is deliberately a fixed, disposable test service. No operator URL.
    signature -h test-postgres -p 5432 -U test -d mpvm_test > "$work/source"
    dump="$work/archive.dump"
    pg_dump -h test-postgres -p 5432 -U test -d mpvm_test -Fc --no-owner --no-acl -f "$dump"
    ;;
  /backup/archive.dump) dump=$1 ;;
  *) echo "Use --test-fixture or a read-only /backup/archive.dump" >&2; exit 2 ;;
esac
unset PGPASSWORD
pg_restore --list "$dump" > "$work/list"
initdb -D "$work/data" --auth-local=trust --auth-host=reject --encoding=UTF8 --locale=C >/dev/null
pg_ctl -D "$work/data" -o "-h '' -k $work -p $PGPORT" -l "$work/server.log" -w start >/dev/null
trap 'pg_ctl -D "$work/data" -m fast -w stop >/dev/null' EXIT
createdb checked
export PGDATABASE=checked
pg_restore --single-transaction --exit-on-error --no-owner --no-acl -d checked "$dump"
signature > "$work/restored"
if [ -f "$work/source" ]; then
  cmp "$work/source" "$work/restored"
  [ "$(psql -XAt -c 'SELECT count(*) FROM asset_cards')" -gt 0 ]
  [ "$(psql -XAt -c 'SELECT count(*) FROM operations')" -gt 0 ]
fi
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
DO $$
DECLARE new_key bigint;
BEGIN
  IF (SELECT count(*) FROM alembic_version) <> 1
     OR EXISTS (SELECT FROM pg_index WHERE NOT indisvalid)
     OR EXISTS (SELECT FROM operation_events e LEFT JOIN operations o USING(operation_id) WHERE o.operation_id IS NULL)
  THEN RAISE EXCEPTION 'Invalid migration head, index or event reference'; END IF;
  INSERT INTO import_runs(source,started_at) VALUES ('restore-probe',clock_timestamp()::text) RETURNING id INTO new_key;
  IF NOT EXISTS (SELECT FROM runtime_outbox WHERE topic='OperationChanged' AND source_key=new_key::text
                 AND source_kind='pdql_export' AND source_revision>0)
  THEN RAISE EXCEPTION 'Operation outbox did not resume'; END IF;
END $$;
ROLLBACK;
SQL
echo "Restore verified in a private cluster. Schema $(head -n 1 "$work/restored")."
