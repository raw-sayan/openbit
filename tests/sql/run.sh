#!/usr/bin/env bash
set -euo pipefail

# Automated Supabase/Postgres security & idempotency verification suite.
# Requires PGHOST/PGPORT/PGUSER/PGDATABASE (or DATABASE_URL) pointing at Postgres 15+.
# Example (CI Postgres service container):
#   PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=postgres PGDATABASE=openbit_test bash tests/sql/run.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
MIG_DIR="$ROOT_DIR/supabase/migrations"

PSQL_ARGS=(-v ON_ERROR_STOP=1 -X -q)

echo "[1/6] Ensuring Supabase roles and extensions schema exist..."
psql "${PSQL_ARGS[@]}" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN BYPASSRLS;
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS extensions;
GRANT USAGE ON SCHEMA extensions TO anon, authenticated, service_role;
SQL

echo "[2/6] Applying all migrations in filename order (pass 1)..."
while IFS= read -r file; do
  echo "  -> $(basename "$file")"
  psql "${PSQL_ARGS[@]}" -f "$file"
done < <(find "$MIG_DIR" -maxdepth 1 -name '*.sql' | sort)

echo "[3/6] Re-applying all migrations in filename order (pass 2 idempotency)..."
while IFS= read -r file; do
  echo "  -> $(basename "$file")"
  psql "${PSQL_ARGS[@]}" -f "$file"
done < <(find "$MIG_DIR" -maxdepth 1 -name '*.sql' | sort)

echo "[4/6] Checking SECURITY DEFINER functions enforce fixed search_path..."
psql "${PSQL_ARGS[@]}" <<'SQL'
DO $$
DECLARE
  bad_count integer;
  bad_names text;
BEGIN
  SELECT count(*), string_agg(n.nspname || '.' || p.proname, ', ')
  INTO bad_count, bad_names
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname IN ('public', 'openbit_internal')
    AND p.prosecdef = true
    AND (
      p.proconfig IS NULL
      OR NOT ('search_path=pg_catalog' = ANY(p.proconfig))
    );
  IF bad_count > 0 THEN
    RAISE EXCEPTION 'SECURITY DEFINER functions missing SET search_path = pg_catalog: %', bad_names;
  END IF;
END $$;
SQL

echo "[5/6] Verifying anon table denial & internal/maintenance function lockdown..."
psql "${PSQL_ARGS[@]}" <<'SQL'
DO $$
DECLARE
  tbl text;
  col text;
  op text;
BEGIN
  SET LOCAL ROLE anon;
  FOR tbl IN SELECT unnest(ARRAY['rooms','messages','room_gates','gate_rate_limits','pow_redeemed','commit_replay']) LOOP
    SELECT a.attname INTO col
    FROM pg_attribute a
    WHERE a.attrelid = format('public.%I', tbl)::regclass
      AND a.attnum > 0
      AND NOT a.attisdropped
    ORDER BY a.attnum ASC
    LIMIT 1;
    FOR op IN SELECT unnest(ARRAY[
      format('SELECT count(*) FROM public.%I', tbl),
      format('INSERT INTO public.%I DEFAULT VALUES', tbl),
      format('UPDATE public.%I SET %I = %I WHERE false', tbl, col, col),
      format('DELETE FROM public.%I', tbl)
    ]) LOOP
      BEGIN
        EXECUTE op;
        RAISE EXCEPTION 'anon unexpectedly succeeded: %', op;
      EXCEPTION
        WHEN insufficient_privilege OR not_null_violation THEN
          -- insufficient_privilege is expected; check specifically insufficient_privilege
          IF SQLSTATE <> '42501' THEN
            RAISE EXCEPTION 'unexpected SQLSTATE % for %: %', SQLSTATE, op, SQLERRM;
          END IF;
      END;
    END LOOP;
  END LOOP;

  BEGIN
    PERFORM openbit_internal.enforce_rate_limit('test:anon', 1, 60);
    RAISE EXCEPTION 'anon unexpectedly called openbit_internal.enforce_rate_limit';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM openbit_internal.verify_pow('join_room', repeat('a', 64), 0, 0);
    RAISE EXCEPTION 'anon unexpectedly called openbit_internal.verify_pow';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM * FROM openbit_internal.create_or_load_room(repeat('a', 64));
    RAISE EXCEPTION 'anon unexpectedly called openbit_internal.create_or_load_room';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM public.purge_expired_blocks();
    RAISE EXCEPTION 'anon unexpectedly called public.purge_expired_blocks';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;
END $$;
SQL

echo "[6/6] Verifying gate-to-room binding and TTL shredding + verify_chain integrity..."
psql "${PSQL_ARGS[@]}" <<'SQL'
CREATE OR REPLACE FUNCTION pg_temp.mine_pow(p_op text, p_target text, p_start_nonce bigint DEFAULT 0)
RETURNS TABLE (ts bigint, nonce bigint)
LANGUAGE plpgsql
AS $$
DECLARE
  v_ts bigint := floor(extract(epoch FROM now()))::bigint;
  v_nonce bigint := p_start_nonce;
  v_digest text;
BEGIN
  LOOP
    v_digest := encode(
      extensions.digest('openbit:pow:v1|' || p_op || '|' || lower(p_target) || '|' || v_ts::text || '|' || v_nonce::text, 'sha256'),
      'hex'
    );
    IF left(v_digest, 4) = '0000' THEN
      RETURN QUERY SELECT v_ts, v_nonce;
      RETURN;
    END IF;
    v_nonce := v_nonce + 1;
  END LOOP;
END $$;

DO $$
DECLARE
  v_gate text := repeat('a', 64);
  v_ver text := repeat('b', 64);
  v_room_a text := repeat('c', 64);
  v_room_b text := repeat('d', 64);
  v_pow record;
  v_res record;
BEGIN
  SET LOCAL ROLE anon;

  SELECT * INTO v_pow FROM pg_temp.mine_pow('claim_gate_and_join', v_gate, 0);
  PERFORM * FROM public.claim_gate_and_join(
    v_gate, v_ver, v_room_a, 'sealed', NULL, NULL, v_pow.ts, v_pow.nonce, 4, repeat('01', 16)
  );

  -- Gate A verifier + wrong room B fingerprint MUST be rejected
  SELECT * INTO v_pow FROM pg_temp.mine_pow('verify_gate_and_join', v_gate, 0);
  SELECT * INTO v_res FROM public.verify_gate_and_join(v_gate, v_ver, v_room_b, NULL, v_pow.ts, v_pow.nonce);
  IF v_res.verified IS TRUE OR v_res.id IS NOT NULL THEN
    RAISE EXCEPTION 'gate-to-room binding bypassed: wrong room unlocked';
  END IF;

  -- Gate A verifier + bound room A fingerprint MUST succeed
  SELECT * INTO v_pow FROM pg_temp.mine_pow('verify_gate_and_join', v_gate, v_pow.nonce + 1);
  SELECT * INTO v_res FROM public.verify_gate_and_join(v_gate, v_ver, v_room_a, NULL, v_pow.ts, v_pow.nonce);
  IF v_res.verified IS NOT TRUE OR v_res.id IS NULL THEN
    RAISE EXCEPTION 'valid gate-to-room verification failed: %', v_res.error_msg;
  END IF;

  -- Commit block with 1s TTL
  PERFORM * FROM public.commit_block(v_room_a, 'nd_01020304050607', 'c2VjcmV0', 'aXYxMjM0NTY=', 'msg', 1, 0);
  RESET ROLE;
END $$;

SELECT pg_sleep(1.2);
SELECT public.purge_expired_blocks();

DO $$
DECLARE
  v_room_a text := repeat('c', 64);
  v_valid boolean;
  v_blocks bigint;
  v_broken bigint;
  v_ct text;
  v_iv text;
  v_shredded boolean;
BEGIN
  SET LOCAL ROLE anon;
  SELECT f.ciphertext, f.iv, f.shredded INTO v_ct, v_iv, v_shredded
  FROM public.fetch_blocks(v_room_a, 0) f
  WHERE f.height = 1;
  IF NOT v_shredded OR v_ct <> '' OR v_iv <> '' THEN
    RAISE EXCEPTION 'TTL shred left ciphertext or failed to mark shredded (shredded=%, ct=%)', v_shredded, v_ct;
  END IF;

  SELECT vc.valid, vc.blocks, vc.broken_at INTO v_valid, v_blocks, v_broken
  FROM public.verify_chain(v_room_a) vc;
  IF v_valid IS NOT TRUE OR v_broken IS NOT NULL OR v_blocks <> 1 THEN
    RAISE EXCEPTION 'verify_chain failed after TTL purge (valid=%, blocks=%, broken_at=%)', v_valid, v_blocks, v_broken;
  END IF;
  RESET ROLE;
END $$;
SQL

echo "All PostgreSQL migration, RLS, gate-binding, and TTL-shred checks passed."
