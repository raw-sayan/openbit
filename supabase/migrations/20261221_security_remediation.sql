-- Comprehensive security remediation migration for Supabase (Phase 2, 6, 7, 9).
-- Safe for both clean installs (applied in sequence after 20260806..20261219)
-- and upgrades of existing deployments.

-- 1. Lock down direct table & internal schema access from anon/authenticated/PUBLIC
REVOKE ALL ON SCHEMA openbit_internal FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.rooms FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.messages FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.room_gates FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.gate_rate_limits FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.pow_redeemed FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.rooms TO service_role;
GRANT ALL ON TABLE public.messages TO service_role;
GRANT ALL ON TABLE public.room_gates TO service_role;
GRANT ALL ON TABLE public.gate_rate_limits TO service_role;
GRANT ALL ON TABLE public.pow_redeemed TO service_role;

-- 2. Gate-to-room binding, KDF v4 metadata, canonical block hash v2, and commit replay cache
ALTER TABLE public.messages
  ADD COLUMN IF NOT EXISTS hash_version integer NOT NULL DEFAULT 1;

ALTER TABLE public.room_gates
  ADD COLUMN IF NOT EXISTS primary_code_hash text NULL,
  ADD COLUMN IF NOT EXISTS decoy_code_hash text NULL,
  ADD COLUMN IF NOT EXISTS kdf_version integer NOT NULL DEFAULT 3,
  ADD COLUMN IF NOT EXISTS kdf_salt text NULL;

CREATE TABLE IF NOT EXISTS public.commit_replay (
  replay_key text PRIMARY KEY,
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS commit_replay_expires_idx ON public.commit_replay (expires_at);

ALTER TABLE public.commit_replay ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.commit_replay FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.commit_replay TO service_role;

DROP POLICY IF EXISTS "no direct commit_replay access" ON public.commit_replay;
CREATE POLICY "no direct commit_replay access" ON public.commit_replay FOR SELECT USING (false);

-- 3. Harden internal helpers with SET search_path = pg_catalog and full schema qualification
CREATE OR REPLACE FUNCTION openbit_internal.enforce_rate_limit(
  p_bucket text,
  p_max_hits integer,
  p_window_seconds integer
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_now timestamptz := now();
  v_row public.gate_rate_limits%ROWTYPE;
  v_count integer;
BEGIN
  IF p_bucket IS NULL OR length(p_bucket) = 0 OR length(p_bucket) > 160 THEN
    RAISE EXCEPTION 'invalid rate-limit bucket';
  END IF;

  -- Bounded cache cleanup when table grows large
  SELECT count(*) INTO v_count FROM public.gate_rate_limits;
  IF v_count > 10000 THEN
    DELETE FROM public.gate_rate_limits
    WHERE window_start + interval '10 minutes' <= v_now;
  END IF;

  INSERT INTO public.gate_rate_limits (bucket, window_start, hit_count)
  VALUES (p_bucket, v_now, 1)
  ON CONFLICT (bucket) DO UPDATE
  SET hit_count = CASE
        WHEN public.gate_rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN 1
        ELSE public.gate_rate_limits.hit_count + 1
      END,
      window_start = CASE
        WHEN public.gate_rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN v_now
        ELSE public.gate_rate_limits.window_start
      END
  RETURNING * INTO v_row;

  IF v_row.hit_count > p_max_hits THEN
    RAISE EXCEPTION 'Rate limit exceeded — retry shortly' USING ERRCODE = '54000';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION openbit_internal.verify_pow(
  p_op text,
  p_target text,
  p_pow_ts bigint,
  p_pow_nonce bigint
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_now_sec bigint := floor(extract(epoch FROM now()))::bigint;
  v_digest text;
  v_key text;
  v_inserted text;
BEGIN
  IF p_pow_ts IS NULL OR p_pow_nonce IS NULL OR p_pow_nonce < 0 THEN
    RAISE EXCEPTION 'Valid client proof-of-work (p_pow_ts, p_pow_nonce) required';
  END IF;
  IF abs(v_now_sec - p_pow_ts) > 180 THEN
    RAISE EXCEPTION 'Client proof-of-work expired';
  END IF;

  v_digest := encode(
    extensions.digest(
      'openbit:pow:v1|' || p_op || '|' || lower(p_target) || '|' || p_pow_ts::text || '|' || p_pow_nonce::text,
      'sha256'
    ),
    'hex'
  );
  IF left(v_digest, 4) <> '0000' THEN
    RAISE EXCEPTION 'Invalid client proof-of-work';
  END IF;

  DELETE FROM public.pow_redeemed WHERE expires_at <= now();

  v_key := p_op || '|' || lower(p_target) || '|' || p_pow_ts::text || '|' || p_pow_nonce::text;
  INSERT INTO public.pow_redeemed (pow_key, expires_at)
  VALUES (v_key, now() + interval '240 seconds')
  ON CONFLICT (pow_key) DO NOTHING
  RETURNING pow_key INTO v_inserted;

  IF v_inserted IS NULL THEN
    RAISE EXCEPTION 'Proof-of-work already redeemed';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION openbit_internal.create_or_load_room(p_code_hash text)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
  v_room public.rooms%ROWTYPE;
  v_room_count bigint;
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = v_fp;
  IF NOT FOUND THEN
    SELECT count(*) INTO v_room_count FROM public.rooms;
    IF v_room_count >= 2000 THEN
      RAISE EXCEPTION 'relay room capacity reached' USING ERRCODE = '54000';
    END IF;

    INSERT INTO public.rooms (code_hash, label, genesis_hash)
    VALUES (
      v_fp,
      'sealed',
      encode(extensions.digest('genesis:' || v_fp, 'sha256'), 'hex')
    )
    ON CONFLICT (code_hash) DO NOTHING
    RETURNING * INTO v_room;

    IF v_room.id IS NULL THEN
      SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = v_fp;
    END IF;
  END IF;

  RETURN QUERY
  SELECT v_room.id, 'sealed'::text, v_room.genesis_hash, v_room.created_at,
         COALESCE((SELECT max(m.height) FROM public.messages m WHERE m.room_id = v_room.id), 0::bigint);
END;
$$;

REVOKE ALL ON FUNCTION openbit_internal.enforce_rate_limit(text, integer, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION openbit_internal.verify_pow(text, text, bigint, bigint) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION openbit_internal.create_or_load_room(text) FROM PUBLIC, anon, authenticated;

-- 4. Update purge_expired_blocks to bound rate/replay caches as well
CREATE OR REPLACE FUNCTION public.purge_expired_blocks()
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_shredded bigint;
BEGIN
  UPDATE public.messages
  SET ciphertext = '',
      iv = '',
      alias = 'shredded',
      shredded = true,
      expires_at = NULL
  WHERE NOT shredded
    AND expires_at IS NOT NULL
    AND expires_at <= now();
  GET DIAGNOSTICS v_shredded = ROW_COUNT;

  DELETE FROM public.pow_redeemed WHERE expires_at <= now();
  DELETE FROM public.commit_replay WHERE expires_at <= now();
  DELETE FROM public.gate_rate_limits WHERE window_start + interval '15 minutes' <= now();

  RETURN v_shredded;
END;
$$;

REVOKE ALL ON FUNCTION public.purge_expired_blocks() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.purge_expired_blocks() TO service_role;

-- 5. Recreate public RPCs with strict search_path, gate-to-room binding, KDF v4 support,
--    uniform auth responses, consistent TTL (1..86400), global quotas, and canonical block hash v2.
DROP FUNCTION IF EXISTS public.join_room(text, text);
DROP FUNCTION IF EXISTS public.join_room(text, text, bigint, bigint);
DROP FUNCTION IF EXISTS public.probe_gate(text);
DROP FUNCTION IF EXISTS public.probe_gate(text, bigint, bigint);
DROP FUNCTION IF EXISTS public.claim_gate_and_join(text, text, text, text);
DROP FUNCTION IF EXISTS public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint);
DROP FUNCTION IF EXISTS public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint, integer, text);
DROP FUNCTION IF EXISTS public.verify_gate_and_join(text, text, text, text);
DROP FUNCTION IF EXISTS public.verify_gate_and_join(text, text, text, text, bigint, bigint);
DROP FUNCTION IF EXISTS public.fetch_blocks(text, bigint);
DROP FUNCTION IF EXISTS public.commit_block(text, text, text, text, text);
DROP FUNCTION IF EXISTS public.commit_block(text, text, text, text, text, integer);
DROP FUNCTION IF EXISTS public.commit_block(text, text, text, text, text, integer, bigint);
DROP FUNCTION IF EXISTS public.verify_chain(text);

CREATE OR REPLACE FUNCTION public.join_room(
  p_code_hash text,
  p_label text DEFAULT NULL,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  PERFORM openbit_internal.verify_pow('join_room', v_fp, p_pow_ts, p_pow_nonce);

  IF EXISTS (
    SELECT 1 FROM public.room_gates g
    WHERE g.primary_code_hash = v_fp OR g.decoy_code_hash = v_fp
  ) THEN
    RAISE EXCEPTION 'Channel is passcode-protected — use verify_gate_and_join';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.rooms r WHERE r.code_hash = v_fp) THEN
    PERFORM openbit_internal.enforce_rate_limit('create:global', 30, 60);
  END IF;

  RETURN QUERY SELECT * FROM openbit_internal.create_or_load_room(v_fp);
END;
$$;

CREATE OR REPLACE FUNCTION public.probe_gate(
  p_gate_id text,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE ("exists" boolean, locked_seconds integer, kdf_version integer, kdf_salt text)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_gate public.room_gates%ROWTYPE;
  v_locked integer := 0;
BEGIN
  IF p_gate_id IS NULL OR p_gate_id !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate id';
  END IF;

  PERFORM openbit_internal.enforce_rate_limit('probe:global', 60, 60);
  PERFORM openbit_internal.verify_pow('probe_gate', lower(p_gate_id), p_pow_ts, p_pow_nonce);

  SELECT * INTO v_gate FROM public.room_gates g WHERE g.gate_id = lower(p_gate_id);
  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 0, 4, NULL::text;
    RETURN;
  END IF;

  IF v_gate.locked_until IS NOT NULL AND v_gate.locked_until > now() THEN
    v_locked := GREATEST(1, ceil(extract(epoch FROM (v_gate.locked_until - now())))::integer);
  END IF;

  RETURN QUERY SELECT true, v_locked, COALESCE(v_gate.kdf_version, 3), v_gate.kdf_salt;
END;
$$;

CREATE OR REPLACE FUNCTION public.claim_gate_and_join(
  p_gate_id text,
  p_verifier text,
  p_code_hash text,
  p_label text DEFAULT NULL,
  p_decoy_verifier text DEFAULT NULL,
  p_decoy_code_hash text DEFAULT NULL,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL,
  p_kdf_version integer DEFAULT 3,
  p_kdf_salt text DEFAULT NULL
)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_gate_id text;
  v_primary_fp text;
  v_decoy_fp text := NULL;
  v_verifier_hash text;
  v_decoy_hash text := NULL;
  v_inserted text;
  v_kdf_ver integer := CASE WHEN p_kdf_version = 4 THEN 4 ELSE 3 END;
  v_kdf_salt text := NULL;
BEGIN
  IF p_gate_id IS NULL OR p_gate_id !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate id';
  END IF;
  IF p_verifier IS NULL OR p_verifier !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate verifier';
  END IF;
  IF p_code_hash IS NULL OR p_code_hash !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;
  IF v_kdf_ver = 4 THEN
    IF p_kdf_salt IS NULL OR p_kdf_salt !~ '^[0-9a-fA-F]{32}$' THEN
      RAISE EXCEPTION 'invalid kdf salt for v4 gate';
    END IF;
    v_kdf_salt := lower(p_kdf_salt);
  END IF;

  v_gate_id := lower(p_gate_id);
  v_primary_fp := lower(p_code_hash);

  IF p_decoy_verifier IS NOT NULL THEN
    IF p_decoy_verifier !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'invalid decoy gate verifier';
    END IF;
    IF p_decoy_code_hash IS NULL OR p_decoy_code_hash !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'invalid decoy room fingerprint';
    END IF;
    IF lower(p_decoy_verifier) = lower(p_verifier) THEN
      RAISE EXCEPTION 'decoy passcode must differ from primary passcode';
    END IF;
    v_decoy_fp := lower(p_decoy_code_hash);
    IF v_decoy_fp = v_primary_fp THEN
      RAISE EXCEPTION 'decoy room fingerprint must differ from primary';
    END IF;
    v_decoy_hash := encode(extensions.digest('bitchain-gate:' || lower(p_decoy_verifier), 'sha256'), 'hex');
  END IF;

  PERFORM openbit_internal.enforce_rate_limit('create:global', 30, 60);
  PERFORM openbit_internal.verify_pow('claim_gate_and_join', v_gate_id, p_pow_ts, p_pow_nonce);

  IF EXISTS (
    SELECT 1 FROM public.rooms r WHERE r.code_hash = v_primary_fp OR (v_decoy_fp IS NOT NULL AND r.code_hash = v_decoy_fp)
  ) THEN
    RAISE EXCEPTION 'room fingerprint already bound' USING ERRCODE = '23505';
  END IF;

  v_verifier_hash := encode(extensions.digest('bitchain-gate:' || lower(p_verifier), 'sha256'), 'hex');

  INSERT INTO public.room_gates (
    gate_id, verifier_hash, decoy_verifier_hash, primary_code_hash, decoy_code_hash, kdf_version, kdf_salt
  )
  VALUES (
    v_gate_id, v_verifier_hash, v_decoy_hash, v_primary_fp, v_decoy_fp, v_kdf_ver, v_kdf_salt
  )
  ON CONFLICT (gate_id) DO NOTHING
  RETURNING gate_id INTO v_inserted;

  IF v_inserted IS NULL THEN
    RAISE EXCEPTION 'channel already exists — enter creator passcode' USING ERRCODE = '23505';
  END IF;

  IF v_decoy_hash IS NOT NULL THEN
    PERFORM * FROM openbit_internal.create_or_load_room(v_decoy_fp);
  END IF;

  RETURN QUERY SELECT * FROM openbit_internal.create_or_load_room(v_primary_fp);
END;
$$;

CREATE OR REPLACE FUNCTION public.verify_gate_and_join(
  p_gate_id text,
  p_verifier text,
  p_code_hash text,
  p_label text DEFAULT NULL,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE (
  verified boolean,
  error_msg text,
  locked_seconds integer,
  id uuid,
  label text,
  genesis_hash text,
  created_at timestamptz,
  height bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_gate public.room_gates%ROWTYPE;
  v_gate_id text;
  v_fp text;
  v_cand_hash text;
  v_wait integer;
  v_fails integer;
  v_lock_count integer;
  v_lock timestamptz := NULL;
  v_room RECORD;
  v_primary_match boolean := false;
  v_decoy_match boolean := false;
  v_branch_ok boolean := false;
  v_target_fp text;
BEGIN
  IF p_gate_id IS NULL OR p_gate_id !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate id';
  END IF;
  IF p_verifier IS NULL OR p_verifier !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate verifier';
  END IF;
  IF p_code_hash IS NULL OR p_code_hash !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  v_gate_id := lower(p_gate_id);
  v_fp := lower(p_code_hash);
  PERFORM openbit_internal.enforce_rate_limit('verify:global', 120, 60);
  PERFORM openbit_internal.verify_pow('verify_gate_and_join', v_gate_id, p_pow_ts, p_pow_nonce);

  SELECT * INTO v_gate FROM public.room_gates g WHERE g.gate_id = v_gate_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'Wrong channel passcode — access denied'::text, 0, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    RETURN;
  END IF;

  IF v_gate.locked_until IS NOT NULL AND v_gate.locked_until > now() THEN
    v_wait := GREATEST(1, ceil(extract(epoch FROM (v_gate.locked_until - now())))::integer);
    RETURN QUERY SELECT false, format('Too many wrong passcodes — retry in %ss', v_wait), v_wait, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    RETURN;
  END IF;

  v_cand_hash := encode(extensions.digest('bitchain-gate:' || lower(p_verifier), 'sha256'), 'hex');
  v_primary_match := (v_cand_hash = v_gate.verifier_hash);
  v_decoy_match := (v_gate.decoy_verifier_hash IS NOT NULL AND v_cand_hash = v_gate.decoy_verifier_hash);

  -- Enforce gate-to-room binding on both primary and decoy branches (including cross-branch protection on legacy rows)
  v_branch_ok := (v_primary_match AND (v_gate.primary_code_hash IS NULL OR v_fp = v_gate.primary_code_hash) AND (v_gate.decoy_code_hash IS NULL OR v_fp <> v_gate.decoy_code_hash))
    OR (v_decoy_match AND (v_gate.decoy_code_hash IS NULL OR v_fp = v_gate.decoy_code_hash) AND (v_gate.primary_code_hash IS NULL OR v_fp <> v_gate.primary_code_hash));

  IF NOT v_branch_ok THEN
    v_fails := v_gate.fail_count + 1;
    v_lock_count := v_gate.lock_count;
    IF (v_fails % 5) = 0 THEN
      v_lock_count := v_lock_count + 1;
      v_wait := LEAST((60 * power(2, LEAST(v_lock_count - 1, 6)))::integer, 3600);
      v_lock := now() + make_interval(secs => v_wait);
    END IF;
    UPDATE public.room_gates
    SET fail_count = v_fails,
        lock_count = v_lock_count,
        locked_until = v_lock
    WHERE gate_id = v_gate_id;

    IF v_lock IS NOT NULL THEN
      RETURN QUERY SELECT false, format('Wrong channel passcode — locked for %ss', v_wait), v_wait, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    ELSE
      RETURN QUERY SELECT false, 'Wrong channel passcode — access denied'::text, 0, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    END IF;
    RETURN;
  END IF;

  v_target_fp := CASE
    WHEN v_primary_match THEN COALESCE(v_gate.primary_code_hash, v_fp)
    ELSE COALESCE(v_gate.decoy_code_hash, v_fp)
  END;

  UPDATE public.room_gates
  SET fail_count = 0,
      lock_count = 0,
      locked_until = NULL,
      primary_code_hash = CASE WHEN v_primary_match AND primary_code_hash IS NULL THEN v_target_fp ELSE primary_code_hash END,
      decoy_code_hash = CASE WHEN v_decoy_match AND decoy_code_hash IS NULL THEN v_target_fp ELSE decoy_code_hash END
  WHERE gate_id = v_gate_id;

  SELECT * INTO v_room FROM openbit_internal.create_or_load_room(v_target_fp) LIMIT 1;
  RETURN QUERY SELECT true, NULL::text, 0, v_room.id, v_room.label, v_room.genesis_hash, v_room.created_at, v_room.height;
END;
$$;

CREATE OR REPLACE FUNCTION public.fetch_blocks(p_code_hash text, p_after bigint DEFAULT 0)
RETURNS TABLE (
  id uuid, height bigint, alias text, kind text, ciphertext text,
  iv text, prev_hash text, hash text, nonce bigint, created_at timestamptz,
  hash_version integer, shredded boolean
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
  v_room_id uuid;
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;
  PERFORM openbit_internal.enforce_rate_limit('fetch:global', 1000, 60);

  SELECT r.id INTO v_room_id FROM public.rooms r WHERE r.code_hash = v_fp;
  IF v_room_id IS NULL THEN
    RAISE EXCEPTION 'room not found';
  END IF;

  RETURN QUERY
  SELECT m.id,
         m.height,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN 'shredded' ELSE m.alias END,
         m.kind,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN '' ELSE m.ciphertext END,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN '' ELSE m.iv END,
         m.prev_hash,
         m.hash,
         m.nonce,
         m.created_at,
         COALESCE(m.hash_version, 1),
         (m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()))
  FROM public.messages m
  WHERE m.room_id = v_room_id AND m.height > GREATEST(COALESCE(p_after, 0), 0)
  ORDER BY m.height ASC
  LIMIT 500;
END;
$$;

CREATE OR REPLACE FUNCTION public.commit_block(
  p_code_hash text,
  p_alias text,
  p_ciphertext text,
  p_iv text,
  p_kind text DEFAULT 'msg',
  p_ttl_seconds integer DEFAULT NULL,
  p_expected_height bigint DEFAULT NULL
)
RETURNS TABLE (id uuid, height bigint, hash text, prev_hash text, nonce bigint, created_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
  v_room public.rooms%ROWTYPE;
  v_prev text;
  v_height bigint;
  v_room_blocks bigint;
  v_total_blocks bigint;
  v_payload text;
  v_hash text;
  v_nonce bigint := 0;
  v_row public.messages%ROWTYPE;
  v_ts timestamptz := date_trunc('milliseconds', clock_timestamp());
  v_ts_ms bigint := round(extract(epoch FROM v_ts) * 1000)::bigint;
  v_expires_at timestamptz := NULL;
  v_replay_key text;
  v_replay_inserted text;
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;
  IF p_ciphertext IS NULL OR length(p_ciphertext) = 0 OR length(p_ciphertext) > 32768 OR p_ciphertext = '__shredded__' THEN
    RAISE EXCEPTION 'invalid payload';
  END IF;
  IF p_alias IS NULL OR length(p_alias) = 0 OR length(p_alias) > 32 THEN
    RAISE EXCEPTION 'invalid alias';
  END IF;
  IF p_kind NOT IN ('msg','pay','location','event','panic','system','rekey') THEN
    RAISE EXCEPTION 'invalid block kind';
  END IF;
  IF p_iv IS NULL OR length(p_iv) = 0 OR length(p_iv) > 128 OR p_iv !~ '^[A-Za-z0-9+/=_-]+$' THEN
    RAISE EXCEPTION 'invalid iv';
  END IF;
  IF p_ttl_seconds IS NOT NULL AND (p_ttl_seconds < 1 OR p_ttl_seconds > 86400) THEN
    RAISE EXCEPTION 'invalid ttl';
  END IF;

  PERFORM openbit_internal.enforce_rate_limit('commit:global', 600, 60);
  PERFORM openbit_internal.enforce_rate_limit('commit:room:' || v_fp, 120, 60);

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = v_fp FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'room not found';
  END IF;

  DELETE FROM public.commit_replay WHERE expires_at <= now();
  v_replay_key := encode(extensions.digest(v_fp || '|' || p_ciphertext || '|' || p_iv, 'sha256'), 'hex');
  INSERT INTO public.commit_replay (replay_key, expires_at)
  VALUES (v_replay_key, now() + interval '60 seconds')
  ON CONFLICT (replay_key) DO NOTHING
  RETURNING replay_key INTO v_replay_inserted;
  IF v_replay_inserted IS NULL THEN
    RAISE EXCEPTION 'duplicate block commit rejected' USING ERRCODE = '23505';
  END IF;

  -- Opportunistically mark expired blocks as shredded in this room on write
  UPDATE public.messages
  SET ciphertext = '',
      iv = '',
      alias = 'shredded',
      shredded = true,
      expires_at = NULL
  WHERE room_id = v_room.id
    AND NOT shredded
    AND expires_at IS NOT NULL
    AND expires_at <= v_ts;

  SELECT count(*) INTO v_room_blocks FROM public.messages m WHERE m.room_id = v_room.id;
  IF v_room_blocks >= 10000 THEN
    RAISE EXCEPTION 'room block limit reached' USING ERRCODE = '54000';
  END IF;

  SELECT count(*) INTO v_total_blocks FROM public.messages;
  IF v_total_blocks >= 50000 THEN
    RAISE EXCEPTION 'relay storage quota reached' USING ERRCODE = '54000';
  END IF;

  SELECT m.height, m.hash INTO v_height, v_prev
  FROM public.messages m WHERE m.room_id = v_room.id
  ORDER BY m.height DESC LIMIT 1;

  IF v_height IS NULL THEN
    v_height := 0;
    v_prev := v_room.genesis_hash;
  END IF;

  IF p_expected_height IS NOT NULL AND p_expected_height <> v_height THEN
    RAISE EXCEPTION 'chain height conflict — refresh before committing' USING ERRCODE = '40001';
  END IF;

  v_height := v_height + 1;
  v_payload := 'openbit:block:v2|' || v_prev || '|' || v_height::text || '|' || p_alias || '|' || p_kind || '|'
               || p_ciphertext || '|' || p_iv || '|' || v_ts_ms::text;

  LOOP
    v_hash := encode(extensions.digest(v_payload || '|' || v_nonce::text, 'sha256'), 'hex');
    EXIT WHEN left(v_hash, 2) = '00' OR v_nonce >= 65536;
    v_nonce := v_nonce + 1;
  END LOOP;

  IF p_ttl_seconds IS NOT NULL THEN
    v_expires_at := v_ts + make_interval(secs => p_ttl_seconds);
  END IF;

  INSERT INTO public.messages (room_id, height, alias, kind, ciphertext, iv, prev_hash, hash, nonce, created_at, expires_at, hash_version)
  VALUES (v_room.id, v_height, p_alias, p_kind, p_ciphertext, p_iv, v_prev, v_hash, v_nonce, v_ts, v_expires_at, 2)
  RETURNING * INTO v_row;

  RETURN QUERY SELECT v_row.id, v_row.height, v_row.hash, v_row.prev_hash, v_row.nonce, v_row.created_at;
END;
$$;

CREATE OR REPLACE FUNCTION public.verify_chain(p_code_hash text)
RETURNS TABLE (valid boolean, blocks bigint, broken_at bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
  v_room public.rooms%ROWTYPE;
  v_prev text;
  v_count bigint := 0;
  r RECORD;
  v_expected text;
  v_ts_ms bigint;
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  PERFORM openbit_internal.enforce_rate_limit('verify_chain:room:' || v_fp, 30, 60);

  SELECT * INTO v_room FROM public.rooms WHERE code_hash = v_fp;
  IF NOT FOUND THEN RAISE EXCEPTION 'room not found'; END IF;
  v_prev := v_room.genesis_hash;

  FOR r IN SELECT * FROM public.messages m WHERE m.room_id = v_room.id ORDER BY m.height ASC LOOP
    v_count := v_count + 1;
    IF r.height <> v_count OR r.prev_hash <> v_prev THEN
      RETURN QUERY SELECT false, v_count, r.height;
      RETURN;
    END IF;
    IF r.shredded THEN
      IF r.hash IS NULL OR r.hash !~ '^[0-9a-fA-F]{64}$' THEN
        RETURN QUERY SELECT false, v_count, r.height;
        RETURN;
      END IF;
    ELSIF COALESCE(r.hash_version, 1) = 2 THEN
      v_ts_ms := round(extract(epoch FROM r.created_at) * 1000)::bigint;
      v_expected := encode(extensions.digest(
        'openbit:block:v2|' || v_prev || '|' || r.height::text || '|' || r.alias || '|' || r.kind || '|'
        || r.ciphertext || '|' || r.iv || '|' || v_ts_ms::text || '|' || r.nonce::text,
        'sha256'), 'hex');
      IF v_expected <> r.hash THEN
        RETURN QUERY SELECT false, v_count, r.height;
        RETURN;
      END IF;
    ELSE
      v_expected := encode(extensions.digest(
        v_prev || '|' || r.height::text || '|' || r.alias || '|' || r.kind || '|'
        || r.ciphertext || '|' || r.iv || '|' || extract(epoch FROM r.created_at)::text
        || '|' || r.nonce::text, 'sha256'), 'hex');
      IF v_expected <> r.hash THEN
        RETURN QUERY SELECT false, v_count, r.height;
        RETURN;
      END IF;
    END IF;
    v_prev := r.hash;
  END LOOP;

  RETURN QUERY SELECT true, v_count, NULL::bigint;
END;
$$;

REVOKE ALL ON FUNCTION public.join_room(text, text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.probe_gate(text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_gate_and_join(text, text, text, text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.fetch_blocks(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.commit_block(text, text, text, text, text, integer, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_chain(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.join_room(text, text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.probe_gate(text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint, integer, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.verify_gate_and_join(text, text, text, text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.fetch_blocks(text, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.commit_block(text, text, text, text, text, integer, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.verify_chain(text) TO anon, authenticated, service_role;
