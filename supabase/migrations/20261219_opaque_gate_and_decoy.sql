-- Opaque room gate, client PoW, and dual-branch decoy verifier migration for Supabase:
--  1. Opaque room labels ('sealed') — stops leaking dial codes or phrase words to rooms.label.
--  2. Client PoW + sliding-window rate limiting + replay cache on probe_gate / join_room / claim_gate_and_join / verify_gate_and_join.
--  3. Optional dual-branch decoy/duress verifier hash on room_gates + exponential lockout escalation.

CREATE SCHEMA IF NOT EXISTS openbit_internal;
REVOKE ALL ON SCHEMA openbit_internal FROM PUBLIC;

-- Scrub any previously stored readable room labels
UPDATE public.rooms SET label = 'sealed' WHERE label IS DISTINCT FROM 'sealed';

ALTER TABLE public.room_gates
  ADD COLUMN IF NOT EXISTS decoy_verifier_hash text NULL,
  ADD COLUMN IF NOT EXISTS lock_count integer NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS public.gate_rate_limits (
  bucket text PRIMARY KEY,
  window_start timestamptz NOT NULL DEFAULT now(),
  hit_count integer NOT NULL DEFAULT 0
);

GRANT ALL ON public.gate_rate_limits TO service_role;
ALTER TABLE public.gate_rate_limits ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "no direct gate_rate_limits access" ON public.gate_rate_limits;
CREATE POLICY "no direct gate_rate_limits access" ON public.gate_rate_limits FOR SELECT USING (false);

CREATE TABLE IF NOT EXISTS public.pow_redeemed (
  pow_key text PRIMARY KEY,
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS pow_redeemed_expires_idx ON public.pow_redeemed (expires_at);

GRANT ALL ON public.pow_redeemed TO service_role;
ALTER TABLE public.pow_redeemed ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "no direct pow_redeemed access" ON public.pow_redeemed;
CREATE POLICY "no direct pow_redeemed access" ON public.pow_redeemed FOR SELECT USING (false);

CREATE OR REPLACE FUNCTION openbit_internal.enforce_rate_limit(
  p_bucket text,
  p_max_hits integer,
  p_window_seconds integer
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_now timestamptz := now();
  v_row public.gate_rate_limits%ROWTYPE;
BEGIN
  INSERT INTO public.gate_rate_limits (bucket, window_start, hit_count)
  VALUES (p_bucket, v_now, 1)
  ON CONFLICT (bucket) DO UPDATE
  SET hit_count = CASE
        WHEN gate_rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN 1
        ELSE gate_rate_limits.hit_count + 1
      END,
      window_start = CASE
        WHEN gate_rate_limits.window_start + make_interval(secs => p_window_seconds) <= v_now THEN v_now
        ELSE gate_rate_limits.window_start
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
SET search_path = public, extensions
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
SET search_path = public, extensions
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
  v_room public.rooms%ROWTYPE;
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = v_fp;
  IF NOT FOUND THEN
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

REVOKE ALL ON FUNCTION openbit_internal.enforce_rate_limit(text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION openbit_internal.verify_pow(text, text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION openbit_internal.create_or_load_room(text) FROM PUBLIC;

DROP FUNCTION IF EXISTS public.join_room(text, text);
DROP FUNCTION IF EXISTS public.join_room(text, text, bigint, bigint);
DROP FUNCTION IF EXISTS public.probe_gate(text);
DROP FUNCTION IF EXISTS public.probe_gate(text, bigint, bigint);
DROP FUNCTION IF EXISTS public.claim_gate_and_join(text, text, text, text);
DROP FUNCTION IF EXISTS public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint);
DROP FUNCTION IF EXISTS public.verify_gate_and_join(text, text, text, text);
DROP FUNCTION IF EXISTS public.verify_gate_and_join(text, text, text, text, bigint, bigint);

CREATE OR REPLACE FUNCTION public.join_room(
  p_code_hash text,
  p_label text DEFAULT NULL,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, openbit_internal, extensions
AS $$
DECLARE
  v_fp text := lower(p_code_hash);
BEGIN
  IF v_fp IS NULL OR v_fp !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.rooms r WHERE r.code_hash = v_fp) THEN
    PERFORM openbit_internal.enforce_rate_limit('create:global', 30, 60);
  END IF;
  PERFORM openbit_internal.verify_pow('join_room', v_fp, p_pow_ts, p_pow_nonce);

  RETURN QUERY SELECT * FROM openbit_internal.create_or_load_room(v_fp);
END;
$$;

CREATE OR REPLACE FUNCTION public.probe_gate(
  p_gate_id text,
  p_pow_ts bigint DEFAULT NULL,
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE ("exists" boolean, locked_seconds integer)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, openbit_internal, extensions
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
    RETURN QUERY SELECT false, 0;
    RETURN;
  END IF;

  IF v_gate.locked_until IS NOT NULL AND v_gate.locked_until > now() THEN
    v_locked := GREATEST(1, ceil(extract(epoch FROM (v_gate.locked_until - now())))::integer);
  END IF;

  RETURN QUERY SELECT true, v_locked;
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
  p_pow_nonce bigint DEFAULT NULL
)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, openbit_internal, extensions
AS $$
DECLARE
  v_gate_id text;
  v_verifier_hash text;
  v_decoy_hash text := NULL;
  v_inserted text;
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
    IF lower(p_decoy_code_hash) = lower(p_code_hash) THEN
      RAISE EXCEPTION 'decoy room fingerprint must differ from primary';
    END IF;
    v_decoy_hash := encode(extensions.digest('bitchain-gate:' || lower(p_decoy_verifier), 'sha256'), 'hex');
  END IF;

  v_gate_id := lower(p_gate_id);
  PERFORM openbit_internal.enforce_rate_limit('create:global', 30, 60);
  PERFORM openbit_internal.verify_pow('claim_gate_and_join', v_gate_id, p_pow_ts, p_pow_nonce);

  v_verifier_hash := encode(extensions.digest('bitchain-gate:' || lower(p_verifier), 'sha256'), 'hex');

  INSERT INTO public.room_gates (gate_id, verifier_hash, decoy_verifier_hash)
  VALUES (v_gate_id, v_verifier_hash, v_decoy_hash)
  ON CONFLICT (gate_id) DO NOTHING
  RETURNING gate_id INTO v_inserted;

  IF v_inserted IS NULL THEN
    RAISE EXCEPTION 'channel already exists — enter creator passcode' USING ERRCODE = '23505';
  END IF;

  IF v_decoy_hash IS NOT NULL THEN
    PERFORM * FROM openbit_internal.create_or_load_room(lower(p_decoy_code_hash));
  END IF;

  RETURN QUERY SELECT * FROM openbit_internal.create_or_load_room(lower(p_code_hash));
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
SET search_path = public, openbit_internal, extensions
AS $$
DECLARE
  v_gate public.room_gates%ROWTYPE;
  v_gate_id text;
  v_cand_hash text;
  v_wait integer;
  v_fails integer;
  v_lock_count integer;
  v_lock timestamptz := NULL;
  v_room RECORD;
  v_match boolean := false;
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
  PERFORM openbit_internal.enforce_rate_limit('verify:global', 120, 60);
  PERFORM openbit_internal.verify_pow('verify_gate_and_join', v_gate_id, p_pow_ts, p_pow_nonce);

  SELECT * INTO v_gate FROM public.room_gates g WHERE g.gate_id = v_gate_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'channel not claimed yet'::text, 0, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    RETURN;
  END IF;

  IF v_gate.locked_until IS NOT NULL AND v_gate.locked_until > now() THEN
    v_wait := GREATEST(1, ceil(extract(epoch FROM (v_gate.locked_until - now())))::integer);
    RETURN QUERY SELECT false, format('Too many wrong passcodes — retry in %ss', v_wait), v_wait, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    RETURN;
  END IF;

  v_cand_hash := encode(extensions.digest('bitchain-gate:' || lower(p_verifier), 'sha256'), 'hex');
  v_match := (v_cand_hash = v_gate.verifier_hash)
    OR (v_gate.decoy_verifier_hash IS NOT NULL AND v_cand_hash = v_gate.decoy_verifier_hash);

  IF NOT v_match THEN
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

  UPDATE public.room_gates
  SET fail_count = 0,
      lock_count = 0,
      locked_until = NULL
  WHERE gate_id = v_gate_id;

  SELECT * INTO v_room FROM openbit_internal.create_or_load_room(lower(p_code_hash)) LIMIT 1;
  RETURN QUERY SELECT true, NULL::text, 0, v_room.id, v_room.label, v_room.genesis_hash, v_room.created_at, v_room.height;
END;
$$;

REVOKE ALL ON FUNCTION public.join_room(text, text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.probe_gate(text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_gate_and_join(text, text, text, text, bigint, bigint) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.join_room(text, text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.probe_gate(text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.claim_gate_and_join(text, text, text, text, text, text, bigint, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.verify_gate_and_join(text, text, text, text, bigint, bigint) TO anon, authenticated, service_role;
