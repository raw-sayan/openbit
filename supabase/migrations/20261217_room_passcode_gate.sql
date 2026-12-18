-- Creator-set room passcode gate & rate-limiting migration for Supabase.
-- Matches blind relay RPC behavior (`probe_gate`, `claim_gate_and_join`, `verify_gate_and_join`).

CREATE TABLE IF NOT EXISTS public.room_gates (
  gate_id text PRIMARY KEY,
  verifier_hash text NOT NULL,
  fail_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

GRANT ALL ON public.room_gates TO service_role;

ALTER TABLE public.room_gates ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "no direct room_gates access" ON public.room_gates;
CREATE POLICY "no direct room_gates access" ON public.room_gates FOR SELECT USING (false);

CREATE OR REPLACE FUNCTION public.probe_gate(p_gate_id text)
RETURNS TABLE ("exists" boolean, locked_seconds integer)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_gate public.room_gates%ROWTYPE;
  v_locked integer := 0;
BEGIN
  IF p_gate_id IS NULL OR p_gate_id !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'invalid gate id';
  END IF;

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
  p_label text DEFAULT NULL
)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_gate_id text;
  v_verifier_hash text;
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

  v_gate_id := lower(p_gate_id);
  v_verifier_hash := encode(extensions.digest('bitchain-gate:' || lower(p_verifier), 'sha256'), 'hex');

  INSERT INTO public.room_gates (gate_id, verifier_hash)
  VALUES (v_gate_id, v_verifier_hash)
  ON CONFLICT (gate_id) DO NOTHING
  RETURNING gate_id INTO v_inserted;

  IF v_inserted IS NULL THEN
    RAISE EXCEPTION 'channel already exists — enter creator passcode' USING ERRCODE = '23505';
  END IF;

  RETURN QUERY SELECT * FROM public.join_room(lower(p_code_hash), p_label);
END;
$$;

-- Note: returns `verified = false` + `error_msg` on mismatch or cooldown so the
-- `fail_count` / `locked_until` UPDATE commits instead of being rolled back by RAISE EXCEPTION.
CREATE OR REPLACE FUNCTION public.verify_gate_and_join(
  p_gate_id text,
  p_verifier text,
  p_code_hash text,
  p_label text DEFAULT NULL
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
SET search_path = public, extensions
AS $$
DECLARE
  v_gate public.room_gates%ROWTYPE;
  v_gate_id text;
  v_cand_hash text;
  v_wait integer;
  v_fails integer;
  v_lock timestamptz := NULL;
  v_room RECORD;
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
  IF v_cand_hash <> v_gate.verifier_hash THEN
    v_fails := v_gate.fail_count + 1;
    IF (v_fails % 5) = 0 THEN
      v_lock := now() + interval '60 seconds';
    END IF;
    UPDATE public.room_gates
    SET fail_count = v_fails,
        locked_until = v_lock
    WHERE gate_id = v_gate_id;

    IF v_lock IS NOT NULL THEN
      RETURN QUERY SELECT false, 'Wrong channel passcode — locked for 60s'::text, 60, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    ELSE
      RETURN QUERY SELECT false, 'Wrong channel passcode — access denied'::text, 0, NULL::uuid, NULL::text, NULL::text, NULL::timestamptz, NULL::bigint;
    END IF;
    RETURN;
  END IF;

  UPDATE public.room_gates
  SET fail_count = 0,
      locked_until = NULL
  WHERE gate_id = v_gate_id;

  SELECT * INTO v_room FROM public.join_room(lower(p_code_hash), p_label) LIMIT 1;
  RETURN QUERY SELECT true, NULL::text, 0, v_room.id, v_room.label, v_room.genesis_hash, v_room.created_at, v_room.height;
END;
$$;

REVOKE ALL ON FUNCTION public.probe_gate(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_gate_and_join(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_gate_and_join(text, text, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.probe_gate(text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.claim_gate_and_join(text, text, text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.verify_gate_and_join(text, text, text, text) TO anon, authenticated, service_role;
