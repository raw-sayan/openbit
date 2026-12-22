
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

CREATE TABLE IF NOT EXISTS public.rooms (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash text NOT NULL UNIQUE,
  label text NOT NULL DEFAULT 'untitled',
  genesis_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  room_id uuid NOT NULL REFERENCES public.rooms(id) ON DELETE CASCADE,
  height bigint NOT NULL,
  alias text NOT NULL,
  kind text NOT NULL DEFAULT 'msg',
  ciphertext text NOT NULL,
  iv text NOT NULL,
  prev_hash text NOT NULL,
  hash text NOT NULL,
  nonce bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (room_id, height)
);

CREATE INDEX IF NOT EXISTS messages_room_height_idx ON public.messages (room_id, height);

GRANT ALL ON public.rooms TO service_role;
GRANT ALL ON public.messages TO service_role;

ALTER TABLE public.rooms ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;

-- No direct table access for anon/authenticated: everything flows through the
-- security-definer RPCs below, which require proof of the room phrase hash.
DROP POLICY IF EXISTS "no direct room access" ON public.rooms;
CREATE POLICY "no direct room access" ON public.rooms FOR SELECT USING (false);
DROP POLICY IF EXISTS "no direct message access" ON public.messages;
CREATE POLICY "no direct message access" ON public.messages FOR SELECT USING (false);

CREATE OR REPLACE FUNCTION public.join_room(p_code_hash text, p_label text DEFAULT NULL)
RETURNS TABLE (id uuid, label text, genesis_hash text, created_at timestamptz, height bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_room public.rooms%ROWTYPE;
BEGIN
  IF p_code_hash IS NULL OR length(p_code_hash) <> 64 THEN
    RAISE EXCEPTION 'invalid room fingerprint';
  END IF;

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = p_code_hash;

  IF NOT FOUND THEN
    INSERT INTO public.rooms (code_hash, label, genesis_hash)
    VALUES (
      p_code_hash,
      COALESCE(NULLIF(left(p_label, 40), ''), 'untitled'),
      encode(extensions.digest('genesis:' || p_code_hash, 'sha256'), 'hex')
    )
    RETURNING * INTO v_room;
  END IF;

  RETURN QUERY
  SELECT v_room.id, v_room.label, v_room.genesis_hash, v_room.created_at,
         COALESCE((SELECT max(m.height) FROM public.messages m WHERE m.room_id = v_room.id), 0::bigint);
END;
$$;

DROP FUNCTION IF EXISTS public.fetch_blocks(text, bigint);

CREATE OR REPLACE FUNCTION public.fetch_blocks(p_code_hash text, p_after bigint DEFAULT 0)
RETURNS TABLE (
  id uuid, height bigint, alias text, kind text, ciphertext text,
  iv text, prev_hash text, hash text, nonce bigint, created_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_room_id uuid;
BEGIN
  SELECT r.id INTO v_room_id FROM public.rooms r WHERE r.code_hash = p_code_hash;
  IF v_room_id IS NULL THEN
    RAISE EXCEPTION 'room not found';
  END IF;

  RETURN QUERY
  SELECT m.id, m.height, m.alias, m.kind, m.ciphertext, m.iv,
         m.prev_hash, m.hash, m.nonce, m.created_at
  FROM public.messages m
  WHERE m.room_id = v_room_id AND m.height > COALESCE(p_after, 0)
  ORDER BY m.height ASC
  LIMIT 500;
END;
$$;

CREATE OR REPLACE FUNCTION public.commit_block(
  p_code_hash text,
  p_alias text,
  p_ciphertext text,
  p_iv text,
  p_kind text DEFAULT 'msg'
)
RETURNS TABLE (id uuid, height bigint, hash text, prev_hash text, nonce bigint, created_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_room public.rooms%ROWTYPE;
  v_prev text;
  v_height bigint;
  v_payload text;
  v_hash text;
  v_nonce bigint := 0;
  v_row public.messages%ROWTYPE;
  v_ts timestamptz := now();
BEGIN
  IF p_ciphertext IS NULL OR length(p_ciphertext) = 0 OR length(p_ciphertext) > 20000 THEN
    RAISE EXCEPTION 'invalid payload';
  END IF;
  IF p_alias IS NULL OR length(p_alias) = 0 OR length(p_alias) > 32 THEN
    RAISE EXCEPTION 'invalid alias';
  END IF;
  IF p_kind NOT IN ('msg','pay','location','event','panic','system') THEN
    RAISE EXCEPTION 'invalid block kind';
  END IF;

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = p_code_hash FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'room not found';
  END IF;

  SELECT m.height, m.hash INTO v_height, v_prev
  FROM public.messages m WHERE m.room_id = v_room.id
  ORDER BY m.height DESC LIMIT 1;

  IF v_height IS NULL THEN
    v_height := 0;
    v_prev := v_room.genesis_hash;
  END IF;

  v_height := v_height + 1;
  v_payload := v_prev || '|' || v_height::text || '|' || p_alias || '|' || p_kind || '|'
               || p_ciphertext || '|' || p_iv || '|' || extract(epoch from v_ts)::text;

  -- lightweight proof-of-work: find a nonce whose digest starts with '00'
  LOOP
    v_hash := encode(extensions.digest(v_payload || '|' || v_nonce::text, 'sha256'), 'hex');
    EXIT WHEN left(v_hash, 2) = '00' OR v_nonce > 4096;
    v_nonce := v_nonce + 1;
  END LOOP;

  INSERT INTO public.messages (room_id, height, alias, kind, ciphertext, iv, prev_hash, hash, nonce, created_at)
  VALUES (v_room.id, v_height, p_alias, p_kind, p_ciphertext, p_iv, v_prev, v_hash, v_nonce, v_ts)
  RETURNING * INTO v_row;

  RETURN QUERY SELECT v_row.id, v_row.height, v_row.hash, v_row.prev_hash, v_row.nonce, v_row.created_at;
END;
$$;

CREATE OR REPLACE FUNCTION public.verify_chain(p_code_hash text)
RETURNS TABLE (valid boolean, blocks bigint, broken_at bigint)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_room public.rooms%ROWTYPE;
  v_prev text;
  v_count bigint := 0;
  r RECORD;
  v_expected text;
BEGIN
  SELECT * INTO v_room FROM public.rooms WHERE code_hash = p_code_hash;
  IF NOT FOUND THEN RAISE EXCEPTION 'room not found'; END IF;
  v_prev := v_room.genesis_hash;

  FOR r IN SELECT * FROM public.messages m WHERE m.room_id = v_room.id ORDER BY m.height ASC LOOP
    v_count := v_count + 1;
    v_expected := encode(extensions.digest(
      v_prev || '|' || r.height::text || '|' || r.alias || '|' || r.kind || '|'
      || r.ciphertext || '|' || r.iv || '|' || extract(epoch from r.created_at)::text
      || '|' || r.nonce::text, 'sha256'), 'hex');
    IF v_expected <> r.hash OR r.prev_hash <> v_prev THEN
      RETURN QUERY SELECT false, v_count, r.height;
      RETURN;
    END IF;
    v_prev := r.hash;
  END LOOP;

  RETURN QUERY SELECT true, v_count, NULL::bigint;
END;
$$;

REVOKE ALL ON FUNCTION public.join_room(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.fetch_blocks(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.commit_block(text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_chain(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.join_room(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.fetch_blocks(text, bigint) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.commit_block(text, text, text, text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.verify_chain(text) TO anon, authenticated, service_role;
