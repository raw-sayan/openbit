-- Hardened v2 migration for Supabase deployment (SQL Editor / Supabase CLI).
-- Provides:
--  1. Server-side TTL enforcement (`expires_at`, opportunistic + cron shredding,
--     and real-time masking in `fetch_blocks`) without breaking `verify_chain`.
--  2. Raised `commit_block` ciphertext ceiling (32,768 chars) to support fixed-bucket
--     14,400-byte padded snap payloads (19,224 base64 chars, also compatible with legacy 20,000-char limit).

ALTER TABLE public.messages
  ADD COLUMN IF NOT EXISTS expires_at timestamptz NULL,
  ADD COLUMN IF NOT EXISTS shredded boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS messages_expires_idx
  ON public.messages (expires_at)
  WHERE expires_at IS NOT NULL AND NOT shredded;

CREATE OR REPLACE FUNCTION public.purge_expired_blocks()
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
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
  RETURN v_shredded;
END;
$$;

DROP FUNCTION IF EXISTS public.commit_block(text, text, text, text, text);
DROP FUNCTION IF EXISTS public.commit_block(text, text, text, text, text, integer);

CREATE OR REPLACE FUNCTION public.commit_block(
  p_code_hash text,
  p_alias text,
  p_ciphertext text,
  p_iv text,
  p_kind text DEFAULT 'msg',
  p_ttl_seconds integer DEFAULT NULL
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
  v_expires_at timestamptz := NULL;
BEGIN
  IF p_ciphertext IS NULL OR length(p_ciphertext) = 0 OR length(p_ciphertext) > 32768 THEN
    RAISE EXCEPTION 'invalid payload';
  END IF;
  IF p_alias IS NULL OR length(p_alias) = 0 OR length(p_alias) > 32 THEN
    RAISE EXCEPTION 'invalid alias';
  END IF;
  IF p_kind NOT IN ('msg','pay','location','event','panic','system','rekey') THEN
    RAISE EXCEPTION 'invalid block kind';
  END IF;
  IF p_ttl_seconds IS NOT NULL AND (p_ttl_seconds < 5 OR p_ttl_seconds > 604800) THEN
    RAISE EXCEPTION 'invalid ttl';
  END IF;

  SELECT * INTO v_room FROM public.rooms r WHERE r.code_hash = p_code_hash FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'room not found';
  END IF;

  -- Opportunistically shred any expired blocks in this room on write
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

  LOOP
    v_hash := encode(extensions.digest(v_payload || '|' || v_nonce::text, 'sha256'), 'hex');
    EXIT WHEN left(v_hash, 2) = '00' OR v_nonce > 4096;
    v_nonce := v_nonce + 1;
  END LOOP;

  IF p_ttl_seconds IS NOT NULL THEN
    v_expires_at := v_ts + make_interval(secs => p_ttl_seconds);
  END IF;

  INSERT INTO public.messages (room_id, height, alias, kind, ciphertext, iv, prev_hash, hash, nonce, created_at, expires_at)
  VALUES (v_room.id, v_height, p_alias, p_kind, p_ciphertext, p_iv, v_prev, v_hash, v_nonce, v_ts, v_expires_at)
  RETURNING * INTO v_row;

  RETURN QUERY SELECT v_row.id, v_row.height, v_row.hash, v_row.prev_hash, v_row.nonce, v_row.created_at;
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
  SELECT m.id,
         m.height,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN 'shredded' ELSE m.alias END,
         m.kind,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN '' ELSE m.ciphertext END,
         CASE WHEN m.shredded OR (m.expires_at IS NOT NULL AND m.expires_at <= now()) THEN '' ELSE m.iv END,
         m.prev_hash,
         m.hash,
         m.nonce,
         m.created_at
  FROM public.messages m
  WHERE m.room_id = v_room_id AND m.height > COALESCE(p_after, 0)
  ORDER BY m.height ASC
  LIMIT 500;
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
    IF r.shredded THEN
      IF r.prev_hash <> v_prev THEN
        RETURN QUERY SELECT false, v_count, r.height;
        RETURN;
      END IF;
    ELSE
      v_expected := encode(extensions.digest(
        v_prev || '|' || r.height::text || '|' || r.alias || '|' || r.kind || '|'
        || r.ciphertext || '|' || r.iv || '|' || extract(epoch from r.created_at)::text
        || '|' || r.nonce::text, 'sha256'), 'hex');
      IF v_expected <> r.hash OR r.prev_hash <> v_prev THEN
        RETURN QUERY SELECT false, v_count, r.height;
        RETURN;
      END IF;
    END IF;
    v_prev := r.hash;
  END LOOP;

  RETURN QUERY SELECT true, v_count, NULL::bigint;
END;
$$;

REVOKE ALL ON FUNCTION public.commit_block(text, text, text, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.purge_expired_blocks() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.commit_block(text, text, text, text, text, integer) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.purge_expired_blocks() TO service_role;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
    PERFORM cron.schedule(
      'bitchain-purge-expired-blocks',
      '* * * * *',
      $cron$SELECT public.purge_expired_blocks();$cron$
    );
  END IF;
EXCEPTION
  WHEN OTHERS THEN NULL;
END $$;
