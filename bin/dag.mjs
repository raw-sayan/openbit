/**
 * Serverless Merkle-DAG Causal Ledger & Anti-/drop-Resurrection Engine for OpenBit.
 * Wire- and ordering-identical with ChainState.kt (DagLedger).
 */

const HEX64_RE = /^[0-9a-f]{64}$/i;

export function countHexLeadingZeroBits(hex) {
  const s = String(hex ?? "");
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const nib = parseInt(s[i], 16);
    if (!Number.isFinite(nib)) break;
    if (nib === 0) {
      bits += 4;
    } else {
      bits += Math.clz32(nib) - 28;
      break;
    }
  }
  return bits;
}

export function compareBlockIds(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

export function compareDagNodes(a, b) {
  const aTs = Number.isFinite(a.ts) ? a.ts : 0;
  const bTs = Number.isFinite(b.ts) ? b.ts : 0;
  if (aTs !== bTs) return aTs - bTs;

  const aWork = countHexLeadingZeroBits(a.clientPow);
  const bWork = countHexLeadingZeroBits(b.clientPow);
  if (aWork !== bWork) return bWork - aWork;

  return compareBlockIds(String(a.blockId ?? ""), String(b.blockId ?? ""));
}

/**
 * Deterministic Kahn topological sort over DAG nodes with PoW + blockId tie-breaker.
 * Missing or burned parents are treated as already satisfied so partial history never stalls.
 */
export function sortDagNodes(nodesList, burnedHashes = new Set()) {
  const nodeMap = new Map();
  for (const n of nodesList) {
    const id = String(n?.blockId ?? "").toLowerCase();
    if (!HEX64_RE.test(id)) continue;
    if (!nodeMap.has(id)) {
      nodeMap.set(id, { ...n, blockId: id });
    }
  }

  const children = new Map();
  const inDegree = new Map();
  const missingSet = new Set();

  for (const [id] of nodeMap) {
    children.set(id, []);
    inDegree.set(id, 0);
  }

  for (const [id, node] of nodeMap) {
    const parents = Array.isArray(node.parentHashes) ? node.parentHashes : [];
    const seenParents = new Set();
    for (const rawP of parents) {
      const p = String(rawP ?? "").toLowerCase();
      if (!HEX64_RE.test(p) || p === id || seenParents.has(p)) continue;
      seenParents.add(p);
      if (nodeMap.has(p)) {
        children.get(p).push(id);
        inDegree.set(id, (inDegree.get(id) ?? 0) + 1);
      } else if (!burnedHashes.has(p)) {
        missingSet.add(p);
      }
    }
  }

  const ready = [];
  for (const [id, deg] of inDegree) {
    if (deg === 0) ready.push(nodeMap.get(id));
  }
  ready.sort(compareDagNodes);

  const ordered = [];
  while (ready.length > 0) {
    const cur = ready.shift();
    ordered.push(cur);
    for (const childId of children.get(cur.blockId) ?? []) {
      const nextDeg = (inDegree.get(childId) ?? 1) - 1;
      inDegree.set(childId, nextDeg);
      if (nextDeg === 0) {
        const childNode = nodeMap.get(childId);
        // Binary insertion into sorted ready list
        let lo = 0;
        let hi = ready.length;
        while (lo < hi) {
          const mid = (lo + hi) >>> 1;
          if (compareDagNodes(ready[mid], childNode) <= 0) lo = mid + 1;
          else hi = mid;
        }
        ready.splice(lo, 0, childNode);
      }
    }
  }

  const orderedSet = new Set(ordered.map((n) => n.blockId));
  const tips = ordered
    .filter((n) => {
      const kids = children.get(n.blockId) ?? [];
      return kids.every((kid) => !orderedSet.has(kid));
    })
    .sort((a, b) => compareDagNodes(b, a))
    .map((n) => n.blockId);

  return {
    ordered,
    tips,
    missingParents: Array.from(missingSet).sort(compareBlockIds),
  };
}

export function createDagLedger() {
  const nodes = new Map(); // blockId -> node
  const burnedHashes = new Map(); // blockId -> expiresAtMs
  const sealedCache = new Map(); // blockId -> { ciphertext, iv, expiresAtMs }

  function isBurnedOrExpired(blockId, expiresAtMs = null, nowMs = Date.now()) {
    const id = String(blockId ?? "").toLowerCase();
    if (!HEX64_RE.test(id)) return false;
    if (burnedHashes.has(id)) return true;
    if (typeof expiresAtMs === "number" && Number.isFinite(expiresAtMs) && nowMs >= expiresAtMs) {
      burnedHashes.set(id, expiresAtMs);
      sealedCache.delete(id);
      nodes.delete(id);
      return true;
    }
    return false;
  }

  function addBlock(node, { nowMs = Date.now(), sealed = null } = {}) {
    if (!node || typeof node !== "object") {
      return { accepted: false, reason: "malformed" };
    }
    const id = String(node.blockId ?? "").toLowerCase();
    if (!HEX64_RE.test(id)) {
      return { accepted: false, reason: "invalid_block_id" };
    }
    if (node.sigValid === false || node.replayAttack === true) {
      return { accepted: false, reason: "unauthenticated" };
    }
    const expiresAtMs =
      typeof node.expiresAtMs === "number" && Number.isFinite(node.expiresAtMs)
        ? node.expiresAtMs
        : null;
    if (isBurnedOrExpired(id, expiresAtMs, nowMs)) {
      return { accepted: false, reason: "burned_or_expired" };
    }
    if (nodes.has(id)) {
      return { accepted: false, reason: "duplicate" };
    }
    const parents = Array.isArray(node.parentHashes) ? node.parentHashes : [];
    if (parents.some((p) => String(p ?? "").toLowerCase() === id)) {
      return { accepted: false, reason: "self_cycle" };
    }

    const stored = { ...node, blockId: id, expiresAtMs };
    nodes.set(id, stored);
    if (sealed && typeof sealed.ciphertext === "string" && typeof sealed.iv === "string") {
      sealedCache.set(id, {
        ciphertext: sealed.ciphertext,
        iv: sealed.iv,
        expiresAtMs,
      });
    }
    return { accepted: true, blockId: id };
  }

  function purgeExpired(nowMs = Date.now()) {
    const purged = [];
    for (const [id, node] of nodes.entries()) {
      if (node.expiresAtMs !== null && nowMs >= node.expiresAtMs) {
        burnedHashes.set(id, node.expiresAtMs);
        nodes.delete(id);
        sealedCache.delete(id);
        purged.push(id);
      }
    }
    for (const [id, entry] of sealedCache.entries()) {
      if (entry.expiresAtMs !== null && nowMs >= entry.expiresAtMs) {
        burnedHashes.set(id, entry.expiresAtMs);
        sealedCache.delete(id);
      }
    }
    return purged;
  }

  function getOrderedState() {
    return sortDagNodes(Array.from(nodes.values()), burnedHashes);
  }

  function getParentHashes(maxParents = 4) {
    const { tips } = getOrderedState();
    return tips.slice(0, maxParents).sort(compareBlockIds);
  }

  function getSealedForGossip(blockId, nowMs = Date.now()) {
    const id = String(blockId ?? "").toLowerCase();
    if (burnedHashes.has(id)) return null;
    const entry = sealedCache.get(id);
    if (!entry) return null;
    if (entry.expiresAtMs !== null && nowMs >= entry.expiresAtMs) {
      burnedHashes.set(id, entry.expiresAtMs);
      sealedCache.delete(id);
      nodes.delete(id);
      return null;
    }
    return entry;
  }

  function wipe() {
    nodes.clear();
    burnedHashes.clear();
    sealedCache.clear();
  }

  return {
    nodes,
    burnedHashes,
    isBurnedOrExpired,
    addBlock,
    purgeExpired,
    getOrderedState,
    getParentHashes,
    getSealedForGossip,
    wipe,
  };
}
