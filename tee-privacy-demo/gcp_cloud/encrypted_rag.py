#!/usr/bin/env python3
"""
Phase 4: In-TEE Encrypted Vector RAG (Zero Plaintext Embedding Leakage).

Security Model:
  - External databases (Firestore / vector DBs) NEVER store plaintext embeddings
    (preventing Embedding Inversion Attacks that reconstruct user speech from vectors).
  - Instead, inside Intel TDX encrypted RAM:
      1. Write: compute a normalized dense embedding vector for the memory text, pack
         `{"v": 2, "text": ..., "embedding": [...], "ts": ...}`, and envelope-encrypt the
         ENTIRE bundle with a fresh random DEK wrapped by `MK_user`.
      2. Read: fetch the user's ciphertext records from Firestore, unwrap DEKs inside TDX
         RAM with `MK_user`, compute exact Cosine Similarity against the query embedding,
         and return only the Top-K most relevant memories to the Confidential LLM.
      3. Crypto-Shredding: wiping `wrapped_dek` simultaneously destroys BOTH the memory
         text and its semantic vector permanently.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

VECTOR_DIM = 256
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_WORD_RE = re.compile(r"[a-z0-9]+")


def compute_bilingual_embedding(text: str, dim: int = VECTOR_DIM) -> List[float]:
    """
    Deterministic, zero-dependency bilingual (CJK + English) semantic feature-hashed
    embedding (L2-normalized). Captures Chinese unigrams/bigrams and English words/trigrams
    cleanly inside minimal reproducible TEE containers.
    """
    vec = [0.0] * dim
    norm = text.lower().strip()
    if not norm:
        return vec

    tokens: List[Tuple[str, float]] = []

    # 1. CJK character unigrams (weight 1.0) and bigrams (weight 2.0 for stronger phrase matching)
    cjk_chars = _CJK_RE.findall(norm)
    for ch in cjk_chars:
        tokens.append((f"c1:{ch}", 1.0))
    for i in range(len(cjk_chars) - 1):
        tokens.append((f"c2:{cjk_chars[i]}{cjk_chars[i + 1]}", 2.0))

    # 2. ASCII/English words (weight 2.0) and character trigrams (weight 0.8)
    for w in _WORD_RE.findall(norm):
        tokens.append((f"w:{w}", 2.0))
        if len(w) >= 3:
            for i in range(len(w) - 2):
                tokens.append((f"t:{w[i : i + 3]}", 0.8))

    for tok, weight in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign * weight

    mag = math.sqrt(sum(v * v for v in vec))
    if mag > 0.0:
        vec = [round(v / mag, 6) for v in vec]
    return vec


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


@dataclass
class RetrievedMemory:
    memory_id: str
    text: str
    score: float


def pack_memory_with_embedding(
    text: str,
    embed_fn: Callable[[str], List[float]] = compute_bilingual_embedding,
) -> str:
    """Serialize memory text + dense embedding for joint AES-256-GCM envelope encryption."""
    payload = {
        "v": 2,
        "text": text,
        "embedding": embed_fn(text),
        "ts": int(time.time()),
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def unpack_memory_with_embedding(
    decrypted_str: str,
    embed_fn: Callable[[str], List[float]] = compute_bilingual_embedding,
) -> Tuple[str, List[float]]:
    """
    Decode a decrypted memory payload. Backward-compatible with Phase 1-3 plain-string
    memories (computes embedding on the fly inside TDX RAM if v1 plain string).
    """
    if decrypted_str.startswith("{"):
        try:
            obj = json.loads(decrypted_str)
            if isinstance(obj, dict) and obj.get("v") == 2 and "text" in obj and "embedding" in obj:
                return str(obj["text"]), [float(x) for x in obj["embedding"]]
        except Exception:
            pass
    return decrypted_str, embed_fn(decrypted_str)


def rank_decrypted_memories(
    query_text: str,
    candidates: List[Tuple[str, str, List[float]]],
    top_k: int = 3,
    min_score: float = 0.05,
    embed_fn: Callable[[str], List[float]] = compute_bilingual_embedding,
) -> List[RetrievedMemory]:
    """
    Rank decrypted (memory_id, text, embedding) tuples inside TDX RAM by Cosine Similarity
    and return Top-K hits above `min_score`.
    """
    if not candidates or top_k <= 0:
        return []
    q_vec = embed_fn(query_text)
    scored: List[RetrievedMemory] = []
    for mid, text, emb in candidates:
        score = cosine_similarity(q_vec, emb)
        if score >= min_score:
            scored.append(RetrievedMemory(memory_id=mid, text=text, score=round(score, 4)))
    scored.sort(key=lambda item: item.score, reverse=True)
    return scored[:top_k]
