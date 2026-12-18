#!/usr/bin/env python3
"""
Phase 2: Real Persistent TUF Supply-Chain Policy Repository & Fail-Closed Client Verifier.

Why TUF in addition to Sigstore / Rekor?
  - Rekor proves an image was genuinely built by CI at some point in history.
  - Rekor CANNOT prevent rollback attacks (an attacker re-deploying an older, vulnerable
    image that still has a valid historical Rekor signature) or emergency revocations.
  - TUF adds a 2-of-3 offline-signed metadata chain (timestamp -> snapshot -> targets ->
    gcp_tdx_policy.json) with monotonically increasing versions, short expiration windows
    (anti-freeze), client-persisted state (anti-rollback), and an explicit `revoked_digests`
    list.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core.quote import canonical_json
from proto.schemas import TufSignature, TufSignedMetadata


@dataclass
class GcpTdxPolicy:
    schema_version: str = "1.0"
    policy_version: int = 1
    oidc_issuer: str = ""
    oidc_san_regex: str = ""
    require_rekor: bool = True
    allow_debug: bool = False
    allowed_digests: List[str] = field(default_factory=list)
    revoked_digests: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_version": self.policy_version,
            "oidc_issuer": self.oidc_issuer,
            "oidc_san_regex": self.oidc_san_regex,
            "require_rekor": self.require_rekor,
            "allow_debug": self.allow_debug,
            "allowed_digests": list(self.allowed_digests),
            "revoked_digests": dict(self.revoked_digests),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GcpTdxPolicy":
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            policy_version=int(data["policy_version"]),
            oidc_issuer=str(data.get("oidc_issuer", "")),
            oidc_san_regex=str(data.get("oidc_san_regex", "")),
            require_rekor=bool(data.get("require_rekor", True)),
            allow_debug=bool(data.get("allow_debug", False)),
            allowed_digests=list(data.get("allowed_digests", [])),
            revoked_digests=dict(data.get("revoked_digests", {})),
        )

    def enforce_digest(self, image_digest: str) -> None:
        """Fail-Closed check: reject revoked digests first, then enforce allowlist if configured."""
        if image_digest in self.revoked_digests:
            info = self.revoked_digests[image_digest]
            reason = info.get("reason", "revoked by TUF policy")
            raise RuntimeError(
                f"Fail-Closed (TUF Revocation): image_digest {image_digest} is REVOKED ({reason})"
            )
        if self.allowed_digests and "*" not in self.allowed_digests:
            if image_digest not in self.allowed_digests:
                raise RuntimeError(
                    f"Fail-Closed (TUF Allowlist): image_digest {image_digest} is not in TUF allowed_digests "
                    f"(policy_version={self.policy_version})"
                )


def generate_tuf_keyset(
    key_ids: tuple[str, ...] = ("tuf-root-1", "tuf-root-2", "tuf-root-3"),
) -> tuple[Dict[str, str], Dict[str, str]]:
    """Generate 3 ECDSA P-256 keys for 2-of-3 threshold signing. Returns (private_pems, public_pems)."""
    priv_pems: Dict[str, str] = {}
    pub_pems: Dict[str, str] = {}
    for kid in key_ids:
        priv = ec.generate_private_key(ec.SECP256R1())
        priv_pems[kid] = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        pub_pems[kid] = priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
    return priv_pems, pub_pems


def _sign_threshold(
    signed_obj: Dict[str, Any],
    private_keys_pem: Dict[str, str],
    signer_ids: List[str],
) -> TufSignedMetadata:
    payload = canonical_json(signed_obj)
    sigs: List[TufSignature] = []
    for kid in signer_ids:
        priv = serialization.load_pem_private_key(private_keys_pem[kid].encode("ascii"), password=None)
        assert isinstance(priv, ec.EllipticCurvePrivateKey)
        sig = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
        sigs.append(TufSignature(key_id=kid, sig=base64.b64encode(sig).decode("ascii")))
    return TufSignedMetadata(signed=signed_obj, signatures=sigs)


def build_signed_tuf_bundle(
    policy: GcpTdxPolicy,
    private_keys_pem: Dict[str, str],
    signer_ids: Optional[List[str]] = None,
    version: Optional[int] = None,
    ttl_seconds: int = 7 * 24 * 3600,
    now: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Build a complete 2-of-3 threshold-signed TUF metadata bundle:
      timestamp.json -> snapshot.json -> targets.json -> gcp_tdx_policy.json
    """
    ts = now if now is not None else int(time.time())
    ver = version if version is not None else policy.policy_version
    policy.policy_version = ver
    chosen = signer_ids if signer_ids is not None else list(private_keys_pem.keys())[:2]

    policy_dict = policy.to_dict()
    policy_bytes = canonical_json(policy_dict)
    policy_sha256 = hashlib.sha256(policy_bytes).hexdigest()

    targets_signed = {
        "_type": "targets",
        "version": ver,
        "issued_at": ts,
        "expires": ts + ttl_seconds,
        "targets": {
            "gcp_tdx_policy.json": {
                "length": len(policy_bytes),
                "hashes": {"sha256": policy_sha256},
            }
        },
    }
    targets_meta = _sign_threshold(targets_signed, private_keys_pem, chosen).model_dump()
    targets_hash = hashlib.sha256(canonical_json(targets_meta)).hexdigest()

    snapshot_signed = {
        "_type": "snapshot",
        "version": ver,
        "issued_at": ts,
        "expires": ts + ttl_seconds,
        "meta": {
            "targets.json": {"version": ver, "sha256": targets_hash},
        },
    }
    snapshot_meta = _sign_threshold(snapshot_signed, private_keys_pem, chosen).model_dump()
    snapshot_hash = hashlib.sha256(canonical_json(snapshot_meta)).hexdigest()

    timestamp_signed = {
        "_type": "timestamp",
        "version": ver,
        "issued_at": ts,
        "expires": ts + ttl_seconds,
        "meta": {
            "snapshot.json": {"version": ver, "sha256": snapshot_hash},
        },
    }
    timestamp_meta = _sign_threshold(timestamp_signed, private_keys_pem, chosen).model_dump()

    return {
        "timestamp": timestamp_meta,
        "snapshot": snapshot_meta,
        "targets": targets_meta,
        "policy": policy_dict,
    }


def write_tuf_repo_files(
    repo_dir: Path,
    bundle: Dict[str, Dict[str, Any]],
    root_keys: Optional[Dict[str, Any]] = None,
) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    mapping = {
        "timestamp.json": bundle["timestamp"],
        "snapshot.json": bundle["snapshot"],
        "targets.json": bundle["targets"],
        "gcp_tdx_policy.json": bundle["policy"],
    }
    for fname, obj in mapping.items():
        (repo_dir / fname).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if root_keys is not None:
        (repo_dir / "root_keys.json").write_text(json.dumps(root_keys, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def fetch_tuf_bundle(source: str) -> Dict[str, Dict[str, Any]]:
    """Load TUF metadata bundle from a local directory path or remote HTTP(S) base URL."""
    files = {
        "timestamp": "timestamp.json",
        "snapshot": "snapshot.json",
        "targets": "targets.json",
        "policy": "gcp_tdx_policy.json",
    }
    bundle: Dict[str, Dict[str, Any]] = {}
    if source.startswith("http://") or source.startswith("https://"):
        base = source.rstrip("/")
        for key, fname in files.items():
            req = urllib.request.Request(f"{base}/{fname}", headers={"User-Agent": "even-privacy-tuf-client/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                bundle[key] = json.loads(resp.read().decode("utf-8"))
        return bundle

    base_dir = Path(source)
    for key, fname in files.items():
        path = base_dir / fname
        if not path.exists():
            raise RuntimeError(f"Fail-Closed (TUF): missing metadata file {path}")
        bundle[key] = json.loads(path.read_text(encoding="utf-8"))
    return bundle


class PersistentTufPolicyVerifier:
    """
    Fail-Closed TUF Policy Verifier with disk-persisted anti-rollback state:
      - Enforces 2-of-3 ECDSA P-256 threshold signatures from pinned root_keys.json
      - Enforces strictly non-decreasing metadata versions across runs (anti-rollback)
      - Enforces non-expired metadata (anti-freeze) and monotonic clock (anti-clock-rollback)
    """

    def __init__(
        self,
        public_keys_pem: Dict[str, str],
        threshold: int = 2,
        state_file: Optional[Path] = None,
    ) -> None:
        self.public_keys_pem = public_keys_pem
        self.threshold = threshold
        self.state_file = state_file
        self.last_timestamp_version: int = 0
        self.last_snapshot_version: int = 0
        self.last_targets_version: int = 0
        self.highest_seen_timestamp: int = 0
        self._load_state()

    @classmethod
    def from_root_keys_file(
        cls, root_keys_path: Path, state_file: Optional[Path] = None
    ) -> "PersistentTufPolicyVerifier":
        data = json.loads(root_keys_path.read_text(encoding="utf-8"))
        return cls(
            public_keys_pem=data["public_keys_pem"],
            threshold=int(data.get("threshold", 2)),
            state_file=state_file,
        )

    def _load_state(self) -> None:
        if self.state_file is None or not self.state_file.exists():
            return
        data = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.last_timestamp_version = int(data.get("last_timestamp_version", 0))
        self.last_snapshot_version = int(data.get("last_snapshot_version", 0))
        self.last_targets_version = int(data.get("last_targets_version", 0))
        self.highest_seen_timestamp = int(data.get("highest_seen_timestamp", 0))

    def _save_state(self) -> None:
        if self.state_file is None:
            return
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "last_timestamp_version": self.last_timestamp_version,
            "last_snapshot_version": self.last_snapshot_version,
            "last_targets_version": self.last_targets_version,
            "highest_seen_timestamp": self.highest_seen_timestamp,
        }
        self.state_file.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _verify_threshold_sigs(self, meta: TufSignedMetadata, expected_type: str, now: int) -> Dict[str, Any]:
        signed = meta.signed
        if signed.get("_type") != expected_type:
            raise RuntimeError(
                f"Fail-Closed (TUF): expected metadata type '{expected_type}', got '{signed.get('_type')}'"
            )
        if now < self.highest_seen_timestamp:
            raise RuntimeError(
                f"Fail-Closed (TUF): clock rollback detected (now={now} < highest_seen={self.highest_seen_timestamp})"
            )
        if now > int(signed["expires"]):
            raise RuntimeError(
                f"Fail-Closed (TUF): {expected_type}.json expired at {signed['expires']} (freeze attack)"
            )

        payload = canonical_json(signed)
        valid_signers = set()
        for sig_entry in meta.signatures:
            pub_pem = self.public_keys_pem.get(sig_entry.key_id)
            if not pub_pem:
                continue
            pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
            assert isinstance(pub, ec.EllipticCurvePublicKey)
            try:
                pub.verify(base64.b64decode(sig_entry.sig), payload, ec.ECDSA(hashes.SHA256()))
                valid_signers.add(sig_entry.key_id)
            except Exception:
                continue

        if len(valid_signers) < self.threshold:
            raise RuntimeError(
                f"Fail-Closed (TUF): {expected_type}.json valid threshold signatures "
                f"{len(valid_signers)} < required {self.threshold}"
            )
        return signed

    def verify_bundle(self, bundle: Dict[str, Dict[str, Any]], now: Optional[int] = None) -> GcpTdxPolicy:
        ts_now = now if now is not None else int(time.time())

        timestamp_meta = TufSignedMetadata(**bundle["timestamp"])
        snapshot_meta = TufSignedMetadata(**bundle["snapshot"])
        targets_meta = TufSignedMetadata(**bundle["targets"])
        policy_dict = bundle["policy"]

        # 1. timestamp.json
        ts_signed = self._verify_threshold_sigs(timestamp_meta, "timestamp", ts_now)
        ts_ver = int(ts_signed["version"])
        if ts_ver < self.last_timestamp_version:
            raise RuntimeError(
                f"Fail-Closed (TUF Rollback): timestamp.json version {ts_ver} < last_seen {self.last_timestamp_version}"
            )

        # 2. snapshot.json hash & version match timestamp.json
        expected_snap = ts_signed["meta"]["snapshot.json"]
        actual_snap_hash = hashlib.sha256(canonical_json(snapshot_meta.model_dump())).hexdigest()
        if actual_snap_hash != expected_snap["sha256"]:
            raise RuntimeError("Fail-Closed (TUF): snapshot.json sha256 mismatch against timestamp.json")
        snap_signed = self._verify_threshold_sigs(snapshot_meta, "snapshot", ts_now)
        snap_ver = int(snap_signed["version"])
        if snap_ver != int(expected_snap["version"]) or snap_ver < self.last_snapshot_version:
            raise RuntimeError(
                f"Fail-Closed (TUF Rollback): snapshot.json version {snap_ver} < last_seen {self.last_snapshot_version}"
            )

        # 3. targets.json hash & version match snapshot.json
        expected_targets = snap_signed["meta"]["targets.json"]
        actual_targets_hash = hashlib.sha256(canonical_json(targets_meta.model_dump())).hexdigest()
        if actual_targets_hash != expected_targets["sha256"]:
            raise RuntimeError("Fail-Closed (TUF): targets.json sha256 mismatch against snapshot.json")
        targets_signed = self._verify_threshold_sigs(targets_meta, "targets", ts_now)
        targets_ver = int(targets_signed["version"])
        if targets_ver != int(expected_targets["version"]) or targets_ver < self.last_targets_version:
            raise RuntimeError(
                f"Fail-Closed (TUF Rollback): targets.json version {targets_ver} < last_seen {self.last_targets_version}"
            )

        # 4. gcp_tdx_policy.json hash matches targets.json
        expected_policy_meta = targets_signed["targets"]["gcp_tdx_policy.json"]
        actual_policy_hash = hashlib.sha256(canonical_json(policy_dict)).hexdigest()
        if actual_policy_hash != expected_policy_meta["hashes"]["sha256"]:
            raise RuntimeError("Fail-Closed (TUF): gcp_tdx_policy.json sha256 mismatch against targets.json")

        policy = GcpTdxPolicy.from_dict(policy_dict)

        # Advance and persist anti-rollback state monotonically
        self.last_timestamp_version = ts_ver
        self.last_snapshot_version = snap_ver
        self.last_targets_version = targets_ver
        self.highest_seen_timestamp = max(self.highest_seen_timestamp, ts_now, int(ts_signed.get("issued_at", 0)))
        self._save_state()
        return policy
