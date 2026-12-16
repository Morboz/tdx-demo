from __future__ import annotations

import base64
import hashlib
import time
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core.quote import canonical_json
from proto.schemas import TrustedRoot, TufSignature, TufSignedMetadata


class TufRepository:
    """
    Simulated TUF Metadata Repository with 2-of-3 threshold ECDSA signatures:
      timestamp.json -> snapshot.json -> targets.json -> trusted_root.json
    """

    def __init__(self, initial_trusted_root: TrustedRoot, ttl_seconds: int = 3600) -> None:
        self.ttl_seconds = ttl_seconds
        # 3 hardware/offline keys for 2-of-3 threshold signing
        self.threshold = 2
        self._keys: Dict[str, ec.EllipticCurvePrivateKey] = {
            f"tuf-key-{i}": ec.generate_private_key(ec.SECP256R1()) for i in (1, 2, 3)
        }
        self.public_keys_pem: Dict[str, str] = {
            kid: k.public_key()
            .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            .decode("ascii")
            for kid, k in self._keys.items()
        }

        self.version = 0
        self.trusted_root: TrustedRoot = initial_trusted_root
        self.targets_meta: TufSignedMetadata
        self.snapshot_meta: TufSignedMetadata
        self.timestamp_meta: TufSignedMetadata
        self.publish_trusted_root(initial_trusted_root)

    def _sign_threshold(self, signed_obj: dict, signer_ids: Optional[List[str]] = None) -> TufSignedMetadata:
        payload = canonical_json(signed_obj)
        chosen = signer_ids if signer_ids is not None else ["tuf-key-1", "tuf-key-2"]
        sigs = []
        for kid in chosen:
            sig = self._keys[kid].sign(payload, ec.ECDSA(hashes.SHA256()))
            sigs.append(TufSignature(key_id=kid, sig=base64.b64encode(sig).decode("ascii")))
        return TufSignedMetadata(signed=signed_obj, signatures=sigs)

    def publish_trusted_root(
        self,
        new_root: TrustedRoot,
        now: Optional[int] = None,
        signer_ids: Optional[List[str]] = None,
    ) -> None:
        """Publish a new version of trusted_root.json and re-sign targets -> snapshot -> timestamp with 2-of-3 keys."""
        ts = now if now is not None else int(time.time())
        self.version += 1
        self.trusted_root = new_root
        root_bytes = canonical_json(new_root.model_dump())
        root_sha256 = hashlib.sha256(root_bytes).hexdigest()

        targets_signed = {
            "_type": "targets",
            "version": self.version,
            "issued_at": ts,
            "expires": ts + self.ttl_seconds,
            "targets": {
                "trusted_root.json": {
                    "length": len(root_bytes),
                    "hashes": {"sha256": root_sha256},
                }
            },
        }
        self.targets_meta = self._sign_threshold(targets_signed, signer_ids)
        targets_hash = hashlib.sha256(canonical_json(self.targets_meta.model_dump())).hexdigest()

        snapshot_signed = {
            "_type": "snapshot",
            "version": self.version,
            "issued_at": ts,
            "expires": ts + self.ttl_seconds,
            "meta": {
                "targets.json": {"version": self.version, "sha256": targets_hash}
            },
        }
        self.snapshot_meta = self._sign_threshold(snapshot_signed, signer_ids)
        snapshot_hash = hashlib.sha256(canonical_json(self.snapshot_meta.model_dump())).hexdigest()

        timestamp_signed = {
            "_type": "timestamp",
            "version": self.version,
            "issued_at": ts,
            "expires": ts + self.ttl_seconds,
            "meta": {
                "snapshot.json": {"version": self.version, "sha256": snapshot_hash}
            },
        }
        self.timestamp_meta = self._sign_threshold(timestamp_signed, signer_ids)

    def export_bundle(self) -> Dict[str, dict]:
        return {
            "timestamp": self.timestamp_meta.model_dump(),
            "snapshot": self.snapshot_meta.model_dump(),
            "targets": self.targets_meta.model_dump(),
            "trusted_root": self.trusted_root.model_dump(),
        }


class TufClientVerifier:
    """
    Client-side Layer 1 TUF Verifier:
      - Enforces 2-of-3 threshold ECDSA signatures on timestamp, snapshot, targets.
      - Enforces strictly non-decreasing (anti-rollback) metadata versions.
      - Enforces non-expired metadata (anti-freeze).
      - Tracks highest_seen_timestamp locally (anti-clock-rollback).
    """

    def __init__(self, public_keys_pem: Dict[str, str], threshold: int = 2) -> None:
        self.public_keys_pem = public_keys_pem
        self.threshold = threshold
        self.last_timestamp_version: int = 0
        self.last_snapshot_version: int = 0
        self.last_targets_version: int = 0
        self.highest_seen_timestamp: int = 0
        self.current_trusted_root: Optional[TrustedRoot] = None

    def _verify_threshold_sigs(self, meta: TufSignedMetadata, expected_type: str, now: int) -> dict:
        signed = meta.signed
        if signed.get("_type") != expected_type:
            raise ValueError(f"Layer 1 FAIL: expected TUF type {expected_type}, got {signed.get('_type')}")

        # Anti-clock-rollback & anti-freeze
        if now < self.highest_seen_timestamp:
            raise ValueError(
                f"Layer 1 FAIL: system clock rollback detected ({now} < highest_seen {self.highest_seen_timestamp})"
            )
        if now > int(signed["expires"]):
            raise ValueError(f"Layer 1 FAIL: TUF {expected_type} expired (freeze attack)")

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
            raise ValueError(
                f"Layer 1 FAIL: TUF {expected_type} valid signatures {len(valid_signers)} < threshold {self.threshold}"
            )
        return signed

    def update_and_verify(self, tuf_bundle: Dict[str, dict], now: Optional[int] = None) -> TrustedRoot:
        ts_now = now if now is not None else int(time.time())

        timestamp_meta = TufSignedMetadata(**tuf_bundle["timestamp"])
        snapshot_meta = TufSignedMetadata(**tuf_bundle["snapshot"])
        targets_meta = TufSignedMetadata(**tuf_bundle["targets"])
        trusted_root = TrustedRoot(**tuf_bundle["trusted_root"])

        # 1. Verify timestamp.json
        ts_signed = self._verify_threshold_sigs(timestamp_meta, "timestamp", ts_now)
        ts_ver = int(ts_signed["version"])
        if ts_ver < self.last_timestamp_version:
            raise ValueError(
                f"Layer 1 FAIL: TUF timestamp rollback detected (version {ts_ver} < {self.last_timestamp_version})"
            )

        # 2. Verify snapshot.json hash & version match timestamp
        expected_snap = ts_signed["meta"]["snapshot.json"]
        actual_snap_hash = hashlib.sha256(canonical_json(snapshot_meta.model_dump())).hexdigest()
        if actual_snap_hash != expected_snap["sha256"]:
            raise ValueError("Layer 1 FAIL: snapshot.json hash mismatch against timestamp.json")
        snap_signed = self._verify_threshold_sigs(snapshot_meta, "snapshot", ts_now)
        snap_ver = int(snap_signed["version"])
        if snap_ver != int(expected_snap["version"]) or snap_ver < self.last_snapshot_version:
            raise ValueError(f"Layer 1 FAIL: snapshot.json version rollback ({snap_ver})")

        # 3. Verify targets.json hash & version match snapshot
        expected_targets = snap_signed["meta"]["targets.json"]
        actual_targets_hash = hashlib.sha256(canonical_json(targets_meta.model_dump())).hexdigest()
        if actual_targets_hash != expected_targets["sha256"]:
            raise ValueError("Layer 1 FAIL: targets.json hash mismatch against snapshot.json")
        targets_signed = self._verify_threshold_sigs(targets_meta, "targets", ts_now)
        targets_ver = int(targets_signed["version"])
        if targets_ver != int(expected_targets["version"]) or targets_ver < self.last_targets_version:
            raise ValueError(f"Layer 1 FAIL: targets.json version rollback ({targets_ver})")

        # 4. Verify trusted_root.json hash matches targets.json
        expected_root_meta = targets_signed["targets"]["trusted_root.json"]
        actual_root_hash = hashlib.sha256(canonical_json(trusted_root.model_dump())).hexdigest()
        if actual_root_hash != expected_root_meta["hashes"]["sha256"]:
            raise ValueError("Layer 1 FAIL: trusted_root.json hash mismatch against targets.json")

        # Advance state monotonically
        self.last_timestamp_version = ts_ver
        self.last_snapshot_version = snap_ver
        self.last_targets_version = targets_ver
        self.highest_seen_timestamp = max(self.highest_seen_timestamp, ts_now, int(ts_signed.get("issued_at", 0)))
        self.current_trusted_root = trusted_root
        return trusted_root
