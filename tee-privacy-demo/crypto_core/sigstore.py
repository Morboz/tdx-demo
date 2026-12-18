from __future__ import annotations

import base64
import datetime
import re
import time
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from crypto_core.merkle import RekorMerkleTree, verify_inclusion_proof
from crypto_core.quote import canonical_json, compute_worker_policy_hash, verify_cert_signed_by
from proto.schemas import OidcPolicy, ReleaseManifest, TlogEntry, TransparencyProof

# Official Sigstore Fulcio OIDC Issuer v1 extension OID
FULCIO_ISSUER_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
DEFAULT_OIDC_ISSUER = "urn:oidc:github-actions"
DEFAULT_OIDC_SAN_URI = "urn:workflow:even-realities/tee-worker/release.yml@refs/tags/v1.0.0"
DEFAULT_ALLOWED_SAN_REGEX = r"^urn:workflow:even-realities/tee-worker/release\.yml@refs/tags/v.*$"


class SigstoreAuthority:
    """
    Simulated Sigstore Fulcio CA + Rekor Transparency Log:
      - Issues real 10-minute short-lived X.509 Fulcio leaf certs containing OIDC SAN URI + Issuer OID.
      - Signs ReleaseManifest with Fulcio leaf key (DSSE signature).
      - Appends signed entry to an RFC 6962 Merkle tree and signs the tree root checkpoint with Rekor key.
    """

    def __init__(self, log_id: str = "rekor.sigstore.dev") -> None:
        self.log_id = log_id
        now = datetime.datetime.now(datetime.timezone.utc)

        # Fulcio Root CA
        self.fulcio_root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Simulated Sigstore Fulcio Root CA")])
        self.fulcio_root_cert = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(self.fulcio_root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(self.fulcio_root_key, hashes.SHA256())
        )

        # Rekor Transparency Log key + Merkle Tree (pre-seeded with genesis entries)
        self.rekor_key = ec.generate_private_key(ec.SECP256R1())
        self.tree = RekorMerkleTree([b"genesis-entry-0", b"genesis-entry-1", b"genesis-entry-2"])

    @property
    def fulcio_root_ca_pem(self) -> str:
        return self.fulcio_root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    @property
    def rekor_public_key_pem(self) -> str:
        return self.rekor_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")

    def rotate_rekor_key(self) -> str:
        self.rekor_key = ec.generate_private_key(ec.SECP256R1())
        return self.rekor_public_key_pem

    def publish_release(
        self,
        manifest: ReleaseManifest,
        oidc_issuer: str = DEFAULT_OIDC_ISSUER,
        oidc_san_uri: str = DEFAULT_OIDC_SAN_URI,
        integrated_time: Optional[int] = None,
        cert_valid_seconds: int = 600,
    ) -> TransparencyProof:
        """Issue 10-min Fulcio cert, sign manifest, record in RFC 6962 Rekor log, return TransparencyProof."""
        ts = integrated_time if integrated_time is not None else int(time.time())
        not_before = datetime.datetime.fromtimestamp(ts - 60, tz=datetime.timezone.utc)
        not_after = datetime.datetime.fromtimestamp(ts - 60 + cert_valid_seconds, tz=datetime.timezone.utc)

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fulcio-ephemeral-signer")]))
            .issuer_name(self.fulcio_root_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(oidc_san_uri)]), critical=False)
            .add_extension(
                x509.UnrecognizedExtension(FULCIO_ISSUER_OID, oidc_issuer.encode("utf-8")),
                critical=False,
            )
            .sign(self.fulcio_root_key, hashes.SHA256())
        )
        fulcio_cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

        # DSSE signature over canonical release_manifest
        manifest_bytes = canonical_json(manifest.model_dump())
        dsse_sig = leaf_key.sign(b"DSSEv1 " + manifest_bytes, ec.ECDSA(hashes.SHA256()))
        dsse_sig_b64 = base64.b64encode(dsse_sig).decode("ascii")

        # Build Rekor leaf entry and append to RFC 6962 Merkle Tree
        leaf_entry = build_rekor_leaf_bytes(manifest, dsse_sig_b64, fulcio_cert_pem)
        log_index, tree_size, root_hash, inclusion_proof = self.tree.append(leaf_entry)

        root_hash_b64 = base64.b64encode(root_hash).decode("ascii")
        checkpoint_payload = build_checkpoint_payload(self.log_id, tree_size, root_hash_b64, ts)
        checkpoint_sig = self.rekor_key.sign(checkpoint_payload, ec.ECDSA(hashes.SHA256()))

        return TransparencyProof(
            log_id=self.log_id,
            log_index=log_index,
            tree_size=tree_size,
            integrated_time=ts,
            root_hash=root_hash_b64,
            checkpoint_signature=base64.b64encode(checkpoint_sig).decode("ascii"),
            inclusion_hashes=[base64.b64encode(h).decode("ascii") for h in inclusion_proof],
            fulcio_cert_pem=fulcio_cert_pem,
            dsse_signature=dsse_sig_b64,
            release_manifest=manifest,
        )


def build_rekor_leaf_bytes(manifest: ReleaseManifest, dsse_sig_b64: str, fulcio_cert_pem: str) -> bytes:
    return canonical_json(
        {
            "release_manifest": manifest.model_dump(),
            "dsse_signature": dsse_sig_b64,
            "fulcio_cert_pem": fulcio_cert_pem,
        }
    )


def build_checkpoint_payload(log_id: str, tree_size: int, root_hash_b64: str, integrated_time: int) -> bytes:
    return f"{log_id}\n{tree_size}\n{root_hash_b64}\n{integrated_time}\n".encode("utf-8")


def verify_transparency_proof(
    proof: TransparencyProof,
    fulcio_root_ca_pem: str,
    tlogs: List[TlogEntry],
    oidc_policy: OidcPolicy,
    quote_mrtd: str,
    quote_rtmr3: str,
    mode: str,
    worker_policy_hash: Optional[str] = None,
) -> None:
    """
    Layer 4 Fail-Closed Sigstore Transparency Verification:
      1. Verify Fulcio cert chain against fulcio_root_ca_pem (IGNORING current system wall clock).
      2. Verify Fulcio cert OIDC Issuer OID and SAN URI regex match oidc_policy.
      3. Verify DSSE signature over release_manifest using Fulcio leaf public key.
      4. Recompute RFC 6962 Merkle root & verify Rekor checkpoint signature using a valid TUF tlog key.
      5. Verify cert.notBefore <= integrated_time <= cert.notAfter AND tlog key valid_for covers integrated_time.
      6. Verify quote MRTD & RTMR3 match release_manifest.
      7. In kbs_cluster mode, verify worker_policy_hash matches SHA-256 of release_manifest.allowed_worker_digests.
    """
    fulcio_root = x509.load_pem_x509_certificate(fulcio_root_ca_pem.encode("ascii"))
    fulcio_leaf = x509.load_pem_x509_certificate(proof.fulcio_cert_pem.encode("ascii"))

    # 1. Verify Fulcio cert chain (intentionally ignoring current wall clock)
    try:
        verify_cert_signed_by(fulcio_leaf, fulcio_root)
    except Exception as exc:
        raise ValueError(f"Layer 4 FAIL: Fulcio certificate chain invalid: {exc}") from exc

    # 2. Verify OIDC Issuer OID & SAN URI
    try:
        issuer_ext = fulcio_leaf.extensions.get_extension_for_oid(FULCIO_ISSUER_OID)
        issuer_val = issuer_ext.value.value.decode("utf-8")
    except Exception as exc:
        raise ValueError(f"Layer 4 FAIL: Fulcio certificate missing OIDC issuer OID: {exc}") from exc

    if issuer_val != oidc_policy.issuer:
        raise ValueError(f"Layer 4 FAIL: OIDC issuer mismatch ({issuer_val} != {oidc_policy.issuer})")

    try:
        san_ext = fulcio_leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        uris = san_ext.value.get_values_for_type(x509.UniformResourceIdentifier)
    except Exception as exc:
        raise ValueError(f"Layer 4 FAIL: Fulcio certificate missing SAN URI: {exc}") from exc

    if not any(re.match(oidc_policy.allowed_san_regex, u) for u in uris):
        raise ValueError(f"Layer 4 FAIL: Fulcio SAN {uris} does not match policy {oidc_policy.allowed_san_regex}")

    # 3. Verify DSSE signature over release_manifest
    leaf_pub = fulcio_leaf.public_key()
    assert isinstance(leaf_pub, ec.EllipticCurvePublicKey)
    manifest_bytes = canonical_json(proof.release_manifest.model_dump())
    try:
        leaf_pub.verify(
            base64.b64decode(proof.dsse_signature),
            b"DSSEv1 " + manifest_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:
        raise ValueError(f"Layer 4 FAIL: DSSE signature invalid: {exc}") from exc

    # 4. Find matching Rekor public key in TUF tlogs & check valid_for against integrated_time
    matched_tlogs = [t for t in tlogs if t.log_id == proof.log_id]
    if not matched_tlogs:
        raise ValueError(f"Layer 4 FAIL: Unknown Rekor log_id {proof.log_id}")

    checkpoint_payload = build_checkpoint_payload(
        proof.log_id, proof.tree_size, proof.root_hash, proof.integrated_time
    )
    checkpoint_sig = base64.b64decode(proof.checkpoint_signature)

    verified_by_tlog = False
    for tlog in matched_tlogs:
        rekor_pub = serialization.load_pem_public_key(tlog.public_key_pem.encode("ascii"))
        assert isinstance(rekor_pub, ec.EllipticCurvePublicKey)
        try:
            rekor_pub.verify(checkpoint_sig, checkpoint_payload, ec.ECDSA(hashes.SHA256()))
        except Exception:
            continue
        # Key verified the signature — now enforce its TUF validity window (supports emergency revocation!)
        if not (tlog.valid_for.start <= proof.integrated_time <= tlog.valid_for.end):
            raise ValueError(
                f"Layer 4 FAIL: Rekor key valid_for [{tlog.valid_for.start}, {tlog.valid_for.end}] "
                f"does not cover integrated_time {proof.integrated_time} (key revoked/expired)"
            )
        verified_by_tlog = True
        break

    if not verified_by_tlog:
        raise ValueError("Layer 4 FAIL: Rekor checkpoint signature invalid for all trusted keys")

    # 5. Recompute RFC 6962 Merkle Tree Inclusion Proof
    leaf_bytes = build_rekor_leaf_bytes(proof.release_manifest, proof.dsse_signature, proof.fulcio_cert_pem)
    if not verify_inclusion_proof(
        leaf_bytes=leaf_bytes,
        log_index=proof.log_index,
        tree_size=proof.tree_size,
        inclusion_hashes_b64=proof.inclusion_hashes,
        expected_root_b64=proof.root_hash,
    ):
        raise ValueError("Layer 4 FAIL: RFC 6962 Merkle tree inclusion proof verification failed")

    # 6. Verify Fulcio cert lifetime covers integrated_time (not wall clock!)
    nb = (
        int(fulcio_leaf.not_valid_before_utc.timestamp())
        if hasattr(fulcio_leaf, "not_valid_before_utc")
        else int(fulcio_leaf.not_valid_before.replace(tzinfo=datetime.timezone.utc).timestamp())
    )
    na = (
        int(fulcio_leaf.not_valid_after_utc.timestamp())
        if hasattr(fulcio_leaf, "not_valid_after_utc")
        else int(fulcio_leaf.not_valid_after.replace(tzinfo=datetime.timezone.utc).timestamp())
    )
    if not (nb <= proof.integrated_time <= na):
        raise ValueError(
            f"Layer 4 FAIL: integrated_time {proof.integrated_time} outside Fulcio cert lifetime [{nb}, {na}]"
        )

    # 7. Verify hardware measurements match manifest
    if quote_mrtd != proof.release_manifest.expected_mrtd:
        raise ValueError(
            f"Layer 4 FAIL: MRTD mismatch ({quote_mrtd} != {proof.release_manifest.expected_mrtd})"
        )
    if quote_rtmr3 != proof.release_manifest.expected_rtmr3:
        raise ValueError(
            f"Layer 4 FAIL: RTMR3 mismatch ({quote_rtmr3} != {proof.release_manifest.expected_rtmr3})"
        )

    # 8. In kbs_cluster mode, verify worker_policy_hash matches allowed_worker_digests
    if mode == "kbs_cluster":
        expected_policy_hash = compute_worker_policy_hash(proof.release_manifest.allowed_worker_digests)
        if not worker_policy_hash or worker_policy_hash != expected_policy_hash:
            raise ValueError(
                f"Layer 4 FAIL: worker_policy_hash mismatch ({worker_policy_hash} != {expected_policy_hash})"
            )
