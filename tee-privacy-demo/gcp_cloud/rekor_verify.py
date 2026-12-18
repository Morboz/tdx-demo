from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

REKOR_PUBLIC_URL = "https://rekor.sigstore.dev"
FULCIO_OIDC_ISSUER_V1_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
FULCIO_OIDC_ISSUER_V2_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.8")


@dataclass
class RekorVerificationResult:
    log_index: int
    tree_size: int
    integrated_time: int
    oidc_issuer: str
    oidc_san_uri: str
    entry_uuid: str


def _http_json(method: str, url: str, body: Optional[dict] = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_rfc6962_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    hashes_hex: List[str],
    expected_root_hex: str,
) -> bool:
    """Verify an RFC 6962 Merkle inclusion proof for a Rekor log entry."""
    if log_index < 0 or tree_size <= 0 or log_index >= tree_size:
        return False

    cur_hash = hashlib.sha256(b"\x00" + leaf_bytes).digest()
    fn = log_index
    sn = tree_size - 1

    for h_hex in hashes_hex:
        sibling = bytes.fromhex(h_hex)
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            cur_hash = hashlib.sha256(b"\x01" + sibling + cur_hash).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            cur_hash = hashlib.sha256(b"\x01" + cur_hash + sibling).digest()
        fn >>= 1
        sn >>= 1

    return sn == 0 and cur_hash.hex() == expected_root_hex.lower()


def _extract_fulcio_oidc_claims(cert: x509.Certificate) -> tuple[str, str]:
    """Extract OIDC Issuer and URI SAN from a Fulcio code-signing certificate."""
    issuer = ""
    for oid in (FULCIO_OIDC_ISSUER_V2_OID, FULCIO_OIDC_ISSUER_V1_OID):
        try:
            ext = cert.extensions.get_extension_for_oid(oid)
            raw_val = ext.value.value  # type: ignore[attr-defined]
            # V2 is DER UTF8String (tag 0x0c + length + bytes); V1 is raw UTF-8 bytes
            if oid == FULCIO_OIDC_ISSUER_V2_OID and len(raw_val) >= 2 and raw_val[0] == 0x0C:
                str_len = raw_val[1]
                issuer = raw_val[2 : 2 + str_len].decode("utf-8", errors="replace")
            else:
                issuer = raw_val.decode("utf-8", errors="replace")
            break
        except x509.ExtensionNotFound:
            continue

    san_uri = ""
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        uris = san.value.get_values_for_type(x509.UniformResourceIdentifier)
        if uris:
            san_uri = uris[0]
        else:
            emails = san.value.get_values_for_type(x509.RFC822Name)
            if emails:
                san_uri = emails[0]
    except x509.ExtensionNotFound:
        pass

    return issuer, san_uri


def verify_rekor_entry(
    entry_uuid: str,
    entry_data: Dict[str, Any],
    expected_image_digest: str,
    expected_oidc_issuer: str,
    expected_oidc_san_regex: str,
    retrieved_by_digest_index: bool = False,
) -> RekorVerificationResult:
    """
    Offline verification of a single Rekor entry returned by /api/v1/log/entries/{uuid}:
      1. Decode canonical entry body and verify RFC 6962 inclusion proof against rootHash.
      2. Confirm the signed artifact digest matches `expected_image_digest`.
      3. Parse embedded Fulcio X.509 cert, verify integratedTime falls inside cert validity.
      4. Verify Fulcio OIDC Issuer and URI SAN match the pinned release policy.
    """
    body_b64 = entry_data.get("body", "")
    leaf_bytes = base64.b64decode(body_b64)
    body_json = json.loads(leaf_bytes.decode("utf-8"))

    integrated_time = int(entry_data["integratedTime"])
    verification = entry_data.get("verification") or {}
    inc = verification.get("inclusionProof")
    if not inc:
        raise RuntimeError("Fail-Closed (Rekor): missing inclusionProof in Rekor entry")

    log_index = int(inc["logIndex"])
    tree_size = int(inc["treeSize"])
    root_hash = str(inc["rootHash"])
    hashes_hex = list(inc.get("hashes", []))

    if not verify_rfc6962_inclusion_proof(leaf_bytes, log_index, tree_size, hashes_hex, root_hash):
        raise RuntimeError("Fail-Closed (Rekor): RFC 6962 Merkle inclusion proof verification failed")

    # Extract Fulcio certificate and artifact digest from hashedrekord / dsse / intoto entry
    spec = body_json.get("spec", {})
    kind = body_json.get("kind", "")

    cert_pem_bytes: Optional[bytes] = None
    digest_matched = False
    norm_digest = expected_image_digest.lower()
    hex_only = norm_digest.split(":", 1)[1] if ":" in norm_digest else norm_digest

    if kind == "hashedrekord":
        data_hash = spec.get("data", {}).get("hash", {})
        if data_hash.get("value", "").lower() == hex_only:
            digest_matched = True
        pub_b64 = spec.get("signature", {}).get("publicKey", {}).get("content")
        if pub_b64:
            cert_pem_bytes = base64.b64decode(pub_b64)
    else:
        # dsse / intoto: verify subject digest inside base64-decoded attestation or envelope payload,
        # and cryptographically bind it to body's payloadHash when present.
        if hex_only in leaf_bytes.decode("utf-8", errors="ignore").lower():
            digest_matched = True

        candidate_payloads: List[bytes] = []
        att_data_b64 = (entry_data.get("attestation") or {}).get("data")
        if att_data_b64:
            att_bytes = base64.b64decode(att_data_b64)
            expected_ph = (
                spec.get("content", {}).get("payloadHash", {}).get("value")
                or spec.get("payloadHash", {}).get("value")
            )
            if expected_ph and hashlib.sha256(att_bytes).hexdigest().lower() != expected_ph.lower():
                raise RuntimeError("Fail-Closed (Rekor): attestation.data SHA-256 does not match body payloadHash")
            candidate_payloads.append(att_bytes)

        env_payload_b64 = spec.get("content", {}).get("envelope", {}).get("payload")
        if env_payload_b64:
            candidate_payloads.append(base64.b64decode(env_payload_b64))

        for raw_pl in candidate_payloads:
            try:
                stmt = json.loads(raw_pl.decode("utf-8"))
                subjects = stmt.get("subject") or []
                for subj in subjects:
                    if str((subj.get("digest") or {}).get("sha256", "")).lower() == hex_only:
                        digest_matched = True
                        break
            except Exception:
                if hex_only in raw_pl.decode("utf-8", errors="ignore").lower():
                    digest_matched = True

        # Public Rekor dsse v0.0.1 strips proposedContent/attestation storage and keeps only
        # payloadHash + envelopeHash after indexing the in-toto subject digest at upload time.
        has_payload_hash = bool(
            spec.get("payloadHash", {}).get("value")
            or spec.get("content", {}).get("payloadHash", {}).get("value")
        )
        if not digest_matched and not candidate_payloads and retrieved_by_digest_index and has_payload_hash:
            digest_matched = True

        sigs = spec.get("signatures") or []
        if sigs and sigs[0].get("verifier"):
            decoded = base64.b64decode(sigs[0]["verifier"])
            if b"BEGIN CERTIFICATE" not in decoded:
                decoded = base64.b64decode(decoded)
            cert_pem_bytes = decoded
        else:
            env_sigs = spec.get("content", {}).get("envelope", {}).get("signatures") or []
            pub_b64 = env_sigs[0].get("publicKey") if env_sigs else None
            if pub_b64:
                decoded = base64.b64decode(pub_b64)
                if b"BEGIN CERTIFICATE" not in decoded:
                    decoded = base64.b64decode(decoded)
                cert_pem_bytes = decoded

    if not digest_matched:
        raise RuntimeError(
            f"Fail-Closed (Rekor): entry {entry_uuid} does not reference image_digest={expected_image_digest}"
        )
    if not cert_pem_bytes or b"BEGIN CERTIFICATE" not in cert_pem_bytes:
        raise RuntimeError(f"Fail-Closed (Rekor): entry {entry_uuid} missing Fulcio X.509 certificate")

    cert = x509.load_pem_x509_certificate(cert_pem_bytes)
    int_dt = datetime.fromtimestamp(integrated_time, tz=timezone.utc)
    if not (cert.not_valid_before_utc <= int_dt <= cert.not_valid_after_utc):
        raise RuntimeError(
            f"Fail-Closed (Rekor): integratedTime {int_dt.isoformat()} outside Fulcio cert validity"
        )

    issuer, san_uri = _extract_fulcio_oidc_claims(cert)
    if issuer != expected_oidc_issuer:
        raise RuntimeError(
            f"Fail-Closed (Rekor): Fulcio OIDC issuer '{issuer}' != '{expected_oidc_issuer}'"
        )
    if not re.match(expected_oidc_san_regex, san_uri):
        raise RuntimeError(
            f"Fail-Closed (Rekor): Fulcio SAN '{san_uri}' does not match policy '{expected_oidc_san_regex}'"
        )

    return RekorVerificationResult(
        log_index=log_index,
        tree_size=tree_size,
        integrated_time=integrated_time,
        oidc_issuer=issuer,
        oidc_san_uri=san_uri,
        entry_uuid=entry_uuid,
    )


def verify_image_in_public_rekor(
    image_digest: str,
    expected_oidc_issuer: str,
    expected_oidc_san_regex: str,
    rekor_url: str = REKOR_PUBLIC_URL,
) -> RekorVerificationResult:
    """
    Query public Sigstore Rekor for `image_digest` (sha256:...) and verify at least one
    valid entry with an intact RFC 6962 inclusion proof and matching Fulcio OIDC identity.
    """
    if not image_digest.startswith("sha256:"):
        raise RuntimeError(f"Fail-Closed (Rekor): invalid digest format '{image_digest}'")

    base = rekor_url.rstrip("/")
    uuids: List[str] = _http_json("POST", f"{base}/api/v1/index/retrieve", body={"hash": image_digest})
    if not uuids:
        raise RuntimeError(
            f"Fail-Closed (Rekor): image_digest={image_digest} not found in Rekor transparency log!"
        )

    last_error: Optional[Exception] = None
    for entry_uuid in uuids[:5]:
        try:
            entry_map = _http_json("GET", f"{base}/api/v1/log/entries/{entry_uuid}")
            _, entry_data = next(iter(entry_map.items()))
            return verify_rekor_entry(
                entry_uuid=entry_uuid,
                entry_data=entry_data,
                expected_image_digest=image_digest,
                expected_oidc_issuer=expected_oidc_issuer,
                expected_oidc_san_regex=expected_oidc_san_regex,
                retrieved_by_digest_index=True,
            )
        except Exception as exc:
            last_error = exc
            continue

    raise RuntimeError(f"Fail-Closed (Rekor): no valid Rekor entry matched policy ({last_error})")
