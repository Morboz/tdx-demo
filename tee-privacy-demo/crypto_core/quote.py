from __future__ import annotations

import base64
import datetime
import hashlib
import json
import struct
from typing import Any, Dict, List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from proto.schemas import Collateral


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_worker_policy_hash(allowed_worker_digests: List[str]) -> str:
    """Deterministic SHA-256 hex digest of sorted allowed_worker_digests."""
    canonical = canonical_json(sorted(allowed_worker_digests))
    return hashlib.sha256(canonical).hexdigest()


def compute_report_data_single_node(pk_tee_raw: bytes, nonce_raw: bytes) -> bytes:
    """Section 3.2 Mode A: SHA-512(raw_bytes(pk_tee) || raw_bytes(nonce)) -> 64 bytes."""
    return hashlib.sha512(pk_tee_raw + nonce_raw).digest()


def compute_report_data_kbs_cluster(
    pk_tee_raw: bytes,
    worker_policy_hash: str,
    expires_at: int,
) -> bytes:
    """
    Section 3.2 Mode B:
    SHA-512(raw_bytes(pk_tee) || utf8_bytes(worker_policy_hash) || uint64_big_endian(expires_at)) -> 64 bytes.
    """
    return hashlib.sha512(
        pk_tee_raw + worker_policy_hash.encode("utf-8") + struct.pack(">Q", expires_at)
    ).digest()


def _build_cert(
    subject_cn: str,
    issuer_cert: x509.Certificate | None,
    issuer_key: ec.EllipticCurvePrivateKey,
    subject_pub: ec.EllipticCurvePublicKey,
    is_ca: bool,
    valid_days: int = 3650,
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = subject if issuer_cert is None else issuer_cert.subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


class ChipAuthority:
    """
    Simulated Intel/AMD Chip Manufacturer PKI:
      Chip Root CA -> Intermediate CA -> PCK Leaf Cert
    Signs TCB Info and issues PCK keys for simulated Intel TDX hardware quotes.
    """

    def __init__(self) -> None:
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root_cert = _build_cert("Simulated Intel SGX/TDX Root CA", None, self.root_key, self.root_key.public_key(), True)

        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        self.inter_cert = _build_cert(
            "Simulated Intel TDX Platform CA", self.root_cert, self.root_key, self.inter_key.public_key(), True
        )

        self.pck_key = ec.generate_private_key(ec.SECP256R1())
        self.pck_cert = _build_cert(
            "Simulated Intel TDX PCK Leaf", self.inter_cert, self.inter_key, self.pck_key.public_key(), False
        )
        self.revoked_serials: List[str] = []

    @property
    def root_ca_pem(self) -> str:
        return self.root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def build_collateral(self, tcb_status: str = "UpToDate", min_svn: int = 5) -> Collateral:
        tcb_info = json.dumps({"version": 3, "status": tcb_status, "min_svn": min_svn}, sort_keys=True)
        sig = self.root_key.sign(tcb_info.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return Collateral(
            pck_cert_chain=[
                self.pck_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                self.inter_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            ],
            tcb_info=tcb_info,
            tcb_info_signature=base64.b64encode(sig).decode("ascii"),
            crl=list(self.revoked_serials),
        )

    def sign_tdx_quote(
        self,
        mrtd: str,
        rtmr3: str,
        report_data: bytes,
        debug_flag: bool = False,
        tee_type: str = "INTEL_TDX_V4",
    ) -> str:
        """Produce a real ECDSA-P256 signed simulated Intel TDX v4 Quote (Base64)."""
        if len(report_data) != 64:
            raise ValueError(f"report_data must be 64 bytes, got {len(report_data)}")
        body = {
            "tee_type": tee_type,
            "mrtd": mrtd,
            "rtmr3": rtmr3,
            "debug_flag": debug_flag,
            "report_data": base64.b64encode(report_data).decode("ascii"),
        }
        sig = self.pck_key.sign(canonical_json(body), ec.ECDSA(hashes.SHA256()))
        quote = {"body": body, "signature": base64.b64encode(sig).decode("ascii")}
        return base64.b64encode(canonical_json(quote)).decode("ascii")


def verify_cert_signed_by(child: x509.Certificate, parent: x509.Certificate) -> None:
    parent_pub = parent.public_key()
    assert isinstance(parent_pub, ec.EllipticCurvePublicKey)
    parent_pub.verify(
        child.signature,
        child.tbs_certificate_bytes,
        ec.ECDSA(child.signature_hash_algorithm),
    )


def verify_hardware_quote(
    cpu_quote_b64: str,
    collateral: Collateral,
    chip_root_ca_pem: str,
) -> Dict[str, Any]:
    """
    Layer 2 Fail-Closed Hardware Verification:
      1. Verify PCK Leaf -> Intermediate CA -> Chip Root CA chain.
      2. Check CRL for revoked serial numbers.
      3. Verify tcb_info signature with Chip Root CA and require status == "UpToDate".
      4. Verify cpu_quote ECDSA signature with PCK Leaf public key.
      5. Require debug_flag == False.
    Returns decoded quote body dict on success; raises ValueError on any failure.
    """
    root_cert = x509.load_pem_x509_certificate(chip_root_ca_pem.encode("ascii"))
    if len(collateral.pck_cert_chain) < 2:
        raise ValueError("Layer 2 FAIL: pck_cert_chain must contain leaf and intermediate certificates")

    leaf_cert = x509.load_pem_x509_certificate(collateral.pck_cert_chain[0].encode("ascii"))
    inter_cert = x509.load_pem_x509_certificate(collateral.pck_cert_chain[1].encode("ascii"))

    # 1. Certificate chain verification
    try:
        verify_cert_signed_by(inter_cert, root_cert)
        verify_cert_signed_by(leaf_cert, inter_cert)
    except Exception as exc:
        raise ValueError(f"Layer 2 FAIL: PCK certificate chain invalid: {exc}") from exc

    # 2. CRL check
    if str(leaf_cert.serial_number) in collateral.crl or str(inter_cert.serial_number) in collateral.crl:
        raise ValueError("Layer 2 FAIL: certificate is listed in CRL")

    # 3. TCB Info signature & status check
    root_pub = root_cert.public_key()
    assert isinstance(root_pub, ec.EllipticCurvePublicKey)
    try:
        root_pub.verify(
            base64.b64decode(collateral.tcb_info_signature),
            collateral.tcb_info.encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:
        raise ValueError(f"Layer 2 FAIL: tcb_info signature invalid: {exc}") from exc

    tcb = json.loads(collateral.tcb_info)
    if tcb.get("status") != "UpToDate":
        raise ValueError(f"Layer 2 FAIL: TCB status is not UpToDate ({tcb.get('status')})")

    # 4. Quote signature verification
    quote = json.loads(base64.b64decode(cpu_quote_b64).decode("utf-8"))
    body = quote["body"]
    sig = base64.b64decode(quote["signature"])
    leaf_pub = leaf_cert.public_key()
    assert isinstance(leaf_pub, ec.EllipticCurvePublicKey)
    try:
        leaf_pub.verify(sig, canonical_json(body), ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        raise ValueError(f"Layer 2 FAIL: cpu_quote ECDSA signature invalid: {exc}") from exc

    # 5. Debug flag must be False
    if body.get("debug_flag") is not False:
        raise ValueError("Layer 2 FAIL: TEE debug_flag is enabled (must be False)")

    return body
