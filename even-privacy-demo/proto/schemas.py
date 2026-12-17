from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class TeeKey(BaseModel):
    key_id: str
    algorithm: str = "HPKE-X25519-HKDF-SHA256-AES256GCM"
    pk_tee: str  # Base64: 32-byte X25519 public key
    issued_at: int
    expires_at: int


class Evidence(BaseModel):
    cpu_tee_type: str = "INTEL_TDX_V4"
    cpu_quote: str  # Base64 encoded hardware-signed quote
    gpu_quote: Optional[str] = None


class Collateral(BaseModel):
    pck_cert_chain: list[str]  # [leaf_pem, intermediate_pem]
    tcb_info: str  # JSON string
    tcb_info_signature: str  # Base64
    crl: list[str] = Field(default_factory=list)


class ReleaseManifest(BaseModel):
    image_digest: str
    git_commit: str
    expected_mrtd: str  # Hex: 48 bytes
    expected_rtmr3: str  # Hex: 48 bytes
    allowed_worker_digests: list[str] = Field(default_factory=list)


class TransparencyProof(BaseModel):
    log_id: str = "rekor.sigstore.dev"
    log_index: int
    tree_size: int
    integrated_time: int
    root_hash: str  # Base64
    checkpoint_signature: str  # Base64
    inclusion_hashes: list[str]  # list of Base64 sibling hashes
    fulcio_cert_pem: str
    dsse_signature: str  # Base64
    release_manifest: ReleaseManifest


class AttestationBundle(BaseModel):
    version: str = "1.0"
    mode: Literal["single_node", "kbs_cluster"]
    tee_key: TeeKey
    nonce: Optional[str] = None
    worker_policy_hash: Optional[str] = None
    evidence: Evidence
    collateral: Collateral
    transparency_proof: TransparencyProof


class TlogValidFor(BaseModel):
    start: int
    end: int


class TlogEntry(BaseModel):
    log_id: str
    public_key_pem: str
    valid_for: TlogValidFor


class CertificateAuthorities(BaseModel):
    chip_root_ca_pem: str
    fulcio_root_ca_pem: str


class OidcPolicy(BaseModel):
    issuer: str
    allowed_san_regex: str


class TrustedRoot(BaseModel):
    version: int
    tlogs: list[TlogEntry]
    certificate_authorities: CertificateAuthorities
    oidc_policy: OidcPolicy


class TufSignature(BaseModel):
    key_id: str
    sig: str  # Base64 ECDSA signature


class TufSignedMetadata(BaseModel):
    signed: dict[str, Any]
    signatures: list[TufSignature]


class HpkePlaintextPayload(BaseModel):
    account_token: str
    mk_user: Optional[str] = None  # Base64: 32-byte user master key (omitted for ephemeral/non-memory requests)
    audio_text: str
    session_id: str


class HpkeShredPayload(BaseModel):
    account_token: str
    memory_id: str


class EncryptedVoiceEnvelope(BaseModel):
    enc: str  # Base64: 32-byte HPKE encapsulated key
    ciphertext: str  # Base64: AES-256-GCM ciphertext
    aad: str = ""  # Optional AAD


class EncryptedVoiceResponse(BaseModel):
    nonce: str  # Base64: 12-byte AES-GCM nonce
    ciphertext: str  # Base64: encrypted JSON response
    handled_by_node: str
    used_key_id: str


class UserMemoryRecord(BaseModel):
    memory_id: str
    user_id_hash: str
    ciphertext_mem: str
    mem_nonce: str
    wrapped_dek: Optional[str] = None  # None after crypto-shredding
    dek_nonce: Optional[str] = None
    created_at: int
