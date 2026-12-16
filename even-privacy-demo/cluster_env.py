from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import List, Literal, Optional

from client_sdk.glasses_sim import EvenG2GlassesSim
from client_sdk.privacy_sdk import PhonePrivacySDK
from crypto_core.quote import ChipAuthority
from crypto_core.sigstore import (
    DEFAULT_ALLOWED_SAN_REGEX,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_SAN_URI,
    SigstoreAuthority,
)
from crypto_core.tuf import TufRepository
from proto.schemas import (
    CertificateAuthorities,
    OidcPolicy,
    ReleaseManifest,
    TlogEntry,
    TlogValidFor,
    TrustedRoot,
)
from services.ingress_lb.service import IngressLBService
from services.kbs_tee.service import KbsTeeService
from services.kms_verifier.service import KmsVerifierService
from services.pccs.service import PccsService
from services.relay_ohttp.service import OhttpRelayService
from services.tier1_worker.service import Tier1WorkerNode
from services.tier2_gpu.service import Tier2GpuWorker, encrypt_mock_model_weights
from services.untrusted_db.service import UntrustedCiphertextDB

# Deterministic 48-byte hex measurements for demo images
TIER1_MRTD = "11" * 48
TIER1_RTMR3 = "aa" * 48
KBS_MRTD = "22" * 48
KBS_RTMR3 = "bb" * 48
TIER2_MRTD = "33" * 48
TIER2_RTMR3 = "cc" * 48

ALLOWED_WORKER_DIGESTS = [
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
]


@dataclass
class DemoCluster:
    arch_mode: Literal["single_node", "kbs_cluster"]
    chip_authority: ChipAuthority
    sigstore: SigstoreAuthority
    tuf_repo: TufRepository
    pccs: PccsService
    untrusted_db: UntrustedCiphertextDB
    kms_verifier: KmsVerifierService
    tier2_gpu: Tier2GpuWorker
    workers: List[Tier1WorkerNode]
    kbs_tee: Optional[KbsTeeService]
    ingress_lb: IngressLBService
    ohttp_relay: OhttpRelayService
    glasses: EvenG2GlassesSim
    sdk: PhonePrivacySDK
    ble_session_key: bytes

    def scale_out_worker(self, node_id: str) -> Tier1WorkerNode:
        """Dynamically add a new Tier 1 Worker TEE (used in Mode B scale-out demo/tests)."""
        new_worker = Tier1WorkerNode(
            node_id=node_id,
            image_digest=ALLOWED_WORKER_DIGESTS[0],
            mrtd=TIER1_MRTD,
            rtmr3=TIER1_RTMR3,
            chip_authority=self.chip_authority,
            pccs=self.pccs,
            untrusted_db=self.untrusted_db,
            tier2_gpu=self.tier2_gpu,
            allowed_tier2_measurements={(TIER2_MRTD, TIER2_RTMR3)},
        )
        if self.kbs_tee is not None:
            self.kbs_tee.register_worker(new_worker)
        self.workers.append(new_worker)
        self.ingress_lb.add_worker(new_worker)
        return new_worker


def build_demo_cluster(
    arch_mode: Literal["single_node", "kbs_cluster"] = "kbs_cluster",
    db_path: str = ":memory:",
    rotation_period_sec: float = 30.0,
    grace_period_sec: float = 10.0,
) -> DemoCluster:
    now = int(time.time())
    chip_authority = ChipAuthority()
    sigstore = SigstoreAuthority()
    pccs = PccsService(chip_authority=chip_authority)
    untrusted_db = UntrustedCiphertextDB(db_path=db_path)

    # Initial TUF trusted_root.json
    trusted_root = TrustedRoot(
        version=1,
        tlogs=[
            TlogEntry(
                log_id=sigstore.log_id,
                public_key_pem=sigstore.rekor_public_key_pem,
                valid_for=TlogValidFor(start=now - 3600, end=now + 86400 * 365),
            )
        ],
        certificate_authorities=CertificateAuthorities(
            chip_root_ca_pem=chip_authority.root_ca_pem,
            fulcio_root_ca_pem=sigstore.fulcio_root_ca_pem,
        ),
        oidc_policy=OidcPolicy(
            issuer=DEFAULT_OIDC_ISSUER,
            allowed_san_regex=DEFAULT_ALLOWED_SAN_REGEX,
        ),
    )
    tuf_repo = TufRepository(initial_trusted_root=trusted_root)

    # Third-Party KMS + Verifier + Tier 2 GPU Warm Pool
    kms_verifier = KmsVerifierService(
        chip_root_ca_pem=chip_authority.root_ca_pem,
        allowed_tier2_measurements={(TIER2_MRTD, TIER2_RTMR3)},
    )
    encrypted_weights = encrypt_mock_model_weights(kms_verifier.get_model_key_for_offline_encryption())
    tier2_gpu = Tier2GpuWorker(
        node_id="tier2-h100-01",
        mrtd=TIER2_MRTD,
        rtmr3=TIER2_RTMR3,
        chip_authority=chip_authority,
        pccs=pccs,
        kms_verifier=kms_verifier,
        encrypted_model_blob=encrypted_weights,
        allowed_tier1_measurements={(TIER1_MRTD, TIER1_RTMR3)},
    )

    # Publish official release manifests into Sigstore Rekor transparency log
    worker_manifest = ReleaseManifest(
        image_digest=ALLOWED_WORKER_DIGESTS[0],
        git_commit="a1b2c3d4e5f6",
        expected_mrtd=TIER1_MRTD,
        expected_rtmr3=TIER1_RTMR3,
        allowed_worker_digests=ALLOWED_WORKER_DIGESTS,
    )
    worker_proof = sigstore.publish_release(
        manifest=worker_manifest,
        oidc_issuer=DEFAULT_OIDC_ISSUER,
        oidc_san_uri=DEFAULT_OIDC_SAN_URI,
        integrated_time=now,
    )

    kbs_manifest = ReleaseManifest(
        image_digest="sha256:kbs000111222333444555666777888999aaabbbcccdddeeefff",
        git_commit="f6e5d4c3b2a1",
        expected_mrtd=KBS_MRTD,
        expected_rtmr3=KBS_RTMR3,
        allowed_worker_digests=ALLOWED_WORKER_DIGESTS,
    )
    kbs_proof = sigstore.publish_release(
        manifest=kbs_manifest,
        oidc_issuer=DEFAULT_OIDC_ISSUER,
        oidc_san_uri=DEFAULT_OIDC_SAN_URI,
        integrated_time=now,
    )

    # Spawn 2 Tier 1 Workers
    workers = [
        Tier1WorkerNode(
            node_id=f"node-{i}",
            image_digest=ALLOWED_WORKER_DIGESTS[0],
            mrtd=TIER1_MRTD,
            rtmr3=TIER1_RTMR3,
            chip_authority=chip_authority,
            pccs=pccs,
            untrusted_db=untrusted_db,
            tier2_gpu=tier2_gpu,
            allowed_tier2_measurements={(TIER2_MRTD, TIER2_RTMR3)},
            transparency_proof=worker_proof,
        )
        for i in (1, 2)
    ]

    kbs_tee: Optional[KbsTeeService] = None
    if arch_mode == "kbs_cluster":
        kbs_tee = KbsTeeService(
            mrtd=KBS_MRTD,
            rtmr3=KBS_RTMR3,
            allowed_worker_digests=ALLOWED_WORKER_DIGESTS,
            chip_authority=chip_authority,
            pccs=pccs,
            transparency_proof=kbs_proof,
            rotation_period_sec=rotation_period_sec,
            grace_period_sec=grace_period_sec,
        )
        for w in workers:
            kbs_tee.register_worker(w)

    ingress_lb = IngressLBService(arch_mode=arch_mode, workers=workers, kbs_tee=kbs_tee)
    ohttp_relay = OhttpRelayService(ingress_lb=ingress_lb)

    # Glasses + Phone SDK
    ble_key = os.urandom(32)
    glasses = EvenG2GlassesSim(ble_session_key=ble_key)
    sdk = PhonePrivacySDK(
        arch_mode=arch_mode,
        account_token="usr_opaque_token_123",
        ble_session_key=ble_key,
        tuf_repo=tuf_repo,
        ohttp_relay=ohttp_relay,
    )

    return DemoCluster(
        arch_mode=arch_mode,
        chip_authority=chip_authority,
        sigstore=sigstore,
        tuf_repo=tuf_repo,
        pccs=pccs,
        untrusted_db=untrusted_db,
        kms_verifier=kms_verifier,
        tier2_gpu=tier2_gpu,
        workers=workers,
        kbs_tee=kbs_tee,
        ingress_lb=ingress_lb,
        ohttp_relay=ohttp_relay,
        glasses=glasses,
        sdk=sdk,
        ble_session_key=ble_key,
    )
