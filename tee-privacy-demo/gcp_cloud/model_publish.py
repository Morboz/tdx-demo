#!/usr/bin/env python3
"""
Trusted Offline Model Publisher CLI (Model IP Protection).

Encrypts a plaintext GGUF model weight file in 4 MiB AES-256-GCM chunks using a fresh
random DEK_model, wraps DEK_model via GCP Cloud KMS (`gcloud kms encrypt`), and writes:
  - `<out-dir>/<model-id>.gguf.enc` (safe to upload to GCS / external untrusted storage)
  - `<out-dir>/model_manifest.json` (contains plaintext_sha256 + wrapped_dek_model_b64)

Usage:
  PYTHONPATH=. .venv/bin/python gcp_cloud/model_publish.py \
    --input /tmp/qwen2.5-0.5b-instruct-q4_k_m.gguf \
    --model-id qwen2.5-0.5b-instruct-q4_k_m \
    --gcs-bucket even-privacy-models-bucket \
    --project-id project-64079295-eb8e-40f5-ac9 \
    --kms-location us-central1 \
    --kms-keyring even-tdx-kbs-ring \
    --kms-key cluster-sk-kek
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import tempfile
from pathlib import Path

from gcp_cloud.model_vault import encrypt_model_file


class GcloudCliKmsCipher:
    """Wraps DEK_model using the operator's authenticated `gcloud kms encrypt` CLI."""

    def __init__(self, project_id: str, location: str, keyring: str, key: str) -> None:
        self.project_id = project_id
        self.location = location
        self.keyring = keyring
        self.key = key

    def encrypt(self, plaintext: bytes) -> str:
        with tempfile.TemporaryDirectory() as td:
            pt_file = Path(td) / "dek.bin"
            ct_file = Path(td) / "dek.enc"
            pt_file.write_bytes(plaintext)
            subprocess.run(
                [
                    "gcloud",
                    "kms",
                    "encrypt",
                    f"--project={self.project_id}",
                    f"--location={self.location}",
                    f"--keyring={self.keyring}",
                    f"--key={self.key}",
                    f"--plaintext-file={pt_file}",
                    f"--ciphertext-file={ct_file}",
                ],
                check=True,
            )
            return base64.b64encode(ct_file.read_bytes()).decode("ascii")

    def decrypt(self, ciphertext_b64: str) -> bytes:
        raise NotImplementedError("Publisher only wraps DEK_model; decryption happens strictly inside TEE")


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt GGUF model weights for Attested KMS release")
    parser.add_argument("--input", required=True, help="Path to plaintext .gguf model file")
    parser.add_argument("--model-id", required=True, help="Logical model identifier")
    parser.add_argument("--gcs-bucket", required=True, help="Target GCS bucket name (without gs://)")
    parser.add_argument("--out-dir", default="/tmp/even_encrypted_model", help="Local output directory")
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--kms-location", default="us-central1")
    parser.add_argument("--kms-keyring", default="even-tdx-kbs-ring")
    parser.add_argument("--kms-key", default="cluster-sk-kek")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    enc_filename = f"{args.model_id}.gguf.enc"
    enc_path = out_dir / enc_filename
    manifest_path = out_dir / "model_manifest.json"

    kms_key_name = (
        f"projects/{args.project_id}/locations/{args.kms_location}"
        f"/keyRings/{args.kms_keyring}/cryptoKeys/{args.kms_key}"
    )
    weights_uri = f"gs://{args.gcs_bucket}/models/{enc_filename}"
    manifest_uri = f"gs://{args.gcs_bucket}/models/model_manifest.json"

    kms = GcloudCliKmsCipher(
        project_id=args.project_id,
        location=args.kms_location,
        keyring=args.kms_keyring,
        key=args.kms_key,
    )
    manifest = encrypt_model_file(
        plaintext_path=Path(args.input),
        encrypted_out_path=enc_path,
        kms=kms,
        model_id=args.model_id,
        encrypted_weights_uri=weights_uri,
        kms_key_name=kms_key_name,
    )
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("\n=== Encrypted Model Artifacts Ready ===")
    print(f"Encrypted weights : {enc_path}")
    print(f"Manifest          : {manifest_path}")
    print(f"EXPECTED_MODEL_SHA256={manifest['plaintext_sha256']}")
    print("\nUpload to GCS:")
    print(f"  gcloud storage buckets create gs://{args.gcs_bucket} --location={args.kms_location} --project={args.project_id} || true")
    print(f"  gcloud storage cp {enc_path} {weights_uri}")
    print(f"  gcloud storage cp {manifest_path} {manifest_uri}")


if __name__ == "__main__":
    main()
