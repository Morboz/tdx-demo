#!/usr/bin/env python3
"""
TUF Supply-Chain Policy Admin CLI (2-of-3 Threshold ECDSA P-256).

Usage examples:
  # 1. Initialize offline 3-key set (.tuf_keys/, gitignored) & publish v1 policy to tuf_repo/
  PYTHONPATH=. .venv/bin/python gcp_cloud/tuf_admin.py init \
    --allow-digest sha256:<digest> \
    --oidc-issuer <issuer> \
    --oidc-san-regex '<regex>'

  # 2. Publish a new policy version allowing a newly built reproducible image digest
  PYTHONPATH=. .venv/bin/python gcp_cloud/tuf_admin.py allow \
    --digest sha256:<new_digest>

  # 3. Emergency revoke a compromised image digest (increments TUF version)
  PYTHONPATH=. .venv/bin/python gcp_cloud/tuf_admin.py revoke \
    --digest sha256:<bad_digest> --reason "CVE-2026-XXXX emergency revocation"
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from gcp_cloud.tuf_policy import (
    GcpTdxPolicy,
    build_signed_tuf_bundle,
    generate_tuf_keyset,
    write_tuf_repo_files,
)

DEFAULT_REPO_DIR = Path("tuf_repo")
DEFAULT_KEYS_FILE = Path(".tuf_keys/offline_private_keys.json")


def _load_private_keys(keys_file: Path) -> dict[str, str]:
    if not keys_file.exists():
        raise SystemExit(f"Private keys file not found: {keys_file} (run `tuf_admin.py init` first)")
    return json.loads(keys_file.read_text(encoding="utf-8"))


def _load_current_policy(repo_dir: Path) -> GcpTdxPolicy:
    policy_path = repo_dir / "gcp_tdx_policy.json"
    if not policy_path.exists():
        raise SystemExit(f"Policy file not found: {policy_path} (run `tuf_admin.py init` first)")
    return GcpTdxPolicy.from_dict(json.loads(policy_path.read_text(encoding="utf-8")))


def cmd_init(args: argparse.Namespace) -> None:
    repo_dir = Path(args.repo_dir)
    keys_file = Path(args.keys_file)
    if keys_file.exists() and not args.force:
        raise SystemExit(f"Keys already exist at {keys_file}. Use --force to regenerate.")

    priv_pems, pub_pems = generate_tuf_keyset()
    keys_file.parent.mkdir(parents=True, exist_ok=True)
    keys_file.write_text(json.dumps(priv_pems, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    keys_file.chmod(0o600)

    policy = GcpTdxPolicy(
        policy_version=1,
        oidc_issuer=args.oidc_issuer,
        oidc_san_regex=args.oidc_san_regex,
        require_rekor=not args.no_rekor,
        allow_debug=False,
        allowed_digests=list(args.allow_digest or []),
        revoked_digests={},
    )
    bundle = build_signed_tuf_bundle(
        policy=policy,
        private_keys_pem=priv_pems,
        signer_ids=["tuf-root-1", "tuf-root-2"],
        version=1,
        ttl_seconds=args.ttl_days * 86400,
    )
    root_keys = {
        "threshold": 2,
        "public_keys_pem": pub_pems,
    }
    write_tuf_repo_files(repo_dir, bundle, root_keys=root_keys)
    print(f"[TUF-ADMIN] Initialized 2-of-3 offline keys at {keys_file}")
    print(f"[TUF-ADMIN] Published signed TUF v1 metadata to {repo_dir}/ (allowed_digests={policy.allowed_digests})")


def cmd_allow(args: argparse.Namespace) -> None:
    repo_dir = Path(args.repo_dir)
    priv_pems = _load_private_keys(Path(args.keys_file))
    policy = _load_current_policy(repo_dir)

    if args.digest in policy.revoked_digests:
        raise SystemExit(f"Digest {args.digest} is already permanently revoked!")
    if args.replace:
        policy.allowed_digests = [args.digest]
    elif args.digest not in policy.allowed_digests:
        policy.allowed_digests.append(args.digest)

    new_ver = policy.policy_version + 1
    bundle = build_signed_tuf_bundle(
        policy=policy,
        private_keys_pem=priv_pems,
        signer_ids=["tuf-root-1", "tuf-root-2"],
        version=new_ver,
        ttl_seconds=args.ttl_days * 86400,
    )
    write_tuf_repo_files(repo_dir, bundle)
    print(f"[TUF-ADMIN] Published TUF v{new_ver} allowing {args.digest} (total allowed={len(policy.allowed_digests)})")


def cmd_revoke(args: argparse.Namespace) -> None:
    repo_dir = Path(args.repo_dir)
    priv_pems = _load_private_keys(Path(args.keys_file))
    policy = _load_current_policy(repo_dir)

    policy.allowed_digests = [d for d in policy.allowed_digests if d != args.digest]
    policy.revoked_digests[args.digest] = {
        "reason": args.reason,
        "revoked_at": int(time.time()),
    }
    new_ver = policy.policy_version + 1
    bundle = build_signed_tuf_bundle(
        policy=policy,
        private_keys_pem=priv_pems,
        signer_ids=["tuf-root-2", "tuf-root-3"],
        version=new_ver,
        ttl_seconds=args.ttl_days * 86400,
    )
    write_tuf_repo_files(repo_dir, bundle)
    print(f"[TUF-ADMIN] EMERGENCY REVOKED {args.digest} in TUF v{new_ver} (reason={args.reason})")


def main() -> None:
    parser = argparse.ArgumentParser(description="TUF 2-of-3 Supply-Chain Policy Manager")
    parser.add_argument("--repo-dir", default=str(DEFAULT_REPO_DIR))
    parser.add_argument("--keys-file", default=str(DEFAULT_KEYS_FILE))
    parser.add_argument("--ttl-days", type=int, default=30)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize 2-of-3 TUF keys and publish v1 metadata")
    p_init.add_argument("--allow-digest", action="append", default=[], help="Approved image sha256 digest (repeatable)")
    p_init.add_argument("--oidc-issuer", default="", help="Expected Fulcio OIDC Issuer")
    p_init.add_argument("--oidc-san-regex", default="", help="Expected Fulcio OIDC SAN regex")
    p_init.add_argument("--no-rekor", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_allow = sub.add_parser("allow", help="Publish next TUF version approving a new image digest")
    p_allow.add_argument("--digest", required=True)
    p_allow.add_argument("--replace", action="store_true", help="Replace existing allowlist with only this digest")
    p_allow.set_defaults(func=cmd_allow)

    p_revoke = sub.add_parser("revoke", help="Emergency revoke an image digest in a new TUF version")
    p_revoke.add_argument("--digest", required=True)
    p_revoke.add_argument("--reason", default="Emergency security revocation")
    p_revoke.set_defaults(func=cmd_revoke)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
