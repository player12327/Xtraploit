"""Local signer for reviewed data-only Xtraploit manifests."""

import argparse
import base64
import getpass
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from xtraploit.engine import Manifest
from xtraploit.signatures import SignedManifest, canonical


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signer")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("private_key", type=Path)
    parser.add_argument("--encrypted", action="store_true")
    parser.add_argument("--public-key", action="store_true")
    args = parser.parse_args()
    password = getpass.getpass("PEM passphrase: ").encode() if args.encrypted else None
    key = load_pem_private_key(args.private_key.read_bytes(), password=password)
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("An Ed25519 private key is required")
    if args.public_key:
        print(base64.b64encode(key.public_key().public_bytes_raw()).decode())
        return
    with args.manifest.open("rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        parser.error("Manifest exceeds 64 KiB")
    manifest = Manifest.model_validate_json(raw)
    signed = SignedManifest(
        signer=args.signer,
        manifest=manifest,
        signature=base64.b64encode(key.sign(canonical(manifest))).decode(),
    )
    print(signed.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
