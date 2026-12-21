"""Ed25519 verification for reviewed, data-only plugin manifests."""

import base64
import binascii
import json
import os

from fastapi import HTTPException
from pydantic import Field

from .api import Model
from .engine import Manifest


class SignedManifest(Model):
    signer: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,40}$")
    manifest: Manifest
    signature: str = Field(pattern=r"^[A-Za-z0-9+/]{86}==$")


def canonical(manifest: Manifest):
    return b"XTRAPLOIT-MANIFEST-V1\x00" + json.dumps(
        manifest.model_dump(),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def verify(data: SignedManifest):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise HTTPException(
            503, "Install optional signature verification support"
        ) from exc
    try:
        keys = json.loads(os.getenv("XTRAPLOIT_TRUSTED_SIGNERS", "{}"))
        if not isinstance(keys, dict) or data.signer not in keys:
            raise ValueError("Unknown signer")
        key = base64.b64decode(keys[data.signer], validate=True)
        public = Ed25519PublicKey.from_public_bytes(key)
        public.verify(
            base64.b64decode(data.signature, validate=True), canonical(data.manifest)
        )
    except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
        raise HTTPException(403, "Manifest signature not trusted") from exc
