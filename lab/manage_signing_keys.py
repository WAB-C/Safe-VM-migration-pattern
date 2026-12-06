from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.security import generate_key_pair, load_signature_service


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage Ed25519 keys for inspection signing")
    parser.add_argument("action", choices=["generate", "status"])
    parser.add_argument(
        "--private-key",
        type=Path,
        default=Path(".security/result-signing-private.pem"),
    )
    parser.add_argument(
        "--public-key",
        type=Path,
        default=Path(".security/result-signing-public.pem"),
    )
    args = parser.parse_args()

    if args.action == "generate":
        key_id = generate_key_pair(args.private_key, args.public_key)
        print(json.dumps({
            "generated": True,
            "key_id": key_id,
            "private_key": str(args.private_key),
            "public_key": str(args.public_key),
        }, ensure_ascii=False))
        return

    service = load_signature_service(
        args.private_key if args.private_key.is_file() else None,
        args.public_key if args.public_key.is_file() else None,
        required=True,
    )
    print(json.dumps({
        "key_id": service.key_id,
        "signing_enabled": service.signing_enabled,
        "verification_enabled": service.verification_enabled,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
