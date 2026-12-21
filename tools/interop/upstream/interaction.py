"""Evaluate the SUNET grant model and finish helper without running its service."""

from base64 import urlsafe_b64encode
import hashlib
from importlib.metadata import distributions
import json
from pathlib import Path
import platform
import re
import sys

MAX_FRAME_BYTES = 16_384


def runtime():
    """Check installed modules against their wheel records. Exclude entry points outside site-packages."""
    if sys.prefix == sys.base_prefix:
        raise ValueError("use an isolated environment")
    prefix = Path(sys.prefix).resolve()
    packages, hashes = {}, []
    for package in distributions():
        name = re.sub(r"[-_.]+", "-", package.name).lower()
        files = package.files
        if name in packages or not files:
            raise ValueError("unexpected distribution")
        packages[name] = package.version
        for item in files:
            if item.parts[0] == ".." or item.name == "RECORD":
                continue
            path = item.locate()
            if not path.resolve().is_relative_to(prefix) or path.is_symlink():
                raise ValueError("expected local wheel files")
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").digest()
            encoded = urlsafe_b64encode(digest).rstrip(b"=").decode()
            if not item.hash or item.hash.mode != "sha256" or item.hash.value != encoded:
                raise ValueError("different wheel file")
            hashes.append((name, str(item), digest.hex()))
    return {"runtime": f"{platform.python_implementation()} {platform.python_version()}",
            "packages": packages, "files_sha256": hashlib.sha256(json.dumps(sorted(hashes)).encode()).hexdigest()}


def model_result(body, model, validation_error):
    try:
        grant = model.model_validate_json(body)
    except validation_error as error:
        problems = [(item["loc"], item["type"]) for item in error.errors()]
        if problems == [(("access_token",), "missing")]:
            return "refused for missing access_token"
        return "refused for another reason"
    sent = json.loads(body)
    received = grant.model_dump(mode="json", by_alias=True, exclude_none=True)
    if sent == received:
        return "preserved"
    if sent.get("interact") != received.get("interact"):
        return "changed interaction"
    if sent.get("access_token") != received.get("access_token"):
        return "changed token request"
    return "changed another field"


def evaluate(src, frame):
    sys.path.insert(0, str(src))
    from auth_server.models.gnap import GrantRequest, HashMethod
    from auth_server.utils import get_interaction_hash
    from pydantic import ValidationError

    requests, finishes = {}, {}
    for case, body in frame["requests"].items():
        requests[case] = {"body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                          "result": model_result(body, GrantRequest, ValidationError)}
    for case, sample in frame["finishes"].items():
        args = (sample["client_nonce"], sample["as_nonce"], sample["interact_ref"], sample["grant_endpoint"])
        if "hash_method" in sample:
            finishes[case] = get_interaction_hash(*args, hash_method=HashMethod(sample["hash_method"]))
        else:
            finishes[case] = get_interaction_hash(*args)
    return {"requests": requests, "finishes": finishes}


def main():
    if sys.argv[1:] == ["--runtime"]:
        output = runtime()
    else:
        raw = sys.stdin.buffer.read(MAX_FRAME_BYTES + 1)
        if len(raw) > MAX_FRAME_BYTES:
            raise ValueError("oversized input")
        output = evaluate(Path(sys.argv[1]).resolve(strict=True), json.loads(raw))
    result = json.dumps(output, sort_keys=True).encode()
    if len(result) > MAX_FRAME_BYTES:
        raise ValueError("oversized output")
    sys.stdout.buffer.write(result)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("SUNET interaction comparison could not complete")
