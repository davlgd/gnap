"""Give the unmodified SUNET request model and proof verifier a private ASGI request."""

import asyncio
from importlib.metadata import version
import json
from pathlib import Path
import sys

MAX_FRAME_BYTES = 16_384
ORIGIN = "https://as.example"
PATH = "/transaction"


def require(ok):
    if not ok:
        raise ValueError("unexpected grant frame")


async def evaluate(src, frame):
    sys.path.insert(0, str(src))
    from auth_server import config
    from auth_server.models.gnap import ErrorCode, GrantRequest
    from auth_server.context import ContextRequest
    from auth_server.errors import GNAPErrorException
    from pydantic import ValidationError

    # Supply settings in memory before importing the verifier. Its default
    # service loader reads the host environment and writes a file in /dev/shm.
    settings = config.AuthServerConfig(auth_token_issuer=ORIGIN)
    config.load_config = lambda: settings
    from auth_server.proof.httpsig import check_httpsig_proof

    require(frame["method"] == "POST" and frame["url"] == ORIGIN + PATH)
    body = frame["body"].encode()
    controls = frame["controls"]
    require(len(controls) == 2 and all(c["accepted"] is False for c in controls))
    outcomes = {}
    for case, control, member in zip(("missing-client", "scalar-actions"), controls,
                                     ("client", "actions"), strict=True):
        try:
            GrantRequest.model_validate_json(json.dumps(control["request"]))
        except ValidationError as error:
            locations = [issue["loc"] for issue in error.errors()]
            if not any(path and path[-1] == member for path in locations):
                raise ValueError("unexpected rejection") from None
            outcomes[case] = "refused"
        else:
            outcomes[case] = "accepted"
    try:
        model = GrantRequest.model_validate_json(body)
    except ValidationError:
        return {**outcomes, "grant": "refused", "httpsig": "not evaluated", "unsigned": "not evaluated"}
    outcomes["grant"] = ("accepted" if model.model_dump(mode="json", by_alias=True, exclude_none=True)
                         == json.loads(body) else "changed")

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    def request(fields):
        headers = [(key.lower().encode("ascii"), value.encode("ascii")) for key, value in fields]
        return ContextRequest({"type": "http", "method": "POST", "scheme": "https",
                               "server": ("as.example", 443), "path": PATH,
                               "raw_path": PATH.encode(), "query_string": b"", "headers": headers},
                              receive=receive)

    # Each invocation gets a new request context. No verification result is shared.
    try:
        verified = await check_httpsig_proof(request(frame["headers"]), model.client.key)
    except GNAPErrorException:
        verified = False
    outcomes["httpsig"] = "verified" if verified is True else "refused"
    try:
        await check_httpsig_proof(request(frame["unsigned"]), model.client.key)
    except GNAPErrorException as error:
        require(error.status_code == 400 and error.error_code == ErrorCode.INVALID_CLIENT)
        require(error.description == "no signatures found")
        outcomes["unsigned"] = "refused"
    else:
        outcomes["unsigned"] = "accepted"
    return outcomes


def main():
    data = sys.stdin.buffer.read(MAX_FRAME_BYTES + 1)
    require(len(data) <= MAX_FRAME_BYTES)
    manifest, raw = data.split(b"\n", 1)
    wheels = json.loads(manifest)
    require(wheels and all(version(name) == pin for name, pin in wheels.items()))
    result = asyncio.run(evaluate(Path(sys.argv[1]).resolve(strict=True), json.loads(raw)))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("SUNET comparison could not complete")
