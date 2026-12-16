"""Reviewed profile recipes and independent case inventories. All inputs are synthetic."""

from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Profile:
    sender: str
    implementation: str
    receiver: str
    recipe: dict
    expected: dict[str, str]


FILES = {"clock": 1000, "proof": "httpsig Ed25519", "access": "documents:read",
         "resource": "/documents/1", "metadata": "/metadata/1", "lifetime": 120}
READS = {
    "register": "Files discovered AS and registered documents:read",
    "read": "Files GET 200 active",
    "write": "Files PUT 403 inactive",
    "policy": "Files GET 403 missing right",
    "outage": "Files GET 503 offline",
    "recover": "Files GET 200 active after outage",
    "retire": "Files GET 401 inactive after grant revocation",
}
BISCUIT = {
    "now": 1700000000, "issued": 1700000000, "expires": 1700000300,
    "issuer": "https://as.example/tx", "audience": "https://files.example",
    "proof": "httpsig PS256", "method": "GET", "root_key_id": 1,
    "rights": [["https://files.example/notes", "read"], ["https://files.example/photo", "read"]],
    "restrict": {"resource": "https://files.example/notes", "before": 1700000120},
    "notes_only": {"resource": "https://files.example/notes"},
    "check_at": [1700000119, 1700000120], "clock_skew": 0,
}
POLICY = {
    "original-notes": "original notes policy allow",
    "original-photo": "original photo policy allow",
    "restricted-notes": "restricted notes policy allow",
    "restricted-photo": "restricted photo policy deny",
    "before-cutoff": "restricted notes policy allow at 1700000119",
    "at-cutoff": "restricted notes policy deny at 1700000120",
    "no-shorter-deadline": "notes only policy allow at 1700000120",
}
PROFILES = {
    "gnap-c2/1": Profile("client", "gnap-client", "as", {
        "start": 1000, "decide": 1005, "collect": 1010, "finish": "push",
        "grant": "https://as.example/gnap", "entry": "https://as.example/code",
        "issuer": "https://as.example", "subject": "river", "proof": "httpsig PS256",
    }, {
        f"{mode}-{choice}": f"client {mode} push {outcome}"
        for mode in ("user_code", "user_code_uri")
        for choice, outcome in (("allow", "identity"), ("deny", "user_denied"))
    }),
    "gnap-files/1": Profile("files", "gnap-rs", "as", {**FILES, "derive": False}, READS),
    "gnap-files-derived/1": Profile("files", "gnap-rs", "as", {**FILES, "derive": True}, {
        **READS,
        "derive": "Files 201 then Metadata GET 200 active",
        "retire-child": "Metadata GET 401 inactive after grant revocation",
    }),
    "gnap-jose/1": Profile("rust-signer", "gnap-crypto", "verifier", {
        "created": 1700000000, "method": "POST", "uri": "https://as.example/manage?item=a%2Fb",
        "methods": ["jws", "jwsd"], "algorithms": ["RS256", "ES256", "EdDSA"],
        "generator": "jose_peer --fixtures",
    }, {
        f"{method}-{alg}-{step}": f"verifier {method} {alg} {result}"
        for method in ("jws", "jwsd")
        for alg in ("RS256", "ES256", "EdDSA")
        for step, result in (("ordinary", "ordinary accepted"), ("linked", "linked rotation accepted"),
                             ("single", "replacement alone refused"))
    }),
    "gnap-biscuit-policy/1": Profile("client", "gnap-client", "files", BISCUIT, POLICY),
    "gnap-biscuit/1": Profile("client", "gnap-client", "files", BISCUIT, {
        **POLICY,
        "proof": "control verified fresh PS256 proofs for all eight reads",
        "live-skipped": "Files skipped live checks on restricted photo and expired notes",
        "live": "Files live check allowed notes only at 1700000120",
        "retire": "Files live check refused notes only at 1700000120 after parent retirement",
    }),
}


def fixture(name):
    """Pin the recipe. No key, token or generated signature enters the record."""
    profile = PROFILES[name]
    return (json.dumps({"profile": name, "recipe": profile.recipe}, sort_keys=True) + "\n").encode()
