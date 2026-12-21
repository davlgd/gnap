"""Independent scope for the six upstream comparisons, including unobserved operations."""

from dataclasses import dataclass
import re

from tools import compare_upstream as original
from tools.independent_peers import require
from tools.peer_profiles import POLICY


@dataclass(frozen=True)
class Direction:
    sender: str
    receiver: str
    external: dict
    expected: dict[str, str]
    pending: frozenset[str] = frozenset()

    @property
    def implementation(self):
        return {"client": "gnap-client", "files": "gnap-rs"}[self.sender]


CLIENT = "gnap-client-discovery/1"
FILES = "gnap-rs-discovery/1"
INTERACTION = "gnap-interaction-model/1"
TOKEN = "gnap-biscuit-bytes/1"
BYTE_DECISIONS = ("allow", "no-match", "denied", "resource", "time")

ROUTER = original.participant("github.com/twigbush/twigbush", "BuildASRouter",
                              "ddbf6323ed1663527bbc413406b7d6ba495a9108")
SUNET = original.participant("github.com/sunet/sunet-auth-server", "auth_server",
                             "f5ced9adde1de68af06b08f454bc61e2173c1875")
ECLIPSE = original.participant("github.com/eclipse-biscuit/biscuit-go", "biscuit-go",
                               "8c959b915620ec55e672fdf90bd769c874e70257")
STARTS = ("redirect", "user_code", "user_code_uri")
POLICIES = {"parent": ("original-notes", "original-photo"),
            "restricted": ("restricted-notes", "restricted-photo", "before-cutoff", "at-cutoff"),
            "notes-only": ("no-shorter-deadline",)}

# The adapter does not define the inventory it must cover.
DIRECTIONS = {
    original.GRANT: Direction("client", "as", SUNET, {
        "grant": "accepted", "missing-client": "refused", "scalar-actions": "refused",
        "httpsig": "verified", "unsigned": "refused",
    }),
    original.BISCUIT: Direction("client", "files", ECLIPSE, POLICY),
    CLIENT: Direction("client", "as", ROUTER, {
        "options": "OPTIONS /grants returned 200 application/json with seven matching SDK fields",
        "options-query": "OPTIONS /grants?test=1 returned 200 application/json with seven matching SDK fields",
        "extension-control": "synthetic extension preserved",
        "endpoint-control": "synthetic endpoint mismatch refused",
    }),
    FILES: Direction("files", "as", ROUTER, {
        "discovery": "GET /.well-known/gnap-as-rs returned 404",
        "authorization": "Unavailable after one GET and zero POSTs",
        "reference-discovery": "reference GET returned 200",
        "reference-introspection": "reference POST returned 200 active",
        "reference-authorization": "same signed read authorized",
        "introspection": "active introspection", "registration": "resource registered",
        "derivation": "child token derived",
    }, frozenset(("introspection", "registration", "derivation"))),
    INTERACTION: Direction("client", "as", SUNET, {
        **{f"{mode}-identity": f"{mode} identity-only refused for missing access_token" for mode in STARTS},
        **{f"{mode}-token": f"{mode} with access_token preserved" for mode in STARTS},
        **{f"{sample}-{method}": f"{sample} {method} finish matched"
           for sample in ("rfc9635", "synthetic") for method in ("default", "sha3-512")},
    }),
    TOKEN: Direction("client", "files", ECLIPSE, {
        **POLICY,
        **{f"{kind}-{action}": f"{kind} {label}" for kind in POLICIES
           for action, label in (("decode", "decoded"), ("verify", "verified"))},
        "possession": "file proof verified", "retirement": "retired parent refused",
        "live-status": "live status consulted",
    }, frozenset(("possession", "retirement", "live-status"))),
}


def client_response(case, value):
    path = "/grants" if case == "options" else "/grants?test=1"
    return re.fullmatch(r"OPTIONS " + re.escape(path) + r" returned (?P<status>[1-5][0-9]{2}) "
                        r"(?P<media>application/json|missing-media|multiple-media|other-media) "
                        r"\((?P<shape>object|non-object)\) with SDK "
                        r"(?P<decision>endpoint mismatch|parse|protocol|other refusal|accepted)", value)


def matching_fields(case, value):
    path = "/grants" if case == "options" else "/grants?test=1"
    return re.fullmatch(r"OPTIONS " + re.escape(path) + r" returned (?P<status>[1-5][0-9]{2}) "
                        r"application/json with seven matching SDK fields", value)


def diagnostic(profile, case, value):
    """Keep only fixed case labels. A receiver cannot insert its own text into a report."""
    if profile == CLIENT:
        if case == "extension-control":
            return value in ("extension changed or refused", "query already contains fixture_extension")
        if case == "endpoint-control":
            return value in ("different endpoint result", "query endpoint missing or different")
        response = client_response(case, value)
        if response:
            return not (response["decision"] == "accepted" and response["media"] == "application/json"
                        and response["shape"] == "object")
        if matching_fields(case, value):
            return True
        fields = ("grant_request_endpoint", "interaction_start_modes_supported", "interaction_finish_methods_supported",
                  "key_proofs_supported", "sub_id_formats_supported", "assertion_formats_supported",
                  "key_rotation_supported")
        changes = ("missing advertised", "different advertised", "SDK ignored", "SDK changed")
        return value in {"SDK transport", "invalid discovery document",
                         "unexpected discovery extensions"} | {f"{change} {name}" for change in changes for name in fields}
    if profile == FILES:
        patterns = {
            "discovery": r"GET /\.well-known/gnap-as-rs returned [1-5][0-9]{2}",
            "authorization": r"(Authorized|Denied|Unavailable) after one GET and zero POSTs",
            "reference-discovery": r"reference GET returned [1-5][0-9]{2}",
            "reference-introspection": r"reference POST returned [1-5][0-9]{2} (active|inactive)",
            "reference-authorization": r"same signed read (authorized|denied|unavailable)",
        }
        return case in patterns and re.fullmatch(patterns[case], value) is not None
    if profile == INTERACTION:
        first, second = case.split("-", 1)
        if first in STARTS:
            shape = "identity-only" if second == "identity" else "with access_token"
            changes = ("preserved", "changed interaction", "changed token request", "changed another field",
                       "refused for missing access_token", "refused for another reason")
            return value in {f"{first} {shape} {change}" for change in changes}
        return (value == f"{first} {second} finish differed" or
                first == "rfc9635" and value == f"rfc9635 {second} finish differed from published value")
    if profile == TOKEN:
        if case in POLICY:
            return value in {original.policy_label(case, verdict) for verdict in BYTE_DECISIONS}
        return value == case.rsplit("-", 1)[0] + " refused"
    return False


def check_direction(profile, plan):
    require(profile in DIRECTIONS, "unrecognized comparison profile")
    direction = DIRECTIONS[profile]
    run = plan["run"]
    sender, receiver = direction.sender, direction.receiver
    require(run["profile"] == profile and run["direction"] == [sender, receiver]
            and run["roles"][sender]["implementation"] == direction.implementation
            and run["roles"][receiver] == direction.external, "unexpected comparison direction or receiver")
    require(plan["expected"] == direction.expected, "different comparison cases or criteria")
    if profile == TOKEN:
        env = run["environment"]
        require(env.get("token_source") == "gnap-biscuit Issuer::mint and VerifiedToken::attenuate"
                and env.get("local_control") == "gnap-client signs local reads",
                "unexpected token source or local control")


def check_client_controls(outcomes):
    """Only infer preconditions visible in the fixed diagnostic labels."""
    keys = ("extension-control", "endpoint-control")
    query = outcomes["options-query"]["actual"]
    response = client_response("options-query", query or "")
    if response and response["shape"] == "non-object":
        require(all(outcomes[key]["status"] == "unsupported" for key in keys),
                "client control without query object")
        return keys

    extension, endpoint = (outcomes[key]["actual"] for key in keys)
    if not query or query == "SDK transport":
        require(extension is None and endpoint is None, "client control without query response")
        return ()

    fields = matching_fields("options-query", query)
    wrong_in_query = (
        query in ("missing advertised grant_request_endpoint", "different advertised grant_request_endpoint")
        or response is not None and response["decision"] == "endpoint mismatch"
    )
    wrong_in_control = endpoint == "query endpoint missing or different"
    changed_fields = query.startswith(("missing advertised ", "different advertised "))
    # The adapter compares the endpoint before every other advertised field.
    checked = (fields is not None or changed_fields or query == "unexpected discovery extensions"
               or query.startswith(("SDK ignored ", "SDK changed ")))
    if endpoint and (wrong_in_query or checked):
        require(wrong_in_control == wrong_in_query, "client control contradicts query")
    if fields:
        require(extension != "query already contains fixture_extension", "client control contradicts query")
    # Adding one extension leaves the original endpoint and all other advertised fields untouched.
    if wrong_in_control or changed_fields:
        require(outcomes["extension-control"]["status"] != "observed", "client control contradicts query")

    # Controls change only the body. A single other media value may still be JSON with parameters.
    route = response or fields
    wrong_status = route is not None and route["status"] != "200"
    wrong_media = response is not None and response["media"] in ("missing-media", "multiple-media")
    if wrong_in_query or wrong_status or wrong_media:
        require(not any(outcomes[key]["status"] == "observed" for key in keys), "client control contradicts query")
    return ()


def check_dependencies(profile, outcomes):
    """Keep mismatches as evidence of a step, without inventing its prerequisites."""
    def observed(key):
        return outcomes[key]["status"] == "observed"

    def evaluated(key):
        return outcomes[key]["status"] in ("observed", "mismatched")

    if profile == original.GRANT:
        require(outcomes["grant"]["actual"] in ("accepted", "changed")
                or not (evaluated("httpsig") or evaluated("unsigned")),
                "proof without accepted grant model")
        return
    skipped = set(DIRECTIONS[profile].pending)
    if profile == CLIENT:
        skipped.update(check_client_controls(outcomes))
    if profile == TOKEN:
        skipped.update(key for kind, cases in POLICIES.items() for key in (f"{kind}-verify", *cases))
    for key, row in outcomes.items():
        require(row["status"] != "unsupported" or key in skipped, "unexpected unsupported comparison")
    if profile == FILES:
        require(not evaluated("reference-introspection") or observed("reference-discovery"),
                "reference introspection without discovery")
        require(not evaluated("reference-authorization") or evaluated("reference-introspection"),
                "reference authorization without introspection")
        require(not evaluated("authorization") or evaluated("discovery"), "unattributed discovery stop")
    if profile != TOKEN:
        return
    for kind, policies in POLICIES.items():
        decode, verify = f"{kind}-decode", f"{kind}-verify"
        require(not evaluated(verify) or observed(decode), "verification without decoding")
        require(observed(verify) or not any(evaluated(key) for key in policies),
                "policy without verification")
        refused = outcomes[decode]["status"] == "mismatched"
        if outcomes[verify]["status"] == "unsupported":
            require(refused, "skipped verification without refusal")
        for key in policies:
            if outcomes[key]["status"] == "unsupported":
                require(refused or outcomes[verify]["status"] == "mismatched",
                        "skipped policy without refusal")
