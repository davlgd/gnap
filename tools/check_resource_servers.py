"""Check the exact local resource-server transcript without echoing unexpected data."""

import sys

EXPECTED = b"""PASS RS1 refused under another key, RS2 accepted by the same AS
ready AS RS1 RS2
PASS signed introspection from RS1 and RS2, inactive fixture
PASS certificate isolation, failed startup, unavailable AS and shutdown
PASS OPTIONS and RS discovery, optional registration and zero POSTs on mismatch
PASS registrations, fresh retries, owner and service refusals, exact rights after consent
PASS Files read, request binding, distinct token roles, rights, issuer, audience, outage and expiry
PASS detailed challenge, Referer check, read only, outage, recovery and grant revocation
PASS bare challenge, Referer check, read only, outage, recovery and grant revocation
PASS signed Files delegation, parent eligibility, Metadata binding, one hop and child lifetime
PASS parent expiry
PASS parent value rotation
PASS parent token revocation
PASS grant revocation
PASS child deletion, sibling survival, outage, recovery and stale response control
"""


def check(source, output):
    for number, line in enumerate(EXPECTED.splitlines(keepends=True), 1):
        if source.readline(len(line) + 1) != line:
            raise SystemExit(f"Unexpected or missing scenario output on line {number}")
        output.write(line)
        output.flush()
    if source.read(1):
        raise SystemExit("Unexpected output after the last resource scenario")


if __name__ == "__main__":
    check(sys.stdin.buffer, sys.stdout.buffer)
