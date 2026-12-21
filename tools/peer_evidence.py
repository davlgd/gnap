"""Replay project peers and check a redacted report against this checkout."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import tempfile

COMPARISON_TIMEOUT_SECONDS = 570
MIN_OPENSSL_MAJOR = 3
ROOT = Path(__file__).resolve().parents[1]
BUILD_FILES = ("Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain", "rust-toolchain.toml", "mise.toml")
# The delegation demo also compiles the shared HTTPS and SQLite adapters.
INPUTS = (*BUILD_FILES, "crates", "apps", "tools", "vectors", "registries",
          "starters/https/src", "compatibility/reservations")


@dataclass(frozen=True)
class Comparison:
    roles: dict[str, str]
    boundary: str
    policy: str
    command: tuple[str, ...]
    cases: tuple[str, ...]

    def invocation(self):
        # Record a portable command without disclosing the local interpreter path.
        if self.command[0] == "python3":
            return (sys.executable, *self.command[1:])
        return self.command


SUITES = {
    "biscuit": Comparison(
        {"client": "gnap-client", "client-application": "biscuit-files/client",
         "as": "biscuit-files/as", "files": "biscuit-files/rs"},
        "local HTTP, status at the file service, separate local trust checks",
        "Biscuit file authority and restrictions, PS256 and live retirement",
        ("python3", "-B", "tools/interop/biscuit.py"),
        ("file-rights-and-retirement", "live-authority-outage"),
    ),
    "jose": Comparison(
        {"rust-signer": "gnap-crypto", "rust-verifier": "gnap-as and gnap-crypto",
         "node-signer": "jose/peer.mjs", "node-verifier": "jose/peer.mjs"},
        "local pipes, synthetic read grant, ordinary proofs and same-algorithm rotation",
        "JWS and detached JWS, exact request bytes, ephemeral public keys",
        ("cargo", "run", "--quiet", "--locked", "--manifest-path",
         "apps/delegation-demo/Cargo.toml", "--example", "jose_peer"),
        tuple(f"{method} {alg} {direction}" for method in ("jws", "jwsd")
              for alg in ("RS256", "ES256", "EdDSA") for direction in ("node-to-rust", "rust-to-node")),
    ),
    "identity-node-client": Comparison(
        {"client": "identity/client.mjs", "as": "gnap-as"},
        "local pipes, simulated consent, identity only, direct finish",
        "C.1 redirect and both C.2 starts with push, httpsig PS256, pinned issuer",
        ("node", "tools/interop/identity/client.mjs"),
        ("c1-allow", "c1-deny", "c2-user_code-allow", "c2-user_code-deny",
         "c2-user_code_uri-allow", "c2-user_code_uri-deny"),
    ),
    "c1-rust-client": Comparison(
        {"client": "gnap-client", "as": "c1_peer.mjs"},
        "local pipes, simulated decision, identity only",
        "redirect, httpsig PS256, pinned issuers, opaque ID and id_token",
        ("cargo", "run", "--quiet", "--locked", "-p", "gnap-client", "--example", "c1_peer"),
        (
            "client-1 alice issuer-1 allow",
            "client-1 bob issuer-1 allow",
            "client-2 alice issuer-1 allow",
            "client-2 alice issuer-2 allow",
            "client-2 alice issuer-2 wrong-audience",
            "client-2 alice issuer-2 wrong-nonce",
            "client-1 bob issuer-1 deny",
        ),
    ),
    "files-node-rs": Comparison(
        {"client": "gnap-client", "as": "gnap-as", "files": "rs/files.mjs", "metadata": "gnap-rs"},
        "Files over pipes, AS and Metadata over local HTTPS",
        "Ed25519 httpsig, registered reference, opaque bound tokens, one hop",
        ("node", "tools/interop/rs/run.mjs"),
        ("files.discovery", "as.registration", "client.challenge", "files.introspection",
         "files.audience", "files.validation", "as.derivation", "metadata.read"),
    ),
}


class EvidenceError(ValueError):
    """Diagnostics may name repository paths but never quote file or report contents."""


class DirtyInputs(EvidenceError):
    def __init__(self, path):
        super().__init__("commit the peer inputs before recording evidence")
        self.path = path


def checkout():
    def git(*args):
        return subprocess.check_output(("git", "--no-replace-objects", *args), cwd=ROOT, stderr=subprocess.DEVNULL)

    head = git("rev-parse", "HEAD").decode().strip()
    # Local excludes can hide build overrides even with all untracked files requested.
    overrides = git("ls-files", "--others", "-z", "--", *BUILD_FILES,
                    ":(glob)crates/*/build.rs", ":(glob)apps/*/build.rs")
    if overrides:
        raise DirtyInputs(os.fsdecode(overrides.split(b"\0", 1)[0]))
    changes = git("status", "--porcelain", "-z", "--untracked-files=all", "--", *INPUTS)
    if changes:
        raise DirtyInputs(os.fsdecode(changes.split(b"\0", 1)[0][3:]))
    # Check raw bytes too. Index flags and filters can hide changes from status.
    tree = git("ls-tree", "-r", "-z", head, "--", *INPUTS)
    for _ in checked_files(ROOT, tree):
        pass
    return head


def checked_files(root, tree, *, label="peer input"):
    """Yield the exact bytes checked against each Git blob."""
    if not tree:
        raise EvidenceError(f"missing {label}s")
    for entry in tree.rstrip(b"\0").split(b"\0"):
        meta, path = entry.split(b"\t", 1)
        mode, kind, digest = meta.split()
        relative = path.decode()
        file = root / relative
        if mode not in (b"100644", b"100755") or kind != b"blob" or file.is_symlink() or not file.is_file():
            raise EvidenceError(f"{relative!r}: expected a regular source file")
        data = file.read_bytes()
        algorithm = "sha1" if len(digest) == 40 else "sha256"
        blob = hashlib.new(algorithm, f"blob {len(data)}\0".encode() + data)
        if blob.hexdigest().encode() != digest:
            raise EvidenceError(f"{relative!r}: {label} differs from revision")
        yield relative, data, mode


def environment(cwd=None, env=None):
    def version(program, flag="--version"):
        try:
            return subprocess.check_output(
                (program, flag), cwd=cwd or ROOT, env=env, stderr=subprocess.DEVNULL, text=True
            ).strip() or None
        except (OSError, subprocess.SubprocessError):
            return None

    return {"os": platform.system(), "arch": platform.machine(), "python": platform.python_version(),
            "node": version("node"), "rust": version("rustc"), "cargo": version("cargo"),
            "openssl": version("openssl", "version")}


def supports_openssl(version):
    match = re.match(r"OpenSSL ([0-9]+)\.", version or "")
    return bool(match and int(match[1]) >= MIN_OPENSSL_MAJOR)


def available(name, env):
    if not env.get("rust") or not env.get("cargo"):
        return False
    if name != "biscuit" and not env.get("node"):
        return False
    if name == "files-node-rs":
        return supports_openssl(env.get("openssl"))
    return True


def expected_lines(name):
    lines = [f"PASS {case}\n".encode() for case in SUITES[name].cases]
    if name == "c1-rust-client":
        lines.append(b"Rust client / local Node.js AS: 7 synthetic exchanges passed\n")
    return lines


class ExitSignals:
    """The CLI owns one comparison at a time on the main thread."""

    def __init__(self):
        self.pending = None
        self.deferred = False

    def stop(self, signum, _frame):
        if self.pending is None:
            self.pending = signum
            self.check()

    def check(self):
        if self.pending is not None and not self.deferred:
            raise SystemExit(128 + self.pending)

    @contextmanager
    def defer(self, enabled):
        previous = self.deferred
        try:
            self.deferred = enabled
            self.check()
            yield
        finally:
            self.deferred = previous
            self.check()


exits = ExitSignals()


def install_exit_handlers():
    """Let the CLI unwind comparison and temporary directory cleanup on Unix."""
    if os.name != "posix":
        return

    signal.signal(signal.SIGTERM, exits.stop)
    for signum in (signal.SIGHUP, signal.SIGINT):
        if signal.getsignal(signum) != signal.SIG_IGN:
            signal.signal(signum, exits.stop)


def run_comparison(command, *, env):
    return run_process(command, cwd=ROOT, timeout=COMPARISON_TIMEOUT_SECONDS, env=env)


@exits.defer(True)
def run_process(command, *, cwd, timeout, env=None, stderr=None, encoding=None, data=None):
    """Run a local check and stop its process group before returning on Unix."""
    # On Unix, a child of Cargo may still hold stdout after the driver exits.
    with subprocess.Popen(command, cwd=cwd, stdin=subprocess.PIPE if data is not None else None,
                          stdout=subprocess.PIPE, env=env, stderr=stderr, encoding=encoding,
                          start_new_session=os.name == "posix") as process:
        try:
            # Only interrupt the long wait. At this point the cleanup below
            # owns the child, including when a signal arrived during startup.
            with exits.defer(False):
                output, errors = process.communicate(input=data, timeout=timeout)
        finally:
            # A driver can exit while workers still use the temporary directory.
            # The separate session cannot receive the terminal's interrupt.
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    # Preserve the outcome when a finished group cannot be signalled.
                    if process.poll() is None:
                        process.kill()
            elif process.returncode is None:
                process.kill()
            process.wait()
        return subprocess.CompletedProcess(command, process.returncode, output, errors)


@exits.defer(True)
def replay(name):
    suite = SUITES[name]
    # A restored timestamp can make Cargo reuse an older peer binary.
    try:
        directory = tempfile.TemporaryDirectory(prefix="gnap-peer-")
    except OSError:
        print("Unable to create a temporary build directory", file=sys.stderr)
        return "unavailable"
    try:
        # A stopped peer cannot remove its own temporary fixtures.
        env = {**os.environ, "CARGO_TARGET_DIR": directory.name, "CARGO_BUILD_BUILD_DIR": directory.name,
               "TMPDIR": directory.name, "TEMP": directory.name, "TMP": directory.name}
        run = run_comparison(suite.invocation(), env=env)
    except subprocess.TimeoutExpired:
        print(f"{name} exceeded {COMPARISON_TIMEOUT_SECONDS} seconds", file=sys.stderr)
        return "failed"
    except OSError:
        return "unavailable"
    finally:
        try:
            directory.cleanup()
        except OSError:
            print("Unable to remove the temporary build directory", file=sys.stderr)
    if run.returncode:
        return "failed"
    if run.stdout != b"".join(expected_lines(name)):
        return "mismatch"
    return "passed"


def record(name, revision, outcome, env):
    suite = SUITES[name]
    return {
        "schema": "gnap-peer/1", "comparison": name,
        "peers": {role: {"implementation": impl, "owner": "davlgd/gnap", "revision": revision}
                  for role, impl in suite.roles.items()},
        "environment": env, "boundary": suite.boundary, "policy": suite.policy,
        "inputs": "project synthetic fixtures, ephemeral keys", "command": list(suite.command),
        "expected": list(suite.cases), "outcome": outcome,
        "observed": list(suite.cases) if outcome == "passed" else [],
    }


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate report field")
        result[key] = value
    return result


def verify(report, name, revision, env):
    if not isinstance(report, dict):
        raise EvidenceError("expected a peer report")
    outcome = report.get("outcome")
    if outcome not in ("passed", "failed", "unsupported", "unavailable", "mismatch"):
        raise EvidenceError("unknown outcome")
    if not available(name, env) and outcome != "unavailable":
        raise EvidenceError("required tool unavailable")
    reference = record(name, revision, outcome, env)
    if report != reference:
        raise EvidenceError("report differs from the selected comparison, revision or environment")
    return outcome == "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", choices=SUITES)
    parser.add_argument("--verify", action="store_true", help="check a report on stdin")
    args = parser.parse_args()
    revision = checkout()
    env = environment()
    if args.verify:
        report = json.load(sys.stdin, object_pairs_hook=unique_fields)
    else:
        outcome = "unavailable" if not available(args.comparison, env) else replay(args.comparison)
        report = record(args.comparison, revision, outcome, env)
    if checkout() != revision:
        raise EvidenceError("checkout changed during the comparison")
    if environment() != env:
        raise EvidenceError("environment changed during the comparison")
    passed = verify(report, args.comparison, revision, env)
    if args.verify:
        print(f"Report matches this checkout. Outcome {report['outcome']}. "
              "Execution was not authenticated.", file=sys.stderr)
    else:
        print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    install_exit_handlers()
    try:
        sys.exit(main())
    except EvidenceError as error:
        sys.exit(str(error))
    except (ValueError, RecursionError):
        sys.exit("Invalid JSON or encoding in peer evidence")
    except (OSError, subprocess.SubprocessError):
        sys.exit("Unable to read the checkout or start a required tool")
