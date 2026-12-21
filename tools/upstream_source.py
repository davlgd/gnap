"""Check the upstream SUNET checkout and select wheels for a local comparison."""

import argparse
import re
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import peer_evidence as peers
from tools.independent_peers import require

SUNET_REVISION = "f5ced9adde1de68af06b08f454bc61e2173c1875"
WHEELS = frozenset("""
    annotated-doc annotated-types anyio certifi cffi cryptography dnspython fastapi h11
    http-message-signatures http-sf httpcore httpx idna jwcrypto motor opentelemetry-api
    pycparser pydantic pydantic-core pydantic-settings pymongo python-dotenv pyyaml six
    starlette typing-extensions typing-inspection
""".split())
# Python 3.13, with the same aiohttp extras that SUNET requests. The model
# and finish helper need neither the ASGI service nor the proof verifier.
INTERACTION_WHEELS = frozenset("""
    aiodns aiohappyeyeballs aiohttp[speedups] aiosignal annotated-types attrs backports-zstd
    brotli cffi cryptography frozenlist idna jwcrypto multidict propcache pycares pycparser
    pydantic pydantic-core pydantic-settings python-dotenv pyyaml typing-extensions
    typing-inspection yarl
""".split())


def select(requirements, *, interaction=False):
    """Keep the upstream hashes, excluding its service options and package index."""
    wheels = INTERACTION_WHEELS if interaction else WHEELS
    selected = {}
    for line in requirements.replace("\\\n", " ").splitlines():
        name = line.partition("==")[0]
        if name in wheels:
            require(name not in selected and re.fullmatch(
                re.escape(name) + r"==[0-9.]+(?: +--hash=sha256:[a-f0-9]{64})+", line),
                "unexpected upstream wheel entry")
            selected[name] = line
    require(selected.keys() == wheels, "incomplete upstream wheel selection")
    return "".join(line + "\n" for line in selected.values())


def checked_source(root, *, interaction=False):
    def git(*args):
        return subprocess.check_output(("git", "--no-replace-objects", *args), cwd=root,
                                       stderr=subprocess.DEVNULL, timeout=30)

    require(git("rev-parse", "HEAD").decode().strip() == SUNET_REVISION, "unexpected SUNET revision")
    require(not git("ls-files", "--others", "-z", "--", "src"), "untracked SUNET inputs")
    require(not (root / "src").is_symlink(), "expected a local source tree")
    tree = git("ls-tree", "-r", "-z", SUNET_REVISION, "--", "src", "LICENSE", "requirements.txt")
    wanted = {"src/auth_server/models/gnap.py", "src/auth_server/proof/httpsig.py", "LICENSE"}
    if interaction:
        wanted.add("src/auth_server/utils.py")
    requirements = ""
    for path, data, _mode in peers.checked_files(root, tree, label="SUNET input"):
        wanted.discard(path)
        if path == "requirements.txt":
            requirements = data.decode()
    require(not wanted, "missing SUNET input")
    return select(requirements, interaction=interaction)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interaction", action="store_true", help="select the model and finish helper")
    parser.add_argument("checkout", type=Path, help="clean SUNET checkout directory")
    args = parser.parse_args()
    try:
        sys.stdout.write(checked_source(args.checkout.resolve(), interaction=args.interaction))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Upstream check failed ({type(error).__name__})")
