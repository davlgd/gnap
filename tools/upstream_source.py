"""Check the upstream SUNET checkout and select the wheels needed to run one local comparison."""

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


def select(requirements):
    """Keep the upstream hashes, excluding its service options and package index."""
    selected = {}
    for line in requirements.replace("\\\n", " ").splitlines():
        name = line.partition("==")[0]
        if name in WHEELS:
            require(name not in selected and re.fullmatch(
                r"[a-z0-9-]+==[0-9.]+(?: +--hash=sha256:[a-f0-9]{64})+", line),
                "unexpected upstream wheel entry")
            selected[name] = line
    require(selected.keys() == WHEELS, "incomplete upstream wheel selection")
    return "".join(line + "\n" for line in selected.values())


def checked_source(root):
    def git(*args):
        return subprocess.check_output(("git", "--no-replace-objects", *args), cwd=root,
                                       stderr=subprocess.DEVNULL, timeout=30)

    require(git("rev-parse", "HEAD").decode().strip() == SUNET_REVISION, "unexpected SUNET revision")
    require(not git("ls-files", "--others", "-z", "--", "src"), "untracked SUNET inputs")
    require(not (root / "src").is_symlink(), "expected a local source tree")
    tree = git("ls-tree", "-r", "-z", SUNET_REVISION, "--", "src", "LICENSE", "requirements.txt")
    wanted = {"src/auth_server/models/gnap.py", "src/auth_server/proof/httpsig.py", "LICENSE"}
    requirements = ""
    for path, data, _mode in peers.checked_files(root, tree, label="SUNET input"):
        wanted.discard(path)
        if path == "requirements.txt":
            requirements = data.decode()
    require(not wanted, "missing SUNET input")
    return select(requirements)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Pass the SUNET checkout directory")
    try:
        sys.stdout.write(checked_source(Path(sys.argv[1]).resolve()))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Upstream check failed ({type(error).__name__})")
