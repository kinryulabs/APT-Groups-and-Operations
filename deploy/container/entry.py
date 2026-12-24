#!/usr/bin/python3
"""Container entry point: read /etc/apt-sheet/env as systemd's EnvironmentFile= would, then run the pipeline.

The settings file is bind-mounted read-only instead of being passed as environment, so its secrets do not show in
`podman inspect` or `systemctl show`. A variable already set (by the unit, or by hand for a test) is left as it is.

    entry.py [stages...]         the pipeline, with these stages (none: all of them)
    entry.py -- CMD [ARGS...]    any other command with the same environment (tests, a one-off check)
"""
import os
import sys
from pathlib import Path

ENV_FILE = Path(os.environ.get("APT_ENV_FILE", "/etc/apt-sheet/env"))
SHIM = "/usr/local/lib/oneview/claude-shim"


def read_env(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def main(argv):
    if ENV_FILE.exists():
        for k, v in read_env(ENV_FILE.read_text(encoding="utf-8")).items():
            os.environ.setdefault(k, v)
    os.environ["APT_PYTHON"] = sys.executable            # the host's venv does not exist in here; the image has the libraries
    os.environ.setdefault("HOME", "/srv/apt-sheet")
    root = os.environ.setdefault("APT_ROOT", "/srv/apt-sheet/app")
    if os.environ.get("ONEVIEW_AI_LANE") and os.access(f"{SHIM}/claude", os.X_OK):
        # Same as the native unit's oneview-ai.conf drop-in: `claude` resolves to Oneview's shim, which runs the real
        # CLI on a brokered key first and on this lane's own token when the broker cannot help.
        os.environ.setdefault("ONEVIEW_CLAUDE_REAL", os.environ.pop("CLAUDE_BIN", "/srv/apt-sheet/bin/claude"))
        os.environ["PATH"] = SHIM + ":" + os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    cmd = argv[1:] if argv[:1] == ["--"] else [sys.executable, f"{root}/pipeline/run.py", *argv]
    os.chdir(root)
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    main(sys.argv[1:])
