"""Run standalone public-project validation from any working directory."""

import subprocess
from pathlib import Path

CHECKS = (
    ("pyright",),
    ("ruff", "check", "."),
    ("ruff", "format", "--check", "."),
    ("bandit", "-ll", "-c", "pyproject.toml", "-r", "src", "scripts"),
    ("vulture",),
    ("pytest", "--strict-markers"),
    ("pip-audit",),
)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        for command in CHECKS:
            print("Running " + " ".join(command), flush=True)
            subprocess.run(["uv", "run", "--locked", *command], cwd=root, check=True)
    except subprocess.CalledProcessError as error:
        return error.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
