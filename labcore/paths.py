from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CACHE_ROOT = PROJECT_ROOT / "cache"
ARTIFACTS_ROOT = PROJECT_ROOT / "artifacts"
THIRD_PARTY_ROOT = PROJECT_ROOT / "third_party"
NODE_MODULES = PROJECT_ROOT / "node_modules"


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def cache_dir(*parts: str) -> Path:
    return ensure_dir(CACHE_ROOT.joinpath(*parts))


def artifact_dir(*parts: str) -> Path:
    return ensure_dir(ARTIFACTS_ROOT.joinpath(*parts))


def project_relative(path: Path) -> str:
    try:
        return str(path.relative_to(PROJECT_ROOT))
    except ValueError:
        return str(path)
