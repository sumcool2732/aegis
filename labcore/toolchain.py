from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Mapping, Sequence

from labcore.paths import NODE_MODULES, PROJECT_ROOT


TOOL_ENV_VARS = {
    "circom": "SECUREAGG_CIRCOM",
    "snarkjs": "SECUREAGG_SNARKJS",
    "node": "SECUREAGG_NODE",
    "cargo": "SECUREAGG_CARGO",
    "git": "SECUREAGG_GIT",
}


def project_bin_dirs() -> tuple[Path, ...]:
    """Project-local executable directories, ordered by preference."""
    return (
        PROJECT_ROOT / "tools" / "bin",
        PROJECT_ROOT / "tools" / "circom" / "bin",
        NODE_MODULES / ".bin",
    )


def _candidate_names(name: str) -> tuple[str, ...]:
    if os.name != "nt" or Path(name).suffix:
        return (name,)
    return (f"{name}.exe", f"{name}.cmd", f"{name}.bat", name)


def find_tool(name: str, *, env: Mapping[str, str] | None = None) -> Path | None:
    """Locate a tool from an override, project-local bins, or the system PATH."""
    environment = os.environ if env is None else env
    override_name = TOOL_ENV_VARS.get(name.lower())
    if override_name and environment.get(override_name):
        override = Path(environment[override_name]).expanduser()
        if override.is_file():
            return override.resolve()
        resolved_override = shutil.which(environment[override_name], path=environment.get("PATH"))
        if resolved_override:
            return Path(resolved_override).resolve()

    for directory in project_bin_dirs():
        for candidate_name in _candidate_names(name):
            candidate = directory / candidate_name
            if candidate.is_file():
                return candidate.resolve()

    resolved = shutil.which(name, path=environment.get("PATH"))
    return Path(resolved).resolve() if resolved else None


def activate_project_toolchain() -> None:
    """Prepend local executable directories for modules that call subprocess directly."""
    current = os.environ.get("PATH", "")
    entries = [str(path.resolve()) for path in project_bin_dirs() if path.is_dir()]
    existing = {part.casefold() for part in current.split(os.pathsep) if part}
    additions = [entry for entry in entries if entry.casefold() not in existing]
    if additions:
        os.environ["PATH"] = os.pathsep.join([*additions, current])


def resolve_command(command: Sequence[str | os.PathLike[str]]) -> list[str]:
    """Resolve the first command token without invoking a platform shell."""
    if not command:
        raise ValueError("command must not be empty")
    prepared = [os.fspath(part) for part in command]
    executable = Path(prepared[0])
    if executable.is_absolute() or executable.parent != Path("."):
        return prepared

    activate_project_toolchain()
    resolved = find_tool(prepared[0])
    if resolved is None:
        override = TOOL_ENV_VARS.get(prepared[0].lower())
        hint = f" or set {override}" if override else ""
        raise FileNotFoundError(
            f"Executable not found: {prepared[0]}. Run scripts/setup_windows.ps1{hint}."
        )
    prepared[0] = str(resolved)
    return prepared


def tool_environment(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an environment with project-local tools available on PATH."""
    activate_project_toolchain()
    environment = os.environ.copy()
    if extra:
        environment.update({str(key): str(value) for key, value in extra.items()})
    return environment
