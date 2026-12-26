"""Local Python dependency manifest parsing."""

from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from cybersentinel_vulncheck.models import Dependency

MAX_MANIFEST_BYTES = 10 * 1024 * 1024


class ManifestError(ValueError):
    """Raised when a dependency manifest cannot be parsed safely."""


def _pinned_version(requirement: Requirement) -> str | None:
    specifiers = list(requirement.specifier)
    if len(specifiers) != 1 or specifiers[0].operator not in {"==", "==="}:
        return None
    value = specifiers[0].version
    if "*" in value:
        return None
    try:
        return str(Version(value))
    except InvalidVersion:
        return None


def _parse_requirement(value: str, source: str) -> Dependency | None:
    line = value.split(" #", 1)[0].strip()
    if not line or line.startswith("#") or line.startswith(("-", "--")):
        return None
    try:
        requirement = Requirement(line)
    except InvalidRequirement as exc:
        raise ManifestError(f"Invalid requirement at {source}: {line}") from exc
    if requirement.marker and not requirement.marker.evaluate():
        return None
    return Dependency(
        name=requirement.name,
        version=_pinned_version(requirement),
        source=source,
    )


def _parse_requirements_file(path: Path, content: str) -> list[Dependency]:
    dependencies = []
    for number, line in enumerate(content.splitlines(), start=1):
        item = _parse_requirement(line, f"{path.name}:{number}")
        if item:
            dependencies.append(item)
    return dependencies


def _load_toml(content: str) -> dict[str, Any]:
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError as exc:
            raise ManifestError(
                "Python 3.10 requires the optional tomli package to parse pyproject.toml."
            ) from exc
    try:
        return tomllib.loads(content)
    except (ValueError, TypeError) as exc:
        raise ManifestError(f"Invalid pyproject.toml: {exc}") from exc


def _parse_pyproject(path: Path, content: str) -> list[Dependency]:
    payload = _load_toml(content)
    project = payload.get("project", {})
    if not isinstance(project, dict):
        raise ManifestError("pyproject.toml [project] section must be a table.")
    dependencies: list[Dependency] = []
    for number, value in enumerate(project.get("dependencies", []), start=1):
        if not isinstance(value, str):
            raise ManifestError("Project dependencies must be strings.")
        item = _parse_requirement(value, f"{path.name}:[project].dependencies[{number}]")
        if item:
            dependencies.append(item)
    optional = project.get("optional-dependencies", {})
    if not isinstance(optional, dict):
        raise ManifestError("[project.optional-dependencies] must be a table.")
    for group, values in optional.items():
        if not isinstance(values, list):
            raise ManifestError(f"Optional dependency group {group} must be a list.")
        for number, value in enumerate(values, start=1):
            if not isinstance(value, str):
                raise ManifestError("Optional dependencies must be strings.")
            item = _parse_requirement(
                value, f"{path.name}:[{group}][{number}]"
            )
            if item:
                dependencies.append(item)
    return dependencies


def load_dependencies(path_value: str | Path) -> list[Dependency]:
    """Parse requirements.txt or pyproject.toml without installing dependencies."""
    path = Path(path_value)
    try:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ManifestError("Dependency manifest exceeds the 10 MiB size limit.")
        content = path.read_text(encoding="utf-8")
    except ManifestError:
        raise
    except (OSError, UnicodeError) as exc:
        raise ManifestError(f"Unable to read dependency manifest: {exc}") from exc

    if path.name == "requirements.txt" or path.suffix.lower() == ".txt":
        return _parse_requirements_file(path, content)
    if path.name == "pyproject.toml":
        return _parse_pyproject(path, content)
    raise ManifestError("Supported manifest formats are requirements.txt and pyproject.toml.")
