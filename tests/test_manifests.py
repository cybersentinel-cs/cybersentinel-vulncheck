import pytest

from cybersentinel_vulncheck.manifests import ManifestError, load_dependencies


def test_parse_pinned_requirements_and_skip_comments(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "# pinned dependencies\n"
        "requests==2.31.0  # security pin\n"
        "urllib3==1.26.18\n"
        "pytest>=8.0\n"
        "-r dev-requirements.txt\n"
    )
    dependencies = load_dependencies(path)
    assert [(item.name, item.version) for item in dependencies] == [
        ("requests", "2.31.0"),
        ("urllib3", "1.26.18"),
        ("pytest", None),
    ]


def test_parse_pyproject_project_and_optional_dependencies(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        "[project]\n"
        'dependencies = ["requests==2.31.0", "urllib3>=2"]\n'
        "[project.optional-dependencies]\n"
        'dev = ["pytest==8.2.0"]\n'
    )
    dependencies = load_dependencies(path)
    assert [(item.name, item.version) for item in dependencies] == [
        ("requests", "2.31.0"),
        ("urllib3", None),
        ("pytest", "8.2.0"),
    ]


def test_skip_environment_marker_that_does_not_apply(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text('windows-only==1.0; sys_platform == "never"\n')
    assert load_dependencies(path) == []


def test_reject_invalid_requirement(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("not a valid requirement !!!\n")
    with pytest.raises(ManifestError, match="Invalid requirement"):
        load_dependencies(path)


def test_reject_unsupported_manifest_type(tmp_path):
    path = tmp_path / "package.json"
    path.write_text("{}")
    with pytest.raises(ManifestError, match="Supported manifest"):
        load_dependencies(path)


def test_missing_manifest_is_reported(tmp_path):
    with pytest.raises(ManifestError, match="Unable to read"):
        load_dependencies(tmp_path / "requirements.txt")
