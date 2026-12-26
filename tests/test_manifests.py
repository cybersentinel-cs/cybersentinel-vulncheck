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



def test_unpinned_and_wildcard_versions_are_not_resolved(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("demo==1.*\nother==not-a-version\n")
    dependencies = load_dependencies(path)
    assert dependencies[0].version is None
    assert dependencies[1].version is None


def test_reject_invalid_pyproject_sections(tmp_path):
    path = tmp_path / "pyproject.toml"
    for content in [
        "[project]\ndependencies = [1]\n",
        "[project]\noptional-dependencies = 'invalid'\n",
        "[project.optional-dependencies]\ndev = 'not-a-list'\n",
        "[project]\ndependencies = ['demo==1']\n"
        "[project.optional-dependencies]\ndev = [1]\n",
        "project = 1\n",
        "[project\ninvalid",
    ]:
        path.write_text(content)
        with pytest.raises(ManifestError):
            load_dependencies(path)


def test_reject_oversized_manifest(tmp_path):
    from cybersentinel_vulncheck.manifests import MAX_MANIFEST_BYTES

    path = tmp_path / "requirements.txt"
    path.write_bytes(b"#" * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError, match="10 MiB"):
        load_dependencies(path)


def test_python_310_toml_fallback_error_is_actionable(monkeypatch):
    import builtins

    from cybersentinel_vulncheck.manifests import _load_toml

    original_import = builtins.__import__

    def blocked_import(name, *args, **kwargs):
        if name in {"tomllib", "tomli"}:
            raise ImportError("blocked for test")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked_import)
    with pytest.raises(ManifestError, match="requires the optional tomli"):
        _load_toml("")
