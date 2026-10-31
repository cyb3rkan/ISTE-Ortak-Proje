"""
Supply-chain policy for CI, container images, dependency locks and updates.

Static checks only (no network, no Docker): third-party code is pinned
(GitHub Actions by full commit SHA, base images by version tag + digest,
Python packages by sha256 hash, npm packages by lockfile integrity), the
dependency audits fail the job instead of being swallowed, the workflow
token is read-only, and every ecosystem has a reviewed update path
(Dependabot pull requests, nothing merges them automatically).
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
DOCKER = ROOT / "docker"
DOCKERFILES = sorted(DOCKER.glob("Dockerfile*"))
LOCK_DIR = ROOT / "requirements"
LOCKS = ("runtime", "test", "build", "tools")

# `cmd || true`, `|| :`, `|| exit 0`, `|| { ... }`, `; exit 0`, `set +e`:
# the ways a failing audit can be turned into a green step.
_SWALLOWED = re.compile(r"\|\|\s*(?:true\b|:|exit\s+0\b|\{)|;\s*exit\s+0\b|\bset\s+\+e\b")
_PINNED_IMAGE = re.compile(
    r"(?P<name>[a-z0-9][a-z0-9./_-]*):(?P<tag>\d+\.\d+\.\d+[\w.-]*)@sha256:[0-9a-f]{64}")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _commands(script: str) -> list[str]:
    """Logical shell commands of a script (continuation lines joined, comments dropped)."""
    joined = script.replace("\\\n", " ")
    return [c.strip() for c in joined.splitlines() if c.strip() and not c.strip().startswith("#")]


def _workflow(path: Path) -> dict:
    data = yaml.safe_load(_read(path))
    # YAML 1.1 reads the bare `on` key as the boolean True.
    data["on"] = data.pop(True, data.get("on"))
    return data


def _steps():
    for path in WORKFLOWS:
        for job_id, job in _workflow(path)["jobs"].items():
            for step in job.get("steps", []):
                yield path.name, job_id, step


def _run_commands(needle: str) -> list[tuple[dict, str]]:
    return [(step, cmd) for _, _, step in _steps()
            for cmd in _commands(step.get("run", "")) if needle in cmd]


def _setup_versions(action: str, key: str) -> set[str]:
    """Versions requested from actions/<action>, with ${{ env.X }} resolved."""
    versions = set()
    for path in WORKFLOWS:
        workflow = _workflow(path)
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith(f"actions/{action}@"):
                    value = str(step.get("with", {}).get(key, ""))
                    ref = re.fullmatch(r"\$\{\{\s*env\.(\w+)\s*\}\}", value)
                    versions.add(str(workflow.get("env", {}).get(ref.group(1))) if ref else value)
    return versions


# ---------------------------------------------------------------------------
# GitHub Actions
# ---------------------------------------------------------------------------

def test_there_is_a_workflow():
    assert WORKFLOWS


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_token_is_read_only(path):
    workflow = _workflow(path)
    assert workflow.get("permissions") == {"contents": "read"}
    for job_id, job in workflow["jobs"].items():
        assert job.get("permissions", {}) in ({}, {"contents": "read"}), job_id


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_untrusted_pull_requests_get_no_secrets_or_write_token(path):
    on = _workflow(path)["on"]
    triggers = set(on) if isinstance(on, (dict, list)) else {on}
    assert not triggers & {"pull_request_target", "workflow_run"}
    assert not re.search(r"\$\{\{\s*secrets\.", _read(path))


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_a_full_commit_sha(path):
    uses = re.findall(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$", _read(path), re.M)
    assert uses
    for ref, comment in uses:
        if ref.startswith("./"):
            continue
        assert re.fullmatch(r"[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}", ref), ref
        # The human-readable release stays next to the SHA (Dependabot updates both).
        assert re.search(r"#\s*v\d+\.\d+\.\d+", comment), ref


def test_checkout_does_not_persist_the_token():
    checkouts = [s for _, _, s in _steps() if s.get("uses", "").startswith("actions/checkout@")]
    assert checkouts
    assert all(s.get("with", {}).get("persist-credentials") is False for s in checkouts)


def test_pip_audit_gates_on_every_locked_python_dependency():
    invocations = [(s, c) for s, c in _run_commands("pip-audit") if c.split()[0] == "pip-audit"]
    gates = [cmd for _, cmd in invocations if not re.search(r"(--format|-f)[= ]cyclonedx", cmd)]
    assert gates, "no blocking pip-audit invocation"
    for step, cmd in invocations:
        assert not step.get("continue-on-error"), cmd
        assert not _SWALLOWED.search(cmd), cmd
        # Audit the hash-pinned locks, not the packages of pip-audit's own environment.
        assert "--disable-pip" in cmd and "--require-hashes" in cmd and "-r requirements/" in cmd, cmd
    gated = " ".join(gates)
    assert "--strict" in gated
    for lock in ("test", "build", "tools"):        # test.txt is a superset of runtime.txt
        assert f"-r requirements/{lock}.txt" in gated, lock


def test_npm_audit_gates_on_every_severity_including_dev_tooling():
    audits = _run_commands("npm audit")
    assert audits
    for step, cmd in audits:
        assert not step.get("continue-on-error"), cmd
        assert not _SWALLOWED.search(cmd), cmd
        # Dev tooling runs in CI and in the image build, so it is audited too.
        assert "--omit" not in cmd and "--production" not in cmd, cmd
        level = re.search(r"--audit-level[= ](\w+)", cmd)
        assert level is None or level.group(1) in ("info", "low"), cmd


def test_ci_python_installs_are_hash_checked():
    installs = [cmd for _, cmd in _run_commands("pip install")]
    assert installs
    for cmd in installs:
        from_lock = re.fullmatch(r"python -m pip install --require-hashes -r requirements/\w+\.txt", cmd)
        own_package = "--no-deps" in cmd and "--no-build-isolation" in cmd
        assert from_lock or own_package, cmd


def test_artifact_uploads_are_scoped_and_short_lived():
    uploads = [s for _, _, s in _steps() if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert uploads
    for step in uploads:
        options = step.get("with", {})
        assert 1 <= int(options.get("retention-days", 0)) <= 30, step.get("name")
        paths = [p.strip() for p in str(options.get("path", "")).splitlines() if p.strip()]
        assert paths, step.get("name")
        for p in paths:
            assert p not in {".", "./", "*", "**", "**/*"} and ".env" not in p and not p.startswith(".."), p


def test_compose_is_validated_without_a_real_env_and_without_printing_it():
    configs = [(s, c) for s, c in _run_commands("docker compose") if re.search(r"\sconfig\b", c)]
    assert configs
    for step, cmd in configs:
        assert re.search(r"\s(--quiet|-q)\b", cmd), cmd
        # CI never has a real .env: an empty placeholder is created only when absent.
        assert re.search(r"\[ -e \.env \] \|\| : > \.env", step["run"]), step.get("name")


# ---------------------------------------------------------------------------
# Container images
# ---------------------------------------------------------------------------

def _image_refs() -> list[tuple[str, str]]:
    refs = []
    for dockerfile in DOCKERFILES:
        refs += [(dockerfile.name, ref) for ref in re.findall(r"^FROM\s+(\S+)", _read(dockerfile), re.M | re.I)]
    services = yaml.safe_load(_read(DOCKER / "docker-compose.yml"))["services"]
    refs += [(f"compose:{name}", svc["image"]) for name, svc in services.items() if "image" in svc]
    return refs


def _dockerfile_commands(path: Path) -> list[str]:
    joined = _read(path).replace("\\\n", " ")
    runs = [line.strip()[4:] for line in joined.splitlines() if line.strip().upper().startswith("RUN ")]
    return [part.strip() for run in runs for part in run.split("&&")]


def test_images_are_pinned_by_version_tag_and_digest():
    refs = _image_refs()
    assert len(refs) >= 5
    for where, ref in refs:
        assert _PINNED_IMAGE.fullmatch(ref), f"{where}: {ref}"


def test_images_follow_supported_release_lines_and_match_ci():
    tags = {}
    for _, ref in _image_refs():
        match = _PINNED_IMAGE.fullmatch(ref)
        if match:
            tags[match.group("name").rsplit("/", 1)[-1]] = match.group("tag")
    assert {"node", "nginx", "python", "redis"} <= tags.keys(), tags
    node_major = int(tags["node"].split(".")[0])
    # Even majors are the LTS lines; Node 20 reached end of life on 2026-04-30.
    assert node_major >= 22 and node_major % 2 == 0, tags["node"]
    # Even nginx minors are the stable branches (odd = mainline, e.g. the retired 1.27).
    assert int(tags["nginx"].split(".")[1]) % 2 == 0, tags["nginx"]
    assert _setup_versions("setup-node", "node-version") == {str(node_major)}
    assert _setup_versions("setup-python", "python-version") == {".".join(tags["python"].split(".")[:2])}


def test_backend_image_installs_only_hash_checked_packages():
    installs = [c for c in _dockerfile_commands(DOCKER / "Dockerfile.backend")
                if re.search(r"\bpip (install|wheel)\b", c)]
    assert any(c.endswith("--require-hashes -r requirements/runtime.txt") for c in installs), installs
    for cmd in installs:
        from_lock = re.search(r"--require-hashes -r requirements/(runtime|build)\.txt$", cmd)
        assert from_lock or "--no-deps" in cmd, cmd


def test_frontend_image_installs_from_the_lockfile():
    text = _read(DOCKER / "Dockerfile.frontend")
    assert "package-lock.json" in text and re.search(r"^RUN npm ci\b", text, re.M)
    assert not re.search(r"\bnpm (install|i)\b", text)


def test_images_run_unprivileged_and_never_bake_in_secrets():
    users = re.findall(r"^USER\s+(\S+)", _read(DOCKER / "Dockerfile.backend"), re.M)
    assert users and users[-1] not in {"root", "0"}
    for dockerfile in DOCKERFILES:
        for line in _read(dockerfile).replace("\\\n", " ").splitlines():
            if re.match(r"\s*(ARG|ENV)\s", line):
                for name in re.findall(r"\b([A-Z][A-Z0-9_]*)(?==|\s|$)", line.split(None, 1)[1]):
                    assert not re.search(r"SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE", name), (dockerfile.name, name)
    assert {".env", "**/.env", "**/*.env"} <= set(_read(ROOT / ".dockerignore").split())


# ---------------------------------------------------------------------------
# Python locks (requirements/*.txt) and npm lockfile
# ---------------------------------------------------------------------------

def _lock(name: str) -> list[tuple[Requirement, list[str]]]:
    path = LOCK_DIR / f"{name}.txt"
    assert path.is_file(), f"missing lock {path.relative_to(ROOT)}"
    entries = []
    for line in _read(path).replace("\\\n", " ").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            spec, *hashes = re.split(r"\s+--hash=", line)
            entries.append((Requirement(spec), hashes))
    return entries


def _pins(name: str) -> dict[str, tuple[str, list[str]]]:
    return {canonicalize_name(req.name): (next(iter(req.specifier)).version, sorted(hashes))
            for req, hashes in _lock(name)}


@pytest.mark.parametrize("name", LOCKS)
def test_lock_pins_every_package_by_version_and_hash(name):
    entries = _lock(name)
    assert entries
    for req, hashes in entries:
        (spec,) = req.specifier
        assert spec.operator == "==" and req.url is None, req
        assert hashes and all(re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes), req
    text = _read(LOCK_DIR / f"{name}.txt")
    # No editable/URL requirements, alternative indexes or embedded credentials.
    assert not re.search(r"(?m)^\s*(-e|-i|-f|--index-url|--extra-index-url|--find-links|--trusted-host)\b", text)
    assert "://" not in text


def test_locks_satisfy_the_declared_requirements():
    pyproject = tomllib.loads(_read(ROOT / "pyproject.toml"))
    project, extras = pyproject["project"], pyproject["project"]["optional-dependencies"]
    runtime = project["dependencies"] + extras["redis"]
    wanted = {"runtime": runtime, "test": runtime + extras["test"],
              "build": pyproject["build-system"]["requires"]}
    for lock, requirements in wanted.items():
        pins = _pins(lock)
        for raw in requirements:
            req = Requirement(raw)
            name = canonicalize_name(req.name)
            assert name in pins, (lock, raw)
            assert req.specifier.contains(pins[name][0], prereleases=True), (lock, raw, pins[name][0])


def test_shared_pins_agree_between_locks_installed_together():
    test, runtime, build = _pins("test"), _pins("runtime"), _pins("build")
    # The image gets exactly the versions the test suite ran with.
    assert {name: test.get(name) for name in runtime} == runtime
    # CI installs build.txt and test.txt into one environment.
    shared = build.keys() & test.keys()
    assert {n: build[n] for n in shared} == {n: test[n] for n in shared}


def test_documented_requirements_files_install_the_lock():
    for path, target in ((ROOT / "requirements.txt", "requirements/test.txt"),
                         (ROOT / "ioc_enricher" / "requirements.txt", "../requirements/test.txt")):
        lines = [ln.strip() for ln in _read(path).splitlines() if ln.strip() and not ln.strip().startswith("#")]
        assert lines == [f"-r {target}"], path.relative_to(ROOT)


def test_frontend_lockfile_pins_registry_tarballs_by_integrity():
    lock = json.loads(_read(ROOT / "frontend" / "package-lock.json"))
    resolved = [p for key, p in lock["packages"].items() if key and p.get("resolved")]
    assert resolved
    for package in resolved:
        assert package["resolved"].startswith("https://registry.npmjs.org/"), package["resolved"]
        assert package.get("integrity", "").startswith("sha512-"), package["resolved"]


# ---------------------------------------------------------------------------
# Dependabot
# ---------------------------------------------------------------------------

def test_dependabot_covers_every_ecosystem_and_nothing_auto_merges():
    config = yaml.safe_load(_read(ROOT / ".github" / "dependabot.yml"))
    covered = {(u["package-ecosystem"], u.get("directory")) for u in config["updates"]}
    assert {("pip", "/"), ("npm", "/frontend"), ("docker", "/docker"),
            ("docker-compose", "/docker"), ("github-actions", "/")} <= covered
    for update in config["updates"]:
        # Version updates wait for a fresh release to settle (security updates are not delayed).
        assert update.get("cooldown", {}).get("default-days", 0) >= 3, update["package-ecosystem"]
    for path in WORKFLOWS:
        text = _read(path)
        assert "gh pr merge" not in text and "dependabot/fetch-metadata" not in text, path.name
