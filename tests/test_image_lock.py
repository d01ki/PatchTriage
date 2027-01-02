"""The container installs exact, hashed versions of what the package needs."""
import re
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).parents[1]


def wanted(name):
    lines = (ROOT / "docker" / name).read_text(encoding="utf-8").splitlines()
    return {Requirement(line) for line in lines if line and not line.startswith("#")}


def pinned(name):
    text = (ROOT / "docker" / name).read_text(encoding="utf-8")
    found = re.findall(r"^([\w.-]+)==(\S+) \\\n +--hash=sha256:[0-9a-f]{64}", text, re.M)
    assert len(found) == len(re.findall(r"^[\w.-]+[^#\n]*", text, re.M)), "a package has no exact version or hash"
    return {canonicalize_name(package): version for package, version in found}


def test_the_image_pins_every_dependency_of_the_package():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    listed = [re.search(rf"^{key} = \[(.*)\]$", project, re.M)[1] for key in ("dependencies", "ai")]
    assert wanted("requirements.in") == {Requirement(r) for r in re.findall(r'"([^"]+)"', ",".join(listed))}
    build = re.search(r"^requires = \[(.*)\]$", project, re.M)[1]
    assert wanted("build.in") == {Requirement(r) for r in re.findall(r'"([^"]+)"', build)}
    for source in ("requirements", "build"):
        versions = pinned(source + ".txt")
        for requirement in wanted(source + ".in"):
            assert requirement.specifier.contains(versions[canonicalize_name(requirement.name)]), requirement


def test_the_dockerfile_installs_only_from_the_lock_files():
    commands = re.findall(r"pip install [^&\n]*", re.sub(r"^#.*$", "", (ROOT / "Dockerfile").read_text(encoding="utf-8"), flags=re.M))
    assert commands and all("--require-hashes" in c or "--no-deps --no-build-isolation" in c for c in commands)


def test_updates_change_the_lock_and_not_the_ranges():
    command = re.findall(r"pip-compile [^&\"]*", (ROOT / "docker/requirements.in").read_text(encoding="utf-8"))
    assert len(command) == 2 and all("--upgrade" in c for c in command)  # else the old versions stay
    updates = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8").split("- package-ecosystem: ")
    assert "versioning-strategy: increase-if-necessary" in next(u for u in updates if u.startswith("pip"))
