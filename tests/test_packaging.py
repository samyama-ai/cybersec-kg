"""pyproject.toml's package list: `namespaces = false` drops a directory without __init__.py silently."""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_code_directory_is_a_package_and_its_data_exists():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]
    tops = [pattern.rstrip("*") for pattern in cfg["packages"]["find"]["include"]]
    for top in tops:
        for d in [ROOT / top, *(p for p in (ROOT / top).rglob("*") if p.is_dir() and p.name != "__pycache__")]:
            # a folder of code must be a package; data folders (benchmark results) are not shipped, and
            # the data that is shipped is checked against package-data below
            if any(d.glob("*.py")):
                assert (d / "__init__.py").exists(), f"{d.relative_to(ROOT)} would be left out of the package"
    for package, globs in cfg["package-data"].items():
        folder = ROOT.joinpath(*package.split("."))
        for g in globs:
            assert list(folder.glob(g)), f"package-data {package}: {g} matches nothing"
