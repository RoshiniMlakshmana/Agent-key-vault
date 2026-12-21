"""krampus_home.py - the one safe root every owl is allowed to touch.

Demo victim files live under KRAMPUS_HOME (default: <project>\\demo_home). No owl
script ever scans or writes the real user home folder, so every owl imports this
module and asks it where "home" is. The resolver refuses any path that points
outside this project folder, so a stray or hostile KRAMPUS_HOME can never aim an
owl at C:\\Users\\you or anywhere else on the machine.

Usage:
    from krampus_home import krampus_home, project_root
    base = krampus_home()        # a Path inside the project; may not exist yet
"""
import os
from pathlib import Path

# This file lives in <project>\krampus\, so the project root is its grandparent.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HOME = PROJECT_ROOT / "demo_home"


class UnsafeHome(ValueError):
    """Raised when KRAMPUS_HOME would point outside the project folder."""


def project_root() -> Path:
    """Absolute path to the Krampus Mode project root."""
    return PROJECT_ROOT


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def krampus_home() -> Path:
    """Resolve KRAMPUS_HOME, refusing any location outside the project.

    Returns an absolute Path (which need not exist yet). Falls back to
    <project>\\demo_home when KRAMPUS_HOME is unset or empty.
    """
    raw = (os.environ.get("KRAMPUS_HOME") or "").strip().strip('"').strip("'")
    home = Path(raw).expanduser() if raw else DEFAULT_HOME

    # Resolve against the project root so a relative KRAMPUS_HOME is interpreted
    # inside the project, then normalise (collapsing any '..') before checking.
    if not home.is_absolute():
        home = PROJECT_ROOT / home
    home = home.resolve()
    root = PROJECT_ROOT.resolve()

    if home != root and not _is_within(home, root):
        raise UnsafeHome(
            "KRAMPUS_HOME (%s) resolves outside the project folder (%s); refusing. "
            "Owls only ever touch files inside the project." % (home, root)
        )
    return home


if __name__ == "__main__":
    # Safe to print: these are folder paths, never secret values.
    print("project_root : %s" % project_root())
    try:
        print("krampus_home : %s" % krampus_home())
    except UnsafeHome as exc:
        print("krampus_home : REFUSED - %s" % exc)
