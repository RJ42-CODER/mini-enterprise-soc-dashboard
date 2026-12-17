"""Build and exercise disposable Phase 17 candidates. No live services required."""
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PORTAL = Path("C:/secure-portal")


def main():
    with TemporaryDirectory(prefix="phase17-") as folder:
        stage = Path(folder)

        def run(*args):
            subprocess.run(args, cwd=stage, check=True)

        for base, patterns in (
            (ROOT, ("agent_remediator.py", "notifications.py", "soc_backend.py", "soc_ml_engine.py",
                    "test_soc_backend.py", "dashboard_component.html", "static/*.js",
                    "templates/*.html", "research_engine/*.py")),
            (PORTAL, ("app.py", "security_agent/*.py", "tests/*.py")),
        ):
            for pattern in patterns:
                for source in base.glob(pattern):
                    target = stage / source.relative_to(base)
                    target.parent.mkdir(exist_ok=True, parents=True)
                    shutil.copyfile(source, target)
        shutil.copyfile(ROOT / "research_tests/phase17_bridge.py", stage / "test_bridge.py")
        for name in ("soc", "portal"):
            run("git", "apply", "--no-index", str(ROOT / f"research_docs/phase17-{name}.patch"))
        run("node", "--check", "static/dashboard_component.js")
        run(sys.executable, "-m", "pytest", "-q", "test_bridge.py", "--tb=short", "--show-capture=no")
        run(sys.executable, "-m", "unittest", "test_soc_backend")
        # The Portal configuration suite checks that a file was actually loaded.
        (stage / ".env").write_text("WAF_MODE=MONITOR\nTRUSTED_PROXIES=127.0.0.1\n", encoding="ascii")
        run(sys.executable, "-m", "pytest", "-q", "tests", "--tb=short", "--show-capture=no")


if __name__ == "__main__":
    main()
