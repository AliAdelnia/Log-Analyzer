from pathlib import Path

import log_analyzer as log_analyzer


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_package_version_is_release_1_0():
    assert log_analyzer.__version__ == "1.0.0"


def test_pyproject_declares_release_version():
    content = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert 'version = "1.0.0"' in content
    assert 'requires-python = ">=3.8"' in content


def test_github_actions_ci_workflow_exists():
    workflow = (
        PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
    )

    assert workflow.exists()

    content = workflow.read_text(encoding="utf-8")

    assert "pytest" in content
    assert "log_analyzer.evaluation" in content
    assert "pip install ." in content
    assert "import log_analyzer.api" in content
