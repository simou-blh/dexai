"""Environment sanity checks for DEXAI initialization."""
import importlib
import sys
from pathlib import Path

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]

REQUIRED_PACKAGES = [
    "pandas", "numpy", "sklearn", "xgboost", "shap", "streamlit",
    "matplotlib", "plotly", "joblib", "yaml", "psutil", "pyarrow",
]

PROJECT_MODULES = [
    "src.data.loader", "src.data.preprocessing", "src.data.validation",
    "src.models.random_forest", "src.models.xgboost_model",
    "src.models.logistic_regression",
    "src.reliability.calibration", "src.reliability.selective_classification",
    "src.explainability.shap_analysis",
    "src.evaluation.detection_metrics", "src.evaluation.calibration_metrics",
    "src.evaluation.selective_metrics", "src.evaluation.performance_metrics",
    "src.experiments.baseline", "src.experiments.distribution_shift",
    "src.experiments.comparison",
    "dashboard.app",
]


def test_python_version():
    assert sys.version_info >= (3, 10)


@pytest.mark.parametrize("package", REQUIRED_PACKAGES)
def test_required_package_imports(package):
    importlib.import_module(package)


@pytest.mark.parametrize("module", PROJECT_MODULES)
def test_project_module_imports(module):
    importlib.import_module(module)


@pytest.fixture(scope="module")
def config():
    with open(PROJECT_ROOT / "config.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_config_loads(config):
    assert config["project"]["name"] == "DEXAI"
    assert isinstance(config["random_seed"], int)
    assert set(config["selective_classification"]["decision_labels"]) == {
        "BENIGN", "MALICIOUS", "REVIEW"
    }


def test_config_paths_resolve(config):
    for key, rel in config["paths"].items():
        resolved = PROJECT_ROOT / rel
        assert resolved.is_dir(), f"Path '{key}' does not exist: {resolved}"


def test_dataset_directories_exist():
    for rel in ["data/raw", "data/processed", "data/external"]:
        assert (PROJECT_ROOT / rel).is_dir()