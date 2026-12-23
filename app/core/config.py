from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = PROJECT_ROOT / "config.yaml"


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file)

    if not isinstance(config, dict):
        raise ValueError("Configuration must contain a YAML mapping.")

    required_sections = (
        "project", "monitoring", "detection",
        "response", "database", "logging", "dashboard"
    )

    missing = [section for section in required_sections if section not in config]
    if missing:
        raise ValueError(f"Missing configuration sections: {', '.join(missing)}")

    return config


CONFIG = load_config()
