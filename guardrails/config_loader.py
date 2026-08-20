"""
guardrails/config_loader.py
────────────────────────────
Loads rules.yaml once at import time and exposes a dotted-key accessor.
The YAML file is watched for changes: call reload() to hot-reload without
restarting the server.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    import yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False

_CONFIG_PATH = Path(__file__).parent / "config" / "rules.yaml"
_config: dict = {}


def _load() -> dict:
    if not _YAML_AVAILABLE:
        raise RuntimeError(
            "PyYAML is required: pip install pyyaml"
        )
    with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def reload() -> None:
    """Hot-reload rules.yaml without restarting."""
    global _config
    _config = _load()


# Load on first import
try:
    _config = _load()
except FileNotFoundError:
    _config = {}


def cfg(key: str, default: Any = None) -> Any:
    """
    Retrieve a value from the loaded config using dot-notation.
    Example:  cfg("thresholds.block_above", 70)
    """
    parts = key.split(".")
    node  = _config
    for part in parts:
        if not isinstance(node, dict):
            return default
        node = node.get(part, default)
        if node is default:
            return default
    return node
