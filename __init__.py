"""Hermes Agent plugin entrypoint for hermes-plugin-adb-tunnel."""
from __future__ import annotations

from pathlib import Path
import sys

_PLUGIN_ROOT = str(Path(__file__).resolve().parent)
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from hermes_plugin_adb_tunnel.plugin import register

__all__ = ["register"]
