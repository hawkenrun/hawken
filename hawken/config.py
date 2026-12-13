"""Project config: default flags from a ``.hawken.json`` file.

A repo that scans the same pack the same way every run should not have to
retype the flags. ``.hawken.json`` records the project's policy once — which
subpath to scan, whether the gate is strict, what it fails on — and hawken reads
it as *defaults*. Anything passed on the command line still wins, so the file
sets the baseline behaviour and a one-off run can override it.

The format is JSON (not TOML) on purpose: hawken targets Python 3.9 and stays
dependency-free, and ``tomllib`` only arrives in 3.11. The schema is a flat
object with a fixed, validated key set; an unknown key is an error rather than
a silent no-op, so a typo surfaces instead of quietly doing nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG_NAME = ".hawken.json"


class ConfigError(Exception):
    """A config file exists but is unreadable, malformed, or has a bad key."""


# Allowed keys -> (argparse dest, validator). Keeping this explicit means the
# config surface is a deliberate subset of the CLI: project *policy* settings,
# not per-invocation choices like the output format (which is "how am I looking
# at this right now", not "how should this pack always be scanned").
def _as_str(key: str, value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"'{key}' must be a non-empty string")
    return value


def _as_bool(key: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"'{key}' must be true or false")
    return value


def _as_fail_on(key: str, value: object) -> str:
    if value not in ("mismatch", "egress"):
        raise ConfigError(f"'{key}' must be 'mismatch' or 'egress'")
    return value


def _as_str_list(key: str, value: object) -> list:
    if not isinstance(value, list) or not all(
        isinstance(v, str) and v for v in value
    ):
        raise ConfigError(f"'{key}' must be a list of non-empty strings")
    return list(value)


_SCHEMA = {
    "path": ("subpath", _as_str),
    "strict": ("strict", _as_bool),
    "fail_on": ("fail_on", _as_fail_on),
    "evidence": ("evidence", _as_bool),
    "baseline": ("baseline", _as_str),
    "ignore": ("ignore", _as_str_list),
    "only": ("only", _as_str_list),
}


def config_defaults(data: dict) -> dict:
    """Validate a config mapping and return argparse defaults (dest -> value).

    Raises ConfigError on an unknown key or a value of the wrong type.
    """
    unknown = sorted(set(data) - set(_SCHEMA))
    if unknown:
        allowed = ", ".join(sorted(_SCHEMA))
        raise ConfigError(
            f"unknown config key(s): {', '.join(unknown)}. allowed: {allowed}"
        )
    defaults: dict = {}
    for key, value in data.items():
        dest, validate = _SCHEMA[key]
        defaults[dest] = validate(key, value)
    return defaults


def load_config_file(path: Path) -> dict:
    """Read and validate a config file, returning argparse defaults.

    Raises ConfigError if the file cannot be read, is not valid JSON, is not a
    JSON object, or contains an unknown key / bad value.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config {path} must be a JSON object")
    return config_defaults(data)


def discover_defaults(explicit: str | None, disabled: bool,
                      cwd: Path | None = None) -> dict:
    """Resolve config defaults from an explicit path or auto-discovery.

    - ``disabled`` (``--no-config``): skip entirely, return no defaults.
    - ``explicit`` (``--config FILE``): load it; a missing file is an error.
    - otherwise: load ``./.hawken.json`` if present; its absence is silent.
    """
    if disabled:
        return {}
    if explicit is not None:
        return load_config_file(Path(explicit))
    base = cwd if cwd is not None else Path.cwd()
    # .juki.json is read too, so a repo set up for juki works unchanged.
    for name in (DEFAULT_CONFIG_NAME, ".juki.json"):
        candidate = base / name
        if candidate.is_file():
            return load_config_file(candidate)
    return {}
