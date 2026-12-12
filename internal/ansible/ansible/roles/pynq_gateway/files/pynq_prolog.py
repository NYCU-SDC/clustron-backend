"""Slurm prolog for the PYNQ gateway.

Binds a job in the PYNQ partition to the board Slurm assigned it (GRES index),
records the binding for the epilog, and disables the board if it is unreachable.

Standard library only.
"""
from dataclasses import dataclass

CONFIG_PATH = "/etc/pynq/pynq.conf"
REQUIRED_KEYS = ("partition", "state_dir", "probe_timeout_s")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Board:
    name: str
    port: int


@dataclass(frozen=True)
class Config:
    partition: str
    state_dir: str
    probe_timeout_s: float
    boards: dict


def _parse_board(path, lineno, value):
    parts = value.split()
    if len(parts) != 2:
        raise ConfigError("{}:{}: expected '<name> <port>'".format(path, lineno))
    name, port = parts
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError("{}:{}: bad port {!r}".format(path, lineno, port))
    return Board(name, int(port))


def load_config(path):
    """Parse the key=value file rendered from templates/pynq.conf.j2."""
    values, boards = {}, {}
    with open(path) as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep:
                raise ConfigError("{}:{}: expected key=value".format(path, lineno))
            if key in values:
                raise ConfigError("{}:{}: duplicate {}".format(path, lineno, key))
            values[key] = value
            if key.startswith("board."):
                idx = key[len("board."):]
                if not idx.isdigit():
                    raise ConfigError("{}:{}: bad board index in {}".format(path, lineno, key))
                boards[int(idx)] = _parse_board(path, lineno, value)
    missing = [k for k in REQUIRED_KEYS if k not in values]
    if missing:
        raise ConfigError("{}: missing {}".format(path, ", ".join(missing)))
    try:
        timeout = float(values["probe_timeout_s"])
    except ValueError:
        timeout = 0.0
    if timeout <= 0:
        raise ConfigError("{}: probe_timeout_s must be a positive number".format(path))
    return Config(values["partition"], values["state_dir"], timeout, boards)
