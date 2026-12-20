"""Collector configuration: a small TOML file per machine.

Default location: `~/.config/aif-insights/config.toml`. Secrets never go in it;
R2 credentials are read from the environment by the R2 store.

    user = "alice"                 # required: who ran the sessions
    # machine = "alice-mbp"        # default: short hostname
    store = "r2"                   # "r2" or "local"
    quiet_minutes = 30             # skip files written to more recently than this
    exclude_cwd = ["*/clients/acme/*"]   # never upload sessions run under these paths
    # Other Claude Code accounts on this machine (each one's CLAUDE_CONFIG_DIR);
    # their sessions are collected too, under the same user.
    extra_claude_roots = ["~/claude-work-account"]

    [r2]
    account_id = "<cloudflare account id>"
    bucket = "agent-transcripts"

    [local]
    dir = "~/agent-transcripts"

    # A repository renamed to `to`, whose old name a new repository then took.
    # Sessions before `before` belong to the renamed one.
    [[moved_repos]]
    repo = "owner/name"
    to = "owner/name-old"
    before = 2026-01-31T12:00:00Z
"""
from __future__ import annotations

import os
import re
import socket
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from aif_insights.store import LocalStore, R2Store, Store

DEFAULT_CONFIG = Path("~/.config/aif-insights/config.toml")
_SLUG = re.compile(r"[^A-Za-z0-9_.-]+")


def slug(value: str) -> str:
    return _SLUG.sub("-", value).strip("-") or "unknown"


@dataclass(frozen=True)
class Config:
    user: str
    machine: str = field(default_factory=lambda: slug(socket.gethostname().split(".")[0]))
    store: str = "local"
    quiet_minutes: float = 30.0
    exclude_cwd: tuple[str, ...] = ()
    r2_account_id: str | None = None
    r2_bucket: str | None = None
    r2_endpoint: str | None = None
    local_dir: str = "~/agent-transcripts"
    state_dir: str = "~/.local/state/aif-insights"
    claude_root: str | None = None
    codex_root: str | None = None
    #: Further Claude Code config folders (each `CLAUDE_CONFIG_DIR`); their `projects/` is read too.
    extra_claude_roots: tuple[str, ...] = ()
    #: `[[dokploy]]` panels whose deployments `collect` snapshots (no secrets).
    dokploy: tuple[dict, ...] = ()
    #: `[issues] repo`: where the daily job files the weekly findings (unset: it files none).
    issues_repo: str | None = None
    #: `[[moved_repos]]`: renamed repositories whose old name is in use again.
    moved_repos: tuple[dict, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "user", slug(self.user))
        object.__setattr__(self, "machine", slug(self.machine))
        if self.store not in ("r2", "local"):
            raise ValueError("store must be 'r2' or 'local'")
        if self.store == "r2" and (
            not (self.r2_account_id or self.r2_endpoint) or not self.r2_bucket
        ):
            raise ValueError("store = 'r2' needs [r2] account_id (or endpoint) and bucket")
        for move in self.moved_repos:
            before = move.get("before")
            if not all(isinstance(move.get(k), str) and move[k].count("/") == 1 for k in ("repo", "to")):
                raise ValueError("[[moved_repos]] needs `repo` and `to`, each as owner/name")
            if not isinstance(before, datetime) or before.tzinfo is None:
                raise ValueError("[[moved_repos]] `before` must be a time with a zone, "
                                 "such as 2026-01-31T12:00:00Z, without quotes")

    def open_store(self) -> Store:
        if self.store == "r2":
            return R2Store(
                account_id=self.r2_account_id or "", bucket=self.r2_bucket or "",
                endpoint=self.r2_endpoint,
            )
        return LocalStore(self.local_dir)

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir).expanduser()


def load(path: str | Path | None = None) -> Config:
    path = Path(path or os.environ.get("AIF_INSIGHTS_CONFIG") or DEFAULT_CONFIG).expanduser()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    return from_dict(data)


def from_dict(data: dict) -> Config:
    if "user" not in data:
        raise ValueError("config needs `user`")
    r2 = data.get("r2") or {}
    local = data.get("local") or {}
    values = {
        "user": data["user"],
        "store": data.get("store", "local"),
        "quiet_minutes": float(data.get("quiet_minutes", 30)),
        "exclude_cwd": tuple(data.get("exclude_cwd") or ()),
        "r2_account_id": r2.get("account_id"),
        "r2_bucket": r2.get("bucket"),
        "r2_endpoint": r2.get("endpoint"),
        "local_dir": local.get("dir", "~/agent-transcripts"),
        "state_dir": data.get("state_dir", "~/.local/state/aif-insights"),
        "claude_root": data.get("claude_root"),
        "codex_root": data.get("codex_root"),
        "extra_claude_roots": tuple(data.get("extra_claude_roots") or ()),
        "dokploy": tuple(data.get("dokploy") or ()),
        "issues_repo": (data.get("issues") or {}).get("repo"),
        "moved_repos": tuple(data.get("moved_repos") or ()),
    }
    if "machine" in data:
        values["machine"] = data["machine"]
    return Config(**values)
