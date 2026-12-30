"""Recognise known attacks with the patterns in rules.yaml."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

SCAN_LIMIT = 65536  # bytes of body that patterns look at


@dataclass
class Rule:
    id: str
    severity: str = "attack"
    cve: str = ""
    method: str = ""
    plugin: str = ""  # with drop/respond: only when this plugin is "installed"
    drop: str = ""  # pretend that uploaded files end up in this directory
    respond: dict = field(default_factory=dict)
    path: re.Pattern | None = None
    query: re.Pattern | None = None
    body: re.Pattern | None = None
    any: re.Pattern | None = None  # path, query and body, decoded
    param: dict[str, re.Pattern] = field(default_factory=dict)
    header: dict[str, re.Pattern] = field(default_factory=dict)

    def matches(self, hit, text: str, body: str) -> bool:
        return (
            (not self.method or hit.method == self.method)
            and (not self.path or bool(self.path.search(hit.path)))
            and (not self.query or bool(self.query.search(unquote_plus(hit.raw_query))))
            and all(p.search(hit.param(name)) for name, p in self.param.items())
            and all(p.search(hit.headers.get(name, "")) for name, p in self.header.items())
            and (not self.body or bool(self.body.search(body)))
            and (not self.any or bool(self.any.search(text)))
        )


def load_rules(path: Path | None = None) -> list[Rule]:
    raw = yaml.safe_load((path or Path(__file__).with_name("rules.yaml")).read_text("utf-8"))
    rules = []
    conditions = ("path", "query", "body", "any", "param", "header")
    for item in raw:
        if not any(item.get(c) for c in conditions):
            raise ValueError(f"rule {item.get('id')}: needs at least one of {conditions}")
        if item.get("severity", "attack") not in ("info", "probe", "attack"):
            raise ValueError(f"rule {item['id']}: unknown severity")
        for key in ("path", "query", "body", "any"):
            if key in item:
                item[key] = re.compile(item[key], re.I)
        for key in ("param", "header"):
            item[key] = {
                (k.lower() if key == "header" else k): re.compile(v, re.I)
                for k, v in item.get(key, {}).items()
            }
        rules.append(Rule(**item))
    return rules


def classify(hit, rules: list[Rule]) -> list[Rule]:
    """Tag the request and return the rules that matched."""
    body = hit.body[:SCAN_LIMIT].decode("utf-8", "replace")
    # Decode twice: double encoding is a common way around filters.
    text = "\n".join((unquote_plus(hit.path), unquote_plus(unquote_plus(hit.raw_query)), body))
    if "%" in body:
        text += "\n" + unquote_plus(body)
    matched = [r for r in rules if r.matches(hit, text, body)]
    for rule in matched:
        hit.tag(rule.id, rule.severity)
        if rule.cve:
            hit.tag(rule.cve, rule.severity)
    return matched
