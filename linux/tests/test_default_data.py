import json
import re

from workshortcuts.paths import DATA_DIR
from workshortcuts.rulestore import bank_references, rule_texts
from workshortcuts.template import TemplateEngine

from .test_template import DummyConfig

_TOKEN = re.compile(r"\{\{[^{}]+\}\}")


def _load(name: str, key: str):
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))[key]


def test_every_default_hotstring_renders_without_leftover_tokens():
    hotstrings = _load("hotstrings.json", "hotstrings")
    banks = _load("phrase_banks.json", "banks")
    engine = TemplateEngine(DummyConfig(), banks)
    for rule in hotstrings:
        for text in rule_texts(rule):
            assert all(banks.get(name) for name in bank_references(text)), rule["id"]
        template = rule.get("fallback_template") or rule.get("template") or ""
        fields = [f["id"] for f in (rule.get("prompt") or {}).get("fields", [])]
        out = engine.render(template, {f: "x" for f in fields}, {"clipboard": "x"})
        leftovers = [t for t in _TOKEN.findall(out) if not t.startswith("{{input.")]
        assert not leftovers, (rule["id"], leftovers)


def test_every_default_hotstring_has_a_category_and_a_unique_trigger():
    hotstrings = _load("hotstrings.json", "hotstrings")
    assert all(rule.get("category") for rule in hotstrings)
    triggers = [rule["trigger"] for rule in hotstrings]
    assert len(triggers) == len(set(triggers))
