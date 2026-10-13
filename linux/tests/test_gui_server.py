import tempfile
from pathlib import Path

try:
    from fastapi.testclient import TestClient

    from gui import server
except ImportError:  # the config GUI's packages are optional
    server = None

from workshortcuts.rulestore import RuleStore


def _client(tmp: str):
    root = Path(tmp)
    store = RuleStore(root / "hotstrings.json", root / "hotkeys.json", root / "phrase_banks.json", defaults_dir=None)
    store.save_hotstrings([
        {"id": "ty", "trigger": ":ty", "type": "template", "template": "Thanks\n{{random:sign}}"},
        {"id": "sf", "trigger": ":sf", "type": "static", "template": "x"},
    ])
    store.save_phrase_banks({"sign": ["Chris"]})
    server._store = store
    return TestClient(server.app), store


def test_saving_under_a_new_id_renames_instead_of_copying():
    if server is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        client, store = _client(tmp)
        rule = {"id": "thanks", "trigger": ":ty", "type": "template", "template": "Thanks"}
        reply = client.post("/api/hotstrings", json={"rule": rule, "original_id": "ty"})
        assert reply.status_code == 200
        assert [r["id"] for r in store.hotstrings] == ["thanks", "sf"]


def test_a_rename_onto_an_existing_id_is_refused():
    if server is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        client, store = _client(tmp)
        rule = {"id": "sf", "trigger": ":ty", "type": "static", "template": "x"}
        assert client.post("/api/hotstrings", json={"rule": rule, "original_id": "ty"}).status_code == 400
        assert [r["id"] for r in store.hotstrings] == ["ty", "sf"]


def test_variants_save_with_the_hotstring_and_overlaps_are_reported():
    if server is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        client, store = _client(tmp)
        rule = {"id": "sfc", "trigger": ":sfc", "type": "template", "template": "{{random:sfc_cmd}}"}
        reply = client.post("/api/hotstrings", json={"rule": rule, "banks": {"sfc_cmd": ["sfc /scannow"]}}).json()
        assert store.phrase_banks["sfc_cmd"] == ["sfc /scannow"]
        assert any("':sf'" in w for w in reply["warnings"])


def test_preview_renders_unsaved_variants_and_form_samples():
    if server is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        client, _store = _client(tmp)
        rule = {"id": "n", "trigger": ":n", "type": "prompt", "prompt": {"fields": [{"id": "notes", "label": "Notes"}]},
                "template": "{{random:new}} {{input.notes}} {{clipboard}} {{random:gone}}"}
        reply = client.post("/api/preview", json={"rule": rule, "banks": {"new": ["Hi"]}}).json()
        assert reply["text"].startswith("Hi [Notes] [clipboard text]")
        assert reply["missing_banks"] == ["gone"]


def test_renaming_a_bank_updates_the_hotstrings_that_use_it():
    if server is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        client, store = _client(tmp)
        reply = client.post("/api/phrase-banks/rename", json={"old": "sign", "new": "signature"}).json()
        assert reply["hotstrings_updated"] == 1
        assert store.get_hotstring("ty")["template"] == "Thanks\n{{random:signature}}"
        assert store.phrase_banks == {"signature": ["Chris"]}
