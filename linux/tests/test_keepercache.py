import stat
import tempfile
from pathlib import Path

from workshortcuts.keeper_cache import load_search_docs, save_search_docs
from workshortcuts.keeperfill import SearchDoc


def test_search_docs_round_trip_in_a_private_file():
    docs = [SearchDoc(uid="Abcdefghij001", title="Fortigate", text="Fortigate admin", folder="Contoso › FW", login="admin")]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "sub" / "keeper_index.json"
        save_search_docs(docs, path)
        assert load_search_docs(path) == docs
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 or path.drive  # Windows has no file modes


def test_unreadable_or_foreign_cache_is_ignored():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "keeper_index.json"
        assert load_search_docs(path) is None
        path.write_text("not json", encoding="utf-8")
        assert load_search_docs(path) is None
        path.write_text('{"version": 99, "docs": []}', encoding="utf-8")
        assert load_search_docs(path) is None
