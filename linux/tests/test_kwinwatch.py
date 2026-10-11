import os

from workshortcuts.kwinwatch import ActiveWindowTracker, _activate_script


def test_target_ignores_our_own_popup():
    tracker = ActiveWindowTracker()
    tracker._record("SERVER01", "java", "java", "screenconnect.desktop", "4242", "{" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12 + "}")
    tracker._record("Keeper Fill", "tk", "tk", "", str(os.getpid()), "{" + "f" * 8 + "-" + "f" * 4 + "-" + "f" * 4 + "-" + "f" * 4 + "-" + "f" * 12 + "}")
    assert tracker.current().caption == "Keeper Fill"
    assert tracker.current_is_ours()
    assert tracker.target().caption == "SERVER01"


def test_activate_script_quotes_the_window_id():
    script = _activate_script("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}")
    assert "'{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'" in script
