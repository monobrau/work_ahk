from workshortcuts.config import Config
from workshortcuts.template import TemplateEngine


class DummyConfig(Config):
    def __init__(self):
        # Bypass file load
        self.path = None
        import configparser
        import threading

        self._lock = threading.RLock()
        self._parser = configparser.ConfigParser()
        self._parser.add_section("Emails")
        self._parser.set("Emails", "soc", "soc@example.com")
        self._parser.add_section("User")
        self._parser.set("User", "full_name", "Test User")
        self._parser.set("User", "first_name", "Test")
        self._parser.add_section("Settings")
        self._parser.set("Settings", "offline_threshold", "21")


def test_config_and_random():
    eng = TemplateEngine(
        DummyConfig(),
        {"signoff": ["Regards,"]},
        rng=__import__("random").Random(0),
    )
    out = eng.render("{{config.Emails.soc}} {{random:signoff}} {{user_name}}")
    assert "soc@example.com" in out
    assert "Regards," in out
    assert "Test User" in out


def test_nested_tokens_from_phrase_bank():
    eng = TemplateEngine(
        DummyConfig(),
        {"soffline_conclusion": ["offline for over {{offline_threshold}} days."]},
        rng=__import__("random").Random(0),
    )
    out = eng.render("{{random:soffline_conclusion}}")
    assert "21" in out
