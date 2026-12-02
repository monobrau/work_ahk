from workshortcuts.keeperfill import (
    WindowInfo,
    filler_index_rows,
    match_fillers,
    matches_all_terms,
    preferred_login,
    parse_record,
    pattern_matches,
    record_search_text,
    totp_code,
    entry_from_row,
    website_address,
)
from workshortcuts.keepervault import KeeperError, KeeperLoginRequired, _checked, parse_get_output, parse_search_output
from workshortcuts.keeper_index import rows_from_cache
from workshortcuts.windowtitle import is_screenconnect_client, parse_kwin_query


RECORD = {
    "record_uid": "Abcdefghijklmnopqr1234",
    "title": "Zoom",
    "fields": [
        {"type": "login", "value": ["ada"]},
        {"type": "password", "value": ["hunter2-test"]},
        {"type": "url", "value": ["https://zoom.example"]},
        {
            "type": "oneTimeCode",
            "value": ["otpauth://totp/Zoom?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30"],
        },
        {
            "type": "appFiller",
            "value": [
                {
                    "applicationTitle": "Zoom, Microsoft Teams",
                    "macroSequence": "{USERNAME}{TAB}{PASSWORD}{ENTER}",
                    "contentFilter": "",
                }
            ],
        },
    ],
    "notes": "lobby code 1234",
    "custom": [
        {"type": "text", "label": "Account ID", "value": ["42"]},
    ],
}


def test_parse_record_and_hide_secrets():
    record = parse_record(RECORD)
    assert record.login == "ada"
    assert record.password == "hunter2-test"
    assert record.field("Account ID") == "42"
    assert record.fillers[0].application_title.startswith("Zoom")
    assert record.notes == "lobby code 1234"
    text = repr(record)
    assert "hunter2-test" not in text
    assert "ada" not in text
    assert "lobby code" not in text


def test_title_match_picks_longest():
    window = WindowInfo(caption="Book1 - Microsoft Excel", resource_class="excel.exe")
    short = entry_from_row(
        {"uid": "abcdefghij", "title": "Office", "applicationTitle": "Excel", "macroSequence": "{PASSWORD}"}
    )
    long = entry_from_row(
        {
            "uid": "abcdefghik",
            "title": "Excel",
            "applicationTitle": "Microsoft Excel",
            "macroSequence": "{USERNAME}",
        }
    )
    other = entry_from_row(
        {"uid": "abcdefghll", "title": "Zoom", "applicationTitle": "Zoom", "macroSequence": "{USERNAME}"}
    )
    assert pattern_matches(window, "excel")
    assert match_fillers(window, [short, long, other]) == [long]


def test_comma_separated_titles():
    window = WindowInfo(caption="Chat | Microsoft Teams", resource_name="teams")
    entry = entry_from_row(
        {
            "uid": "abcdefghij",
            "title": "Office",
            "applicationTitle": "Microsoft Teams, Excel",
            "macroSequence": "{USERNAME}{TAB}{PASSWORD}{ENTER}",
        }
    )
    assert match_fillers(window, [entry]) == [entry]


def test_search_and_get_parsers_ignore_log_lines():
    hits = parse_search_output(
        'logging in\n[{"type":"record","uid":"Abcdefghijklmnopqr1234","name":"Zoom","details":"hidden"}]'
    )
    assert hits[0].title == "Zoom"
    assert "hidden" not in hits[0].title
    record = parse_get_output("noise\n" + __import__("json").dumps(RECORD))
    assert record.password == "hunter2-test"


def test_index_rows_omit_secrets():
    rows = filler_index_rows("Abcdefghijklmnopqr1234", RECORD)
    blob = __import__("json").dumps(rows)
    assert "hunter2-test" not in blob
    assert "ada" not in blob
    assert rows[0]["applicationTitle"].startswith("Zoom")
    cache = {
        "Abcdefghijklmnopqr1234": {"data_unencrypted": __import__("json").dumps(RECORD)},
        "file": {"data_unencrypted": None},
    }
    assert rows_from_cache(cache) == rows


def test_screenconnect_client_detected_by_command_line():
    info = parse_kwin_query("caption: SERVER01\npid: 42\nresourceClass: java\n")
    assert info.pid == 42
    assert is_screenconnect_client(info, "java com.screenconnect.client.Program")
    assert not is_screenconnect_client(WindowInfo(caption="Konsole", resource_class="org.kde.konsole"))


def test_kwin_caption_keeps_colons():
    info = parse_kwin_query(
        "caption: shell : bash — Konsole\nresourceClass: org.kde.konsole\nresourceName: konsole\n"
    )
    assert info.caption == "shell : bash — Konsole"
    assert pattern_matches(info, "konsole")


def test_sso_prompt_becomes_login_message():
    proc = __import__("subprocess").CompletedProcess(
        args=["keeper"], returncode=0, stdout="Selection: \n", stderr="Navigate to SSO Login URL\nEOF when reading a line\n"
    )
    try:
        _checked(proc, parse_search_output)
    except KeeperError as exc:
        assert "keeper login" in str(exc)
    else:
        raise AssertionError("expected KeeperError")


def test_search_words_are_partial_and_matches():
    text = record_search_text(
        {
            "title": "Contoso office",
            "notes": "firewall",
            "fields": [
                {"type": "login", "value": ["ada"]},
                {"type": "password", "value": ["hunter2-test"]},
                {"type": "url", "value": ["https://vpn.example"]},
                {"type": "host", "value": [{"hostName": "fortigate.example", "port": "443"}]},
                {
                    "type": "appFiller",
                    "value": [{"applicationTitle": "ScreenConnect", "macroSequence": "{PASSWORD}"}],
                },
            ],
        },
        folder="Clients",
    )
    assert "hunter2-test" not in text
    assert "{PASSWORD}" not in text
    assert matches_all_terms(text, "contoso forti")
    assert matches_all_terms(text, "forti contoso")
    assert matches_all_terms(text, "Contoso  FortiGate")
    assert not matches_all_terms(text, "contoso missing")
    assert not matches_all_terms(text, "   ")


def test_shared_admin_usernames_are_preferred():
    assert preferred_login("RRCAdmin")
    assert preferred_login("svc-rradmin")
    assert preferred_login("ada@riverrun.example")
    assert preferred_login("ada@river-run.example")
    assert preferred_login("rrc")
    assert not preferred_login("admin")
    assert not preferred_login("")


def test_a_website_address_drops_a_leading_http_scheme():
    assert website_address("https://zoom.example") == "zoom.example"
    assert website_address("http://zoom.example/login") == "zoom.example/login"
    assert website_address("HTTPS://Zoom.Example") == "Zoom.Example"
    assert website_address("  https://zoom.example") == "zoom.example"
    assert website_address("zoom.example") == "zoom.example"
    assert website_address("https://") == ""
    assert website_address("") == ""


def test_folder_paths_name_the_client_and_are_searchable():
    from types import SimpleNamespace

    from workshortcuts.keeper_index import folder_paths_by_record, search_rows_from_cache

    folders = {
        "c1": SimpleNamespace(name="Contoso", parent_uid=None),
        "s1": SimpleNamespace(name="Network", parent_uid="c1"),
    }
    paths = folder_paths_by_record(folders, {"s1": {"rec1"}, "": {"rec2"}})
    assert paths == {"rec1": ["Contoso › Network"]}
    cache = {
        "rec1": {"data_unencrypted": b'{"title": "Firewall"}'},
        "rec2": {"data_unencrypted": b'{"title": "Loose"}'},
    }
    rows = {row["uid"]: row for row in search_rows_from_cache(cache, paths)}
    assert rows["rec1"]["folder"] == "Contoso › Network"
    assert matches_all_terms(rows["rec1"]["text"], "conto network")
    assert rows["rec2"]["folder"] == ""


def test_search_rows_carry_the_login_of_new_and_old_style_records_without_the_password():
    from workshortcuts.keeperfill import search_index_row

    new = search_index_row("a", {"title": "T", "fields": [{"type": "login", "value": ["ann"]}, {"type": "password", "value": ["pw-1"]}]})
    old = search_index_row("b", {"title": "T", "secret1": "bob", "secret2": "pw-2", "link": "https://x"})
    none = search_index_row("c", {"title": "T", "fields": []})
    assert (new["login"], old["login"], none["login"]) == ("ann", "bob", "")
    assert "pw-1" not in str(new) and "pw-2" not in str(old)


def test_custom_and_legacy_extra_totp_are_the_token():
    custom = parse_record(
        {
            "title": "M365",
            "fields": [{"type": "login", "value": ["rrcadmin"]}],
            "custom": [{"type": "oneTimeCode", "label": "", "value": ["otpauth://totp/M365?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"]}],
        }
    )
    assert custom.totp.startswith("otpauth://totp/M365")
    extra = parse_record(
        {
            "title": "Old",
            "login": "ann",
            "extra": {"fields": [{"field_type": "totp", "field_title": "Two-Factor Code", "data": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}]},
        }
    )
    assert extra.totp == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    named = parse_record({"title": "Named", "custom": [{"type": "text", "label": "MFA", "value": ["GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"]}]})
    assert named.totp.startswith("GEZDGNBVGY")
    not_a_token = parse_record({"title": "Phone", "custom": [{"type": "text", "label": "MFA", "value": ["555-0100"]}]})
    assert not_a_token.totp == ""


def test_rfc6238_sha1_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp_code(secret, now=59, digits=8, period=30) == "94287082"


def test_cli_that_cannot_reuse_the_session_says_keeper_is_not_ready_instead_of_no_json():
    proc = __import__("subprocess").CompletedProcess(
        args=["keeper"],
        returncode=0,
        stdout="",
        stderr="Persistent login is not working in this non-interactive environment (possibly due to an IP/location change).\n",
    )
    try:
        _checked(proc, parse_search_output)
    except KeeperError as exc:
        assert "not ready yet" in str(exc) and not isinstance(exc, KeeperLoginRequired)
    else:
        raise AssertionError("expected KeeperError")
