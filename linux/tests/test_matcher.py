from workshortcuts.matcher import HotstringMatcher


def test_colon_trigger_with_boundary():
    m = HotstringMatcher({":soc": "email_soc", ":sa": "sa"})
    assert m.match("hello :soc") is not None
    assert m.match("hello :soc").rule_id == "email_soc"


def test_no_midword_before_colon():
    m = HotstringMatcher({":soc": "email_soc"})
    assert m.match("meeting:soc") is None


def test_longest_match_wins():
    m = HotstringMatcher({":sec": "sec", ":sched": "sched"})
    hit = m.match("x :sched")
    assert hit is not None
    assert hit.trigger == ":sched"


def test_at_date_exception():
    m = HotstringMatcher({"@date": "at_date", ":date": "date"})
    assert m.match("foo @date").rule_id == "at_date"
    assert m.match("foo :date").rule_id == "date"


def test_ntpconfig_needs_boundary():
    m = HotstringMatcher({"ntpconfig": "ntp"})
    assert m.match("xntpconfig") is None
    assert m.match(" ntpconfig").trigger == "ntpconfig"


def test_append_and_match():
    m = HotstringMatcher({":ckr": "email_ckr"})
    buf = ""
    for ch in " :ckr":
        buf, hit = m.append_and_match(buf, ch)
    assert hit is not None
    assert hit.rule_id == "email_ckr"
