from workshortcuts.dialogs import dialog_origin, return_key_cancels

# Landscape primary at the left, portrait monitor on the right. Matches this desk.
MONITORS = [
    (0, 620, 2560, 1440, True),
    (2560, 0, 1440, 2560, False),
]


def test_dialog_stays_on_the_monitor_under_the_pointer() -> None:
    x, y, width, height = dialog_origin(480, 160, MONITORS, (400, 900))
    assert 0 <= x and x + width <= 2560
    assert 620 <= y and y + height <= 620 + 1440


def test_dialog_on_portrait_monitor_is_not_past_the_bottom() -> None:
    x, y, width, height = dialog_origin(480, 160, MONITORS, (3000, 400))
    assert 2560 <= x and x + width <= 2560 + 1440
    assert 0 <= y and y + height <= 2560


def test_enter_on_an_empty_form_closes_without_saving() -> None:
    assert return_key_cancels(True) is True
    assert return_key_cancels(False) is False


def test_dialog_uses_primary_when_the_pointer_is_unknown() -> None:
    x, y, width, height = dialog_origin(480, 160, MONITORS, None)
    assert 0 <= x and x + width <= 2560
    assert 620 <= y and y + height <= 620 + 1440
