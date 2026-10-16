import sys
from unittest import mock


def test_the_settings_page_starts_when_pythonw_has_no_console():
    import gui.launch as launch

    fake = mock.Mock()
    fake.config.LOGGING_CONFIG = {"version": 1}
    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = None
    try:
        with mock.patch.dict(sys.modules, {"uvicorn": fake}):
            assert launch.main(["--no-browser"]) == 0
        fake.run.assert_called_once()
        assert sys.stdout is not None  # the first print must not kill pythonw
    finally:
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and stream is not stdout and stream is not stderr:
                stream.close()
        sys.stdout, sys.stderr = stdout, stderr
