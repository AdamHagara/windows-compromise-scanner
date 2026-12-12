from wcs.ml import MIN_PROCESS_EVENTS, assess


def _recs(n):
    return [{"t": 1.0 + i, "f": ["proc"], "k": {"cl": "explorer.exe > notepad.exe"}, "h": []} for i in range(n)]


def test_tiny_log_is_unclear_not_clean():
    m = assess(_recs(3))
    assert m["insufficient_audit"] and m["n_process_events"] == 3
    assert m["verdict"] == "UNCLEAR" and m["score"] >= 50


def test_enough_process_events_keeps_model_verdict():
    m = assess(_recs(MIN_PROCESS_EVENTS))
    assert not m["insufficient_audit"]
