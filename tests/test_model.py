"""Feature extraction and pure-Python model inference."""
import math

from wcs import ml
from wcs.features import FEATURE_NAMES, aggregate, event_flags, event_record


def _proc(image, parent, cmd=""):
    return {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": image,
            "ParentImage": parent, "CommandLine": cmd, "TimeCreated": "2026-12-07T10:00:00.000Z"}


def test_vector_length():
    assert len(aggregate([])) == len(FEATURE_NAMES)
    assert all(v == 0 for v in aggregate([]))


def test_office_spawns_shell():
    flags, keys = event_flags(_proc("C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\Office\\WINWORD.EXE"))
    assert "pc_office_shell" in flags and keys["pair"] == "winword.exe>cmd.exe"


def test_boring_event_dropped():
    ev = {"Channel": "System", "EventID": 7036, "TimeCreated": "2026-12-07T10:00:00Z"}
    assert event_record(ev, []) is None


def test_failed_logon_aggregation():
    recs = []
    for i in range(20):
        ev = {"Channel": "Security", "EventID": 4625, "TargetUserName": f"user{i % 5}", "IpAddress": "10.0.0.5",
              "TimeCreated": f"2026-12-07T10:00:{i:02d}Z"}
        recs.append(event_record(ev, []))
    v = dict(zip(FEATURE_NAMES, aggregate(recs)))
    assert v["fail_distinct_users"] == math.log1p(5)
    assert v["fail_burst_10min"] == math.log1p(20)


def test_tree_inference():
    n = len(FEATURE_NAMES)
    i = FEATURE_NAMES.index("flag_lsass_access")
    model = {"format": "wcs-gbt-1", "features": FEATURE_NAMES, "baseline": -2.0, "threshold": 0.5,
             "trees": [[[i, 0.5, 1, 2, 1.0], [-1, 0, 0, 0, -1.0], [-1, 0, 0, 0, 4.0]]]}
    x = [0.0] * n
    assert abs(ml.probability(x, model) - 1 / (1 + math.exp(3))) < 1e-12
    x[i] = 1.0
    assert ml.probability(x, model) > 0.5
    assert ml.contributions(x, model)[0][0] == "flag_lsass_access"
