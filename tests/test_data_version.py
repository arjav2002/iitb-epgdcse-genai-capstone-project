import importlib.util
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "scripts" / "data_version.py"
spec = importlib.util.spec_from_file_location("data_version", PATH)
data_version = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_version)


def test_differences_names_changed_added_and_removed_tables():
    a, b = {"rows": 1, "md5": "a"}, {"rows": 1, "md5": "b"}
    old = {"tables": {"same": a, "changed": a, "removed": a}}
    new = {"tables": {"same": a, "changed": b, "added": a}}
    assert data_version.differences(old, new) == ["added", "changed", "removed"]


def test_differences_is_empty_for_the_same_data():
    snapshot = {"tables": {"env.asset": {"rows": 255, "md5": "c5"}}}
    assert data_version.differences(snapshot, snapshot) == []
