"""Findings handed over as a JSON file become collector results, and the
harvester files one issue per finding across weeks whose numbers change."""
import json

import pytest

from software_factory.adapters.reference.memory import DictData, MemorySource
from software_factory.loop.collectors import CheckVerdict
from software_factory.loop.findings import ENV, FindingsFile, collectors
from software_factory.loop.harvester import Action, harvest
from software_factory.loop.verify import run_verify


def _finding(sessions: int, minutes: int, week: str, cause: str = "tooling") -> dict:
    return {"name": f"agent-struggle:flaky_ci/{cause}", "verdict": "WARN", "evidence": {
        "struggle": "flaky_ci", "root_cause": cause, "week": week, "sessions": sessions,
        "minutes": minutes, "example_sessions": f"codex-s{sessions}",
        "fingerprint_on": ["struggle", "root_cause"]}}


def test_a_missing_file_reports_nothing(tmp_path):
    assert FindingsFile(tmp_path / "none.json").scan() == []


def test_findings_are_read_in_the_collector_shape(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text(json.dumps([_finding(3, 40, "2026-W47")]))
    [check] = FindingsFile(path).scan()
    assert check.name == "agent-struggle:flaky_ci/tooling" and check.verdict is CheckVerdict.WARN
    assert check.evidence["fingerprint_on"] == ("struggle", "root_cause")


@pytest.mark.parametrize("bad", ["{}", '[{"verdict": "WARN"}]', '[{"name": "x", "verdict": "LOUD"}]',
                                 '[{"name": "x", "verdict": "WARN", "evidence": []}]'])
def test_a_malformed_file_raises(tmp_path, bad):
    path = tmp_path / "findings.json"
    path.write_text(bad)
    with pytest.raises(ValueError):
        FindingsFile(path).scan()


def test_a_malformed_file_is_a_failed_check_not_a_silent_drop(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text("{}")
    report = run_verify(target="insights", data=DictData(), collectors=[FindingsFile(path)])
    [check] = report.checks
    assert check.verdict is CheckVerdict.WARN and "collector raised" in check.evidence["error"]


def test_collectors_come_from_the_environment(tmp_path):
    assert collectors({}) == []
    found = collectors({ENV: f"{tmp_path / 'a.json'}:{tmp_path / 'b.json'}"})
    assert [c.path.name for c in found] == ["a.json", "b.json"]


def test_the_same_struggle_next_week_updates_nothing_new(tmp_path):
    """Counts and examples change every week; the struggle and its root cause
    identify the finding, so it is filed once."""
    path = tmp_path / "findings.json"
    src = MemorySource()
    path.write_text(json.dumps([_finding(3, 40, "2026-W47")]))
    first = harvest(run_verify(target="insights", data=DictData(), collectors=[FindingsFile(path)]),
                    src, apply=True)
    assert len(first.created) == 1
    path.write_text(json.dumps([_finding(5, 90, "2026-W48"), _finding(4, 30, "2026-W48", cause="external")]))
    again = harvest(run_verify(target="insights", data=DictData(), collectors=[FindingsFile(path)]),
                    src, apply=True)
    assert sorted(p.action for p in again.plans) == sorted([Action.SKIP_DEDUP, Action.CREATE])
    assert [i.title for i in again.created] == ["[insights] agent-struggle:flaky_ci/external WARN"]


def test_a_weekly_finding_that_recurs_notes_its_open_issue(tmp_path):
    path = tmp_path / "findings.json"
    src = MemorySource()

    def week(sessions, minutes, label):
        f = _finding(sessions, minutes, label)
        f["evidence"]["note_when_open"] = True
        path.write_text(json.dumps([f]))
        report = run_verify(target="insights", data=DictData(), collectors=[FindingsFile(path)])
        return harvest(report, src, apply=True)

    issue = week(2, 1594, "2026-W47").created[0]
    second = week(2, 779, "2026-W48")
    assert second.summary == {"update": 1} and [i.id for i in second.commented] == [issue.id]
    assert "2026-W48" in src._comments[-1][1] and len(src._issues) == 1
