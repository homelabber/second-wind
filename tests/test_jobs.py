"""How jobs run: several VMs at once, retries, categories, schedules, limits, restore tests and reports."""

import logging
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from conftest import MiB, noise
from test_web import ready, service, web  # noqa: F401 - fixtures

from second_wind import backup, limits, trials
from second_wind.activities import Scheduler, latest_due, next_due
from second_wind.backup import Cancelled, run_job, stop_time
from second_wind.config import SettingsError, check_limits, check_schedule
from second_wind.limits import Throttle, in_hours
from second_wind.nutanix import Journal, Workspace
from second_wind.report import Space, overdue, weekly
from second_wind.trials import choose

ALL = [0, 1, 2, 3, 4, 5, 6]


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(backup, "RETRY_SECONDS", 0.05)


def test_vms_are_backed_up_side_by_side(mock, prism, repo, job, tmp_path):
    vms = [mock.add_vm(f"web{i}", [noise(5 * MiB, i % 2)]) for i in range(6)]
    seen, peak, lock = [], [0], threading.Lock()
    busy = [0]
    real = backup.backup_vm

    def watched(*a, **k):
        with lock:
            busy[0] += 1
            peak[0] = max(peak[0], busy[0])
        try:
            time.sleep(0.05)
            return real(*a, **k)
        finally:
            with lock:
                busy[0] -= 1

    backup.backup_vm = watched
    try:
        assert run_job(prism, repo, replace(job, vms_at_once=3), tmp_path / "s", lambda **p: seen.append(p))
    finally:
        backup.backup_vm = real
    assert peak[0] == 3
    assert {b["vm_name"] for b in repo.backups()} == {v["name"] for v in vms}
    assert repo.verify(repo.backups())[1:] == ({}, [])
    together = [p["at_once"] for p in seen if p.get("at_once")]
    assert together and all(2 <= len(t) <= 3 for t in together) and seen[-1].get("at_once", []) == []
    assert len(mock.vms) == 6 and not mock.images


def test_cancelling_stops_all_and_leaves_nothing(mock, prism, repo, job, tmp_path):
    for i in range(6):
        mock.add_vm(f"web{i}", [noise(9 * MiB, i)])
    reports = []

    def progress(**p):
        reports.append(p)
        if len(reports) > 25:
            raise Cancelled("cancelled")

    with pytest.raises(Cancelled):
        run_job(prism, repo, replace(job, vms_at_once=4), tmp_path / "s", progress)
    assert len(mock.vms) == 6 and not mock.images and not mock.rps
    assert not list((tmp_path / "s").glob("run-*"))


def test_a_failed_vm_is_tried_again(mock, prism, repo, job, tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    good, bad = mock.add_vm("web1", [noise(MiB)]), mock.add_vm("web2", [noise(MiB, 2)])
    calls, real = [], prism.create_recovery_point

    def create(vm_id, *a):
        calls.append(vm_id)
        if vm_id == bad["extId"] and calls.count(vm_id) < 3:
            return mock.task("FAILED", error="internal error")
        return real(vm_id, *a)

    monkeypatch.setattr(prism, "create_recovery_point", create)
    assert not run_job(prism, repo, replace(job, retries=1), tmp_path / "s")
    assert "web2: backup FAILED" in caplog.text and calls == [good["extId"], bad["extId"], bad["extId"]]
    caplog.clear()
    calls.clear()
    assert run_job(prism, repo, replace(job, retries=2), tmp_path / "s")
    assert "FAILED" not in caplog.text and "tried again: Nutanix task" in caplog.text
    assert calls.count(good["extId"]) == 1  # the others aren't repeated


def test_an_unexpected_error_in_one_vm_does_not_stop_the_others(mock, prism, repo, job, tmp_path, monkeypatch):
    mock.add_vm("web1", [noise(MiB)])
    mock.add_vm("web2", [noise(MiB, 2)])
    real = backup.backup_vm

    def odd(prism, space, repo, vm_id, *a):
        if mock.vms[vm_id]["name"] == "web1":
            raise ZeroDivisionError("odd")
        return real(prism, space, repo, vm_id, *a)

    monkeypatch.setattr(backup, "backup_vm", odd)
    assert not run_job(prism, repo, replace(job, vms_at_once=2), tmp_path / "s")
    assert [b["vm_name"] for b in repo.backups()] == ["web2"]


def test_no_more_vms_after_the_backup_window(mock, prism, repo, job, tmp_path, monkeypatch, caplog):
    for i in range(3):
        mock.add_vm(f"web{i}", [noise(MiB, i)])
    job = replace(job, stop_at="06:00")
    clock = [datetime(2026, 1, 5, 5, 0)]
    real_stop = backup.stop_time
    monkeypatch.setattr(backup, "stop_time", lambda at, now: real_stop(at, clock[0]))

    class Now(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) if tz else clock[0]

    monkeypatch.setattr(backup, "datetime", Now)
    real = backup.backup_vm

    def slow(*a, **k):
        clock[0] += timedelta(minutes=40)
        return real(*a, **k)

    monkeypatch.setattr(backup, "backup_vm", slow)
    assert not run_job(prism, repo, job, tmp_path / "s")
    assert "window ended: web2" in caplog.text
    assert [b["vm_name"] for b in repo.backups()] == ["web0", "web1"]
    clock[0] = datetime(2026, 1, 6, 5, 30)
    assert not run_job(prism, repo, job, tmp_path / "s")
    assert repo.backups()[-1]["vm_name"] == "web2"  # was left out, so it goes first


def test_stop_time():
    now = datetime(2026, 1, 5, 22, 0)
    assert stop_time("", now) is None
    assert stop_time("06:00", now) == datetime(2026, 1, 6, 6, 0) and stop_time("23:30", now).day == 5
    assert stop_time("22:00", now) == datetime(2026, 1, 6, 22, 0)


def test_vms_by_category(mock, prism, repo, job, tmp_path, caplog):
    gold = {"id": "cat-1", "name": "Backup: Gold"}
    mock.add_vm("a", [noise(MiB)], categories=[{"extId": "cat-1"}])
    mock.add_vm("b", [noise(MiB, 2)], categories=[{"extId": "cat-2"}])
    mock.add_vm("c-before-restore-20260101-0000", [noise(MiB, 3)], categories=[{"extId": "cat-1"}])
    mock.add_vm("web1", [noise(MiB, 4)])
    job = replace(job, categories=[gold], retention={"last": 1})
    assert run_job(prism, repo, job, tmp_path / "s") and run_job(prism, repo, job, tmp_path / "s")
    assert [b["vm_name"] for b in repo.backups()] == ["a", "web1"]  # one each, so retention covers both
    assert not run_job(prism, repo, replace(job, categories=[{"id": "gone", "name": "Old: X"}]), tmp_path / "s")
    assert "no VM matches category Old: X" in caplog.text


def test_choosing_categories_in_the_pages(ready, mock):  # noqa: F811
    mock.categories = [{"extId": "c1", "key": "Env", "value": "Prod"}, {"extId": "c0", "key": "App", "value": "SQL"}]
    assert ready("GET", "categories") == [{"id": "c0", "name": "App: SQL"}, {"id": "c1", "name": "Env: Prod"}]
    mock.add_vm("sql", [noise(MiB)], categories=[{"extId": "c0"}])
    form = {"name": "Cat", "vms": [], "repository": ready.repo, "categories": [{"id": "c0", "name": "App: SQL"}]}
    job = ready("POST", "jobs", form)["id"]
    assert [v["jobs"] for v in ready("GET", "vms?fresh") if v["name"] == "sql"] == [[job]]
    for bad in ({"categories": []}, {"categories": ["x"]}, {"categories": "x"}, {"vms_at_once": 9}, {"retries": -1}):
        ready("POST", "jobs", form | {"name": "Bad"} | bad, 400)
    ready("POST", "jobs", form | {"name": "Bad", "stop_at": "6"}, 400)


def test_logs_of_parallel_vms_stay_with_their_activity(ready, mock):  # noqa: F811
    for i in range(3):
        mock.add_vm(f"app{i}", [noise(MiB, i)])
    form = {"name": "Apps", "vms": ["app*"], "repository": ready.repo, "vms_at_once": 3}
    job = ready("POST", "jobs", form)["id"]
    a = ready.finish(ready("POST", f"jobs/{job}/run", status=202))
    text = "\n".join(x["text"] for x in a["log"])
    assert a["status"] == "success" and all(f"app{i}: done" in text for i in range(3))


def test_two_jobs_on_one_storage_wait_for_each_other(ready):  # noqa: F811
    repo = ready.service.repo(ready.repo)
    with repo.lock("test"):
        a = ready("POST", f"jobs/{ready.job}/run", status=202)
        for _ in range(500):
            now = ready("GET", f"activities/{a['id']}")
            if "Waiting for other work" in str(now.get("progress")):
                break
            time.sleep(0.01)
        else:
            raise AssertionError(now)
    assert ready.finish(a)["status"] == "success"


def test_schedules_with_several_runs_a_day():
    s = check_schedule({"time": "13:30", "days": [0, 1], "every": 6})
    monday = datetime(2026, 1, 5)
    times, at = [], monday - timedelta(minutes=1)
    for _ in range(9):
        at = next_due(s, at)
        times.append(at)
    assert [t.hour for t in times] == [1, 7, 13, 19] * 2 + [1] and all(t.minute == 30 for t in times)
    assert times[8] == datetime(2026, 1, 12, 1, 30)
    assert latest_due(s, monday + timedelta(hours=1)) == datetime(2025, 12, 30, 19, 30)
    assert latest_due(s, monday + timedelta(hours=8)) == monday.replace(hour=7, minute=30)
    assert check_schedule({"time": "01:00", "days": [3, 3]}) == {"time": "01:00", "days": [3]}
    for bad in (
        None,
        {},
        {"time": "25:00", "days": [1]},
        {"time": "01:00", "days": [True]},
        {"time": "01:00", "days": []},
    ):
        with pytest.raises(SettingsError):
            check_schedule(bad)
    with pytest.raises(SettingsError):
        check_schedule({"time": "01:00", "days": [1], "every": 5})


def test_the_scheduler_starts_other_work_too(tmp_path):
    started, plan = [], {"now": None}
    settings = type("S", (), {"get": lambda self, k: {}})()
    s = Scheduler(settings, None, tmp_path, {"tests": (lambda: plan["now"], started.append)})
    s.tick(datetime(2026, 1, 5, 7))
    plan["now"] = {"time": "08:00", "days": ALL}
    s.tick(datetime(2026, 1, 5, 7))
    assert not started
    s.tick(datetime(2026, 1, 5, 9))
    s.tick(datetime(2026, 1, 5, 10))
    assert started == ["schedule"]


def test_the_speed_limit(monkeypatch):
    cfg = {"mbps": 10, "start": "", "end": ""}
    now, slept = [100.0], []

    class Time:
        monotonic = staticmethod(lambda: now[0])

        @staticmethod
        def sleep(s):
            slept.append(round(s, 3))
            now[0] += s

    monkeypatch.setattr(limits, "time", Time)
    t = Throttle(lambda: cfg)
    for _ in range(4):
        t(5 * MiB)
    assert slept == [0, 0.5, 0.5, 0.5]
    now[0] += 100  # time nobody used isn't saved up
    slept.clear()
    t(5 * MiB)
    t(5 * MiB)
    assert slept == [0, 0.5]
    cfg["mbps"] = 0
    t(10**12)
    assert len(slept) == 2
    assert in_hours("08:00", "18:00", "08:00") and not in_hours("08:00", "18:00", "18:00")
    assert (
        in_hours("22:00", "06:00", "23:00")
        and in_hours("22:00", "06:00", "05:59")
        and not in_hours("22:00", "06:00", "12:00")
    )
    assert check_limits({"mbps": 5, "start": "", "end": "09:00"}) == {"mbps": 5, "start": "", "end": ""}
    for bad in ({"mbps": -1}, {"mbps": 5, "start": "08:00"}, {"mbps": 5, "start": "08:00", "end": "08:00"}, {}):
        with pytest.raises(SettingsError):
            check_limits(bad)


def test_backups_ask_the_speed_limit(ready):  # noqa: F811
    asked = []
    ready.service.throttle = asked.append
    ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert sum(asked) >= 9 * MiB


# --- restore tests -----------------------------------------------------------


@pytest.fixture
def tested(ready, monkeypatch):  # noqa: F811
    """One backup, and tests that only take a moment."""
    ready.service.settings.change(lambda d: d["tests"].update(minutes=0.001))
    assert ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))["status"] == "success"
    return ready


def result(client):
    a = client.finish(client("POST", "tests/run", status=202))
    [test] = client.service.tests.all().values()
    return a, test


def test_a_restore_test_starts_a_vm_and_removes_it(tested, mock):
    a, test = result(tested)
    assert a["status"] == "success" and "started and read 488 MB" in a["message"] and test["ok"] is True
    assert a["title"] == "web1"
    assert [v["name"] for v in mock.vms.values()] == ["web1"] and not mock.images
    restored = [c for c in mock.calls if c[1].endswith("/$actions/power-on")]
    assert len(restored) == 1 and len(mock.deleted_vms) == 2  # the backup's copy, and the test
    row = tested("GET", "report")["vms"][0]
    assert row["test"]["ok"] is True and not row["overdue"]


def test_what_a_restore_test_can_find(tested, mock):
    mock.read_kb = 900
    a, test = result(tested)
    assert a["status"] == "warning" and test["ok"] is None and "may not have started" in test["text"]
    mock.read_kb = None
    a, test = result(tested)
    assert a["status"] == "success" and test["ok"] is None and "could not be measured" in test["text"]
    mock.fail_on = ("GET", "ahv/stats")
    assert result(tested)[1]["ok"] is None
    mock.fail_on, mock.dies = None, True
    a, test = result(tested)
    assert a["status"] == "failed" and test["ok"] is False and "did not keep running" in test["text"]
    assert [v["name"] for v in mock.vms.values()] == ["web1"] and not mock.images


def test_a_damaged_backup_fails_its_test(tested, mock, tmp_path):
    next(p for p in (tmp_path / "nas" / "chunks").rglob("*") if p.is_file()).write_bytes(b"x")
    a, test = result(tested)
    assert a["status"] == "failed" and test["ok"] is False
    assert [v["name"] for v in mock.vms.values()] == ["web1"]


def test_the_test_vm_is_removed_after_a_crash(mock, prism, tmp_path):
    running = mock.add_vm("second-wind-test-x", [noise(MiB)])  # powered on
    other = mock.add_vm("web1", [noise(MiB)])
    Journal.new(tmp_path).add("test_vm", running["extId"])
    [journal] = Journal.abandoned(tmp_path)
    assert Workspace(prism, journal).cleanup() == 0
    assert list(mock.vms) == [other["extId"]]


def test_a_real_restore_goes_first(tested, mock):
    tested.service.settings.change(lambda d: d["tests"].update(minutes=60))
    test = tested("POST", "tests/run", status=202)
    for _ in range(1000):
        if "Waiting for the test VM" in str(tested("GET", f"activities/{test['id']}").get("progress")):
            break
        time.sleep(0.01)
    tested("POST", "tests/run", status=400)
    [b] = tested("GET", "backups")["backups"]
    a = tested("POST", f"repositories/{tested.repo}/backups/{b['id']}/restore", {"name": "back"}, 202)
    assert tested.finish(a)["status"] == "success"
    assert tested.finish(test)["status"] == "cancelled" and not tested.service.tests.all()
    assert sorted(v["name"] for v in mock.vms.values()) == ["back", "web1"]


def test_which_backup_is_tested_next():
    def b(vm, created, size=1, trusted=True):
        return (
            "r",
            {"vm_id": vm, "vm_name": vm, "created": created, "trusted": trusted, "disks": [{"disk_size": size}]},
        )

    found = [b("a", "1"), b("a", "2"), b("b", "1"), b("c", "1", size=99), b("d", "9", trusted=False)]
    assert choose(found, {}, 10)[1]["vm_name"] == "a" and choose(found, {}, 10)[1]["created"] == "2"
    assert choose(found, {"a": {"time": "2026"}}, 10)[1]["vm_name"] == "b"
    assert choose(found, {"a": {"time": "2025"}, "b": {"time": "2026"}}, 10)[1]["vm_name"] == "a"
    assert choose([found[3]], {}, 10) is None


def test_settings_of_restore_tests(ready):  # noqa: F811
    assert "no backup to test" in ready.finish(ready("POST", "tests/run", status=202))["message"]
    form = {"on": True, "schedule": {"time": "09:00", "days": [6]}, "max_gb": 100, "minutes": 5}
    ready("PUT", "tests", form)
    assert ready("GET", "overview")["tests"]["schedule"]["days"] == [6]
    for bad in ({"schedule": None}, {"max_gb": 0}, {"minutes": 61}):
        ready("PUT", "tests", form | bad, 400)
    ready("PUT", "tests", {"on": False})
    assert ready("GET", "overview")["tests"]["schedule"] is None


# --- reports -------------------------------------------------------------------


def test_storage_that_is_getting_full(tmp_path):
    s, G = Space(tmp_path), 2**30
    assert s.outlook("r") is None and s.problem("r", "NAS") == ""
    s.add("r", None)
    for day in range(1, 11):
        s.add("r", ((1000 - 50 * day) * G, 1000 * G), f"2026-01-{day:02}")
    s.add("r", (500 * G, 1000 * G), "2026-01-10")  # a second look on the same day
    assert len(s.all()["r"]) == 10 and s.outlook("r")["days_left"] == 10
    assert "full in 10 days" in s.problem("r", "NAS")
    s.add("r", (1500 * G, 2000 * G), "2026-01-11")  # enlarged, so what was seen before says nothing
    assert s.outlook("r")["days_left"] is None
    s.add("q", (50 * G, 1000 * G), "2026-01-01")
    assert "less than 10%" in s.problem("q", "NAS") and s.outlook("q")["days_left"] is None


def test_overdue_and_the_weekly_message(ready, mock, monkeypatch):  # noqa: F811
    daily = [{"time": "01:00", "days": ALL}]
    now = datetime(2026, 1, 5, 18, 0)
    ago = lambda h: (now - timedelta(hours=h)).astimezone(UTC).isoformat()  # noqa: E731
    assert not overdue(ago(16), daily, now) and overdue(ago(20), daily, now) and overdue("", daily, now)
    assert not overdue(ago(20), daily, now.replace(hour=2)) and not overdue("", [], now)

    mock.add_vm("lonely", [noise(MiB)])
    ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    r = ready("GET", "report")
    lines = weekly(r["vms"], r["storages"])
    assert lines[0] == "1 of 2 VMs were backed up in the last 7 days" and "In no job: lonely" in lines
    assert any(x.startswith("NAS:") and "GiB free" in x for x in lines)
    told = []
    monkeypatch.setattr(ready.service.alerts, "tell", lambda *a: told.append(a))
    ready.service.send_report()
    assert told[0][0] == "Weekly report" and lines[0] in told[0]
    assert ready.service._report_schedule() is None
    ready.service.settings.change(lambda d: d["alerts"].update(report=True))
    assert ready.service._report_schedule()["days"] == [0]
    assert 100 * MiB > trials.STARTED


def test_reading_is_measured_by_speed_as_well(prism, monkeypatch):
    def answer(stats):
        reply = type("R", (), {"json": lambda self: {"data": {"stats": stats}}})()
        monkeypatch.setattr(prism, "_call", lambda *a, **k: reply)
        return prism.read_by_vm("x", datetime.now(UTC))

    assert answer([{"controllerReadIoBandwidthKbps": n} for n in (100, -1, 200)]) == 9000 * 1024
    assert answer([{"controllerReadIoBandwidthKbps": 1, "controllerTotalReadIoSizeKb": 500}]) == 500 * 1024
    assert answer([{"timestamp": "x"}]) is None and answer(None) is None
