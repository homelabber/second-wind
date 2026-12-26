"""Prism Central is a VM that Nutanix refuses to back up. It is left out, but nothing else ever is."""

import logging
from dataclasses import replace

import pytest
from conftest import noise
from test_web import ready, service, web  # noqa: F401 - fixtures

from second_wind import backup
from second_wind.backup import refused_as_itself, run_job
from second_wind.report import vm_rows

SIZE = 2**20
INTERNAL = "Failed to perform the operation due to an internal error."
NIC = {"networkInfo": {"ipv4Info": {"learnedIpAddresses": [{"value": "10.0.0.9"}]}}}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(backup, "RETRY_SECONDS", 0)


def add_central(mock, name="web-pc", **extra):
    vm = mock.add_vm(name, [noise(SIZE)], **extra)
    mock.refuse_points[vm["extId"]] = INTERNAL
    return vm


def asked(mock):
    return sum(call == ("POST", "/dataprotection/v4.0/config/recovery-points") for call in mock.calls)


def test_named_by_prism_central(mock, prism, repo, job, tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mock.add_vm("web1", [noise(SIZE)])
    mock.central = {"nodeExtIds": [add_central(mock)["extId"]]}
    assert run_job(prism, repo, job, tmp_path / "state")
    assert [b["vm_name"] for b in repo.backups()] == ["web1"] and asked(mock) == 1
    assert "Skipping web-pc: it is Prism Central itself" in caplog.text


def test_known_by_address_and_refused(mock, prism, repo, job, tmp_path, caplog):
    mock.add_vm("web1", [noise(SIZE)], nics=[])
    add_central(mock)
    mock.central = {"network": {"externalAddress": {"ipv4": {"value": "10.0.0.9"}}}}
    assert run_job(prism, repo, replace(job, retries=2), tmp_path / "state")
    assert [b["vm_name"] for b in repo.backups()] == ["web1"]
    assert asked(mock) == 2  # tried once, without retries
    assert "web-pc: not backed up, because it is Prism Central" in caplog.text


def test_a_vm_can_not_dodge_backups_with_that_address(mock, prism, repo, job, tmp_path):
    mock.add_vm("web1", [noise(SIZE)])  # its guest took the address
    mock.central = {"network": {"externalAddress": {"ipv4": {"value": "10.0.0.9"}}}}
    assert run_job(prism, repo, job, tmp_path / "state")
    assert len(repo.backups()) == 1
    mock.fail_restore = 99  # another failure is still one
    assert not run_job(prism, repo, job, tmp_path / "state")


def test_other_refusals_still_fail(mock, prism, repo, job, tmp_path):
    add_central(mock)  # nothing says that it is Prism Central
    assert not run_job(prism, repo, replace(job, retries=2), tmp_path / "state") and asked(mock) == 3


@pytest.mark.parametrize("central", [{}, {"nodeExtIds": True}])
def test_a_job_with_nothing_else_fails(mock, prism, repo, job, tmp_path, central):
    vm = add_central(mock)
    mock.central = (
        {"nodeExtIds": [vm["extId"]]} if central else {"network": {"externalAddress": {"ipv4": {"value": "10.0.0.9"}}}}
    )
    assert not run_job(prism, repo, job, tmp_path / "state")


def test_without_permission_to_ask(mock, prism, repo, job, tmp_path):
    mock.add_vm("web1", [noise(SIZE)])
    mock.fail_on = ("GET", "domain-managers")
    assert run_job(prism, repo, job, tmp_path / "state") and len(repo.backups()) == 1


def test_addresses(mock, prism):
    vm = {"extId": "a", "nics": [{"nicNetworkInfo": NIC["networkInfo"]}, {}, {"networkInfo": None}]}
    fixed = {"extId": "b", "nics": [{"networkInfo": {"ipv4Config": {"ipAddress": {"value": "127.0.0.1"}}}}]}
    mock.central = {"network": {"externalAddress": {"ipv4": {"value": "10.0.0.9"}}}}
    found = prism.mark_itself([vm, fixed, {"extId": "c"}, {"extId": "d", "nics": None}])
    assert [v["itself"] for v in found] == ["maybe", "maybe", "", ""]  # b has the address we connect to


def test_what_nutanix_says():
    said = "Nutanix task CreateRecoveryPoint failed: Action not permitted on a Prism Central VM"
    assert refused_as_itself({"itself": ""}, said)
    assert not refused_as_itself({"itself": "maybe"}, "the download was cut short")


def test_pages(ready, mock):
    central = add_central(mock, "central", nics=[])
    mock.central = {"nodeExtIds": [central["extId"]]}
    shown = {v["name"]: v["itself"] for v in ready("GET", "vms?fresh")}
    assert shown.pop("central") == "yes" and set(shown.values()) == {""}
    assert "central" not in [v["name"] for v in ready("GET", "report")["vms"]]


def test_the_report_only_hides_what_is_certain():
    vm = {"extId": "a", "name": "db", "itself": "maybe"}
    j = {"name": "Nightly", "vms": ["db"], "schedule": None}
    assert len(vm_rows([vm], {"j": j}, [], {})) == 1  # in a job, so it stays visible
    assert vm_rows([vm], {}, [], {}) == vm_rows([vm | {"itself": "yes"}], {"j": j}, [], {}) == []


def test_a_name_can_not_pass_for_a_refusal():
    vm = {"name": "action not permitted on a Prism Central VM"}
    assert not refused_as_itself(vm, f"{vm['name']}: the connection was lost")
    assert refused_as_itself(vm, "task CreateRecoveryPoint failed: action not permitted on a Prism Central VM")
