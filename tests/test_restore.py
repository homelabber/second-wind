import pytest
from conftest import MiB, noise

from second_wind.backup import Cancelled, run_job, select_vms
from second_wind.errors import BackupError
from second_wind.nutanix import Journal, Workspace
from second_wind.restore import replace_vm, restore_vm

OLD, NEW = noise(5 * MiB, 1), noise(5 * MiB, 2)
WHERE = {"advertise_host": "127.0.0.1", "port": 0}


@pytest.fixture
def storage(tmp_path):
    from second_wind.storage import DirectoryStorage

    return DirectoryStorage(tmp_path / "repo")


@pytest.fixture
def vm(mock, prism, repo, job, tmp_path):
    vm = mock.add_vm("web1", [OLD], categories=[{"extId": "c" * 8}], description="shop")
    assert run_job(prism, repo, job, tmp_path / "state")
    mock.data[vm["disks"][0]["backingInfo"]["diskExtId"]] = NEW
    mock.calls.clear()
    return vm


@pytest.fixture
def do(prism, repo, tmp_path):
    def run(action, **kw):
        journal = Journal.new(tmp_path / "state")
        space = Workspace(prism, journal)
        try:
            return action(prism, space, repo, repo.find(repo.backups()[0]["id"]), **WHERE, **kw)
        finally:
            space.cleanup()
            journal.close()

    return run


def names(mock):
    return {v["name"]: v for v in mock.vms.values()}


def test_replace_swaps_and_keeps_the_original(mock, do, vm, tmp_path):
    new_id, kept = do(replace_vm)
    new, old = mock.vms[new_id], mock.vms[vm["extId"]]
    assert new["name"] == "web1" and new["powerState"] == "ON" and mock.disk_bytes(new_id) == [OLD]
    assert new["nics"][0]["backingInfo"]["macAddress"] == "50:6b:8d:00:00:01"
    assert new["categories"] == [{"extId": "c" * 8}] and new["description"] == "shop"
    assert old["name"] == kept and old["powerState"] == "OFF" and mock.disk_bytes(vm["extId"]) == [NEW]
    assert len(old["nics"]) == 1 and mock.deleted_vms and vm["extId"] not in mock.deleted_vms
    assert not mock.images and not list((tmp_path / "state").glob("*"))
    # The original kept running until its replacement had been created.
    assert [m for m, p in mock.calls].index("PUT") > next(
        i for i, (m, p) in enumerate(mock.calls) if p.endswith("/shutdown")
    )
    assert next(i for i, (m, p) in enumerate(mock.calls) if p.endswith("/shutdown")) > next(
        i for i, (m, p) in enumerate(mock.calls) if (m, p) == ("POST", "/vmm/v4.0/ahv/config/vms")
    )


def test_replacing_a_vm_that_is_off_leaves_it_off(mock, do, vm):
    vm["powerState"] = "OFF"
    new_id, _ = do(replace_vm)
    assert mock.vms[new_id]["powerState"] == "OFF"


def test_refused_mac_gets_a_new_one_with_a_warning(mock, do, vm, caplog):
    mock.refuse_mac = True
    new_id, _ = do(replace_vm)
    assert mock.vms[new_id]["nics"][0]["backingInfo"]["macAddress"] == "50:6b:8d:ff:ff:ff"
    assert "DHCP" in caplog.text


def test_guest_that_ignores_shutdown(mock, do, vm):
    mock.ignore_shutdown = True
    with pytest.raises(BackupError, match="did not shut down"):
        do(replace_vm, shutdown_seconds=0.05)
    assert list(names(mock)) == ["web1"] and vm["powerState"] == "ON"
    new_id, _ = do(replace_vm, shutdown_seconds=0.05, force_off=True)
    assert mock.vms[new_id]["name"] == "web1"


@pytest.mark.parametrize("first", range(1, 6))
def test_any_failure_puts_the_original_back(mock, prism, do, vm, first):
    """Fail each request of a replacement in turn; the original must always end up running under its own name.

    Every part takes each fifth request, so that the parts can run side by side.
    """
    do_calls, original_id = [], vm["extId"]
    original_call = prism._call

    def failing(at):
        count = 0

        def call(method, *args, **kw):
            nonlocal count
            count += 1
            if count == at:
                do_calls.append((method, args[1]))
                raise BackupError("the connection broke")
            return original_call(method, *args, **kw)

        return call

    rolled_back = tolerated = 0
    for at in range(first, 200, 5):
        prism._call = failing(at)
        before = len(do_calls)
        try:
            do(replace_vm)
            succeeded = True
        except BackupError:
            succeeded = False
        prism._call = original_call
        if len(do_calls) == before:
            break  # it finished before reaching this request, so every request has had its turn
        if succeeded:  # tolerated: starting the new VM (3 requests), removing the uploaded image (2)
            tolerated += 1
            for i in [i for i in mock.vms if i != original_id]:
                assert mock.vms[i]["name"] == "web1" and len(mock.vms[i]["nics"]) == 1
                del mock.vms[i]
            mock.vms[original_id].update(name="web1", powerState="ON")
            mock.images.clear()
            continue
        current = mock.vms[vm["extId"]]
        assert (current["name"], current["powerState"]) == ("web1", "ON"), do_calls[before:]
        rolled_back += 1
        # A lost reply can leave something behind, but never a second VM under the original's name that runs.
        for other in [v for v in mock.vms.values() if v["extId"] != vm["extId"]]:
            assert other["powerState"] == "OFF" and other["name"] != "web1", do_calls[before:]
            del mock.vms[other["extId"]]
        mock.images.clear()
    # The five tolerated requests follow each other, so each part meets exactly one.
    assert rolled_back > 3 and tolerated == 1, (rolled_back, tolerated)


def test_cancel_at_every_point_puts_the_original_back(mock, do, vm):
    for at in range(1, 100):
        count = 0

        def progress(**_):
            nonlocal count
            count += 1
            if count >= at:  # a cancel stays in force
                raise Cancelled("cancelled")

        try:
            do(replace_vm, progress=progress)
            break
        except BackupError:
            assert list(names(mock)) == ["web1"]
            assert mock.vms[vm["extId"]]["powerState"] == "ON"
    assert at > 5


def test_crash_during_the_swap_is_undone_at_the_next_start(mock, prism, repo, vm, tmp_path):
    journal = Journal.new(tmp_path / "state")
    space = Workspace(prism, journal)
    real = prism.rename_vm

    def crash(vm_id, name):
        real(vm_id, name)
        if name == "web1":
            raise KeyboardInterrupt

    prism.rename_vm = crash
    with pytest.raises(KeyboardInterrupt):
        replace_vm(prism, space, repo, repo.find(repo.backups()[0]["id"]), **WHERE)
    prism.rename_vm = real
    journal._lock.close()  # what the system does when a process dies
    assert mock.vms[vm["extId"]]["powerState"] == "OFF"
    # The original isn't mistaken for a temporary copy meanwhile.
    assert vm["extId"] not in Journal.all_ids(tmp_path / "state")
    for j in Journal.abandoned(tmp_path / "state"):
        assert Workspace(prism, j).cleanup() == 0
        j.close()
    assert list(names(mock)) == ["web1"] and mock.vms[vm["extId"]]["powerState"] == "ON"


def test_original_gone(mock, do, vm):
    del mock.vms[vm["extId"]]
    with pytest.raises(BackupError, match="no longer exists"):
        do(replace_vm)


@pytest.mark.parametrize(
    "network,keep,mac,subnet",
    [
        ("none", False, None, None),
        ("original", True, "50:6b:8d:00:00:01", "same"),
        ("original", False, None, "same"),
        ("pick", False, None, "Lab"),
    ],
)
def test_network_choices(mock, do, vm, network, keep, mac, subnet):
    lab = mock.subnets[1]["extId"]
    new = mock.vms[
        do(restore_vm, name="copy", network=lab if network == "pick" else network, keep_mac=keep, power_on=True)
    ]
    assert new["powerState"] == "ON"
    cards = new.get("nics") or []
    if network == "none":
        assert not cards
        return
    assert cards[0]["backingInfo"].get("macAddress") == mac
    assert cards[0]["networkInfo"]["subnet"]["extId"] == (
        lab if subnet == "Lab" else vm["nics"][0]["networkInfo"]["subnet"]["extId"]
    )


def test_restored_vm_that_will_not_start_is_still_restored(mock, do, vm, caplog):
    mock.fail_on = ("POST", "power-on")
    assert mock.vms[do(restore_vm, name="copy", power_on=True)]["name"] == "copy"
    assert "could not be started" in caplog.text


def test_wildcard_jobs_skip_the_kept_original(mock, prism, do, vm):
    new_id, kept = do(replace_vm)
    chosen, missing = select_vms(prism.vms(), ["web*"], set())
    assert [v["extId"] for v in chosen] == [new_id] and not missing
    assert [v["name"] for v in select_vms(prism.vms(), [kept], set())[0]] == [kept]


@pytest.mark.parametrize("kept_deleted", [False, True])
def test_replacing_twice_targets_the_vm_in_use(mock, do, vm, kept_deleted):
    first, kept = do(replace_vm)
    if kept_deleted:
        del mock.vms[vm["extId"]]
    # The same, older backup still names the first VM as its source.
    mock.vms[first]["description"] = "in use"
    second, _ = do(replace_vm)
    assert mock.vms[second]["name"] == "web1" and mock.vms[second]["powerState"] == "ON"
    assert mock.vms[first]["description"] == "in use" and mock.vms[first]["powerState"] == "OFF"
    assert "before-restore" in mock.vms[first]["name"]
    assert kept_deleted or mock.vms[vm["extId"]]["name"] == kept


FULL = {
    "isBrandingEnabled": False,
    "bootConfig": {"$objectType": "vmm.v4.ahv.config.LegacyBoot", "bootOrder": ["DISK"]},
}


@pytest.mark.parametrize(
    ("culprit", "lacks"),
    [
        (lambda s: "isBrandingEnabled" in s, "and special CPU, memory and console settings,"),
        (lambda s: "bootOrder" in s["bootConfig"], "and the boot order,"),
        (lambda s: "storageContainer" in s["disks"][0]["backingInfo"], "Nutanix chose the storage container"),
    ],
)
@pytest.mark.parametrize("how", ["new", "test", "replace"])
def test_a_refused_vm_is_created_with_fewer_settings(mock, do, vm, tmp_path, caplog, culprit, lacks, how, monkeypatch):
    import logging

    from second_wind import restore

    caplog.set_level(logging.INFO)
    real = restore.vm_spec
    monkeypatch.setattr(restore, "vm_spec", lambda *a: real(*a) | FULL)
    mock.specs.clear()
    mock.refuse_vm = culprit
    if how == "replace":
        new_id, _ = do(replace_vm)
        assert mock.disk_bytes(new_id) == [OLD]
    else:
        new_id = do(restore_vm, name="copy", temporary=how == "test")
        assert (new_id in mock.vms) == (how == "new")
    assert lacks in caplog.text and "VMM-1, what=thing" in caplog.text and "The request was" in caplog.text
    assert mock.specs[-1]["bootConfig"]["$objectType"] == "vmm.v4.ahv.config.LegacyBoot"
    assert not mock.images and not list((tmp_path / "state").glob("*"))


def test_a_vm_nutanix_never_accepts_fails_with_the_first_reason(mock, do, vm):
    mock.specs.clear()
    mock.refuse_vm = lambda spec: True
    with pytest.raises(BackupError, match="internal error.*no such thing here"):
        do(restore_vm, name="copy")
    assert 2 <= len(mock.specs) <= 4 and list(mock.vms) == [vm["extId"]] and not mock.images
    mock.specs.clear()
    with pytest.raises(BackupError):
        do(restore_vm, name="copy", container_id="c" * 8)
    assert all(d["backingInfo"]["storageContainer"] == {"extId": "c" * 8} for s in mock.specs for d in s["disks"])


@pytest.mark.parametrize("rel", ["vmm:ahv:config:vm", "", "something:else"])
@pytest.mark.parametrize("how", ["new", "test", "replace"])
def test_the_created_vm_is_found_however_nutanix_names_it(mock, do, vm, tmp_path, rel, how):
    """On a real cluster the task didn't name the VM as documented, and the VM was left behind."""
    other = mock.add_vm("web1-restoring", [OLD])  # left from earlier; must never be taken for the new one
    mock.vm_rel = rel
    if how == "replace":
        new_id, _ = do(replace_vm)
        assert mock.vms[new_id]["name"] == "web1"
    else:
        new_id = do(restore_vm, name="copy", temporary=how == "test")
        assert (new_id in mock.vms) == (how == "new")
    assert new_id != other["extId"] and other["extId"] in mock.vms
    assert len(mock.vms) == (2 if how == "test" else 3)
    assert not mock.images and not list((tmp_path / "state").glob("*"))
