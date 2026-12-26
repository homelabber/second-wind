import struct

import pytest
from conftest import MiB, noise

from second_wind.backup import run_job
from second_wind.errors import BackupError
from second_wind.nutanix import Journal, Workspace
from second_wind.repository import chunk_name
from second_wind.restore import restore_vm


def assert_clean(mock, tmp_path, *vms):
    assert set(mock.vms) == {v["extId"] for v in vms}
    assert not mock.images and not mock.rps
    assert not list((tmp_path / "state").glob("*"))


def restore(prism, repo, tmp_path, **kw):
    journal = Journal.new(tmp_path / "state")
    space = Workspace(prism, journal)
    try:
        backup = repo.find(repo.backups()[-1]["id"])
        return restore_vm(prism, space, repo, backup, advertise_host="127.0.0.1", port=0, **({"name": "copy"} | kw))
    finally:
        space.cleanup()
        journal.close()


def test_backup_then_restore_is_identical(mock, prism, repo, job, tmp_path):
    disks = [noise(9 * MiB + 512), bytes(5 * MiB) + noise(MiB) + bytes(6 * MiB)]
    vm = mock.add_vm("web1", disks)
    other = mock.add_vm("db1", [noise(MiB, 9)])
    assert run_job(prism, repo, job, tmp_path / "state")
    assert_clean(mock, tmp_path, vm, other)
    assert vm["extId"] not in mock.deleted_vms
    assert [b["vm_name"] for b in repo.backups()] == ["web1"]

    new = restore(prism, repo, tmp_path)
    assert mock.disk_bytes(new) == disks
    assert mock.vms[new]["powerState"] == "OFF"
    assert "nics" not in mock.vms[new]
    assert mock.vms[new]["numSockets"] == 2
    assert not mock.images

    kept = restore(prism, repo, tmp_path, name="copy2", network="original", keep_mac=True)
    assert mock.vms[kept]["nics"][0]["backingInfo"]["macAddress"] == "50:6b:8d:00:00:01"
    with pytest.raises(BackupError, match="already exists"):
        restore(prism, repo, tmp_path, name="web1")


def test_uefi_boot_settings_survive(mock, prism, repo, job, tmp_path):
    mock.add_vm(
        "web1",
        [noise(MiB)],
        machineType="Q35",
        vtpmConfig={"isVtpmEnabled": True, "version": "2.0"},
        bootConfig={
            "$objectType": "vmm.v4.ahv.config.UefiBoot",
            "isSecureBootEnabled": True,
            "nvramDevice": {"backingStorageInfo": {"diskExtId": "x"}},
            "bootDevice": {
                "$objectType": "vmm.v4.ahv.config.BootDeviceDisk",
                "diskAddress": {"busType": "SCSI", "index": 0},
            },
        },
    )
    assert run_job(prism, repo, job, tmp_path / "state")
    assert "vTPM" in repo.backups()[0]["warnings"][0]
    boot = mock.vms[restore(prism, repo, tmp_path)]["bootConfig"]
    assert boot["isSecureBootEnabled"] and boot["bootDevice"]["diskAddress"]["index"] == 0


def test_second_backup_stores_only_changes(mock, prism, repo, job, tmp_path):
    content = noise(40 * MiB)
    vm = mock.add_vm("web1", [content])
    assert run_job(prism, repo, job, tmp_path / "state")
    changed = content[: 10 * MiB] + b"changed" + content[10 * MiB + 7 :]
    mock.data[vm["disks"][0]["backingInfo"]["diskExtId"]] = changed
    assert run_job(prism, repo, job, tmp_path / "state")
    first, second = repo.backups()
    assert first["written"] >= 40 * MiB and 0 < second["written"] < 5 * MiB
    assert mock.disk_bytes(restore(prism, repo, tmp_path)) == [changed]


def test_interrupted_download_and_lost_replies_are_retried(mock, prism, repo, job, tmp_path):
    vm = mock.add_vm("web1", [noise(9 * MiB)])
    mock.drop_downloads = 1
    mock.fail_next = ["POST", "POST", "POST", "DELETE", "DELETE", "GET"]
    assert run_job(prism, repo, job, tmp_path / "state")
    assert_clean(mock, tmp_path, vm)  # a retried POST must not create a second object
    assert repo.verify(repo.backups())[1:] == ({}, [])


@pytest.mark.parametrize("fault", ["fail_restore", "drop_downloads", "copy_on", "short_image"])
def test_failure_leaves_no_backup_and_no_leftovers(mock, prism, repo, job, tmp_path, fault):
    vm = mock.add_vm("web1", [noise(9 * MiB)])
    if fault == "copy_on":
        mock.copy_power = "ON"
    elif fault == "short_image":
        mock.truncate_to = 5 * MiB
    else:
        setattr(mock, fault, 99)
    assert not run_job(prism, repo, job, tmp_path / "state")
    assert repo.backups() == []
    assert vm["extId"] in mock.vms
    if fault == "copy_on":  # a running VM is never deleted, only reported and remembered
        assert mock.deleted_vms == [] and Journal.all_ids(tmp_path / "state")
    else:
        assert_clean(mock, tmp_path, vm)


def test_one_bad_vm_does_not_stop_the_others(mock, prism, repo, job, tmp_path):
    mock.add_vm("web1", [noise(MiB)])
    mock.data.clear()  # web1's disk can't be read
    mock.add_vm("web2", [noise(MiB)])
    assert not run_job(prism, repo, job, tmp_path / "state")
    assert [b["vm_name"] for b in repo.backups()] == ["web2"]


def test_cleanup_after_a_crash_spares_the_original(mock, prism, repo, job, tmp_path):
    vm = mock.add_vm("web1", [noise(MiB)])
    prism.task_timeout = 0.05
    mock.hang_restore = True
    assert not run_job(prism, repo, job, tmp_path / "state")
    assert len(mock.vms) == 2  # the copy, with the same name, is still there
    for t in mock.tasks.values():
        t["status"] = "SUCCEEDED"
    for journal in Journal.abandoned(tmp_path / "state"):
        assert Workspace(prism, journal).cleanup() == 0
        journal.close()
    assert_clean(mock, tmp_path, vm)


def test_volume_groups_are_reported(mock, prism, repo, job, tmp_path):
    vm = mock.add_vm("web1", [noise(MiB)])
    vm["disks"].append(
        {
            "extId": "x",
            "diskAddress": {"busType": "SCSI", "index": 5},
            "backingInfo": {"$objectType": "vmm.v4.ahv.config.ADSFVolumeGroupReference", "volumeGroupExtId": "y"},
        }
    )
    assert run_job(prism, repo, job, tmp_path / "state")
    assert "SCSI.5 is a volume group" in repo.backups()[0]["warnings"][0]


def test_application_consistent(mock, prism, repo, job, tmp_path):
    mock.add_vm("web1", [noise(MiB)])
    job.consistency = "application"
    assert run_job(prism, repo, job, tmp_path / "state")
    assert repo.backups()[0]["consistency"] == "application"


def test_qcow2_images_are_recognised(mock, prism, repo, job, tmp_path):
    vm = mock.add_vm("web1", [b"QFI\xfb" + bytes(20) + struct.pack(">Q", 50 * MiB) + noise(MiB)])
    vm["disks"][0]["backingInfo"]["diskSizeBytes"] = 50 * MiB
    assert run_job(prism, repo, job, tmp_path / "state")
    assert repo.backups()[0]["disks"][0]["format"] == "qcow2"


def test_damaged_block_is_found_repaired_and_never_restored(mock, prism, repo, job, tmp_path):
    content = noise(9 * MiB)
    mock.add_vm("web1", [content])
    assert run_job(prism, repo, job, tmp_path / "state")
    digest = repo.find(repo.backups()[0]["id"])["disks"][0]["chunks"][1]
    repo.storage.write(chunk_name(digest), b"garbage")
    vms = set(mock.vms)
    with pytest.raises(BackupError, match="damaged"):
        restore(prism, repo, tmp_path)
    assert set(mock.vms) == vms and not mock.images
    assert list(repo.verify(repo.backups(), remove_damaged=True)[1]) == [digest]

    repo._known = None
    assert run_job(prism, repo, job, tmp_path / "state")
    assert repo.verify(repo.backups())[2] == []
    assert mock.disk_bytes(restore(prism, repo, tmp_path)) == [content]


def test_more_than_one_page_of_vms(mock, prism):
    for i in range(205):
        mock.add_vm(f"v{i}", [])
    assert len({v["extId"] for v in prism.vms()}) == 205


def test_unmatched_pattern_fails_the_job(mock, prism, repo, job, tmp_path):
    assert not run_job(prism, repo, job, tmp_path / "state")
