"""Restore a backup as a new VM.

Nutanix pulls each disk over HTTP from a small server that runs only
for the duration of the restore, then checks it against the SHA-256 taken at backup time.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .backup import KEPT, names_data_file
from .errors import BackupError
from .nutanix import ApiError, PrismCentral, TaskFailed, Workspace
from .repository import Repository

log = logging.getLogger(__name__)

VM_SETTINGS = (
    "numSockets",
    "numCoresPerSocket",
    "numThreadsPerCore",
    "numNumaNodes",
    "memorySizeBytes",
    "machineType",
    "hardwareClockTimezone",
    "isVcpuHardPinningEnabled",
    "isCpuPassthroughEnabled",
    "isMemoryOvercommitEnabled",
    "isCpuHotplugEnabled",
    "isScsiControllerEnabled",
    "isBrandingEnabled",
    "isVgaConsoleEnabled",
    "enabledCpuFeatures",
)


class DiskServer(ThreadingHTTPServer):
    """Anyone on the network can connect while a restore runs, so there is a limit to how many threads that takes."""

    daemon_threads = True
    AT_ONCE, PER_ADDRESS = 96, 24  # Nutanix opens a few

    def __init__(self, *args):
        self._open: Counter = Counter()
        self._mutex = threading.Lock()
        super().__init__(*args)

    def process_request(self, request, client_address):
        with self._mutex:
            full = self._open.total() >= self.AT_ONCE or self._open[client_address[0]] >= self.PER_ADDRESS
            if not full:
                self._open[client_address[0]] += 1
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._done(client_address)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._done(client_address)

    def _done(self, client_address) -> None:
        with self._mutex:
            self._open[client_address[0]] -= 1
            self._open += Counter()  # drops addresses without connections

    def handle_error(self, request, client_address):
        """Connections that break off are normal."""
        log.debug("disk server: a connection from %s broke off", client_address[0])


@contextmanager
def serve_disks(repo: Repository, backup: dict, port: int, progress=lambda **_: None):
    """Serve the backup's disks under an unguessable path. Yields (port, token, errors)."""
    token, errors = secrets.token_urlsafe(32), []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 20  # until they have shown the token

        def log_message(self, fmt, *args):
            log.debug("disk server: %s", (fmt % args).replace(token, "..."))

        def do_HEAD(self):
            self.do_GET(body=False)

        def do_GET(self, body=True):
            m = re.fullmatch(r"/([^/]+)/(\d+)\.img", self.path)
            if not m or not secrets.compare_digest(m[1].encode(), token.encode()) or int(m[2]) >= len(backup["disks"]):
                self.send_error(404)
                return
            self.connection.settimeout(120)
            disk = backup["disks"][int(m[2])]
            size = disk["size"]
            start, end = 0, size
            rng = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", ""))
            if rng and (rng[1] or rng[2]):
                if rng[1]:
                    start, end = int(rng[1]), min(size, int(rng[2]) + 1) if rng[2] else size
                else:
                    start = max(0, size - int(rng[2]))
                if start >= end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end - 1}/{size}")
            else:
                self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start))
            self.end_headers()
            if not body:
                return
            try:
                for piece in repo.read_disk(disk, start, end):
                    self.wfile.write(piece)
                    start += len(piece)
                    progress(done=start)  # raises if the restore was cancelled
            except (ConnectionError, TimeoutError):
                self.close_connection = True
            except Exception as e:
                # Cut the connection so Nutanix sees a short file, never a wrong one.
                errors.append(str(e))
                self.close_connection = True

    try:
        server = DiskServer(("", port), Handler)
    except OSError as e:
        raise BackupError(f"cannot listen on port {port}: {e}") from e
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1], token, errors
    finally:
        server.shutdown()
        server.server_close()


def _boot_config(boot: dict | None) -> dict | None:
    """The parts of the boot settings Nutanix accepts for a new VM."""
    if not boot:
        return None
    keep = {k: v for k, v in boot.items() if k in ("$objectType", "isSecureBootEnabled", "bootOrder")}
    device = boot.get("bootDevice") or {}
    if device.get("diskAddress"):
        keep["bootDevice"] = {
            "$objectType": device["$objectType"],
            "diskAddress": {k: device["diskAddress"][k] for k in ("busType", "index") if k in device["diskAddress"]},
        }
    return keep


def nics(vm: dict, network: str, keep_mac: bool) -> list[dict]:
    """network: "none", "original", or the id of the subnet every card should join."""
    if network == "none":
        return []
    return [_nic(n, None if network == "original" else network, keep_mac) for n in vm.get("nics") or []]


def _nic(nic: dict, subnet: str | None, keep_mac: bool) -> dict:
    """One network card for the new VM, on its original network or on `subnet`."""
    backing, net = nic.get("backingInfo") or {}, nic.get("networkInfo") or {}
    keys = ("model", "macAddress", "isConnected") if keep_mac else ("model", "isConnected")
    out = {"backingInfo": {k: backing[k] for k in keys if k in backing}}
    if subnet:
        return out | {"networkInfo": {"nicType": "NORMAL_NIC", "subnet": {"extId": subnet}}}
    out |= {"networkInfo": {k: net[k] for k in ("nicType", "vlanMode", "trunkedVlans") if k in net}}
    if net.get("subnet"):
        out["networkInfo"]["subnet"] = {"extId": net["subnet"]["extId"]}
    return out


def vm_spec(
    backup: dict, images: list[str], name: str, cluster_id: str, container_id: str | None, cards: list[dict]
) -> dict:
    """The request for a VM like the backed-up one, with its disks made from `images`."""
    vm = backup["vm"]
    spec = {k: vm[k] for k in VM_SETTINGS if vm.get(k) is not None}
    spec |= {
        "name": name,
        "cluster": {"extId": cluster_id},
        "disks": [],
        "description": f"Restored from backup {backup['id']} of {backup['vm_name']}",
    }
    if boot := _boot_config(vm.get("bootConfig")):
        spec["bootConfig"] = boot
    if (vm.get("vtpmConfig") or {}).get("isVtpmEnabled"):
        spec["vtpmConfig"] = {"isVtpmEnabled": True}
    if cards:
        spec["nics"] = cards
    same_cluster = cluster_id == (vm.get("cluster") or {}).get("extId")
    for disk, image in zip(backup["disks"], images, strict=True):
        info = {
            "$objectType": "vmm.v4.ahv.config.VmDisk",
            "dataSource": {"reference": {"$objectType": "vmm.v4.ahv.config.ImageReference", "imageExtId": image}},
        }
        if container := container_id or (disk["storage_container"] if same_cluster else None):
            info["storageContainer"] = {"extId": container}
        spec["disks"].append(
            {
                "backingInfo": info,
                "diskAddress": {k: disk["address"][k] for k in ("busType", "index") if k in disk["address"]},
            }
        )
    return spec


CONTAINER = "the storage container"
# What a VM can do without, in the order it is given up when Nutanix refuses to create it. A VM that lacks some of this
# is better than none. Never the firmware type, secure boot or vTPM: guests depend on those.
OPTIONAL = (
    (CONTAINER, ("storageContainer",)),  # refused on a real cluster, although it was the original's own
    (
        "special CPU, memory and console settings",
        (
            "numNumaNodes",
            "isVcpuHardPinningEnabled",
            "isCpuPassthroughEnabled",
            "isMemoryOvercommitEnabled",
            "isCpuHotplugEnabled",
            "isScsiControllerEnabled",
            "isBrandingEnabled",
            "isVgaConsoleEnabled",
            "enabledCpuFeatures",
        ),
    ),
    ("the boot order", ("bootDevice", "bootOrder")),
)


def _without(spec: dict, keys: tuple[str, ...]) -> dict:
    """The same request without some settings, wherever they are."""
    slim = {k: v for k, v in spec.items() if k not in keys}
    if "bootConfig" in slim:
        slim["bootConfig"] = {k: v for k, v in slim["bootConfig"].items() if k not in keys}
    slim["disks"] = [
        d | {"backingInfo": {k: v for k, v in d["backingInfo"].items() if k not in keys}} for d in slim["disks"]
    ]
    return slim


def _create(prism: PrismCentral, spec: dict, make, keep_container: bool) -> str:
    """Create the VM with make(spec). If Nutanix refuses, try again with fewer settings: the disks are there."""
    first, given_up = None, []
    name = spec["name"]
    before = {v["extId"] for v in prism.vms() if v["name"] == name}
    for what, keys in (("", ()), *OPTIONAL):
        slim = _without(spec, keys)
        if first and (slim == spec or (keep_container and "storageContainer" in keys)):
            continue
        spec = slim
        if what:
            given_up.append(what)
            log.info("Trying again without %s", " and ".join(given_up))
        try:
            vm_id = make(spec, lambda task: prism.created_vm(task, name, before))
        except (TaskFailed, ApiError) as e:
            if isinstance(e, ApiError) and e.status not in (400, 422):
                raise  # not about the request, or the outcome is unknown
            log.info("Nutanix did not create the VM: %s", e)
            if not first:
                first = e
                log.info("The request was: %s", json.dumps(spec))
            if any(v["name"] == name and v["extId"] not in before for v in prism.vms()):
                raise  # something was created after all, so don't make a second one
            continue
        if given_up == [CONTAINER]:
            log.info("%s was created. Nutanix chose the storage container for its disks", name)
        elif given_up:
            log.warning(
                "%s was created without %s, because Nutanix refused that. Compare it with the original",
                name,
                " and ".join(given_up),
            )
        return vm_id
    raise first


def looks_like_image(start: bytes) -> bool:
    """Whether a raw disk begins like a virtual disk file (qcow2, VMDK, VHD, VHDX, VDI).

    A guest can write such a header to its own disk. If the hypervisor then guesses the format, the header can name
    another file to read data from, which might be one of the host's. So these are never handed to Nutanix.
    """
    return (
        start.startswith((b"QFI\xfb", b"KDMV", b"COWD", b"# Disk DescriptorFile", b"conectix", b"vhdxfile"))
        or start[64:68] == b"\x7f\x10\xda\xbe"
    )


def _check_disks(repo: Repository, backup: dict) -> None:
    """Stop before a disk that is unsafe to hand over. See looks_like_image()."""
    for n, disk in enumerate(backup["disks"], 1):
        start = b"".join(repo.read_disk(disk, 0, 512))
        backing = start[8:16].strip(b"\0") if disk["format"] == "qcow2" else b""
        if (
            backing
            or (disk["format"] == "qcow2" and names_data_file(start))
            or (disk["format"] == "raw" and looks_like_image(start))
        ):
            raise BackupError(
                f"disk {n} starts like a virtual disk file, which Nutanix could misread in an unsafe way. "
                "Download it from the Backups page instead"
            )


def _upload_disks(
    prism: PrismCentral,
    space: Workspace,
    repo: Repository,
    backup: dict,
    cluster_id: str,
    advertise_host: str,
    port: int,
    progress,
) -> list[str]:
    """Have Nutanix fetch every disk from us. Returns the images, in disk order."""
    images = []
    _check_disks(repo, backup)
    with serve_disks(repo, backup, port, progress) as (actual_port, token, errors):
        for i, disk in enumerate(backup["disks"]):
            checksum = disk["sha256"]
            if not checksum:  # only changes were read, so nobody has seen this disk as a whole yet
                sha, done = hashlib.sha256(), 0
                for piece in repo.read_disk(disk):
                    sha.update(piece)
                    done += len(piece)
                    progress(step=f"Checking disk {i + 1} of {len(backup['disks'])}", done=done, total=disk["size"])
                checksum = sha.hexdigest()
            log.info("Sending disk %d of %d (%.1f GiB) to Nutanix", i + 1, len(backup["disks"]), disk["size"] / 2**30)
            progress(step=f"Disk {i + 1} of {len(backup['disks'])}", done=0, total=disk["size"])
            source = {
                "$objectType": "vmm.v4.content.UrlSource",
                "url": f"http://{advertise_host}:{actual_port}/{token}/{i}.img",
            }
            try:
                images.append(
                    space.track(
                        "image",
                        prism.create_image(f"second-wind-restore-{backup['id']}-{i}", source, cluster_id, checksum),
                    )
                )
            except BackupError as e:
                if errors:
                    raise BackupError(f"{e} (cause: {errors[0]})") from e
                raise
    return images


def restore_vm(
    prism: PrismCentral,
    space: Workspace,
    repo: Repository,
    backup: dict,
    *,
    name: str,
    advertise_host: str,
    port: int,
    cluster_id: str | None = None,
    container_id: str | None = None,
    network: str = "none",
    keep_mac: bool = False,
    power_on: bool = False,
    temporary: bool = False,
    progress=lambda **_: None,
) -> str:
    """Create a new VM from a backup. The original VM is never touched. A temporary one is removed at clean-up."""
    cluster_id = cluster_id or (backup["vm"].get("cluster") or {}).get("extId")
    if not cluster_id:
        raise BackupError("the backup doesn't record a cluster; choose one")
    if any(v["name"] == name for v in prism.vms()):
        raise BackupError(f"a VM named {name!r} already exists; choose another name")
    images = _upload_disks(prism, space, repo, backup, cluster_id, advertise_host, port, progress)
    progress(step="Creating the VM", done=0, total=0)
    spec = vm_spec(backup, images, name, cluster_id, container_id, nics(backup["vm"], network, keep_mac))
    log.info("Nutanix has the disks. Creating the VM")

    def make(wanted: dict, find) -> str:
        if temporary:
            return space.track("test_vm", prism.create_vm(wanted), find=find)
        # Not journalled: this VM is the result, so cleanup must never remove it.
        created = find(prism.wait(prism.create_vm(wanted)))
        if len(created) != 1:
            raise BackupError("Nutanix reported success but not which VM it created; look for it in Prism")
        return created[0]

    vm_id = _create(prism, spec, make, keep_container=bool(container_id))
    if power_on:
        _start(prism, vm_id, name)
    return vm_id


def current_vm(vms: list[dict], backup: dict) -> dict | None:
    """The VM a backup would replace. After a replacement that is no longer the VM the backup was taken from."""
    same = next((v for v in vms if v["extId"] == backup["vm_id"]), None)
    if same and not KEPT.search(same["name"]):
        return same
    named = [v for v in vms if v["name"] == backup["vm_name"]]
    return named[0] if len(named) == 1 else None


def _start(prism: PrismCentral, vm_id: str, name: str) -> None:
    """The restore itself has succeeded by now, so a VM that won't start is only a warning."""
    try:
        prism.power(vm_id, "power-on")
        log.info("%s was started", name)
    except BackupError as e:
        log.warning("%s was restored but could not be started: %s", name, e)


def _shut_down(prism: PrismCentral, vm_id: str, name: str, wait_seconds: float, force: bool, progress) -> None:
    """Ask the guest to shut down and wait; with `force`, pull the plug when it does not."""
    if prism.vm(vm_id)[0].get("powerState") == "OFF":
        return
    log.info("Shutting down %s", name)
    progress(step=f"Shutting down {name}", done=0, total=0)
    try:
        prism.power(vm_id, "shutdown")
    except BackupError as e:
        if not force:
            raise
        log.info("The shutdown request failed: %s", e)
    deadline = time.monotonic() + wait_seconds
    while prism.vm(vm_id)[0].get("powerState") != "OFF":
        if time.monotonic() > deadline:
            if not force:
                raise BackupError(f"{name} did not shut down in time. Shut it down yourself, or allow forcing it off")
            log.info("%s did not shut down in time, turning it off", name)
            prism.power(vm_id, "power-off")
            return
        progress()
        time.sleep(prism.poll_seconds)


def replace_vm(
    prism: PrismCentral,
    space: Workspace,
    repo: Repository,
    backup: dict,
    *,
    advertise_host: str,
    port: int,
    force_off: bool = False,
    shutdown_seconds: float = 300,
    progress=lambda **_: None,
) -> tuple[str, str]:
    """Put a backup in the place of its VM. Returns the new VM's id and the name the original is kept under.

    The original is only shut down and renamed, never changed or deleted. Until the swap is complete the journal
    holds what is needed to put it back, so an error, a cancel or a crash at any point ends with the original running.
    """
    found = current_vm(prism.vms(), backup)
    if not found:
        raise BackupError("the original VM no longer exists; restore to a new VM instead")
    original_id = found["extId"]
    original, _ = prism.vm(original_id)
    name, was_on = original["name"], original.get("powerState") != "OFF"
    kept_name = f"{name[:50]}-before-restore-{datetime.now():%Y%m%d-%H%M}"
    cluster_id = original["cluster"]["extId"]

    # The slow part comes first, while the original is still in use.
    images = _upload_disks(prism, space, repo, backup, cluster_id, advertise_host, port, progress)
    progress(step="Creating the new VM", done=0, total=0)
    spec = vm_spec(backup, images, f"{name[:60]}-restoring", cluster_id, None, [])
    spec["description"] = backup["vm"].get("description") or spec["description"]
    if categories := backup["vm"].get("categories"):
        spec["categories"] = [{"extId": c["extId"]} for c in categories]

    def make(wanted: dict, find) -> str:
        return space.track("vm", prism.create_vm(wanted), original_id, find)

    new_id = _create(prism, spec, make, keep_container=False)

    space.journal.add("original", original_id, name=name, was_on=was_on)
    _shut_down(prism, original_id, name, shutdown_seconds, force_off, progress)
    progress(step="Swapping the VMs", done=0, total=0)
    same_mac, new_mac = (nics(backup["vm"], "original", keep) for keep in (True, False))
    for keep, renew in zip(same_mac, new_mac, strict=True):
        try:
            prism.add_nic(new_id, keep)
        except (ApiError, TaskFailed) as e:  # a refusal; after a lost reply, a second try could add two cards
            log.warning(
                "Nutanix did not accept the original MAC address %s (%s). The network card gets a new one; "
                "update DHCP reservations that use the old one",
                keep["backingInfo"].get("macAddress"),
                e,
            )
            prism.add_nic(new_id, renew)
    prism.rename_vm(original_id, kept_name)
    prism.rename_vm(new_id, name)
    progress()  # last chance to cancel
    space.journal.remove(new_id, original_id)
    log.info("%s now runs from the backup. The previous VM is kept as %s", name, kept_name)
    if was_on:
        _start(prism, new_id, name)
    return new_id, kept_name
