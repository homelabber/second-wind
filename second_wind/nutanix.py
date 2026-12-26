"""The few Prism Central v4 API calls this program needs."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import logging
import re
import socket
import ssl
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

import requests

from .config import Nutanix, host_name
from .errors import BackupError

log = logging.getLogger(__name__)
RETRY_STATUS = {408, 429, 502, 503, 504}

# Addresses Nutanix sent us to whose certificate isn't trusted. Kept so that the pages can offer them for review.
refused: set[str] = set()


SAMPLE_SECONDS = 30  # between two figures about a running VM


class ApiError(BackupError):
    """Prism answered with an error status."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


class TaskFailed(BackupError):
    """Nutanix accepted the request, then definitely did not carry it out."""


class TaskPending(BackupError):
    """The task hasn't finished, so what it creates may still appear."""


class PinnedAdapter(requests.adapters.HTTPAdapter):
    """Accepts exactly one certificate, which is how a self-signed Prism is trusted safely."""

    def __init__(self, fingerprint: str):
        self.fingerprint = fingerprint
        super().__init__()

    def init_poolmanager(self, *args, **kw):
        super().init_poolmanager(*args, assert_fingerprint=self.fingerprint, **kw)

    def send(self, request, **kw):
        return super().send(request, **(kw | {"verify": False}))


def fingerprint_of(address: str) -> str:
    """SHA-256 fingerprint of the certificate a host:port presents, without trusting it."""
    host, _, port = address.rpartition(":")
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with (
        socket.create_connection((host, int(port)), timeout=10) as raw,
        context.wrap_socket(raw, server_hostname=host) as s,
    ):
        return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()


class UntrustedCertificate(BackupError):
    """The other side showed a certificate nobody has confirmed yet."""

    def __init__(self, address: str):
        super().__init__(f"the certificate of {address} is not trusted yet; review it under Settings")
        self.address = address


class PrismCentral:
    """A connection to Prism Central. Creating calls return a task id; wait() turns that into a result."""

    poll_seconds = 3.0
    retry_seconds = 2.0
    member_port = 9440  # where clusters answer
    clock_patience = 120.0  # seconds to wait for a cluster whose clock runs behind

    def __init__(self, cfg: Nutanix, scheme: str = "https"):
        self.base = f"{scheme}://{cfg.host}:{cfg.port}"
        self.version = cfg.api_version
        self.task_timeout = cfg.task_timeout_minutes * 60
        self._regions_way: tuple[str, str] | None = None
        self.pause: Callable[[int], None] = lambda count: None  # called with every amount read, for a speed limit
        self.session = requests.Session()
        self.session.trust_env = False  # don't let .netrc or proxy variables redirect credentials
        for address, fingerprint in cfg.trusted_certificates.items():
            self.session.mount(f"https://{address}", PinnedAdapter(fingerprint))
            if address.endswith(":443"):  # an address without a port means this one
                self.session.mount(f"https://{address.removesuffix(':443')}/", PinnedAdapter(fingerprint))
        if cfg.api_key:
            self.auth_headers, self.auth = {"X-ntnx-api-key": cfg.api_key}, None
        else:
            self.auth_headers, self.auth = {}, (cfg.username, cfg.password)

    def _call(self, method: str, namespace: str, path: str, body=None, params=None, etag=None) -> requests.Response:
        """One API request, repeated on network trouble. Never follows redirects: they could leak the sign-in."""
        url = f"{self.base}/api/{namespace}/{self.version}/{path}"
        headers = dict(self.auth_headers)
        if method != "GET":
            # The same id on every attempt makes Prism treat a retry as the same request.
            headers["NTNX-Request-Id"] = str(uuid.uuid4())
        if etag:
            headers["If-Match"] = etag
        for attempt in range(5):
            last = attempt == 4
            try:
                r = self.session.request(
                    method,
                    url,
                    json=body,
                    params=params,
                    headers=headers,
                    auth=self.auth,
                    timeout=(15, 120),
                    allow_redirects=False,
                )
            except requests.exceptions.SSLError as e:
                raise UntrustedCertificate(urlsplit(self.base).netloc) from e
            except (requests.ConnectionError, requests.Timeout) as e:
                if last:
                    raise BackupError(f"cannot reach Prism Central: {e}") from e
            else:
                if r.status_code < 400:
                    return r
                if last or r.status_code not in RETRY_STATUS:
                    raise ApiError(f"{method} {path}: HTTP {r.status_code}: {_message(r)}", r.status_code)
            time.sleep(self.retry_seconds * 2**attempt)
        raise AssertionError("unreachable")

    # --- tasks -----------------------------------------------------------

    def _submit(self, *args, **kw) -> str:
        return self._call(*args, **kw).json()["data"]["extId"]

    def wait(self, task_id: str, timeout: float | None = None) -> dict:
        """Poll a task until it ends. Raises TaskFailed, or TaskPending when time is up."""
        deadline = time.monotonic() + (self.task_timeout if timeout is None else timeout)
        while True:
            task = self._call("GET", "prism", f"config/tasks/{quote(task_id, safe='')}").json()["data"]
            if task["status"] == "SUCCEEDED":
                return task
            if task["status"] in ("FAILED", "CANCELED"):
                why = "; ".join(self._reasons(task)) or "no reason given"
                raise TaskFailed(f"Nutanix task {task.get('operation', task_id)} {task['status'].lower()}: {why}")
            if time.monotonic() > deadline:
                raise TaskPending(f"Nutanix task {task.get('operation', task_id)} is still {task['status'].lower()}")
            time.sleep(self.poll_seconds)

    def _reasons(self, task: dict, depth: int = 0) -> list[str]:
        """Why a task failed. The task itself often only says "internal error", and one of its subtasks says more."""
        found = []
        for m in (task.get("errorMessages") or []) + (task.get("warnings") or []):
            more = [str(m[k]) for k in ("code", "errorGroup") if m.get(k)]
            more += [f"{k}={v}" for k, v in (m.get("argumentsMap") or {}).items()]
            found.append(str(m.get("message", "")) + (f" ({', '.join(more)})" if more else ""))
        if task.get("legacyErrorMessage"):
            found.append(str(task["legacyErrorMessage"]))
        for sub in (task.get("subTasks") or [])[:10] if depth < 3 else []:
            try:
                path = f"config/tasks/{quote(sub['extId'], safe='')}"
                inner = self._call("GET", "prism", path).json()["data"]
            except (BackupError, requests.RequestException, KeyError, ValueError):
                continue  # only makes the message less helpful
            if inner.get("status") == "FAILED":
                found += [f"{inner.get('operation', 'subtask')}: {r}" for r in self._reasons(inner, depth + 1)]
        return [" ".join(r.split())[:500] for r in dict.fromkeys(found) if r.strip()][:10]

    @staticmethod
    def created(task: dict, detail: str, rel: str) -> list[str]:
        """Ids of what a task created, from its completion details or else its affected entities."""
        for kv in task.get("completionDetails") or []:
            if kv.get("name") == detail and kv.get("value"):
                v = kv["value"]
                return v if isinstance(v, list) else [x.strip() for x in v.split(",") if x.strip()]
        # Clusters differ in the middle part: vmm:ahv:vm or vmm:ahv:config:vm.
        ends = (rel.split(":")[0], rel.split(":")[-1])
        found = [
            e["extId"]
            for e in task.get("entitiesAffected") or []
            if e.get("extId") and (parts := str(e.get("rel")).split(":")) and (parts[0], parts[-1]) == ends
        ]
        return list(dict.fromkeys(found))

    def created_vm(self, task: dict, name: str, before: set[str]) -> list[str]:
        """Ids of the VM a task created. If the task doesn't tell, it is the new VM with the name we chose.

        Losing track of it would leave it on the cluster for good. `before` holds the ids of VMs that had the name.
        """
        if ids := [i for i in self.created(task, "vmExtId", "vmm:ahv:vm") if i not in before]:
            return ids
        log.info(
            "Nutanix did not say which VM it created (%s; %s), looking for its name",
            json.dumps(task.get("entitiesAffected")),
            json.dumps(task.get("completionDetails")),
        )
        for _ in range(10):  # the list may lag behind
            if ids := [v["extId"] for v in self.vms() if v["name"] == name and v["extId"] not in before]:
                return ids
            time.sleep(self.poll_seconds)
        return []

    # --- VMs -------------------------------------------------------------

    def vms(self) -> list[dict]:
        """All VMs, page by page."""
        found, page = [], 0
        while True:
            r = self._call("GET", "vmm", "ahv/config/vms", params={"$page": page, "$limit": 100}).json()
            batch = r.get("data") or []
            found += batch
            if len(batch) < 100:
                return found
            page += 1

    def mark_itself(self, vms: list[dict]) -> list[dict]:
        """Note in "itself" which VMs are Prism Central. Nutanix refuses recovery points of those.

        "yes" when Prism Central names the VM. "maybe" when the VM only has its address: a guest chooses its own
        address, so that alone must never be a reason to leave a VM out.
        """
        ids, addresses = set(), set()
        try:
            for m in self._call("GET", "prism", "config/domain-managers").json().get("data") or []:
                ids |= set(m.get("nodeExtIds") or [])
                addresses.add(_ip((m.get("network") or {}).get("externalAddress")))
        except BackupError as e:  # this is a help, not worth failing a backup for
            log.debug("Prism Central doesn't describe itself: %s", e)
        try:
            host = urlsplit(self.base).hostname
            addresses |= {a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)}
        except OSError:
            pass
        for v in vms:
            v["itself"] = "yes" if v["extId"] in ids else "maybe" if addresses & _addresses(v) else ""
        return vms

    def categories(self) -> list[dict]:
        """All categories, which are pairs of a key and a value, page by page."""
        found, page = [], 0
        while True:
            params = {"$page": page, "$limit": 100}
            batch = self._call("GET", "prism", "config/categories", params=params).json().get("data") or []
            found += batch
            if len(batch) < 100:
                return found
            page += 1

    def read_by_vm(self, vm_id: str, since: datetime) -> int | None:
        """At least how many bytes a VM has read from its disks, or None if Nutanix has no figures."""
        params = {
            "$startTime": since.isoformat(timespec="seconds"),
            "$endTime": datetime.now(UTC).isoformat(timespec="seconds"),
            "$samplingInterval": SAMPLE_SECONDS,
            "$statType": "AVG",  # optional according to the documentation, but a real cluster refuses to go without
            "$select": "*",
        }
        data = self._call("GET", "vmm", f"ahv/stats/vms/{vm_id}", params=params).json().get("data") or {}

        def figures(key: str) -> list[int]:
            return [n for s in data.get("stats") or [] if type(n := s.get(key)) is int and n >= 0]

        # It isn't documented whether the totals add up. The largest is true either way.
        total, speed = figures("controllerTotalReadIoSizeKb"), figures("controllerReadIoBandwidthKbps")
        if not total and not speed:
            return None
        return max(max(total, default=0), sum(speed) * SAMPLE_SECONDS) * 1024

    def clusters(self) -> list[dict]:
        """AHV clusters, without Prism Central itself."""
        data = self._call("GET", "clustermgmt", "config/clusters", params={"$page": 0, "$limit": 100}).json()
        return [
            c
            for c in data.get("data") or []
            if "PRISM_CENTRAL" not in ((c.get("config") or {}).get("clusterFunction") or [])
        ]

    def members(self) -> dict[str, str]:
        """Addresses that may serve an image download, with the name of their cluster.

        Prism Central passes downloads on to a cluster member, and each shows a certificate of its own.
        """
        found: dict[str, str] = {}
        clusters, page = [], 0
        while True:
            params = {"$page": page, "$limit": 100}
            batch = self._call("GET", "clustermgmt", "config/clusters", params=params).json().get("data") or []
            clusters += batch
            if len(batch) < 100:
                break
            page += 1
        for c in clusters:
            network = c.get("network") or {}
            addresses = [_ip(network.get("externalAddress")), network.get("fqdn")]
            addresses += [_ip(n.get("controllerVmIp")) for n in (c.get("nodes") or {}).get("nodeList") or []]
            found |= {f"{a.lower()}:9440": c.get("name", "") for a in addresses if a}
        return found

    def vm(self, vm_id: str) -> tuple[dict, str]:
        """A VM and its ETag, which Prism wants back with every change."""
        r = self._call("GET", "vmm", f"ahv/config/vms/{vm_id}")
        return r.json()["data"], r.headers.get("ETag", "")

    def create_vm(self, spec: dict) -> str:
        return self._submit("POST", "vmm", "ahv/config/vms", body=spec)

    def delete_vm(self, vm_id: str) -> None:
        vm, etag = self.vm(vm_id)
        if vm.get("powerState") != "OFF":
            raise BackupError(f"refusing to delete VM {vm_id}: it is not powered off")
        self.wait(self._submit("DELETE", "vmm", f"ahv/config/vms/{vm_id}", etag=etag))

    def rename_vm(self, vm_id: str, name: str) -> None:
        """Nutanix has no rename call: the whole configuration is sent back with a new name."""
        vm, etag = self.vm(vm_id)
        if vm["name"] != name:
            self.wait(self._submit("PUT", "vmm", f"ahv/config/vms/{vm_id}", body=vm | {"name": name}, etag=etag))

    def power(self, vm_id: str, action: str) -> None:
        """action: power-on, power-off (like pulling the plug) or shutdown (asks the guest)."""
        _, etag = self.vm(vm_id)
        self.wait(self._submit("POST", "vmm", f"ahv/config/vms/{vm_id}/$actions/{action}", etag=etag))

    def add_nic(self, vm_id: str, nic: dict) -> None:
        _, etag = self.vm(vm_id)
        self.wait(self._submit("POST", "vmm", f"ahv/config/vms/{vm_id}/nics", body=nic, etag=etag))

    def subnets(self) -> list[dict]:
        """All networks, page by page."""
        found, page = [], 0
        while True:
            batch = (
                self._call("GET", "networking", "config/subnets", params={"$page": page, "$limit": 100})
                .json()
                .get("data")
                or []
            )
            found += batch
            if len(batch) < 100:
                return found
            page += 1

    # --- recovery points -------------------------------------------------

    def create_recovery_point(self, vm_id: str, name: str, expires: str, application_consistent: bool) -> str:
        """Start a snapshot of one VM. It expires by itself, in case it is never removed."""
        vm_rp: dict = {"vmExtId": vm_id}
        kind = "CRASH_CONSISTENT"
        if application_consistent:
            kind = "APPLICATION_CONSISTENT"
            # COPY_BACKUP leaves SQL/Exchange log truncation to whatever owns it today.
            vm_rp["applicationConsistentProperties"] = {
                "$objectType": "dataprotection.v4.common.VssProperties",
                "backupType": "COPY_BACKUP",
            }
        return self._submit(
            "POST",
            "dataprotection",
            "config/recovery-points",
            body={"name": name, "expirationTime": expires, "recoveryPointType": kind, "vmRecoveryPoints": [vm_rp]},
        )

    def recovery_point(self, rp_id: str) -> dict:
        return self._call("GET", "dataprotection", f"config/recovery-points/{rp_id}").json()["data"]

    def restore_recovery_point(self, rp_id: str) -> str:
        return self._submit("POST", "dataprotection", f"config/recovery-points/{rp_id}/$actions/restore", body={})

    def delete_recovery_point(self, rp_id: str) -> None:
        self.wait(self._submit("DELETE", "dataprotection", f"config/recovery-points/{rp_id}"))

    # --- images ----------------------------------------------------------

    def create_image(self, name: str, source: dict, cluster_id: str | None, sha256: str | None = None) -> str:
        """Start making an image from a VM disk or a URL. Nutanix checks the SHA-256 if given."""
        body = {"name": name, "type": "DISK_IMAGE", "source": source}
        if cluster_id:
            body["clusterLocationExtIds"] = [cluster_id]
        if sha256:
            body["checksum"] = {"$objectType": "vmm.v4.content.ImageSha256Checksum", "hexDigest": sha256}
        return self._submit("POST", "vmm", "content/images", body=body)

    def delete_image(self, image_id: str) -> None:
        self.wait(self._submit("DELETE", "vmm", f"content/images/{image_id}"))

    def open_image(self, image_id: str, part: str = "", start: tuple | None = None) -> tuple[requests.Response, tuple]:
        """Ask for an image, or a part of it, and follow Prism to the cluster member that has it.

        Returns the response and where it came from, which saves the detour next time when passed as `start`.
        """
        url = f"{self.base}/api/vmm/{self.version}/content/images/{image_id}/file"
        url, headers, auth = start or (url, dict(self.auth_headers), self.auth)
        extra = {"Accept": "application/octet-stream", "Accept-Encoding": "identity"} | (
            {"Range": part} if part else {}
        )
        for _ in range(4):
            try:
                r = self.session.get(
                    url, headers=headers | extra, auth=auth, stream=True, timeout=(15, 300), allow_redirects=False
                )
            except requests.exceptions.SSLError as e:
                raise _untrusted(url) from e
            if r.status_code not in (301, 302, 303, 307, 308):
                break
            target = urljoin(url, r.headers["Location"])
            token = r.headers.get("X-Redirect-Token")
            r.close()
            if self.base.startswith("https:") and not target.startswith("https:"):
                raise BackupError(
                    f"Prism redirected the download to an unencrypted address ({urlsplit(target).netloc})"
                )
            if urlsplit(target).netloc != urlsplit(url).netloc:
                headers, auth = {}, None  # the token is what authorises the other host
            if token:
                headers = headers | {"Cookie": token}
            url = target
        return r, (url, headers, auth)

    def download_image(self, image_id: str) -> Iterator[bytes]:
        """Stream an image. Raises if the connection ends before the announced length."""
        r, _ = self.open_image(image_id)
        with r:
            if r.status_code != 200:
                raise ApiError(f"image download: HTTP {r.status_code}: {_message(r)}", r.status_code)
            expected, got = r.headers.get("Content-Length"), 0
            for piece in r.iter_content(1024 * 1024):
                self.pause(len(piece))
                got += len(piece)
                yield piece
            if expected is not None and got != int(expected):
                raise requests.ConnectionError(f"download ended at {got} of {expected} bytes")

    # --- changed regions -------------------------------------------------

    def vm_recovery_point(self, rp_id: str, vm_rp_id: str) -> dict:
        path = f"config/recovery-points/{rp_id}/vm-recovery-points/{vm_rp_id}"
        return self._call("GET", "dataprotection", path).json()["data"]

    def changed_regions(self, new: dict, old: dict, size: int, progress=lambda **_: None) -> list[tuple]:
        """What differs between two recovery points of a disk, as (start, length, whether it is all zeros now).

        Nutanix sends the list in parts and doesn't document how the last one looks. Stopping early would lose
        changes, so the end is only believed when asking for more, from where the last region ended, brings nothing.
        """
        found: list[tuple] = []
        offset, door = 0, None
        while offset < size:
            progress()
            answer, door = self._regions_from(new, old, offset, door)
            page, following = _regions(answer, size)
            found += page
            end = max((start + length for start, length, _ in page), default=0)
            if end <= offset:  # nothing new; there may still be a hint to look further on
                end = following
            if end <= offset:
                break
            offset = end
        return found

    def _regions_from(self, new: dict, old: dict, offset: int, door: Door | None) -> tuple[dict, Door]:
        """One part of the list. It comes from the cluster itself, which gets a short-lived pass and not our sign-in."""
        path = (
            f"content/recovery-points/{new['recoveryPointExtId']}/vm-recovery-points/{new['vmRecoveryPointExtId']}"
            f"/disk-recovery-points/{new['diskRecoveryPointExtId']}/$actions/compute-changed-regions"
        )
        body = {"offset": offset} | {f"reference{k[0].upper()}{k[1:]}": v for k, v in old.items()}
        worked = door is not None  # so if it is refused now, it has only run out: it is valid for 15 minutes
        passes = failures = 0
        while True:
            if door is None:
                door, passes = self._regions_door(new, old), passes + 1
            version, header = door.ways[0]
            url = f"{self.base.split(':')[0]}://{door.address}/api/dataprotection/{version}/{path}"
            headers = {
                "Cookie": {"Cookie": f"NTNX_IGW_SESSION={door.token}"},
                "Authorization": {"Authorization": f"Bearer {door.token}"},
            }[header] | {"NTNX-Request-Id": str(uuid.uuid4())}
            try:
                r = self.session.post(url, json=body, headers=headers, timeout=(15, 300), allow_redirects=False)
                if r.status_code == 200:
                    self._regions_way = door.ways[0]
                    return r.json(), door
                problem = ApiError(f"changed regions: HTTP {r.status_code}: {_message(r)}", r.status_code)
                if r.status_code == 401:
                    if worked:
                        door, worked = None, False
                    elif 0 < (early := door.early(r)) <= self.clock_patience and not door.waited:
                        time.sleep(early)
                        door.waited = True
                    elif len(door.ways) > 1:
                        door.ways.pop(0)
                    elif passes < 2:
                        door = None
                    else:
                        raise ApiError(f"{problem} ({door.story(r)})", 401)
                    continue
                if r.status_code not in RETRY_STATUS:
                    raise problem
            except requests.exceptions.SSLError as e:
                raise _untrusted(url) from e
            except (requests.ConnectionError, requests.Timeout) as e:
                problem = BackupError(f"cannot reach {door.address}: {e}")
            except ValueError as e:
                raise BackupError("changed regions: the answer can't be read") from e
            failures += 1
            if failures == 5:
                raise problem
            time.sleep(self.retry_seconds * 2 ** (failures - 1))

    def _regions_door(self, new: dict, old: dict) -> Door:
        """Which cluster to ask, and the pass for it."""
        kind = "dataprotection.v4.content."
        spec = {
            "$objectType": f"{kind}ComputeChangedRegionsClusterDiscoverSpec",
            "diskRecoveryPoint": {"$objectType": f"{kind}VmDiskRecoveryPointReference"} | new,
            "referenceDiskRecoveryPoint": {"$objectType": f"{kind}VmDiskRecoveryPointReference"} | old,
        }
        path = f"config/recovery-points/{new['recoveryPointExtId']}/$actions/discover-cluster"
        body = {"operation": "COMPUTE_CHANGED_REGIONS", "spec": spec}
        answer = self._call("POST", "dataprotection", path, body=body).json()
        info = answer.get("data") or {}
        host, token = _ip(info.get("clusterIp")), info.get("jwtToken")
        if not host or not isinstance(token, str) or not re.fullmatch(r"[!-:<-~]+", token):
            raise BackupError("Nutanix did not say which cluster knows the changes")
        claims = _claims(token)
        # A pass is only good for some versions of the API. They are named in it, and in links next to it.
        text = json.dumps([claims, info.get("links"), answer.get("metadata")])
        named = list(dict.fromkeys(re.findall(r"/api/dataprotection/(v\d+\.\d+(?:\.[ab]\d+)?)/content", text)))[:3]
        versions = named if self.version in named else [*named, self.version]
        # Nutanix describes the cookie, but some clusters are reported to want the other header.
        ways = [(v, header) for header in ("Cookie", "Authorization") for v in versions]
        ways.sort(key=lambda way: way != self._regions_way)  # what worked last time comes first
        return Door(f"{host_name(host)}:{self.member_port}", token, ways, claims)


@dataclass
class Door:
    """The way to the list of changes: a cluster, the pass for it, and how the pass may have to be presented."""

    address: str
    token: str
    ways: list[tuple[str, str]]  # version of the API and header, the ones still to try
    claims: dict  # what the pass says about itself; only used to choose and to explain
    waited: bool = False

    def __post_init__(self):
        self.tried = [f"{version} {header}" for version, header in self.ways]

    def _time(self, *names: str) -> float:
        values = [self.claims.get(n) for n in names]
        return max((float(v) for v in values if type(v) in (int, float)), default=0.0)

    def early(self, r: requests.Response) -> float:
        """Seconds until the pass becomes valid by the cluster's clock, if that runs behind Prism Central's."""
        clock, start = _clock(r), self._time("iat", "nbf")
        return start - clock + 1 if clock and start > clock else 0.0

    def story(self, r: requests.Response) -> str:
        """What there is to know about a refusal. Never contains the pass itself."""
        scope = self.claims.get("scope", self.claims.get("scp"))
        parts = [f"tried {', '.join(self.tried)}", f"the pass covers {json.dumps(scope)[:300] if scope else 'unknown'}"]
        clock, start, end = _clock(r), self._time("iat", "nbf"), self._time("exp")
        if clock and start > clock:
            parts.append(f"the cluster's clock is {start - clock:.0f} seconds behind Prism Central's")
        elif clock and end and clock >= end:
            parts.append(f"the pass ran out {clock - end:.0f} seconds ago by the cluster's clock")
        elif clock and start:
            parts.append("the clocks agree")
        return "; ".join(parts)


class ImageReader:
    """Reads parts of an image. Any answer that isn't exactly the part we asked for is refused."""

    ATTEMPTS = 3

    def __init__(self, prism: PrismCentral, image_id: str, size: int):
        self.prism, self.image_id, self.size = prism, image_id, size
        self._place: tuple | None = None

    def read(self, start: int, end: int) -> bytes:
        """The bytes [start, end)."""
        for attempt in range(1, self.ATTEMPTS + 1):
            try:
                return self._read(start, end)
            except (requests.RequestException, ApiError):
                self._place = None  # the pass for the cluster member may have run out
                if attempt == self.ATTEMPTS:
                    raise
                time.sleep(self.prism.retry_seconds * attempt)
        raise AssertionError("unreachable")

    def _read(self, start: int, end: int) -> bytes:
        r, place = self.prism.open_image(self.image_id, f"bytes={start}-{end - 1}", self._place)
        with r:
            if r.status_code == 200:
                raise BackupError("this cluster only hands out whole images")
            if r.status_code != 206:
                raise ApiError(f"image download: HTTP {r.status_code}: {_message(r)}", r.status_code)
            if r.headers.get("Content-Range", "").replace(" ", "") != f"bytes{start}-{end - 1}/{self.size}":
                raise BackupError("the cluster sent another part of the image than requested")
            self.prism.pause(end - start)
            data = bytearray()
            for piece in r.iter_content(1024 * 1024):
                data += piece
                if len(data) > end - start:
                    break
        if len(data) != end - start:
            raise requests.ConnectionError(f"download ended at {len(data)} of {end - start} bytes")
        self._place = place
        return bytes(data)


def _regions(answer: dict, size: int) -> tuple[list[tuple], int]:
    """Check one part of a list of changed regions. Returns it, and where Nutanix suggests to go on (0 if nowhere)."""
    try:
        meta = answer.get("metadata") or {}
        flags = {f.get("name"): f.get("value") for f in meta.get("flags") or []}
        extra = {x.get("name"): x.get("value") for x in meta.get("extraInfo") or []}
        if flags.get("hasError"):
            raise ValueError("it reports an error")
        if int(extra.get("fileSize") or size) != size:
            raise ValueError("it is about a disk of another size")
        page = []
        for region in answer.get("data") or []:
            start, length = region["offset"], region["length"]
            if type(start) is not int or type(length) is not int or start < 0 or length < 0:
                raise ValueError("a region is not valid")
            page.append((start, length, region["regionType"] == "ZEROED"))
        return page, int(extra.get("nextOffset") or 0)
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        raise BackupError(f"the list of changes can't be used: {e}") from e


def _claims(token: str) -> dict:
    """What a pass (a JWT) says about itself. Not verified: that is up to the cluster that receives it."""
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return claims if isinstance(claims, dict) else {}
    except (IndexError, ValueError):
        return {}


def _clock(r: requests.Response) -> float:
    """The time at the server that sent this, or 0 if it doesn't say."""
    try:
        return parsedate_to_datetime(r.headers["Date"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return 0.0


def _untrusted(url: str) -> UntrustedCertificate:
    parts = urlsplit(url)
    address = f"{parts.hostname}:{parts.port or 443}"
    refused.add(address)
    return UntrustedCertificate(address)


def _ip(address: dict | None) -> str:
    return ((address or {}).get("ipv4") or {}).get("value") or ""


def _addresses(vm: dict) -> set[str]:
    """The IPv4 addresses of a VM, set in Nutanix or seen on its network. Newer versions use the second name."""
    found = set()
    for nic in vm.get("nics") or []:
        network = nic.get("networkInfo") or nic.get("nicNetworkInfo") or {}
        found.add(((network.get("ipv4Config") or {}).get("ipAddress") or {}).get("value"))
        found |= {a.get("value") for a in (network.get("ipv4Info") or {}).get("learnedIpAddresses") or []}
    return found - {None, ""}


def _message(r: requests.Response) -> str:
    """Prism's own explanation of an error, if it gave one."""
    try:
        error = r.json()["data"]["error"]
        if isinstance(error, list):
            return "; ".join(e.get("message", "") for e in error)
        return json.dumps(error)[:500]
    except (ValueError, KeyError, TypeError):
        return r.text[:300].strip() or r.reason


class Journal:
    """Temporary cluster objects we created, by id, kept on disk so a crash can't lose track of them.

    Cleanup acts only on these ids. It never searches by name, because Nutanix may
    give the temporary copy a name just like the real VM's.
    """

    def __init__(self, path: Path):
        self.path = path
        # Stays open for as long as the run lives: that is the lock.
        self._lock = open(path.with_suffix(".lock"), "w")  # noqa: SIM115
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # released by the OS if we crash
        except BlockingIOError:
            self._lock.close()
            raise
        self.items: list[dict] = json.loads(path.read_text()) if path.exists() else []

    @classmethod
    def new(cls, state_dir: Path) -> Journal:
        try:
            state_dir.mkdir(parents=True, exist_ok=True)
            return cls(state_dir / f"run-{uuid.uuid4().hex}.json")
        except OSError as e:
            raise BackupError(f"cannot write to state_dir: {e}") from e

    @classmethod
    def abandoned(cls, state_dir: Path) -> Iterator[Journal]:
        """Journals of runs that are no longer alive."""
        for path in sorted(state_dir.glob("run-*.json")):
            try:
                yield cls(path)
            except BlockingIOError:
                log.info("Skipping %s: that run is still active", path.name)

    @staticmethod
    def all_ids(state_dir: Path) -> set[str]:
        """Everything temporary. An original VM that is waiting to be put back is not temporary."""
        found = set()
        for path in state_dir.glob("run-*.json"):
            with suppress(FileNotFoundError):  # a run that has just ended
                found |= {i["id"] for i in json.loads(path.read_text()) if i["kind"] != "original"}
        return found

    def close(self) -> None:
        """Drop the files if nothing is left to clean up."""
        if not self.items:
            self.path.unlink(missing_ok=True)
            self.path.with_suffix(".lock").unlink(missing_ok=True)
        self._lock.close()

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, indent=1))
        tmp.replace(self.path)

    def add(self, kind: str, ext_id: str, source_vm: str = "", **details) -> None:
        self.items.append({"kind": kind, "id": ext_id, "source_vm": source_vm} | details)
        self._save()

    def remove(self, *ext_ids: str) -> None:
        self.items = [i for i in self.items if i["id"] not in ext_ids]
        self._save()


class Workspace:
    """Creates temporary cluster objects and removes them again."""

    RELS = {
        "vm": ("vmExtIds", "vmm:ahv:vm"),
        "image": ("imageExtId", "vmm:content:image"),
        "recovery_point": ("recoveryPointExtId", "dataprotection:config:recovery-point"),
        "test_vm": ("vmExtId", "vmm:ahv:vm"),  # started by a restore test, so it may be running
    }

    def __init__(self, prism: PrismCentral, journal: Journal):
        self.prism, self.journal = prism, journal

    def track(self, kind: str, task_id: str, source_vm: str = "", find=None) -> str:
        """Wait for a creating task and return the single new object's id. find(task) is another way to get it."""
        self.journal.add(f"task:{kind}", task_id, source_vm)
        try:
            task = self.prism.wait(task_id)
        except TaskPending:
            raise
        except ApiError:
            raise  # we don't know the outcome, so stay in the journal
        except BackupError:
            self.journal.remove(task_id)  # the task itself failed: nothing was created
            raise
        ids = self._adopt(kind, task_id, task, source_vm, find)
        if len(ids) != 1:
            raise BackupError(f"expected Nutanix to create one {kind.replace('_', ' ')}, got {len(ids)}")
        return ids[0]

    def _adopt(self, kind: str, task_id: str, task: dict, source_vm: str, find=None) -> list[str]:
        """Journal what a finished task created, in place of the task itself."""
        ids = [i for i in (find(task) if find else self.prism.created(task, *self.RELS[kind])) if i != source_vm]
        for i in ids:
            self.journal.add(kind, i, source_vm)
        self.journal.remove(task_id)
        return ids

    def discard(self, item: dict) -> None:
        """Remove one journalled object, or finish finding out what an unfinished task created."""
        kind, ext_id = item["kind"], item["id"]
        if kind == "original":
            self._put_back(item)
            return
        if kind.startswith("task:"):
            kind = kind[5:]
            try:
                task = self.prism.wait(ext_id, timeout=0)
            except (TaskPending, ApiError) as e:
                if not (isinstance(e, ApiError) and e.status == 404):
                    raise
                self.journal.remove(ext_id)
                return
            except BackupError:
                self.journal.remove(ext_id)
                return
            for i in self._adopt(kind, ext_id, task, item["source_vm"]):
                self.discard({"kind": kind, "id": i, "source_vm": item["source_vm"]})
            return
        if ext_id == item["source_vm"]:
            raise BackupError(f"refusing to delete {ext_id}: it is the original VM")
        try:
            if kind == "test_vm":
                if self.prism.vm(ext_id)[0].get("powerState") != "OFF":
                    self.prism.power(ext_id, "power-off")
                kind = "vm"
            getattr(self.prism, f"delete_{kind}")(ext_id)
        except ApiError as e:
            if e.status != 404:
                raise
        self.journal.remove(ext_id)

    def _put_back(self, item: dict) -> None:
        """Undo a replacement that didn't finish: the original gets its name back and runs again."""
        vm, _ = self.prism.vm(item["id"])
        self.prism.rename_vm(item["id"], item["name"])
        if item["was_on"] and vm.get("powerState") == "OFF":
            self.prism.power(item["id"], "power-on")
        log.info("%s is back as it was", item["name"])
        self.journal.remove(item["id"])

    def cleanup(self) -> int:
        """Remove everything in the journal, newest first. Returns how many could not be removed."""
        failed = 0
        for item in reversed(list(self.journal.items)):
            try:
                self.discard(item)
            except (BackupError, requests.RequestException) as e:
                failed += 1
                log.warning("Could not clean up %s %s: %s", item["kind"].replace("_", " "), item["id"], e)
        return failed
