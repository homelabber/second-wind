"""A small in-memory Prism Central speaking the v4 calls the program uses.

If NTNX_SPEC_DIR points at the JSON form of Nutanix's published v4.0 OpenAPI files,
every request is also checked against them.
"""

import base64
import copy
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def new_id():
    return str(uuid.uuid4())


class Spec:
    def __init__(self):
        d = os.environ.get("NTNX_SPEC_DIR")
        self.docs = (
            {
                n: json.loads((Path(d) / f"{n}-v4.0.json").read_text())
                for n in ("vmm", "dataprotection", "prism", "clustermgmt", "networking")
            }
            if d
            else {}
        )

    def check(self, method, path, headers, body):
        """Returns a list of problems."""
        ns = path.split("/")[1]
        if ns not in self.docs:
            return []
        doc = self.docs[ns]
        for template, ops in doc["paths"].items():
            rx = re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(template))
            if re.fullmatch(rx, path) and method.lower() in ops:
                break
        else:
            return [f"{method} {path} is not in the spec"]
        op, problems = ops[method.lower()], []
        for p in op.get("parameters", []):
            p = self.ref(doc, p)
            if p["in"] == "header" and p.get("required") and p["name"] not in headers:
                problems.append(f"missing header {p['name']}")
        if "requestBody" in op:
            schema = self.ref(doc, op["requestBody"])["content"]["application/json"]["schema"]
            self.walk(doc, schema, body, "body", problems, whole=method == "PUT")
        return problems

    @staticmethod
    def ref(doc, node):
        while "$ref" in node:
            target = doc
            for part in node["$ref"].split("/")[1:]:
                target = target[part]
            node = target
        return node

    def merged(self, doc, schema):
        schema = self.ref(doc, schema)
        props, required = dict(schema.get("properties", {})), list(schema.get("required", []))
        for part in schema.get("allOf", []):
            p, r = self.merged(doc, part)[1:]
            props |= p
            required += r
        return schema, props, required

    def walk(self, doc, schema, value, where, out, whole=False):
        schema = self.ref(doc, schema)
        if "oneOf" in schema and isinstance(value, dict):
            wanted = value.get("$objectType", "")
            for option in schema["oneOf"]:
                if re.sub(r"\.v4\.\d+\.", ".v4.", option.get("$ref", "").split("/")[-1]) == wanted:
                    schema = option
                    break
            else:
                out.append(f"{where}: $objectType {wanted!r} is not allowed")
                return
        schema, props, required = self.merged(doc, schema)
        if isinstance(value, dict):
            for r in required:
                if r not in value:
                    out.append(f"{where}.{r} is required")
            for k, v in value.items():
                if k == "$objectType":
                    continue
                if k not in props:
                    out.append(f"{where}.{k} is not in the spec")
                elif self.ref(doc, props[k]).get("readOnly"):
                    if not whole:  # an update sends back the whole object it read
                        out.append(f"{where}.{k} is read-only")
                else:
                    self.walk(doc, props[k], v, f"{where}.{k}", out, whole)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                self.walk(doc, schema["items"], v, f"{where}[{i}]", out, whole)
        elif "enum" in schema and value not in schema["enum"]:
            out.append(f"{where}: {value!r} is not an allowed value")
        elif isinstance(value, str) and len(value) > schema.get("maxLength", 10**9):
            out.append(f"{where} is too long")
        elif (
            schema.get("type") in ("string", "integer", "boolean")
            and type(value) is not {"string": str, "integer": int, "boolean": bool}[schema["type"]]
        ):
            out.append(f"{where}: wrong type")


SPEC = Spec()


class MockPrism:
    def __init__(self):
        self.vms, self.data, self.rps, self.images, self.tasks = {}, {}, {}, {}, {}
        self.seen_requests, self.spec_problems, self.deleted_vms = {}, [], []
        self.fail_next, self.drop_downloads, self.fail_restore, self.hang_restore = [], 0, False, False
        self.copy_power, self.on_image, self.truncate_to = "OFF", None, None
        self.ignore_shutdown = self.refuse_mac = False
        self.central, self.refuse_points = {}, {}  # what Prism Central says of itself; VMs it takes no points of
        self.fail_on = None  # (method, part of the path): such requests fail
        self.calls = []
        # Changed regions: how many come at once, how the end looks, changes kept secret, and how long a pass works.
        self.page, self.hints, self.hide, self.pass_uses, self.edit_regions = 50, True, set(), 10**9, None
        self.claims, self.door_way, self.clock_behind = None, ("v4.0", "Cookie"), 0
        self.passes, self.parts, self.served = {}, True, 0
        self.vm_rel = "vmm:ahv:vm"  # how tasks name the VM they created; empty: not at all
        self.specs, self.refuse_vm = [], None  # requests for new VMs, and which of them to refuse
        self.categories, self.read_kb, self.dies = [], 500_000, False  # what a started VM reads, and if it stops again
        self.cluster = new_id()
        self.subnets = [
            {"extId": new_id(), "name": n, "networkId": v, "clusterReference": self.cluster}
            for n, v in (("Servers", 10), ("Lab", 99))
        ]
        self.slow = 0  # seconds to wait per downloaded MiB
        self.files = self._serve(self._file_handler())
        self.api = self._serve(self._api_handler())
        self.port = self.api.server_address[1]

    def _serve(self, handler):
        s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return s

    def close(self):
        for s in (self.api, self.files):
            s.shutdown()
            s.server_close()

    # --- model -----------------------------------------------------------

    def add_vm(self, name, disks, **extra):
        vm = {
            "extId": new_id(),
            "name": name,
            "powerState": "ON",
            "cluster": {"extId": self.cluster},
            "numSockets": 2,
            "numCoresPerSocket": 1,
            "memorySizeBytes": 2**32,
            "machineType": "PC",
            "disks": [],
            "bootConfig": {"$objectType": "vmm.v4.ahv.config.LegacyBoot", "bootOrder": ["DISK", "CDROM"]},
            "nics": [
                {
                    "extId": new_id(),
                    "backingInfo": {"model": "VIRTIO", "macAddress": "50:6b:8d:00:00:01", "isConnected": True},
                    "networkInfo": {
                        "nicType": "NORMAL_NIC",
                        "subnet": {"extId": new_id()},
                        "vlanMode": "ACCESS",
                        "ipv4Info": {"learnedIpAddresses": [{"value": "10.0.0.9"}]},
                    },
                }
            ],
        } | extra
        for i, content in enumerate(disks):
            vm["disks"].append(self._disk(i, content))
        self.vms[vm["extId"]] = vm
        return vm

    def _disk(self, index, content, size=None):
        disk_id = new_id()
        self.data[disk_id] = content
        return {
            "extId": disk_id,
            "diskAddress": {"busType": "SCSI", "index": index},
            "backingInfo": {
                "$objectType": "vmm.v4.ahv.config.VmDisk",
                "diskExtId": disk_id,
                "diskSizeBytes": size or len(content),
                "storageContainer": {"extId": self.cluster},
            },
        }

    def disk_bytes(self, vm_id):
        return [self.data[d["backingInfo"]["diskExtId"]] for d in self.vms[vm_id]["disks"]]

    def task(self, status="SUCCEEDED", details=None, entities=None, error=None):
        tid = "ZXJnb24=:" + new_id()
        self.tasks[tid] = {
            "extId": tid,
            "operation": "mock",
            "status": status,
            "completionDetails": [{"name": k, "value": v} for k, v in (details or {}).items()],
            "entitiesAffected": entities or [],
            "errorMessages": [{"message": error}] if error else [],
        }
        return tid

    def handle(self, method, path, query, headers, body):
        """Returns (status, json, headers)."""

        def accepted(tid):
            return 202, {"data": {"$objectType": "prism.v4.config.TaskReference", "extId": tid}}, {}

        def missing():
            return 404, {"data": {"error": [{"message": "not found"}]}}, {}

        p = path.removeprefix("/vmm/v4.0/").removeprefix("/dataprotection/v4.0/").removeprefix("/prism/v4.0/")
        last = p.split("/")[-1]
        if p == "/clustermgmt/v4.0/config/clusters":
            return (
                200,
                {
                    "data": [
                        {
                            "extId": self.cluster,
                            "name": "lab",
                            "config": {"clusterFunction": ["AOS"]},
                            "network": {"externalAddress": {"ipv4": {"value": "10.0.0.30"}}},
                            "nodes": {
                                "nodeList": [
                                    {"controllerVmIp": {"ipv4": {"value": f"10.0.0.{n}"}}} for n in (31, 32, 33)
                                ]
                            },
                        },
                        {"extId": new_id(), "name": "pc", "config": {"clusterFunction": ["PRISM_CENTRAL"]}},
                    ]
                },
                {},
            )
        if p.startswith("config/tasks/"):
            task = self.tasks.get(urllib.parse.unquote(last))
            return (200, {"data": task}, {}) if task else missing()
        self.calls.append((method, path))
        if self.fail_on and self.fail_on[0] == method and self.fail_on[1] in path:
            return 422, {"data": {"error": [{"message": "refused by test"}]}}, {}
        if p == "config/domain-managers":
            return 200, {"data": [self.central]}, {}
        if p == "config/categories":
            return 200, {"data": self.categories if query["$page"] == ["0"] else []}, {}
        if p.startswith("ahv/stats/vms/"):
            assert query["$startTime"] < query["$endTime"] or query["$startTime"] == query["$endTime"]
            if query.get("$statType") != ["AVG"]:  # as a real cluster does, unlike the documentation
                return 400, {"data": {"error": [{"message": "invalid argument with key '$statsType'"}]}}, {}
            stats = [] if self.read_kb is None else [{"controllerTotalReadIoSizeKb": n} for n in (-1, self.read_kb, 7)]
            return 200, {"data": {"extId": last, "stats": stats}}, {}
        if path == "/networking/v4.0/config/subnets":
            return 200, {"data": self.subnets if query["$page"] == ["0"] else []}, {}
        if p.startswith("ahv/config/vms/") and (method == "PUT" or "/$actions/" in p or p.endswith("/nics")):
            vm = self.vms.get(p.split("/")[3])
            if vm is None:
                return missing()
            if headers.get("If-Match") != "etag-" + vm["extId"]:
                return 412, {}, {}
            if method == "PUT":
                self.vms[vm["extId"]] = body | {"extId": vm["extId"]}
            elif p.endswith("/nics"):
                mac = body["backingInfo"].get("macAddress")
                if (
                    mac
                    and self.refuse_mac
                    and any(
                        n["backingInfo"].get("macAddress") == mac for v in self.vms.values() for n in v.get("nics", [])
                    )
                ):
                    return accepted(self.task("FAILED", error="MAC address is in use"))
                vm.setdefault("nics", []).append(
                    body | {"backingInfo": {"macAddress": "50:6b:8d:ff:ff:ff"} | body["backingInfo"]}
                )
            elif not (last == "shutdown" and self.ignore_shutdown):
                vm["powerState"] = "ON" if last == "power-on" and not self.dies else "OFF"
            return accepted(self.task())
        if p == "ahv/config/vms" and method == "GET":
            start = int(query["$page"][0]) * int(query["$limit"][0])
            return 200, {"data": list(self.vms.values())[start : start + int(query["$limit"][0])]}, {}
        if p == "ahv/config/vms":
            self.specs.append(copy.deepcopy(body))
            if self.refuse_vm and self.refuse_vm(body):
                inner = self.task("FAILED", error="no such thing here")
                outer = self.task("FAILED", error="Failed to perform the operation due to an internal error.")
                self.tasks[inner]["errorMessages"][0] |= {"code": "VMM-1", "argumentsMap": {"what": "thing"}}
                self.tasks[outer]["subTasks"] = [{"extId": inner}]
                return accepted(outer)
            vm = copy.deepcopy(body) | {"extId": new_id(), "powerState": "OFF", "disks": []}
            for d in body["disks"]:
                img = self.images[d["backingInfo"]["dataSource"]["reference"]["imageExtId"]]
                vm["disks"].append(self._disk(d["diskAddress"]["index"], img))
            self.vms[vm["extId"]] = vm
            return accepted(self.task(entities=[{"extId": vm["extId"], "rel": self.vm_rel}] if self.vm_rel else []))
        if p.startswith("ahv/config/vms/"):
            if last not in self.vms:
                return missing()
            if method == "GET":
                return 200, {"data": self.vms[last]}, {"ETag": "etag-" + last}
            if headers.get("If-Match") != "etag-" + last:
                return 412, {}, {}
            del self.vms[last]
            self.deleted_vms.append(last)
            return accepted(self.task())
        if p == "config/recovery-points" and (why := self.refuse_points.get(body["vmRecoveryPoints"][0]["vmExtId"])):
            task = self.task("FAILED", error=why)
            self.tasks[task]["operation"] = "CreateRecoveryPoint"
            return accepted(task)
        if p == "config/recovery-points":
            vm = copy.deepcopy(self.vms[body["vmRecoveryPoints"][0]["vmExtId"]])
            contents = [self.data.get(d["backingInfo"].get("diskExtId")) for d in vm["disks"]]
            rid = new_id()
            self.rps[rid] = {
                "vm": vm,
                "contents": contents,
                "recoveryPointType": body["recoveryPointType"],
                "points": {
                    "extId": new_id(),
                    "vmExtId": vm["extId"],
                    "diskRecoveryPoints": [
                        {
                            "diskRecoveryPointExtId": new_id(),
                            "diskExtId": d["backingInfo"].get("diskExtId") or d["extId"],
                        }
                        for d in vm["disks"]
                    ],
                },
            }
            return accepted(self.task(details={"recoveryPointExtId": rid}))
        if p.endswith("/$actions/discover-cluster"):
            new, old = body["spec"]["diskRecoveryPoint"], body["spec"]["referenceDiskRecoveryPoint"]
            if new["recoveryPointExtId"] not in self.rps or old["recoveryPointExtId"] not in self.rps:
                return missing()
            token = f"pass-{len(self.passes)}"
            if self.claims is not None:
                claims = base64.urlsafe_b64encode(json.dumps(self.claims).encode()).decode().rstrip("=")
                token = f"{token}.{claims}.signature"
            self.passes[token] = {"disk": new["diskRecoveryPointExtId"], "left": self.pass_uses}
            return 200, {"data": {"clusterIp": {"ipv4": {"value": "127.0.0.1"}}, "jwtToken": token}}, {}
        if p.endswith("/$actions/restore"):
            rp = self.rps[p.split("/")[2]]
            if self.fail_restore:
                return accepted(self.task("FAILED", error="no space left"))
            vm = copy.deepcopy(rp["vm"]) | {
                "extId": new_id(),
                "powerState": self.copy_power,
            }  # same name as the original!
            vm["disks"] = [
                self._disk(d["diskAddress"]["index"], c, d["backingInfo"]["diskSizeBytes"])
                for d, c in zip(rp["vm"]["disks"], rp["contents"])
                if c is not None
            ]
            self.vms[vm["extId"]] = vm
            return accepted(
                self.task(
                    "RUNNING" if self.hang_restore else "SUCCEEDED",
                    details={"vmExtIds": vm["extId"], "volumeGroupExtIds": ""},
                )
            )
        if p.startswith("config/recovery-points/"):
            if last not in self.rps:
                return missing()
            if method == "GET":
                rp = self.rps[last]
                data = {"extId": last, "recoveryPointType": rp["recoveryPointType"], "vmRecoveryPoints": [rp["points"]]}
                return 200, {"data": data}, {}
            del self.rps[last]
            return accepted(self.task())
        if p == "content/images":
            src = body["source"]
            if self.on_image:
                self.on_image()
            if src["$objectType"].endswith("VmDiskSource"):
                content = self.data[src["extId"]]
            else:
                try:
                    with urllib.request.urlopen(src["url"], timeout=20) as r:
                        content = r.read()
                except Exception as e:
                    return accepted(self.task("FAILED", error=f"download failed: {type(e).__name__}"))
                if hashlib.sha256(content).hexdigest() != body["checksum"]["hexDigest"]:
                    return accepted(self.task("FAILED", error="checksum mismatch"))
            iid = new_id()
            self.images[iid] = content
            return accepted(self.task(entities=[{"extId": iid, "rel": "vmm:content:image"}]))
        if p.endswith("/file"):
            iid = p.split("/")[2]
            return (
                302,
                None,
                {
                    "Location": f"http://localhost:{self.files.server_address[1]}/{iid}",
                    "X-Redirect-Token": f"NTNX_TOKEN={iid}",
                },
            )
        if p.startswith("content/images/") and method == "DELETE":
            return accepted(self.task()) if self.images.pop(last, None) is not None else missing()
        return 500, {"data": {"error": [{"message": f"mock has no {method} {path}"}]}}, {}

    def point(self, rp_id, vm_rp, disk_rp):
        """The content of a disk in a recovery point."""
        rp = self.rps[rp_id]
        assert rp["points"]["extId"] == vm_rp
        ids = [d["diskRecoveryPointExtId"] for d in rp["points"]["diskRecoveryPoints"]]
        return rp["contents"][ids.index(disk_rp)]

    def changed_regions(self, path, body):
        """Compares two recovery points in steps of 32 KiB, like the real thing, and sends the result in parts."""
        parts = path.split("/")
        new = self.point(parts[5], parts[7], parts[9])
        names = ("RecoveryPointExtId", "VmRecoveryPointExtId", "DiskRecoveryPointExtId")
        old = self.point(*(body["reference" + n] for n in names))
        step, regions, position = 32768, [], body["offset"] // 32768 * 32768
        while position < len(new) and len(regions) < self.page:
            data = new[position : position + step]
            if data != old[position : position + step] and position // step not in self.hide:
                kind = "REGULAR" if data.strip(b"\0") else "ZEROED"
                last = regions[-1] if regions else None
                if last and last["regionType"] == kind and last["offset"] + last["length"] == position:
                    last["length"] += step
                else:
                    regions.append({"offset": position, "length": step, "regionType": kind})
            position += step
        extra = [{"name": "fileSize", "value": str(len(new))}]
        if self.hints:
            extra.append({"name": "nextOffset", "value": str(position if position < len(new) else 0)})
        answer = {"data": regions, "metadata": {"extraInfo": extra, "flags": [{"name": "hasError", "value": False}]}}
        return self.edit_regions(answer) if self.edit_regions else answer

    # --- HTTP ------------------------------------------------------------

    def _api_handler(mock):
        class H(BaseHTTPRequestHandler):
            protocol_version, disable_nagle_algorithm = "HTTP/1.1", True

            def log_message(self, *a):
                pass

            def date_time_string(self, timestamp=None):
                return super().date_time_string(timestamp or time.time() - mock.clock_behind)

            def respond(self, status, body, headers):
                data = json.dumps(body).encode() if body is not None else b""
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def go(self):
                url = urllib.parse.urlsplit(self.path)
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
                if url.path.endswith("/compute-changed-regions"):
                    version, header = mock.door_way
                    path = url.path.removeprefix("/api").replace(f"/{version}/", "/v4.0/")
                    mock.calls.append((self.command, url.path.removeprefix("/api")))
                    prefix, other = (
                        ("NTNX_IGW_SESSION=", "Authorization") if header == "Cookie" else ("Bearer ", "Cookie")
                    )
                    entry = mock.passes.get(self.headers.get(header, "").removeprefix(prefix))
                    refused = self.headers.get(other) or not entry or entry["disk"] != path.split("/")[9]
                    early = (mock.claims or {}).get("nbf", 0) > time.time() - mock.clock_behind
                    if refused or early or f"/{version}/" not in url.path:
                        return self.respond(401, {"message": "Invalid cookies present in the request"}, {})
                    mock.spec_problems += SPEC.check(self.command, path, self.headers, body)
                    entry["left"] -= 1
                    if entry["left"] < 0:
                        return self.respond(401, {}, {})
                    return self.respond(200, mock.changed_regions(path, body), {})
                if not self.headers.get("Authorization", "").startswith("Basic "):
                    return self.respond(401, {}, {})
                path = url.path.removeprefix("/api")
                mock.spec_problems += SPEC.check(self.command, path, self.headers, body)
                rid = self.headers.get("NTNX-Request-Id")
                if rid and rid in mock.seen_requests:
                    return self.respond(*mock.seen_requests[rid])
                result = mock.handle(self.command, path, urllib.parse.parse_qs(url.query), self.headers, body)
                if rid:
                    mock.seen_requests[rid] = result
                if mock.fail_next and self.command == mock.fail_next[0]:
                    mock.fail_next.pop(0)  # the work happened but the answer got lost
                    return self.respond(503, {}, {})
                self.respond(*result)

            do_GET = do_POST = do_DELETE = do_PUT = go

        return H

    def _file_handler(mock):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                iid = self.path[1:]
                if self.headers.get("Cookie") != f"NTNX_TOKEN={iid}" or self.headers.get("Authorization"):
                    return self.send_error(403)
                content = mock.images[iid][: mock.truncate_to]
                part = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
                if part and mock.parts:
                    start, end = int(part[1]), min(int(part[2]) + 1, len(content))
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{end - 1}/{len(content)}")
                    content = content[start:end]
                else:
                    self.send_response(200)
                mock.served += len(content)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                if mock.drop_downloads:
                    mock.drop_downloads -= 1
                    content = content[: len(content) // 2]
                for i in range(0, len(content), 2**20):
                    self.wfile.write(content[i : i + 2**20])
                    time.sleep(mock.slow)

        return H
