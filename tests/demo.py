"""Runs the web interface against a made-up cluster, so it can be tried without Nutanix.

PYTHONPATH=. python tests/demo.py [state dir] [port]
"""

import logging
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import disks
from mock_prism import MockPrism

from second_wind.nutanix import PrismCentral
from second_wind.server import serve
from second_wind.web import Service

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
cluster = MockPrism()
for i, name in enumerate(["dc01", "sql01", "web-01", "web-02", "web-03", "files", "print", "test-ubuntu"]):
    r = random.Random(i)
    cluster.add_vm(
        name,
        [r.randbytes(r.randint(20, 60) * 2**20) for _ in range(1 + (name in ("sql01", "files")))],
        powerState="OFF" if name == "test-ubuntu" else "ON",
    )
folder = Path(tempfile.mkdtemp())
if disks.have("mkfs.ext4", "mkfs.xfs", "sfdisk"):  # two VMs with real file systems, to browse files in
    (folder / "x").mkdir()
    cluster.add_vm(
        "wiki", [disks.partitioned(folder, disks.ext4(folder), disks.lvm(folder, disks.xfs(folder / "x"))).read_bytes()]
    )
cluster.slow = 0.05


def factory(cfg):
    cfg.host, cfg.port = "127.0.0.1", cluster.port
    prism = PrismCentral(cfg, scheme="http")
    prism.poll_seconds = 0.2
    prism.member_port = cluster.port
    return prism


state = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
serve(Service(state, factory), "127.0.0.1", int(sys.argv[2]) if len(sys.argv) > 2 else 8480, secure=False)
