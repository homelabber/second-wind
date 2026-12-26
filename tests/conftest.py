import os
import random
import uuid

import pytest
from mock_prism import MockPrism

from second_wind.config import Job, Nutanix
from second_wind.nutanix import PrismCentral
from second_wind.repository import Repository
from second_wind.signing import Signer
from second_wind.storage import AzureStorage, DirectoryStorage, SmbStorage

MiB = 1024 * 1024
# Azurite's published development account; not a secret.
AZURITE = (
    "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT5"
    "0uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:{}/devstoreaccount1;"
)


SIGNER = Signer([b"k" * 16])


def noise(n, seed=0):
    return random.Random(seed).randbytes(n)


@pytest.fixture
def mock():
    m = MockPrism()
    yield m
    m.close()
    assert m.spec_problems == []


@pytest.fixture
def prism(mock):
    p = PrismCentral(Nutanix(host="127.0.0.1", port=mock.port, username="u", password="p"), scheme="http")
    p.poll_seconds = p.retry_seconds = 0.01
    p.member_port = mock.port
    return p


@pytest.fixture(params=["directory", "smb", "azure"])
def storage(request, tmp_path):
    if request.param == "directory":
        yield DirectoryStorage(tmp_path / "repo")
        return
    if request.param == "smb":
        if not os.environ.get("SMB_PORT"):
            pytest.skip("set SMB_PORT to test against a Samba server")
        yield SmbStorage(
            "127.0.0.1", "backup", f"t{uuid.uuid4().hex}/nutanix", os.environ["USER"], "pw", int(os.environ["SMB_PORT"])
        )
        return
    port = os.environ.get("AZURITE_PORT")
    if not port:
        pytest.skip("set AZURITE_PORT to test against the Azurite emulator")
    from azure.storage.blob import ContainerClient

    client = ContainerClient.from_connection_string(AZURITE.format(port), f"t{uuid.uuid4().hex}")
    client.create_container()
    yield AzureStorage(client, prefix="some/prefix")
    client.delete_container()


@pytest.fixture
def repo(storage):
    Repository.init(storage)
    return Repository.open(storage, SIGNER, workers=4)


@pytest.fixture
def job():
    return Job("nightly", ["web*"], "r", full_read=0)
