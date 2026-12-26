"""The web server: sign-in, the JSON API behind the interface, and the static pages."""

from __future__ import annotations

import base64
import hmac
import logging
import secrets
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from itertools import islice
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests
from flask import Flask, Response, g, jsonify, request, send_from_directory

from . import config, nutanix, selfcopy, sso
from .activities import ACTIVE, Activity, Runner, Scheduler, acting, next_due
from .alerts import Alerts, send_test
from .audit import WORDS, Audit
from .backup import Cancelled, apply_retention, belongs, run_job
from .changes import Tracker
from .config import Settings, SettingsError, public
from .copies import copy_job
from .errors import BackupError
from .limits import Throttle
from .nutanix import Journal, PrismCentral, UntrustedCertificate, Workspace, fingerprint_of
from .reader import Reader
from .report import Space, vm_rows, weekly
from .repository import ENCRYPTED, Repository
from .restore import current_vm, replace_vm, restore_vm
from .sealing import SealedStorage, open_key
from .signing import Signer, key_hash, key_text, new_key, parse_key
from .storage import open_storage
from .trials import Results, choose, test_restore, testable
from .users import SESSION_HOURS, Auth, may, needed_for, setup_code, token_hash

log = logging.getLogger(__name__)
MAX_BODY = 1024 * 1024
BROWSING_AT_ONCE = 4
# Addresses that change saved settings, and the section they change.
SECTIONS = {
    "save_nutanix": "nutanix",
    "save_alerts": "alerts",
    "save_limits": "limits",
    "save_tests": "tests",
    "save_restore": "restore",
    "save_appearance": "appearance",
    "edit_storage": "repositories",
    "edit_job": "jobs",
    "edit_user": "users",
    "save_sso": "sso",
}
NO_PASSWORD = {"password", "start_two_factor", "confirm_two_factor", "stop_two_factor", "new_codes"}
OPEN_PATHS = {f"/api/sso/{kind}/{step}" for kind in sso.LABELS for step in ("start", "callback")} | {
    "/api/session",
    "/api/setup",
    "/api/login",
}


# --- the application -------------------------------------------------------


class Service:
    """Everything the pages can ask for, independent of HTTP."""

    def __init__(self, state_dir: str | Path, prism_factory=PrismCentral):
        self.settings = Settings(state_dir)
        if not self.settings.get("signing")["keys"]:
            self.settings.change(lambda d: d["signing"].update(keys=[key_text(new_key())]))
        if not self.settings.get("server")["id"]:
            self.settings.change(lambda d: d["server"].update(id=uuid.uuid4().hex))
        self.auth = Auth(self.settings)
        self.state_dir = self.settings.state_dir
        self.audit = Audit(self.state_dir)
        self.flows = sso.Flows(self.settings)
        self.prism_factory = prism_factory
        self.runner = Runner(self.state_dir)
        self.alerts = Alerts(self.settings, self.runner.save)
        self.runner.on_finish = self.alerts.finished
        self.scheduler = Scheduler(
            self.settings,
            self.start_backup,
            self.state_dir,
            {
                "restore-tests": (lambda: self.settings.get("tests")["schedule"], self.start_test),
                "weekly-report": (
                    self._report_schedule,
                    lambda by: threading.Thread(target=self.send_report, daemon=True).start(),
                ),
            },
        )
        self.throttle = Throttle(lambda: self.settings.get("limits"))
        self.space, self.tests = Space(self.state_dir), Results(self.state_dir)
        self._summaries: dict[str, dict] = {}
        self._browsers: dict[tuple, tuple[float, Reader]] = {}
        self._browser_mutex = threading.Lock()
        self._browsing = threading.BoundedSemaphore(BROWSING_AT_ONCE)
        self._vms: tuple[float, list[dict]] | None = None

    def background(self) -> None:
        """Start the threads that work without anyone asking."""
        for activity in self.runner.untold():
            self.alerts.finished(activity)
        threading.Thread(target=self.alerts.run, daemon=True).start()
        threading.Thread(target=self.scheduler.run, daemon=True).start()
        threading.Thread(target=self._sweep, daemon=True).start()

    def _sweep(self) -> None:
        """Remove what crashed or interrupted runs left on the cluster, now and every hour."""
        while True:
            left = list(self._abandoned_items())
            if (left or self._unused_points()) and self.settings.get("nutanix").get("host"):
                try:
                    self.start_cleanup("schedule")
                except BackupError as e:
                    log.error("%s", e)
            # A VM waiting to be put back is urgent; leftover copies are not.
            time.sleep(300 if any(i["kind"] == "original" for i in left) else 3600)

    def _unused_points(self) -> list[str]:
        """Recovery points kept for jobs that no longer need them."""
        jobs = [self.settings.job(i) for i in self.settings.get("jobs")]
        return Tracker(self.state_dir).unused(jobs)

    def _abandoned_items(self):
        for journal in Journal.abandoned(self.state_dir):
            items = list(journal.items)
            journal.close()
            yield from items

    def prism(self) -> PrismCentral:
        prism = self.prism_factory(self.settings.nutanix())
        prism.pause = self.throttle
        return prism

    def storage_settings(self, repo_id: str) -> dict:
        saved = self.settings.get("repositories").get(repo_id)
        if not saved:
            raise SettingsError("That storage no longer exists")
        return saved

    def signer(self) -> Signer:
        saved = self.settings.get("signing")
        return Signer(map(parse_key, saved["keys"]), saved["accepted"])

    def repo(self, repo_id: str, signer: Signer | None = None) -> Repository:
        saved = self.storage_settings(repo_id)
        key = base64.b64decode(saved["data_key"]) if saved.get("data_key") else None
        return Repository.open(open_storage(saved), signer or self.signer(), data_key=key)

    def save_storage(self, repo_id: str | None, data: dict) -> dict:
        """Save a location that already holds a repository, or create one there if the person agreed to that.

        Returns {"id"}, or a question for the person: {"empty"} or {"sealed"}, with a message in "error".
        """
        old = self.storage_settings(repo_id) if repo_id else {}
        new = config.check_storage(data, old)
        if any(r["name"] == new["name"] for i, r in self.settings.get("repositories").items() if i != repo_id):
            raise SettingsError("Another storage already has that name")
        storage, signer = open_storage(new), self.signer()
        if new.get("lock_days") and new["lock_days"] != old.get("lock_days"):
            storage.check_locks()
        if new.get("snapshot_days") and (problem := storage.protection_problem()):
            raise SettingsError(problem)
        try:
            storage.read("repo.json")
        except FileNotFoundError:
            if data.get("create") is not True:
                return {"error": f"There are no backups in {storage} yet.", "empty": True}
            encrypt = data.get("encrypt") is True
            if encrypt and not self.settings.get("signing")["saved"]:
                raise SettingsError(
                    "Save your recovery key first, under Settings. "
                    "Without it, encrypted backups are lost together with this server"
                ) from None
            Repository.init(storage, signer.keys[0] if encrypt else None)
        if Repository.meta(storage)["format"] == ENCRYPTED:
            key = self._storage_key(storage, old, data)
            if not key:
                return {"error": f"{storage} is encrypted. Enter the recovery key it was made with.", "sealed": True}
            new["data_key"] = base64.b64encode(key).decode()
        elif old.get("data_key"):
            raise SettingsError(
                "The storage saved here is encrypted and this one is not. Add it as a new storage instead"
            )
        key = repo_id or secrets.token_hex(4)
        self.settings.change(lambda d: d["repositories"].update({key: new}))
        self._summaries.pop(key, None)
        return {"id": key}

    def _storage_key(self, storage, old: dict, data: dict) -> bytes | None:
        """The key of an encrypted storage: opened with a recovery key, or the one saved before if it still fits."""
        keys = self.signer().keys
        if data.get("recovery_key"):
            keys = [*keys, parse_key(str(data["recovery_key"])[:200])]
        if key := open_key(Repository.meta(storage).get("key"), keys):
            return key
        if saved := old.get("data_key"):
            key = base64.b64decode(saved)
            try:
                first = next(iter(storage.list("backups")), None)
                if first:
                    SealedStorage(storage, key).read(first)
                return key
            except (BackupError, FileNotFoundError):
                pass
        return None

    def _relock(self) -> list[str]:
        """Lock the keys of all encrypted storages with the current recovery key. Returns where that failed."""
        failed = []
        for repo_id, r in self.settings.get("repositories").items():
            if r.get("data_key"):
                try:
                    self.repo(repo_id).relock()
                except Exception as e:
                    failed.append(r["name"])
                    log.error(
                        "Storage %s can still only be opened with the previous recovery key, so keep that one too. "
                        "This is tried again with every backup: %s",
                        r["name"],
                        describe(e),
                    )
        return failed

    def save_own_settings(self) -> None:
        """Put an encrypted copy of this server's settings on every storage. Problems never spoil a backup."""
        settings = {k: self.settings.get(k) for k in selfcopy.SECTIONS}
        for r in self.settings.get("repositories").values():
            try:
                host, key = socket.gethostname(), self.signer().keys[0]
                if selfcopy.save(open_storage(r), settings["server"]["id"], host, settings, key):
                    log.info("Saved a copy of this server's settings to %s", r["name"])
            except Exception as e:
                log.info("Could not save a copy of this server's settings to %s: %s", r["name"], describe(e))

    def restore_own_settings(self, repo_id: str, text: str, apply: bool) -> dict:
        """Take over the settings of a lost server. Without `apply`, only say what there is."""
        key = parse_key(text)
        if key_hash(key) in self.settings.get("signing").get("retired", []):
            raise SettingsError("That key was replaced on this server, so it is no longer accepted")
        found = selfcopy.find(open_storage(self.storage_settings(repo_id)), key)
        new = {k: found["settings"].get(k, Settings.EMPTY[k]) for k in selfcopy.SECTIONS}
        about = {
            "host": str(found.get("host", "")),
            "saved": datetime.strptime(found["saved"], "%Y%m%dT%H%M%S").isoformat() + "+00:00",
            "jobs": [j["name"] for j in new["jobs"].values()],
            "storages": [r["name"] for r in new["repositories"].values()],
        }
        if apply:
            if any(a.status in ACTIVE for a in self.runner.recent()):
                raise SettingsError("Wait until nothing is running, then try again")
            self.settings.change(lambda d: d.update(new))
            self._forget_caches()
        return about

    def _forget_caches(self) -> None:
        self._vms = None
        self._summaries.clear()
        with self._browser_mutex:
            self._browsers.clear()

    def adopt_key(self, text: str) -> None:
        """Take over a recovery key from an earlier server, to trust its backups and sign new ones with it.

        Only a key that fits backups we can see is taken, which catches mix-ups. It doesn't show the key is genuine:
        someone who can write to the storage can sign with a key of their own. Hence the warning on the page.
        """
        key = parse_key(text)
        if key_hash(key) in self.settings.get("signing").get("retired", []):
            raise SettingsError("That key was replaced on this server, so it is no longer accepted")
        candidate = Signer([key])
        found = False
        for repo_id in self.settings.get("repositories"):
            try:
                found = found or any(b["trusted"] for b in self.repo(repo_id, candidate).backups(damaged=[]))
            except Exception as e:
                log.warning("Could not look for backups signed with this key: %s", describe(e))
        if not found:
            raise SettingsError("No backup in the connected storage was signed with this key")

        def adopt(d: dict) -> None:
            # A key that has signed nothing is dropped, which leaves one key to write down instead of two.
            s = d["signing"]
            others = [k for k in s["keys"] if k != key_text(key)] if s["used"] else []
            s.update(keys=[key_text(key), *others], used=True, saved=s["saved"] or not others)

        self.settings.change(adopt)
        self._relock()

    def accept(self, fingerprints) -> None:
        """Trust backups that have no valid signature, because the person says they are genuine."""
        shown = {b["fingerprint"] for b in self.history()["backups"] if not b["trusted"]}
        if (
            not isinstance(fingerprints, list)
            or not fingerprints
            or not all(isinstance(f, str) and f in shown for f in fingerprints)
        ):
            raise SettingsError("Choose the backups to trust. If the list has changed, reload the page")
        self.settings.change(lambda d: d["signing"].update(accepted=sorted({*d["signing"]["accepted"], *fingerprints})))

    def start_replace_key(self, keep) -> Activity:
        """Queue a change to a new key, for when the old one may have leaked.

        `keep` holds the fingerprints of the backups the person recognizes. Any other loses its trust, because
        whoever had the old key could have signed it.
        """
        if not isinstance(keep, list) or not all(isinstance(f, str) for f in keep):
            raise SettingsError("The request was not understood")
        if any(a.status in ACTIVE and a.kind in ("backup", "copy", "rekey") for a in self.runner.recent()):
            raise SettingsError("Wait until the running backup has finished, then try again")
        wanted = set(keep)

        def work(a: Activity):
            # Runs in the lane of the backups, so none can be signing with the old key meanwhile.
            a.report(step="Reading backups")
            kept: dict[str, list[dict]] = {}
            left = 0
            for repo_id, r in self.settings.get("repositories").items():
                try:
                    trusted = [b for b in self.repo(repo_id).backups(damaged=[]) if b["trusted"]]
                except Exception as e:
                    raise BackupError(
                        f"Nothing was changed, because storage {r['name']} can't be read: {describe(e)}"
                    ) from e
                kept[repo_id] = [b for b in trusted if b["fingerprint"] in wanted]
                left += len(trusted) - len(kept[repo_id])
            backups = [(repo_id, b) for repo_id, found in kept.items() for b in found]
            a.report()  # the last moment to cancel without any effect

            def replace(d: dict) -> None:
                # Trust them by fingerprint first. So if anything below fails, they can still be restored here.
                s = d["signing"]
                s.update(
                    retired=sorted({*s.get("retired", []), *(key_hash(parse_key(k)) for k in s["keys"])}),
                    keys=[key_text(new_key())],
                    accepted=sorted({b["fingerprint"] for _, b in backups}),
                    used=bool(backups),
                    saved=False,
                )

            self.settings.change(replace)
            log.info("The old key is no longer accepted")
            stuck = self._relock()
            signed = self._sign_again(kept, a)
            self.save_own_settings()
            if left:
                log.warning("Backups no longer trusted, because they were not ticked: %d", left)
            message = f"New key in use, {signed} backup{'s' * (signed != 1)} signed with it. Save the new recovery key"
            if stuck:
                return False, f"{message}, and keep the old one: {', '.join(stuck)} still needs it. See the log"
            if missing := len(backups) - signed:
                return False, f"{message}. {missing} could not be signed again and are trusted on this server only"
            return True, message

        return self.runner.submit(Activity("rekey", "Recovery key"), work)

    def _sign_again(self, kept: dict[str, list[dict]], a: Activity) -> int:
        """Sign these backups with the current key, so a replacement server recognizes them. Returns how many worked."""
        done: set[str] = set()
        total, tried = sum(map(len, kept.values())), 0
        try:
            for repo_id, backups in kept.items():
                try:
                    repo = self.repo(repo_id)
                    with repo.lock("change of key", a.report):
                        for b in backups:
                            tried += 1
                            a.report(step="Signing backups", done=tried, total=total, unit="backups")
                            try:
                                repo.sign_again(b)
                                done.add(b["fingerprint"])
                            except Exception as e:  # such as storage that forbids changes
                                log.error("Backup %s of %s: %s", b["id"], b["vm_name"], describe(e))
                except Cancelled:
                    raise
                except Exception as e:
                    log.error("%s", describe(e))
        finally:
            # A valid signature makes the separate trust unnecessary. The caches still hold the old signatures.
            self.settings.change(
                lambda d: d["signing"].update(accepted=[f for f in d["signing"]["accepted"] if f not in done])
            )
            self._forget_caches()
        return len(done)

    def backups(self, repo_id: str, damaged: list[str]) -> list[dict]:
        return self.repo(repo_id).backups(self._summaries.setdefault(repo_id, {}), damaged)

    def member_certificates(self) -> list[dict]:
        """The certificate every cluster member shows right now, for the person to review. Nothing is sent to them."""
        trusted = self.settings.get("nutanix").get("trusted_certificates", {})
        names = dict.fromkeys(sorted(nutanix.refused | trusted.keys()), "") | self.prism().members()

        def look(address: str) -> dict:
            out = {"address": address, "cluster": names[address], "fingerprint": "", "state": "unreachable"}
            try:
                out["fingerprint"] = fingerprint_of(config.host_and_port(address))
            except (OSError, SettingsError) as e:
                return out | {"error": describe(e)}
            known = trusted.get(address)
            return out | {"state": "new" if not known else "trusted" if known == out["fingerprint"] else "changed"}

        with ThreadPoolExecutor(16) as pool:
            return list(pool.map(look, names))

    def vms(self, fresh: bool = False) -> list[dict]:
        """VMs from Prism, at most a minute old, without our temporary copies."""
        if fresh or not self._vms or time.time() - self._vms[0] > 60:
            prism = self.prism()
            self._vms = (time.time(), prism.mark_itself(prism.vms()))
        temporary = Journal.all_ids(self.state_dir)
        return [v for v in self._vms[1] if v["extId"] not in temporary]

    # --- activities

    def start_backup(self, job_id: str, by: str = "you") -> Activity:
        """Queue a run of a job."""
        job = self.settings.job(job_id)
        if running := self.runner.active("backup", job_id):
            if by == "schedule":
                log.warning("Job %s is still running, skipping this scheduled run", job.name)
                if not job.schedule.get("every"):  # several times a day, one that is skipped now and then is normal
                    self.alerts.tell(
                        f"Backup skipped: {job.name}", "The previous run of this job has not finished yet."
                    )
                return running
            raise SettingsError("This job is already running or waiting")

        def work(a: Activity):
            if not self.settings.get("signing")["used"]:
                self.settings.change(lambda d: d["signing"].update(used=True))
            repo = self.repo(job.repository)
            repo.relock()
            ok = run_job(self.prism(), repo, job, self.state_dir, a.report)
            self._look_after(job.repository, repo)
            self.save_own_settings()
            if job.copy and not self.runner.active("copy", job_id):
                self.start_copy(job_id, by)
            return ok, "All VMs backed up" if ok else "Some VMs were not backed up"

        return self.runner.submit(Activity("backup", job.name, job_id, by), work)

    def _look_after(self, repo_id: str, repo: Repository) -> None:
        """Warn about a storage that is getting full, or isn't protected against deletion as it should be."""
        try:
            self.space.add(repo_id, repo.storage.space())
            name = self.storage_settings(repo_id)["name"]
            for problem in (self.space.problem(repo_id, name), repo.storage.protection_problem()):
                if problem:
                    log.warning("%s", problem)
        except Exception as e:
            log.info("Could not look at the state of the storage: %s", describe(e))

    def start_copy(self, job_id: str, by: str = "you") -> Activity:
        """Queue bringing a job's second copy up to date."""
        job = self.settings.job(job_id)
        if not job.copy:
            raise SettingsError("This job has no second copy")
        if self.runner.active("copy", job_id):
            raise SettingsError("The second copy of this job is already being made")
        if any(a.kind == "rekey" and a.status in ACTIVE for a in self.runner.recent()):
            raise SettingsError("Wait until the change of key has finished, then try again")

        def work(a: Activity):
            repo_id = job.copy["repository"]
            target = self.repo(repo_id)
            target.relock()
            copied, failed = copy_job(self.repo(job.repository), target, job, a.report, self.throttle)
            self._look_after(repo_id, target)
            if failed:
                return False, f"{copied} copied, {failed} could not be copied"
            return True, f"{copied} backup{'s' * (copied != 1)} copied" if copied else "Already up to date"

        return self.runner.submit(Activity("copy", job.name, job_id, by), work, "copy")

    def start_recover(self, repo_id: str) -> Activity:
        """Queue bringing back deleted files from a storage that locks them."""
        saved = self.storage_settings(repo_id)
        if "lock_days" not in saved:
            raise SettingsError("Only storage with deletion protection can bring back deleted backups")

        def work(a: Activity):
            repo = self.repo(repo_id)
            with repo.lock("recovery of deleted backups", a.report):
                back, lost = repo.recover(a.report)
            self._summaries.pop(repo_id, None)
            message = f"{back} file{'s' * (back != 1)} brought back" if back else "Nothing had to be brought back"
            return not lost, f"{message}, {lost} could not be" if lost else message

        return self.runner.submit(Activity("recover", saved["name"], repo_id), work)

    def start_test(self, by: str = "you") -> Activity:
        """Queue a restore test of the VM that has waited longest for one."""
        if running := self.runner.active("test", ""):
            if by == "schedule":
                return running
            raise SettingsError("A restore test is already running")
        cfg = self.settings.get("tests")

        def work(a: Activity):
            a.report(step="Choosing a backup", done=0, total=0)
            everything = []
            for repo_id in self.settings.get("repositories"):
                try:
                    everything += [(repo_id, b) for b in self.backups(repo_id, [])]
                except Exception as e:
                    log.warning("%s", describe(e))
            while True:
                found = choose(everything, self.tests.all(), cfg["max_gb"] * 2**30)
                if not found:
                    raise BackupError("There is no backup to test, or all are larger than the limit for tests")
                repo_id, chosen = found
                repo = self.repo(repo_id)
                backup = repo.find(chosen["id"])
                if not (reason := testable(repo, backup)):
                    break
                log.info("%s can't be tested: %s", backup["vm_name"], reason)
                self._tested(backup, None, reason)
                everything = [x for x in everything if x[1]["vm_id"] != backup["vm_id"]]
            a.title = backup["vm_name"]

            def look_inside(b: dict) -> int:
                """How many file systems in the backup can be read."""
                readable = 0
                try:
                    with self.browsing(repo_id, b["id"]) as browser:
                        for v in browser.describe(a.report):  # stops at once when a restore needs the lane
                            if not v["problem"]:
                                browser.list(v["index"], [], a.report)
                                readable += 1
                except Cancelled:
                    raise
                except Exception as e:  # many disks have something we can't read, which says nothing about the backup
                    log.info("Not everything inside the backup could be read: %s", describe(e))
                return readable

            def action(prism, space):
                return test_restore(
                    prism,
                    space,
                    repo,
                    backup,
                    minutes=cfg["minutes"],
                    look_inside=look_inside,
                    progress=a.report,
                    **self.restore_address(),
                )

            try:
                _, (ok, result) = self._with_workspace(action)
            except Cancelled:
                raise
            except BackupError as e:
                if not a.cancel.is_set():  # a cancelled upload shows up as an error of Nutanix
                    self._tested(backup, False, str(e))
                raise
            self._tested(backup, ok, result)
            return True, f"{backup['vm_name']}: {result}"

        return self.runner.submit(Activity("test", "Choosing a VM", "", by), work, "restore")

    def _tested(self, backup: dict, ok: bool | None, text: str) -> None:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        self.tests.add(
            backup["vm_id"], {"time": now, "ok": ok, "text": text, "backup": backup["id"], "name": backup["vm_name"]}
        )

    def _make_way(self) -> None:
        """A restore that someone waits for goes before a test."""
        if test := self.runner.active("test", ""):
            test.cancel.set()

    def start_verify(self, repo_id: str, ids: list[str], repair: bool) -> Activity:
        """Queue a check of all backups, or of those with the given ids."""
        name = self.storage_settings(repo_id)["name"]

        def work(a: Activity):
            repo = self.repo(repo_id)
            wanted = [b for b in repo.backups() if not ids or b["id"] in ids]
            chosen = [b for b in wanted if b["trusted"]]
            unsigned = len(wanted) - len(chosen)
            a.report(step="Checking blocks", done=0, total=0, unit="blocks")

            def run():
                return repo.verify(chosen, repair, a.report)

            if repair:
                with repo.lock("check", a.report):
                    checked, damaged, bad = run()
            else:
                checked, damaged, bad = run()
            for reason in damaged.values():
                log.error("%s", reason)
            names = {b["id"]: f"{b['vm_name']} of {b['created'][:16].replace('T', ' ')} UTC" for b in chosen}
            for b in bad:
                log.error("Damaged backup: %s", names[b])
            if bad:
                return False, f"{len(bad)} of {len(chosen)} backups are damaged"
            message = f"{len(chosen)} backup{'s' * (len(chosen) != 1)} checked, no damage found"
            if unsigned:
                return False, f"{message}. Left out {unsigned} not signed by this server; see the Backups page"
            return True, message

        return self.runner.submit(Activity("verify", name, repo_id), work)

    def restore_address(self) -> dict:
        restore = self.settings.get("restore")
        return {"advertise_host": restore["host"] or self.own_address(), "port": restore["port"]}

    def start_restore(
        self,
        repo_id: str,
        backup_id: str,
        name: str,
        network: str = "none",
        keep_mac: bool = False,
        power_on: bool = False,
        cluster_id: str | None = None,
    ) -> Activity:
        """Queue a restore as a new VM."""
        backup = self.repo(repo_id).find(backup_id)
        address = self.restore_address()
        if (
            keep_mac
            and power_on
            and network != "none"
            and any(
                v.get("powerState") != "OFF" and (v["extId"] == backup["vm_id"] or v["name"] == backup["vm_name"])
                for v in self.vms(fresh=True)
            )
        ):
            raise SettingsError(
                "The original VM is running with the same MAC addresses. Use new ones, or don't start the restored VM"
            )

        def work(a: Activity):
            def action(prism, space):
                restore_vm(
                    prism,
                    space,
                    self.repo(repo_id),
                    backup,
                    name=name,
                    cluster_id=cluster_id,
                    network=network,
                    keep_mac=keep_mac,
                    power_on=power_on,
                    progress=a.report,
                    **address,
                )
                return f"Created {name}"

            return self._with_workspace(action)

        self._make_way()
        return self.runner.submit(Activity("restore", f"{backup['vm_name']} as {name}", backup_id), work, "restore")

    def start_replace(self, repo_id: str, backup_id: str, force_off: bool) -> Activity:
        """Queue putting a backup in the place of its VM."""
        backup = self.repo(repo_id).find(backup_id)
        address = self.restore_address()
        if not current_vm(self.vms(fresh=True), backup):
            raise SettingsError("The original VM no longer exists. Restore to a new VM instead")
        if any(
            a.kind == "replace" and a.title == backup["vm_name"] and a.status in ACTIVE for a in self.runner.recent()
        ):
            raise SettingsError("This VM is already being replaced")

        def work(a: Activity):
            def action(prism, space):
                _, kept = replace_vm(
                    prism, space, self.repo(repo_id), backup, force_off=force_off, progress=a.report, **address
                )
                return f"Replaced. The previous VM is kept, powered off, as {kept}"

            return self._with_workspace(action)

        self._make_way()
        return self.runner.submit(Activity("replace", backup["vm_name"], backup_id), work, "restore")

    def _with_workspace(self, action):
        """Run action(prism, workspace) and always clean up after it, also when it fails or is cancelled."""
        journal = Journal.new(self.state_dir)
        space = Workspace(self.prism(), journal)
        try:
            message = action(space.prism, space)
        finally:
            if space.cleanup():
                log.warning("Not everything could be cleaned up; this is retried automatically")
            journal.close()
            self._vms = None
        return True, message

    @contextmanager
    def browsing(self, repo_id: str, backup_id: str):
        """Yields an opened backup. A disk crafted to stall the reader can take these places, not the server."""
        if not self._browsing.acquire(timeout=10):
            raise SettingsError("Other backups are still being read. Try again in a moment")
        try:
            yield self._browser(repo_id, backup_id)
        finally:
            self._browsing.release()

    def _browser(self, repo_id: str, backup_id: str) -> Reader:
        """An opened backup, kept for a while because opening one takes many small reads."""
        with self._browser_mutex:
            self._browsers = {k: b for k, b in self._browsers.items() if b[0] > time.time() - 900 and b[1].usable}
            key = (repo_id, backup_id)
            if key not in self._browsers:
                while len(self._browsers) >= 3:
                    del self._browsers[min(self._browsers, key=lambda k: self._browsers[k][0])]
                repo = self.repo(repo_id)
                self._browsers[key] = (0, Reader(repo, repo.find(backup_id)))
            opened = self._browsers[key][1]
            self._browsers[key] = (time.time(), opened)
            return opened

    def start_prune(self, job_id: str) -> Activity:
        """Queue a job's retention without a backup."""
        job = self.settings.job(job_id)

        def work(a: Activity):
            repo = self.repo(job.repository)
            with repo.lock(f"retention of {job.name}", a.report):
                n = apply_retention(repo, job)
                repo.collect_garbage()
            return True, f"Removed {n} expired backup{'s' * (n != 1)}"

        return self.runner.submit(Activity("prune", job.name, job_id), work)

    def start_cleanup(self, by: str = "you") -> Activity:
        """Queue removing what earlier runs left on the cluster."""

        def work(a: Activity):
            prism, failed = self.prism(), 0
            for journal in Journal.abandoned(self.state_dir):
                failed += Workspace(prism, journal).cleanup()
                journal.close()
            tracker = Tracker(self.state_dir)
            for key in self._unused_points():
                tracker.replace(key, None)
                failed += not tracker.remove_stale(prism, key)
            return not failed, f"{failed} could not be removed" if failed else "Temporary objects removed"

        return self.runner.submit(Activity("cleanup", "Temporary objects on Nutanix", by=by), work)

    def own_address(self) -> str:
        """This server's address as seen on the route to Prism Central."""
        cfg = self.settings.nutanix()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((cfg.host, cfg.port))
                return s.getsockname()[0]
        except OSError as e:
            raise SettingsError("Can't work out this server's address; enter it under Settings, Restores") from e

    # --- views

    def overview(self) -> dict:
        """What the pages poll every few seconds. Must stay cheap: no Nutanix, no storage."""
        recent = self.runner.recent()
        jobs = []
        for job_id, job in self.settings.get("jobs").items():
            last = next((a for a in recent if (a.kind, a.ref) == ("backup", job_id) and a.status not in ACTIVE), None)
            current = self.runner.active("backup", job_id)
            last_copy = next(
                (a for a in recent if (a.kind, a.ref) == ("copy", job_id) and a.status not in ACTIVE), None
            )
            due = next_due(job["schedule"], datetime.now()).isoformat() if job["schedule"] else None
            jobs.append(
                job
                | {
                    "id": job_id,
                    "last": last.view() if last else None,
                    "next": due,
                    "running": current.view() if current else None,
                    "copying": bool(self.runner.active("copy", job_id)),
                    "last_copy": last_copy.view() if last_copy else None,
                }
            )
        return {
            "nutanix": public(self.settings.get("nutanix")),
            "jobs": sorted(jobs, key=lambda j: j["name"].lower()),
            "repositories": [public(r) | {"id": i} for i, r in self.settings.get("repositories").items()],
            "restore": self.settings.get("restore"),
            "cthulhu": self.settings.get("appearance")["cthulhu"],
            "alerts": self.alert_view(),
            "refused": sorted(nutanix.refused),
            "key_saved": self.settings.get("signing")["saved"],
            "timezone": time.strftime("%Z"),
            "limits": self.settings.get("limits"),
            "tests": self.settings.get("tests"),
            "space": {i: self.space.outlook(i) for i in self.settings.get("repositories")},
            "failed_tests": sorted(t["name"] for t in self.tests.all().values() if t["ok"] is False),
        }

    def report(self) -> dict:
        """The Reports page. Reads Nutanix and every storage."""
        history, problem = self.history(), ""
        try:
            vms = self.vms()
        except Exception as e:
            vms, problem = [], describe(e)
        month = (datetime.now(UTC) - timedelta(days=30)).isoformat()
        storages = []
        for repo_id, r in self.settings.get("repositories").items():
            mine = [b for b in history["backups"] if b["repository"] == repo_id and b["trusted"]]
            storages.append(
                {
                    "name": r["name"],
                    "space": self.space.outlook(repo_id),
                    "backups": len(mine),
                    "month": sum(b["written"] for b in mine if b["created"] >= month),
                }
            )
        return {
            "vms": vm_rows(vms, self.settings.get("jobs"), history["backups"], self.tests.all()),
            "storages": storages,
            "problem": problem,
        }

    def _report_schedule(self) -> dict | None:
        return {"time": "08:00", "days": [0]} if self.settings.get("alerts").get("report") else None

    def send_report(self) -> None:
        """The weekly message."""
        r = self.report()
        lines = weekly(r["vms"], r["storages"])
        self.alerts.tell("Weekly report", *([f"Nutanix can't be read: {r['problem']}"] if r["problem"] else []), *lines)

    def alert_view(self) -> dict:
        """The alert settings without secrets. The webhook address is one: whoever has it can post to the channel."""
        cfg = self.settings.get("alerts")
        return {
            "when": cfg["when"],
            "report": cfg.get("report", False),
            "email": cfg["email"] and public(cfg["email"]),
            "chat": cfg["chat"] and {"kind": cfg["chat"]["kind"], "host": urlsplit(cfg["chat"]["url"]).hostname},
            "problem": "; ".join(self.alerts.problems.values()),
        }

    def history(self) -> dict:
        """Every backup, from every storage, plus the storages that can't be read."""
        found, problems = [], []
        for repo_id, r in self.settings.get("repositories").items():
            damaged: list[str] = []
            try:
                for b in self.backups(repo_id, damaged):
                    found.append(
                        {k: b[k] for k in ("id", "vm_id", "vm_name", "created", "consistency", "written", "warnings")}
                        | {
                            "trusted": b["trusted"],
                            "fingerprint": b["fingerprint"],
                            "repository": repo_id,
                            "size": sum(d["disk_size"] for d in b["disks"]),
                            "disks": [
                                {
                                    "address": f"{d['address']['busType']} {d['address'].get('index', 0)}",
                                    "size": d["size"],
                                    "format": d["format"],
                                }
                                for d in b["disks"]
                            ],
                        }
                    )
            except Exception as e:
                problems.append({"repository": repo_id, "name": r["name"], "message": describe(e)})
            if damaged:
                problems.append({"repository": repo_id, "name": r["name"], "message": "; ".join(damaged[:3])})
        found.sort(key=lambda b: b["created"], reverse=True)
        return {"backups": found, "problems": problems}

    def vm_view(self, fresh: bool) -> list[dict]:
        """The VM list, with the jobs that cover each one."""
        jobs = self.settings.get("jobs")
        return sorted(
            (
                {
                    "id": v["extId"],
                    "name": v["name"],
                    "power": v.get("powerState", ""),
                    "size": sum((d.get("backingInfo") or {}).get("diskSizeBytes") or 0 for d in v.get("disks") or []),
                    "itself": v["itself"],
                    "jobs": [
                        i
                        for i, j in jobs.items()
                        if v["itself"] != "yes" and belongs(v["name"], v, j["vms"], j.get("categories", []))
                    ],
                }
                for v in self.vms(fresh)
            ),
            key=lambda v: v["name"].lower(),
        )


def describe(e: Exception) -> str:
    """An error as one short line. Messages of our own are complete; others are cut to their first line."""
    if isinstance(e, BackupError):
        return str(e)
    first = str(e).strip().splitlines()
    return (first[0] if first else type(e).__name__)[:300]


def create_app(service: Service, secure: bool = True) -> Flask:
    """The Flask application: checks requests, calls the service, and turns errors into messages."""
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    static, auth, settings = Path(__file__).parent / "static", service.auth, service.settings
    cookie = "__Host-session" if secure else "session"

    def body() -> dict:
        """The request as a JSON object."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise SettingsError("The request was not understood")
        return data

    def signed_in(token: str, **answer):
        """Answer with a session cookie that scripts and other sites cannot use."""
        r = jsonify(ok=True, **answer)
        r.set_cookie(
            cookie, token, max_age=SESSION_HOURS * 3600, httponly=True, secure=secure, samesite="Strict", path="/"
        )
        return r

    def record(text: str, ok: bool = True, who: str = "") -> None:
        user = g.get("user")
        service.audit.add(who or (user["name"] if user else ""), request.remote_addr, text, ok)

    def described(endpoint: str) -> str:
        """What this request does, with names instead of ids. Never the values of settings, as some are secret."""
        ids, repos = request.view_args or {}, settings.get("repositories")
        sent = request.get_json(silent=True) if request.method != "GET" else None
        backup = ids.get("backup_id", "")
        names = {
            "job": settings.get("jobs").get(ids.get("job_id"), {}).get("name", "that is gone"),
            "storage": repos.get(ids.get("repo_id"), {}).get("name", "that is gone"),
            "user": settings.get("users").get(ids.get("user_id"), {}).get("name", "that is gone"),
            "backup": f"backup {backup} in {repos.get(ids.get('repo_id'), {}).get('name', '')}",
            "name": str(sent.get("name", ""))[:100] if isinstance(sent, dict) else "",
            "address": str(ids.get("address") or (sent.get("address", "") if isinstance(sent, dict) else ""))[:200],
            "path": request.args.get("path", "")[:300] or "everything",
            "activity": "an activity",
            "provider": sso.LABELS.get(ids.get("kind"), "something unknown"),
        }
        if a := service.runner.activities.get(ids.get("activity_id", "")):
            names["activity"] = f"{a.kind} {a.title}"
        return WORDS.get(endpoint, endpoint).format(**names)

    def changed_parts(endpoint: str) -> list[str]:
        """Which settings a request changed, without their values."""
        section, before = SECTIONS[endpoint], g.before
        after = settings.get(section)
        if key := next(iter((request.view_args or {}).values()), None):
            before, after = before.get(key, {}), after.get(key, {})
        parts = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
        shown = {"password_hash": "password", "totp": "two-factor sign-in", "seen": "", "totp_step": "", "codes": ""}
        return sorted(filter(None, (shown.get(k, k) for k in parts)))

    @app.before_request
    def guard():
        """Runs before every request. Everything but OPEN_PATHS needs a session, and a role that may do it."""
        g.user, g.text = None, ""
        acting.set("")  # threads are used again for other people's requests
        if not request.path.startswith("/api/"):
            return None
        # Browsers only send this content type cross-site after a check this server refuses.
        if request.method != "GET" and request.mimetype != "application/json":
            return jsonify(error="The request was not understood"), 415
        if request.path in OPEN_PATHS:
            return None
        g.user = auth.user(request.cookies.get(cookie))
        if not g.user:
            return jsonify(error="Sign in to continue"), 401
        if not request.endpoint:
            return None  # there is no such address
        if request.endpoint in WORDS:
            g.text = described(request.endpoint)  # now, because afterwards the thing may be gone
        allowed = may(g.user["role"], needed_for(request.endpoint))
        if (g.text or not allowed) and auth.busy(g.user["id"]):
            g.text = ""
            if auth.first_time(f"told {g.user['id']}"):
                record("Was slowed down, after more requests in a minute than a person makes", ok=False)
            raise SettingsError("Too many requests. Wait a minute, then try again")
        if not allowed:
            return not_allowed()
        if g.user["sso"] and request.endpoint in NO_PASSWORD:
            g.text = ""
            raise SettingsError(f"You sign in with {sso.LABELS[g.user['sso']]}, so change that there")
        acting.set(g.user["name"])
        if request.endpoint in SECTIONS:
            g.before = settings.get(SECTIONS[request.endpoint])
        return None

    def not_allowed():
        record(g.text or f"Asked for {request.path}"[:200], ok=False)
        g.text = ""
        return jsonify(error="Your role doesn't allow that. Ask an administrator."), 403

    @app.after_request
    def audited(r: Response):
        """Write down what was done. Requests that failed changed nothing."""
        if g.get("text") and r.status_code < 400:
            parts = changed_parts(request.endpoint) if request.endpoint in SECTIONS else []
            record(g.text + (f" ({', '.join(parts)})" if parts else ""))
        return r

    @app.after_request
    def headers(r: Response):
        """Tell the browser to run only our own files and to show the pages nowhere else."""
        r.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        r.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        r.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") else "no-cache"
        return r

    @app.errorhandler(Exception)
    def problem(e):
        """Every error becomes a JSON message; details of unexpected ones only go to the server log."""
        from werkzeug.exceptions import HTTPException

        if isinstance(e, HTTPException):
            return jsonify(error=e.description), e.code
        if isinstance(e, UntrustedCertificate):
            return jsonify(error=str(e), untrusted=e.address), 409
        if not isinstance(e, (BackupError, requests.RequestException, OSError)):
            log.exception("Request failed")
        return jsonify(error=describe(e)), 400

    # --- pages

    @app.get("/")
    def index():
        """The page shell. Carries the theme already, so the other look never flashes up first."""
        page = (static / "index.html").read_text(encoding="utf-8")
        if settings.get("appearance")["cthulhu"]:
            page = page.replace("<html", '<html class="cthulhu"').replace("/icon.svg", "/icon-cthulhu.svg")
        return Response(page, mimetype="text/html")

    @app.get("/static/<path:name>")
    def files(name):
        return send_from_directory(static, name)

    # --- sign-in

    @app.get("/api/session")
    def session():
        return jsonify(
            setup=not auth.configured(),
            signed_in=bool(auth.user(request.cookies.get(cookie))),
            ask_name=sum(bool(u.get("password_hash")) for u in settings.get("users").values()) > 1,
            sso=[{"kind": k, "label": label} for k, label in sso.LABELS.items() if settings.get("sso").get(k)],
        )

    @app.post("/api/setup")
    def setup():
        """Set the first password. Needs the setup code, or anyone on the network could claim a new server."""
        data = body()
        if auth.configured():  # checked first, because asking for the code creates one
            raise SettingsError("A password has already been set")
        if not auth.attempt(
            request.remote_addr,
            lambda: hmac.compare_digest(
                str(data.get("code", "")).strip().lower().encode(), setup_code(settings).encode()
            ),
        ):
            record("Entered a wrong setup code", ok=False)
            raise SettingsError("That setup code is not right")
        user_id = auth.first(data.get("name"), data.get("password"))
        (settings.state_dir / "setup-code").unlink(missing_ok=True)
        record("Set up the first administrator, with the setup code", who=name_of(user_id))
        return signed_in(auth.start(user_id))

    def name_of(user_id: str) -> str:
        return settings.get("users").get(user_id, {}).get("name", "")

    @app.post("/api/login")
    def login():
        data = body()
        name = str(data.get("name", ""))[:100]
        proofs = auth.proofs()
        user_id, problem = auth.sign_in(
            request.remote_addr, name, str(data.get("password", ""))[:500], data.get("code", "")
        )
        if problem == "code needed":
            return jsonify(code_needed=True)
        if problem:
            # What was typed as a name isn't written down: people type passwords there by accident.
            known = next((u["name"] for u in auth.users() if u["name"].casefold() == name.strip().casefold()), "")
            record("Sign-in with a wrong " + ("two-factor code" if problem == "code" else "password"), False, known)
            raise SettingsError(
                "That code is not right, or was used before"
                if problem == "code"
                else "The user name or password is not right"
            )
        token = auth.start(user_id, proofs.get(user_id, ()))
        record("Signed in", who=name_of(user_id))
        return signed_in(token)

    # --- sign-in through authentik or Entra ID

    flow_cookie = "__Host-sso" if secure else "sso"

    @app.post("/api/sso/<kind>/start")
    def start_sso(kind):
        """Say where the browser must go. With `confirm`, for someone signed in who has to prove it's still them."""
        if kind not in sso.LABELS:
            raise SettingsError("That way to sign in doesn't exist")
        confirm = None
        if body().get("confirm") is True:
            token = request.cookies.get(cookie)
            user = auth.user(token)
            if not user or user["sso"] != kind:
                raise SettingsError("Sign in to continue")
            confirm = (user["id"], token_hash(token))
        auth.attempt(f"start {request.remote_addr}", lambda: False, tries=20)  # only counts
        begun, address = service.flows.begin(kind, confirm)
        r = jsonify(address=address)
        # Lax, because the browser must send it when it comes back from the other site.
        r.set_cookie(flow_cookie, begun, max_age=sso.SECONDS, httponly=True, secure=secure, samesite="Lax", path="/")
        return r

    @app.get("/api/sso/<kind>/callback")
    def finish_sso(kind):
        """Where the provider sends the browser back to. Always answers with a page, never with JSON."""
        label = sso.LABELS.get(kind, "something unknown")

        def back(reason: str = "", token: str = ""):
            to = f"/#/sign-in/{reason}" if reason else "/"
            r = signed_in(token) if token else jsonify(ok=not reason)
            r.status_code, r.headers["Location"] = 303, to
            r.delete_cookie(flow_cookie, path="/", secure=secure, httponly=True, samesite="Lax")
            return r

        try:
            auth.attempt(f"finish {request.remote_addr}", lambda: False, tries=20)
        except SettingsError:
            return back("too-many")
        who = ""
        try:
            provider, flow, claims = service.flows.finish(kind, request.cookies.get(flow_cookie, ""), request.args)
            who = sso.name_in(claims)
            issuer, saved = provider.cfg["issuer"], settings.get("users")
            if flow["confirm"]:
                user_id, session = flow["confirm"]
                known = (saved.get(user_id) or {}).get("sso")
                if known != {"kind": kind, "issuer": issuer, "sub": claims["sub"]}:
                    raise sso.SignInProblem("other-person", f"{who} can't confirm for someone else")
                provider.role(claims)  # they must still be allowed in
                auth.confirm(session, sso.CONFIRM_SECONDS)
                record(f"Confirmed with {label} that it's them", who=saved[user_id]["name"])
                return back("confirmed")
            user_id = auth.from_sso(kind, label, provider.cfg, claims["sub"], who, provider.role(claims))
            token = auth.start(user_id)
            if settings.get("sso").get(kind) != provider.cfg:  # as in Auth.start()
                auth.end(token)
                raise sso.SignInProblem("expired", "The settings changed in the meantime")
        except BackupError as e:
            # Their name goes into the text, not into the column for users: it may be the same as one of ours.
            reason = e.reason if isinstance(e, sso.SignInProblem) else "failed"
            if reason != "expired":  # anyone can cause those, and they say nothing
                record(f"Sign-in with {label}{f' as {who}' if who else ''} failed: {describe(e)}", ok=False)
            return back(reason)
        record(f"Signed in with {label}", who=name_of(user_id))
        return back(token=token)

    @app.put("/api/sso/<kind>")
    def save_sso(kind):
        data = body()
        confirm_password(data)
        new = sso.check_sso(kind, data, settings.get("sso").get(kind) or {})
        certificates = settings.get("nutanix").get("trusted_certificates", {})
        sso.Provider(kind, new, certificates).discover()  # only an address that answers is saved
        settings.change(lambda d: d["sso"].update({kind: new}))
        service.flows.clear()
        auth.forget_sso(kind, new["issuer"])
        return jsonify(ok=True, callback=sso.callback(kind, new))

    @app.post("/api/sso/<kind>/remove")
    def remove_sso(kind):
        confirm_password(body())
        if g.user["sso"] == kind:
            raise SettingsError("You signed in that way yourself. Sign in with a password to turn it off")
        settings.change(lambda d: d["sso"].pop(kind, None))
        service.flows.clear()
        auth.forget_sso(kind)
        return jsonify(ok=True)

    @app.post("/api/logout")
    def logout():
        auth.end(request.cookies.get(cookie, ""))
        r = jsonify(ok=True)
        r.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="Strict")
        return r

    def confirm_password(data: dict) -> None:
        """Ask again before something that a borrowed, signed-in browser must not be enough for."""
        if g.user["sso"]:  # they have no password here, but can sign in once more where they came from
            if not auth.is_confirmed(request.cookies.get(cookie, "")):
                record("Did not confirm who they are: " + g.text, ok=False)
                raise SettingsError(f"First confirm with {sso.LABELS[g.user['sso']]} that it's you, then try again")
            return
        if not auth.password_fits(g.user["id"], request.remote_addr, data.get("current")):
            record("Entered a wrong password to confirm: " + g.text, ok=False)
            raise SettingsError("Your password is not right")

    @app.post("/api/signing/keys")
    def show_keys():
        """The recovery keys to write down."""
        confirm_password(body())
        return jsonify(keys=settings.get("signing")["keys"])

    @app.post("/api/signing/saved")
    def keys_saved():
        settings.change(lambda d: d["signing"].update(saved=True))
        return jsonify(ok=True)

    @app.post("/api/signing/adopt")
    def adopt_key():
        data = body()
        confirm_password(data)
        service.adopt_key(str(data.get("key", ""))[:200])
        return jsonify(ok=True)

    @app.post("/api/signing/replace")
    def replace_key():
        data = body()
        confirm_password(data)
        return started(service.start_replace_key(data.get("keep")))

    @app.post("/api/signing/accept")
    def accept_backups():
        data = body()
        confirm_password(data)
        service.accept(data.get("fingerprints"))
        return jsonify(ok=True)

    @app.post("/api/password")
    def password():
        data = body()
        confirm_password(data)
        auth.set_password(g.user["id"], data.get("new"))
        return signed_in(auth.start(g.user["id"]))

    @app.post("/api/two-factor/start")
    def start_two_factor():
        confirm_password(body())
        return jsonify(auth.begin_two_factor(g.user["id"], g.user["name"]))

    @app.post("/api/two-factor/confirm")
    def confirm_two_factor():
        """Turn it on. Signs this user out everywhere else."""
        codes = auth.confirm_two_factor(g.user["id"], body().get("code"))
        return signed_in(auth.start(g.user["id"]), codes=codes)

    @app.post("/api/two-factor/stop")
    def stop_two_factor():
        confirm_password(body())
        auth.stop_two_factor(g.user["id"])
        return jsonify(ok=True)

    @app.post("/api/two-factor/codes")
    def new_codes():
        confirm_password(body())
        return jsonify(codes=auth.new_codes(g.user["id"]))

    # --- users and the audit log, for administrators

    @app.get("/api/users")
    def users():
        return jsonify(auth.users())

    @app.post("/api/users")
    def add_user():
        data = body()
        confirm_password(data)
        return jsonify(id=auth.save(None, data))

    @app.put("/api/users/<user_id>")
    def edit_user(user_id):
        data = body()
        confirm_password(data)
        if user_id == g.user["id"] and (data.get("role") != "admin" or data.get("password")):
            raise SettingsError("You can't change your own role here. Your password is under Your account")
        return jsonify(id=auth.save(user_id, data))

    @app.post("/api/users/<user_id>/remove")
    def remove_user(user_id):
        confirm_password(body())
        if user_id == g.user["id"]:
            raise SettingsError("You can't remove yourself")
        auth.remove(user_id)
        return jsonify(ok=True)

    @app.get("/api/audit")
    def audit():
        """The newest entries that contain the words asked for."""
        words = request.args.get("find", "")[:100].lower().split()
        found = (
            e
            for e in service.audit.entries()
            if all(w in f"{e['time']} {e['user']} {e['address']} {e['text']}".lower() for w in words)
        )
        return jsonify(list(islice(found, min(max(request.args.get("count", 200, int), 1), 5000))))

    @app.get("/api/audit/file")
    def download_audit():
        return Response(
            service.audit.csv(),
            mimetype="text/csv",
            headers={"Content-Disposition": 'attachment; filename="second-wind-audit.csv"'},
        )

    # --- views

    @app.get("/api/overview")
    def overview():
        me = g.user | {"confirmed": auth.is_confirmed(request.cookies.get(cookie, ""))}
        found = service.overview() | {"me": me | {"provider": sso.LABELS.get(me["sso"], "")}}
        if may(g.user["role"], "admin"):
            found["sso"] = {k: public(v) for k, v in settings.get("sso").items()}
        if not may(g.user["role"], "admin"):  # others don't need to know how this server signs in elsewhere
            found["nutanix"] = {"host": found["nutanix"].get("host", "")}
            found["alerts"] = {"when": found["alerts"]["when"], "problem": found["alerts"]["problem"]}
            found["repositories"] = [
                {k: v for k, v in r.items() if k not in ("username", "account_url")} for r in found["repositories"]
            ]
        return jsonify(found)

    @app.get("/api/vms")
    def vms():
        return jsonify(service.vm_view("fresh" in request.args))

    @app.get("/api/backups")
    def backups():
        return jsonify(service.history())

    @app.get("/api/report")
    def report():
        return jsonify(service.report())

    @app.get("/api/categories")
    def categories():
        found = [{"id": c["extId"], "name": f"{c.get('key')}: {c.get('value')}"} for c in service.prism().categories()]
        return jsonify(sorted(found, key=lambda c: c["name"].lower()))

    @app.get("/api/clusters")
    def clusters():
        return jsonify([{"id": c["extId"], "name": c.get("name", c["extId"])} for c in service.prism().clusters()])

    # --- activities

    def started(a: Activity):
        return jsonify(a.view()), 202

    def activity(activity_id: str) -> Activity:
        if a := service.runner.activities.get(activity_id):
            return a
        raise SettingsError("That activity no longer exists")

    @app.get("/api/activities")
    def activities():
        return jsonify([a.view() for a in service.runner.recent()])

    @app.get("/api/activities/<activity_id>")
    def one_activity(activity_id):
        return jsonify(activity(activity_id).view(with_log=True))

    @app.post("/api/activities/<activity_id>/cancel")
    def cancel(activity_id):
        activity(activity_id).cancel.set()
        return jsonify(ok=True)

    @app.post("/api/cleanup")
    def cleanup():
        return started(service.start_cleanup())

    @app.post("/api/jobs/<job_id>/run")
    def run(job_id):
        return started(service.start_backup(job_id))

    @app.post("/api/jobs/<job_id>/copy")
    def copy(job_id):
        return started(service.start_copy(job_id))

    @app.post("/api/tests/run")
    def run_test():
        return started(service.start_test())

    @app.post("/api/jobs/<job_id>/prune")
    def prune(job_id):
        return started(service.start_prune(job_id))

    @app.post("/api/repositories/<repo_id>/verify")
    def verify(repo_id):
        data = body()
        if data.get("repair") and not may(g.user["role"], "admin"):  # it removes damaged blocks
            return not_allowed()
        return started(
            service.start_verify(repo_id, [str(i) for i in data.get("backups") or []], data.get("repair") is True)
        )

    @app.post("/api/repositories/<repo_id>/backups/<backup_id>/restore")
    def restore(repo_id, backup_id):
        data = body()
        name = config.text(data.get("name"), "Name", 80)
        if any(v["name"] == name for v in service.vms(fresh=True)):
            raise SettingsError(f"A VM named {name} already exists")
        network = data.get("network") or "none"
        if network not in ("none", "original") and network not in {s["extId"] for s in service.prism().subnets()}:
            raise SettingsError("That network no longer exists")
        return started(
            service.start_restore(
                repo_id,
                backup_id,
                name,
                network,
                data.get("keep_mac") is True,
                data.get("power_on") is True,
                data.get("cluster_id") or None,
            )
        )

    @app.post("/api/repositories/<repo_id>/backups/<backup_id>/replace")
    def replace(repo_id, backup_id):
        return started(service.start_replace(repo_id, backup_id, body().get("force_off") is True))

    @app.get("/api/repositories/<repo_id>/backups/<backup_id>/volumes")
    def volumes(repo_id, backup_id):
        with service.browsing(repo_id, backup_id) as browser:
            return jsonify(browser.describe())

    def inside() -> tuple[int, list[str]]:
        """The volume and folder a file request asks for."""
        return request.args.get("volume", -1, int), [p for p in request.args.get("path", "").split("/") if p]

    @app.get("/api/repositories/<repo_id>/backups/<backup_id>/files")
    def list_files(repo_id, backup_id):
        with service.browsing(repo_id, backup_id) as browser:
            return jsonify(browser.list(*inside()))

    @app.get("/api/repositories/<repo_id>/backups/<backup_id>/file")
    def download_file(repo_id, backup_id):
        with service.browsing(repo_id, backup_id) as browser:
            name, size, content = browser.download(*inside())
        plain = "".join(c if c.isascii() and (c.isalnum() or c in "-_. ()") else "_" for c in name)
        headers = {"Content-Disposition": f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(name, safe='')}"}
        if size is not None:
            headers["Content-Length"] = str(size)
        return Response(content, mimetype="application/octet-stream", headers=headers)

    @app.get("/api/networks")
    def networks():
        return jsonify(
            sorted(
                (
                    {
                        "id": s["extId"],
                        "name": s.get("name", s["extId"]),
                        "vlan": s.get("networkId"),
                        "cluster": s.get("clusterReference"),
                    }
                    for s in service.prism().subnets()
                ),
                key=lambda n: n["name"].lower(),
            )
        )

    @app.get("/api/repositories/<repo_id>/backups/<backup_id>/disks/<int:index>")
    def download(repo_id, backup_id, index):
        repo = service.repo(repo_id)
        backup = repo.find(backup_id)
        if index >= len(backup["disks"]):
            raise SettingsError("That disk is not in this backup")
        disk = backup["disks"][index]
        safe = "".join(c if c.isascii() and (c.isalnum() or c in "-_.") else "_" for c in backup["vm_name"])
        # If a block is damaged the connection ends early, so the browser reports a failed download.
        return Response(
            repo.read_disk(disk),
            mimetype="application/octet-stream",
            headers={
                "Content-Length": str(disk["size"]),
                "Content-Disposition": f'attachment; filename="{safe}-{backup_id}-disk{index}.{disk["format"]}"',
            },
        )

    # --- settings

    @app.put("/api/nutanix")
    def save_nutanix():
        new = config.check_nutanix(body(), settings.get("nutanix"))
        count = len(service.prism_factory(config.Nutanix(**new)).vms())  # only settings that work are saved
        settings.change(lambda d: d.update(nutanix=new))
        service._vms = None
        return jsonify(vms=count)

    @app.post("/api/certificates/inspect")
    def inspect_certificate():
        """Show a certificate for the person to confirm. Nothing is sent to that address."""
        address = config.host_and_port(body().get("address"))
        try:
            return jsonify(address=address, fingerprint=fingerprint_of(address))
        except OSError as e:
            raise SettingsError(f"Can't reach {address}: {describe(e)}") from e

    @app.post("/api/certificates/members")
    def member_certificates():
        return jsonify(service.member_certificates())

    @app.post("/api/certificates")
    def trust_certificate():
        """Accept exactly these certificates for these addresses from now on: the ones shown, not fetched again."""
        data = body()
        accepted = {}
        for c in data["certificates"] if isinstance(data.get("certificates"), list) else [data]:
            fingerprint = str(c.get("fingerprint", "")) if isinstance(c, dict) else ""
            if len(fingerprint) != 64 or set(fingerprint) - set("0123456789abcdef"):
                raise SettingsError("The fingerprint is not valid")
            accepted[config.host_and_port(c.get("address"))] = fingerprint
        settings.change(lambda d: d["nutanix"].setdefault("trusted_certificates", {}).update(accepted))
        nutanix.refused.difference_update(accepted)
        return jsonify(ok=True)

    @app.delete("/api/certificates/<address>")
    def distrust_certificate(address):
        settings.change(lambda d: d["nutanix"].get("trusted_certificates", {}).pop(address, None))
        return jsonify(ok=True)

    @app.put("/api/alerts")
    def save_alerts():
        new = config.check_alerts(body(), settings.get("alerts"))
        send_test(new)  # only settings that work are saved
        settings.change(lambda d: d.update(alerts=new))
        service.alerts.problems.clear()
        return jsonify(ok=True)

    @app.put("/api/limits")
    def save_limits():
        new = config.check_limits(body())
        settings.change(lambda d: d.update(limits=new))
        return jsonify(ok=True)

    @app.put("/api/tests")
    def save_tests():
        new = config.check_tests(body())
        settings.change(lambda d: d.update(tests=new))
        return jsonify(ok=True)

    @app.put("/api/appearance")
    def save_appearance():
        on = body().get("cthulhu")
        if type(on) is not bool:
            raise SettingsError("Choose on or off")
        settings.change(lambda d: d["appearance"].update(cthulhu=on))
        return jsonify(ok=True)

    @app.put("/api/restore-settings")
    def save_restore():
        data = body()
        new = {
            "host": config.host_name(data["host"]) if data.get("host") else "",
            "port": config.whole(data.get("port"), "Port", 1024, 65535),
        }
        settings.change(lambda d: d.update(restore=new))
        return jsonify(ok=True)

    def save_storage(repo_id: str | None):
        result = service.save_storage(repo_id, body())
        return jsonify(result), 409 if "error" in result else 200

    @app.post("/api/repositories")
    def add_storage():
        return save_storage(None)

    @app.put("/api/repositories/<repo_id>")
    def edit_storage(repo_id):
        return save_storage(repo_id)

    @app.delete("/api/repositories/<repo_id>")
    def remove_storage(repo_id):
        settings.delete_repository(repo_id)
        return jsonify(ok=True)

    @app.post("/api/repositories/<repo_id>/recover")
    def recover(repo_id):
        return started(service.start_recover(repo_id))

    @app.post("/api/repositories/<repo_id>/server")
    def own_settings(repo_id):
        """Look for, or take over, the settings of a server that is gone."""
        data = body()
        confirm_password(data)
        apply = data.get("apply") is True
        return jsonify(service.restore_own_settings(repo_id, str(data.get("key", ""))[:200], apply))

    @app.post("/api/repositories/<repo_id>/unlock")
    def unlock(repo_id):
        service.repo(repo_id).unlock()
        return jsonify(ok=True)

    @app.post("/api/jobs")
    def add_job():
        return jsonify(id=settings.save_job(None, body()))

    @app.put("/api/jobs/<job_id>")
    def edit_job(job_id):
        return jsonify(id=settings.save_job(job_id, body()))

    @app.delete("/api/jobs/<job_id>")
    def delete_job(job_id):
        settings.change(lambda d: d["jobs"].pop(job_id, None))
        return jsonify(ok=True)

    return app
