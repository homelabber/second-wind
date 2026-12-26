# Second Wind

*Your VM went down. Give it a second wind.*

Backs up Nutanix AHV VMs to a Synology or Azure Blob Storage. Everything is done in the browser: setup, schedules,
backups, restores and logs.

**Status: backups and an automatic restore test have run on a real cluster.** Replacing a VM has only been tried on a
simulated one, so do that with a small test VM first.

## Install

You need a Linux VM with Python 3.11 or newer. Copy this folder to it and run, once:

```bash
sudo ./install.sh
```

It prints a web address and a setup code. Open the address, enter the code, choose a name and password, and follow the three
steps on the page. Run the same command again to update.

## Requirements

- Prism Central and AOS with the v4.0 APIs (announced with PC 2024.3 / AOS 7.0)
- A Prism account, or API key, that may manage VMs, images and recovery points
- A Synology with SMB3 on, or an Azure storage container you have created
- For restores, Prism Central and the cluster must reach this server on port 8080 (can be changed in Settings)

## How it works

1. Takes a recovery point of the VM, which keeps running.
2. Restores that to a temporary, powered-off copy, turns each disk into an image and downloads it.
3. Splits the data into 4 MiB blocks, compresses them, and stores only the ones the storage doesn't have yet.
4. Removes the temporary objects, except one recovery point per VM (see below).

Every backup can be restored on its own, but only changed blocks take up space.

### Reading only what changed

After its first backup, a disk is not read in full each time. Nutanix lists the regions that changed, and only those are
downloaded. For that, one recovery point per VM stays on the cluster until the next backup replaces it. It takes up the
space of what has changed since, and expires after 14 days if the job stops running.

Whole disks are read again once a week, or once a month if you choose that in the job; you can also choose every time. A
job that itself runs weekly needs once a month, or it never saves anything. The whole disk is read as well when a disk is
new or was resized, when more than half of it changed, or when there is any doubt about the list. Every run also compares
16 random unchanged blocks per disk (256 if the list is very long) with the last backup, and warns you if one differs.

This needs a cluster that hands out parts of an image, which Nutanix doesn't document. The first backup tries it. If it
isn't possible, the job's log says "Later backups have to read whole disks as well", and nothing stays on the cluster.

Before such a backup is restored, this server reads it once from storage to calculate the checksum Nutanix needs. So
restoring as a VM takes longer than from a full read.

## Jobs

A job picks its VMs by name, by a pattern such as `web-*`, or by Nutanix category. VMs that match later are picked up by
themselves. It runs on chosen days, once or every few hours, and can also:

- **Back up several VMs at the same time.** New jobs start with one. 2 to 4 is usually faster; more loads the cluster.
- **Try failed VMs again** in the same run, after 10 minutes. Twice, unless you change it.
- **Stop starting VMs at a certain time.** Those left out are reported, and go first in the next run.
- **Make a second copy** of every backup on another storage, with its own rules for how long to keep it. It is made after
  each run, only adds what is missing there, and checks every block on the way.

Settings, **Backups** has a speed limit for all jobs together, for all day or certain hours. Restores are never slowed.

## Protecting the backups

- **Looking inside backups** happens in a separate process with limits on time and memory, because whoever controls a VM
  controls what is on its disks. A folder that can't be read within 2 minutes, or 1 GB of memory, is reported as such.
- **Encryption** is chosen when you connect a new, empty storage, and can't be changed later. File contents are encrypted
  with AES-256 before they leave this server; how many files there are, their sizes and the VMs' internal ids can still be
  seen. The recovery key opens it, so save that first. To encrypt existing backups, add a new encrypted storage and let
  the job copy to it.
- **Azure: locks.** Set for how many days files can't be deleted or changed, not even by you. The container must have been
  created with version-level immutability support, and the account needs permission to set immutability policies. If
  someone deletes or overwrites backups anyway, Settings, **Recover…** brings back the locked versions. Files count and
  cost until their lock ends. *Tested against a simulation only, so try it with a small job and a lock of one day first.*
- **Synology: snapshots.** Second Wind can't make them, because an account that could would also be able to delete them. Set
  up a schedule in Snapshot Replication, best with immutable snapshots, and make them visible in the shared folder. Then
  Second Wind warns you when the newest one is too old. *Not yet tried with a real Synology.*

## Restore tests and reports

Settings, **Restore tests** restores one backup at each scheduled time, starting with the VM that has waited longest. The
test VM has no network. It is started, must keep running, and is removed again. **Passed** means that it also read at least
20 MB from its disks, as a starting system does. This can't tell whether the applications work. If Nutanix has no figures,
the result is **Uncertain**.

**Reports** shows which VMs are protected, overdue or in no job, the last test of each, and when the storage will be full.
You are warned when less than 10% is free. Azure doesn't report free space. Alerts can include a weekly report.

## Restoring

Open **Restore**, choose a VM and a date, then one of these:

- **A new VM** next to the original. Choose its network, whether it keeps its MAC addresses, and whether it starts.
- **Replace the original.** The backup is copied over first. Then the current VM is shut down and renamed to
  `name-before-restore-date`, and the restored one takes its place. The current VM is never deleted; do that in Prism when
  you no longer need it. If a step fails, the current VM gets its name back and is started again. If this server stops
  halfway, that happens when it is running again.
  Nutanix may refuse to put its disks in the original's storage container. Then it chooses one, and the log says so.
- **Single files.** Browse the disks and download files, or folders as a ZIP. This doesn't need Nutanix.

## Alerts

Settings, **Alerts** sends an email, a message in Microsoft Teams or Slack, or both when a backup, restore or check fails.
Choose whether warnings and successful backups are reported too. Saving sends a test message; settings that don't work
aren't saved. A scheduled run that was skipped, or cut short by a restart, is reported as well.

A message that can't be sent is tried again for about seven hours, and Overview shows the problem. If the whole server is
down, it can't send anything: choose **Every backup** if you want a missing message to be the warning.

- **Email** needs a mail server (SMTP) with a valid certificate. Without encryption no sign-in is possible, which is meant
  for a relay on your own network.
- **Teams**: in the channel, choose Workflows, then the template that posts when a webhook request is received.
- **Slack**: create an app with an incoming webhook.
- The webhook address works like a password: whoever has it can post in that channel.

## Users

Give everyone their own user under Settings, **Users**. There are three roles:

| Role | May |
|---|---|
| Viewer | See VMs, jobs, backups, reports and activity |
| Operator | Also start backups, second copies, checks and restore tests, restore to a new VM, and download files and disks from backups |
| Administrator | Everything, including settings, users, deleting, and replacing a VM |

Updated from a version without users? Your password still works, and belongs to an administrator called `admin`. You are
only asked for a user name once there are several users.

**Two-factor sign-in.** Everyone can turn it on for themselves under **Your account**, with an authenticator app. It comes
with ten one-time codes for when the phone isn't there. An administrator can turn it off for someone who lost both.

**Audit log.** It shows who signed in, changed a setting, started something, or downloaded something from a backup, from
which address, and what was refused. It shows which settings were changed, not their values. Nobody can change or clear it
in the pages. It keeps about 100 MB, and is in `/var/lib/second-wind/audit*.jsonl`. Whoever has root on this server could
still change it, so each entry also goes to the system log, which you can forward to another machine.

### Signing in with authentik or Microsoft Entra ID

Set it up under Settings, **Users**. You can use either or both. The form lists what to do on their side and shows the
redirect URI to enter there. Both work with OpenID Connect.

- **authentik:** an application with an OAuth2/OpenID provider, client type Confidential. Roles come from group names.
- **Entra ID:** an app registration for your organization only. Roles come from app roles (recommended) or object IDs of
  groups. Entra leaves groups out for people in more than 200, which app roles avoid. The client secret expires, and
  nobody can sign in this way until you enter a new one. This server must be able to reach `login.microsoftonline.com`.

People are added at their first sign-in. Their role is looked up at every sign-in, and someone in no listed group is
refused. Taking someone out of a group works at their next sign-in, at most 12 hours later; to end it at once, also
**Remove** them under Users. A user here with the same name is never taken over.

Two-factor sign-in is then up to authentik or Entra. Before something sensitive, such as showing the recovery key, they
must sign in there again. For Entra that needs the optional claim `auth_time`.

At least one administrator keeps a password, for when authentik or Entra can't be reached. Everyone must open the pages at
the address entered in the form. If something doesn't work, the audit log has the reason.

## Certificates of cluster members

Prism Central passes downloads on to a member of the cluster, which shows a certificate of its own. After you connect, the
page lists them all, and you approve them together. Later, use Settings, **Find certificates**, for instance after adding a
node or renewing a certificate. This server must reach every cluster member on port 9440.

## The recovery key

Settings, **Recovery key** shows the key this server signs backups with. Write it down or put it in a password manager,
not on the backup storage. A replacement server needs it to recognize your backups.

Only enter a key you saved yourself. If someone gives you one, they may want this server to trust backups they forged.

**If someone else may have seen the key**, choose **Replace…** next to it. Untick any backup you don't recognize. The server
makes a new key, stops accepting the old one, and signs your backups again. Then save the new key. Backups on storage that
forbids changes can't be signed again: this server still trusts them, but a replacement server would ask you about them.

Without the key, or for backups made before signing was added, use **Trust some** on the Backups page and tick the ones you
know are yours. That choice is kept on this server only.

## If this server is lost

After each run, an encrypted copy of this server's settings goes to every storage, in the folder `server`. It includes the
jobs and all passwords except the one for these pages. To get going again:

1. Install Second Wind on a new server and choose a password.
2. Connect one of the storages. If it is encrypted, you are asked for the recovery key.
3. Under Settings, **Recovery key**, choose **Bring back** and enter the recovery key of the old server.

The old server must be off, because both would run the same jobs.

## The Cthulhu theme

On by default. Settings, **Appearance** turns it off and brings back the plain look, for everyone who uses the page. The
tentacles hold still if your computer is set to reduce motion.

## Limits

- **Prism Central** can't be backed up as a VM, because Nutanix refuses it. Jobs leave it out and say so in their log. Use
  Prism Central's own backup instead. A VM that only has its address is still tried, as a guest can choose its address.
- **Volume groups** attached to a VM are not backed up. The backup shows a warning.
- **vTPM and UEFI variables** can't be read through the API. Keep BitLocker recovery keys elsewhere.
- Static IP assignments, GPUs and mounted ISOs are not restored. Categories come back only when you replace a VM.
- **Single files** can be read from NTFS, FAT, ext2/3/4, XFS and Btrfs, including on LVM. Not from encrypted disks
  (BitLocker, LUKS), ReFS, Storage Spaces or Linux software RAID. File permissions are not kept in downloads.
- After you replace a VM, retention treats it as a new VM. The last backups of the previous one stay in storage.
- Users with a password are kept on this server only, not in the copies of its settings.

## Security

- The page uses HTTPS with a certificate the server makes for itself. To use your own, replace `tls/cert.pem` and
  `tls/key.pem` in `/var/lib/second-wind` and restart the service.
- Passwords for Nutanix and storage are kept in `/var/lib/second-wind/settings.json`, readable only by the service.
  They are not encrypted there, because the service needs them to run unattended. The same goes for the secrets of
  two-factor sign-in. Users' passwords are only kept as slow hashes.
- The connection to the Synology is always encrypted. Restores send disks to Nutanix over plain HTTP, at a one-time
  secret address, checked by SHA-256.
- Backups are only encrypted on a storage you chose that for. The recovery key opens it, so keep that key away from it.
  **Replace…** locks an encrypted storage with the new key, but someone who had both the old key and access to the storage
  could still read it. In that case, start a new encrypted storage.
- **Backups are signed** with a key that only this server has. A changed or forged backup is never restored, and retention
  neither counts nor deletes it. Someone who can write to the storage could still put back an old backup of yours, so
  check the date when you restore.
- **Protect the storage.** Anyone who can write to it can still delete or damage backups. Give the backup account its own
  shared folder, use snapshots or locks (see above), and keep a second copy elsewhere.
- **Protect this server.** Its Nutanix account can power off, create and delete VMs. Allow port 8443 only from your own
  computers, and port 8080 only from Prism Central and the cluster.
- A disk that starts like a virtual disk file (qcow2, VMDK, VHD) is not sent to Nutanix, because a guest could use that to
  make the hypervisor read another file. Such disks can still be downloaded.
- With `--http` behind a proxy, limit connections and slow requests in the proxy.

## If something is stuck

- Forgotten password: another administrator can set a new one. If there is none, run
  `sudo -u second-wind /opt/second-wind/bin/second-wind --reset-password`, then `sudo systemctl restart second-wind` and
  `sudo cat /var/lib/second-wind/setup-code`. Open the page, enter that code and your user name, and choose a new
  password. This also turns off two-factor sign-in for that user. Other users stay as they are.
- Server messages: `sudo journalctl -u second-wind`.
- Lost this server? See above.

## Licence

Second Wind is free software under the [GNU Affero General Public License 3.0](LICENSE), without any warranty. If you pass
it on, or let others use a changed version over a network, you must offer them its source code too. The `dissect`
libraries, which read files inside disks, have the same licence.

## Development

`python tests/demo.py` runs the interface with a made-up cluster (use `PYTHONPATH=.`). Tests: `pytest -n 6`;
`tests/test_security.py` holds the attacks this program must withstand. Format with `ruff format` and `prettier`, check with
`ruff check`. Set `AZURITE_PORT` (Azurite) and `SMB_PORT` (Samba, share `backup`, your user, password `pw`) to include those storages, and
`NTNX_SPEC_DIR` to check requests against Nutanix's OpenAPI files converted to JSON.
