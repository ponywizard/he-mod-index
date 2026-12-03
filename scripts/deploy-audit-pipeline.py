#!/usr/bin/env python3
"""Install a checksummed audit release, validate a stopped-service snapshot, then enable its worker."""
import argparse
import contextlib
import datetime
import decimal
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.request


def run(*args, **options):
    return subprocess.run(list(args), check=True, text=True, capture_output=True, **options)


def ensure_audit_packages():
    packages = ("bubblewrap", "apparmor-profiles", "python3-venv", "clamav", "clamav-freshclam")
    # dpkg-query returns 1 for an unknown package and may still list the others.
    query = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Eflag}\t${db:Status-Status}\n", *packages],
                           text=True, capture_output=True)
    if query.returncode not in (0, 1):
        query.check_returncode()
    installed = set(query.stdout.splitlines())
    needed = [name for name in packages if name + "\tok\tinstalled" not in installed]
    if needed:
        run("apt-get", "update", timeout=300)
        run("apt-get", "install", "-y", *needed, timeout=600,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})


def atomic_copy(source, target, mode=0o644, uid=0, gid=0):
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=".audit-install-")
    os.close(fd)
    try:
        shutil.copyfile(source, name)
        os.chmod(name, mode)
        os.chown(name, uid, gid)
        os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)


def enable_bwrap_profile(root=Path("/")):
    restriction = root / "proc/sys/kernel/apparmor_restrict_unprivileged_userns"
    if not restriction.exists() or restriction.read_text().strip() != "1":
        return
    source = root / "usr/share/apparmor/extra-profiles/bwrap-userns-restrict"
    profiles = root / "etc/apparmor.d"
    target = profiles / source.name
    if source.is_symlink() or not source.is_file():
        raise RuntimeError("Ubuntu's packaged Bubblewrap AppArmor profile is missing")
    for directory in ("disable", "force-complain"):
        override = profiles / directory / target.name
        if override.exists() or override.is_symlink():
            raise RuntimeError("Bubblewrap AppArmor profile has an operator override: " + str(override))
    if target.is_symlink() or (target.exists() and target.read_bytes() != source.read_bytes()):
        raise RuntimeError("Existing Bubblewrap AppArmor profile differs from the packaged profile")
    # Do not replace a different local policy attached to the same executable.
    for other in profiles.iterdir():
        if other == target or not other.is_file() or other.name.startswith("."):
            continue
        policy = "\n".join(line.split("#", 1)[0] for line in other.read_text().splitlines())
        if "/usr/bin/bwrap" in policy or "profile bwrap" in policy:
            raise RuntimeError("Existing Bubblewrap AppArmor policy needs inspection: " + str(other))
    if not target.exists():
        atomic_copy(source, target)
    # Use the distro's full profile, including its child capability restrictions.
    # Never disable the global user-namespace restriction or relax the worker.
    run("apparmor_parser", "-r", str(target), timeout=60)
    print("Enabled packaged Bubblewrap AppArmor profile; namespace restrictions retained.", flush=True)


def service_exists(name):
    return subprocess.run(["systemctl", "cat", name], capture_output=True).returncode == 0


def wait_for_audit_worker():
    deadline = time.monotonic() + 1800  # Worker itself has a 25-minute timeout.
    announced = False
    while run("systemctl", "show", "he-mod-index-audit.service", "--property=ActiveState", "--value").stdout.strip() not in ("inactive", "failed"):
        if not announced:
            print("Waiting for the current audit to finish before deployment; site remains online.", flush=True)
            announced = True
        if time.monotonic() >= deadline:
            raise RuntimeError("Audit worker did not finish; deployment stopped before site downtime")
        time.sleep(10)


@contextlib.contextmanager
def service_lock(path, account):
    # Preserve the inode: replacing/unlinking a lock defeats existing holders.
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError("Unexpected service lock file: " + str(path))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fchown(fd, account.pw_uid, account.pw_gid)
        os.fchmod(fd, 0o600)
        yield
    finally:
        os.close(fd)


def health(origin):
    for _ in range(15):
        try:
            with urllib.request.urlopen(origin + "/healthz", timeout=3) as response:
                if response.read().strip() == b"ok":
                    return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("Site health check failed")


def check_bundle(bundle):
    manifest = json.loads((bundle / "manifest.json").read_text())
    for name, expected in manifest["files"].items():
        path = bundle / name
        if Path(name).name != name or path.is_symlink() or not path.is_file():
            raise RuntimeError("Invalid bundle file")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError("Bundle checksum mismatch: " + name)
    required = {"he-mod-index", "gdre.zip", "modal.env", "modal-seed.json", "modal-recovery.py", "modal-recovery-worker.py", "he-mod-index-audit.service", "he-mod-index-audit.timer"}
    if not required.issubset(manifest["files"]):
        raise RuntimeError("Incomplete audit deployment bundle")
    if hashlib.sha256((bundle / "gdre.zip").read_bytes()).hexdigest() != "3dc4f1244dda62e41e0c952ac00a69e60e07f3b0d5a211164806bf9d41a54758":
        raise RuntimeError("Unexpected GDRE archive")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--repair-locks", action="store_true", help="repair service lock ownership without redeploying or invoking audits")
    options = parser.parse_args()
    bundle = Path(__file__).resolve().parent
    manifest = check_bundle(bundle)
    if options.check_only:
        print(json.dumps({"bundle_verified": True, "revision": manifest["revision"], "model_calls": 0}))
        return
    if os.geteuid() != 0:
        raise RuntimeError("Run with sudo in your terminal")
    app = Path("/srv/he-mod-index")
    data, binary = app / "data", app / "he-mod-index"
    config = Path("/etc/he-mod-index.env")
    if any(p.is_symlink() for p in (app, data, binary, config, data / "index.db")):
        raise RuntimeError("Unexpected installation symlink")
    if hashlib.sha256(binary.read_bytes()).hexdigest() not in (manifest["previous_binary_sha256"], manifest["files"]["he-mod-index"]):
        raise RuntimeError("Installed binary changed; review the upgrade before applying")
    original_env = config.read_bytes()
    values = {}
    for line in original_env.decode().splitlines():
        key, sep, value = line.strip().removeprefix("export ").partition("=")
        if sep:
            values[key.strip()] = value.strip().strip("\"'")
    ceiling = decimal.Decimal(values.get("INGEST_BUDGET_USD", "0"))
    if not ceiling.is_finite() or not 0 < ceiling <= decimal.Decimal("58.50"):
        raise RuntimeError("Expected a positive configured OpenAI cap at or below $58.50")
    account = pwd.getpwnam("he-mod-index")
    if options.repair_locks:
        with service_lock(data / "ingest.lock", account), service_lock(data / "audit-pipeline.lock", account):
            print(json.dumps({"lock_ownership_repaired": True, "model_calls": 0, "database_changed": False}))
        return
    tools = app / "audit-tools"
    tools.mkdir(mode=0o755, exist_ok=True)
    # All dependency installation and isolation checks precede site downtime.
    print("Checking audit dependencies and worker isolation before deployment.", flush=True)
    ensure_audit_packages()
    enable_bwrap_profile()
    if not (tools / "venv/bin/python").exists():
        run("python3", "-m", "venv", str(tools / "venv"))
    run(str(tools / "venv/bin/python"), "-m", "pip", "install", "--disable-pip-version-check", "modal==1.6.4", timeout=600)
    for name in ("modal-recovery.py", "modal-recovery-worker.py", "gdre.zip"):
        atomic_copy(bundle / name, tools / name)
    preflight_binary = tools / "preflight-index"
    atomic_copy(bundle / "he-mod-index", preflight_binary, 0o755)
    preflight = Path(tempfile.mkdtemp(prefix="he-audit-preflight-", dir=app))
    try:
        sample = preflight / "clean.gd"
        sample.write_bytes(b"extends Node\n")
        sample.chmod(0o644)
        os.chown(preflight, account.pw_uid, account.pw_gid)
        isolated = ["systemd-run", "--quiet", "--wait", "--collect", "--pipe",
            "--property=User=he-mod-index", "--property=Group=he-mod-index",
            "--property=NoNewPrivileges=true", "--property=PrivateTmp=true",
            "--property=PrivateDevices=true", "--property=ProtectSystem=strict",
            "--property=ProtectHome=true", "--property=CapabilityBoundingSet=",
            "--property=RestrictSUIDSGID=true", "--property=ReadWritePaths=" + str(preflight)]
        if values.get("AUDIT_CLAMAV_DB"):
            isolated.append("--setenv=AUDIT_CLAMAV_DB=" + values["AUDIT_CLAMAV_DB"])
        isolated.extend([str(preflight_binary), "audit"])
        try:
            result = json.loads(run(*isolated, "clamav", "--file", str(sample), timeout=150).stdout)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError("Isolated ClamAV preflight failed. Check FreshClam updates. " + exc.stderr) from exc
        if result["clamav"]["status"] != "no_detection":
            raise RuntimeError("Isolated ClamAV preflight failed")
        run(*isolated, "regression", "--prepare", str(preflight), timeout=180)
    finally:
        shutil.rmtree(preflight)
    # Credentials are outside the guest and readable only by root/service group.
    atomic_copy(bundle / "modal.env", Path("/etc/he-mod-index-modal.env"), 0o640, 0, account.pw_gid)

    def database(directory, migrate=False):
        args = [str(preflight_binary), "audit", "database"]
        if migrate:
            args.append("--migrate")
        result = json.loads(run(*args, env={"PATH": "/usr/bin:/bin", "DATA_DIR": str(directory)}, timeout=120).stdout)
        if not result["ok"]:
            raise RuntimeError("Database integrity failed")
        return result

    def fix_db_owner():
        for suffix in ("", "-wal", "-shm"):
            path = data / ("index.db" + suffix)
            if path.exists():
                os.chown(path, account.pw_uid, account.pw_gid)

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = app / "backups" / ("before-" + manifest["revision"] + "-" + stamp)
    backup.mkdir(parents=True, mode=0o700)
    backup.parent.chmod(0o700)
    print("Backup:", backup, flush=True)
    stopped, modified, started = False, False, False
    try:
        if service_exists("he-mod-index-audit.timer"):
            run("systemctl", "stop", "he-mod-index-audit.timer")
        if service_exists("he-mod-index-audit.service"):
            try:
                wait_for_audit_worker()
            except Exception:
                # The site is still running its original binary and schema.
                run("systemctl", "start", "he-mod-index-audit.timer")
                raise
        run("systemctl", "stop", "he-mod-index.service")
        stopped = True
        with service_lock(data / "ingest.lock", account), service_lock(data / "audit-pipeline.lock", account):
            shutil.copy2(binary, backup / "he-mod-index")
            shutil.copy2(config, backup / "he-mod-index.env")
            shutil.copytree(data, backup / "data", symlinks=True)
            before = database(backup / "data")
            trial = backup / "trial"
            shutil.copytree(backup / "data", trial, symlinks=True)
            trial_result = database(trial, True)
            if trial_result["schema_version"] != 15 or trial_result["counts"] != before["counts"] or trial_result["api_spent_or_reserved_usd"] != before["api_spent_or_reserved_usd"]:
                raise RuntimeError("Trial migration changed existing data or accounting")
            modified = True
            after = database(data, True)
            if after != trial_result:
                raise RuntimeError("Live migration differed from the trial")
            atomic_copy(bundle / "he-mod-index", binary, 0o755)
            fix_db_owner()
            recovery = data / "audits/modal-recovery"
            if not recovery.exists():
                # Move the existing infrastructure ledger/cache into production.
                # Never reset or overwrite a production ledger on redeployment.
                seed = json.loads((bundle / "modal-seed.json").read_text())
                if "usage.json" not in seed:
                    raise RuntimeError("Existing Modal ledger is missing from the seed")
                recovery.parent.mkdir(parents=True, exist_ok=True)
                staging = Path(tempfile.mkdtemp(prefix=".modal-seed-", dir=recovery.parent))
                try:
                    for name, value in seed.items():
                        relative = Path(name)
                        if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".json":
                            raise RuntimeError("Invalid recovery seed path")
                        path = staging / relative
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with path.open("w") as stream:
                            json.dump(value, stream)
                            stream.flush()
                            os.fsync(stream.fileno())
                    for path in [staging, *staging.rglob("*")]:
                        os.chown(path, account.pw_uid, account.pw_gid)
                        path.chmod(0o700 if path.is_dir() else 0o600)
                    os.rename(staging, recovery)
                finally:
                    if staging.exists():
                        shutil.rmtree(staging)
                os.chown(data / "audits", account.pw_uid, account.pw_gid)
            home = data / "audit-home"
            home.mkdir(mode=0o700, exist_ok=True)
            os.chown(home, account.pw_uid, account.pw_gid)
            for name in ("he-mod-index-audit.service", "he-mod-index-audit.timer"):
                atomic_copy(bundle / name, Path("/etc/systemd/system") / name)
            if config.read_bytes() != original_env:
                raise RuntimeError("Existing service configuration changed")
        run("systemctl", "daemon-reload")
        started = True
        run("systemctl", "start", "he-mod-index.service")
        stopped = False
        health("http://" + values.get("LISTEN_ADDR", "127.0.0.1:8089"))
        health(values["PUBLIC_URL"])
        run("systemctl", "enable", "--now", "he-mod-index-audit.timer")
        run("systemctl", "is-active", "--quiet", "he-mod-index-audit.timer")
        print(json.dumps({"revision": manifest["revision"], "backup": str(backup),
                          "schema_version": after["schema_version"], "integrity": after["integrity"],
                          "configuration_preserved": True, "local_health": "ok", "public_health": "ok",
                          "audit_timer": "active", "openai_cap_usd": float(ceiling), "modal_monthly_cap_usd": 15}, indent=2), flush=True)
    except Exception:
        if modified and not started:
            for suffix in ("", "-wal", "-shm"):
                path = data / ("index.db" + suffix)
                path.unlink(missing_ok=True)
                source = backup / "data" / path.name
                if source.exists():
                    shutil.copy2(source, path)
            atomic_copy(backup / "he-mod-index", binary, 0o755)
            print("Restored the stopped-service database and binary.", flush=True)
        elif started:
            print("Upgrade retained to preserve new writes; audit timer has not been confirmed active. Backup: " + str(backup), flush=True)
        raise
    finally:
        if stopped:
            fix_db_owner()
            run("systemctl", "start", "he-mod-index.service")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        # Never print an environment or credential-bearing provider traceback.
        print("Deployment stopped during a local command:", error.stderr[-3000:] if error.stderr else "nonzero exit")
        raise SystemExit(1)
