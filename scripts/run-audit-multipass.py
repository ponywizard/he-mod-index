#!/usr/bin/env python3
"""Checksummed multi-pass pilot. Site stays online; no deployment.

The existing service account runs the CLI against its shared usage ledger.
No listing or public report is changed. Existing attempt files are never removed.
"""
import argparse
import decimal
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import tempfile

PILOTS = {
    "mirror": {"mod_id": 19, "url": "https://u.pone.rs/mgssnjgv.zip", "file": "mirror.zip",
               "allowance": "4", "work": "multipass-mirror-v1", "recovery": True, "name": "Mirror Pool"},
    "breeze-source-v1": {"mod_id": 1, "url": "https://github.com/ponywizard/breeze-tts-pny/releases/tag/v0.3.3",
                         "file": "breeze-source.zip", "allowance": "6.081920", "work": "multipass-breeze-source-v1",
                         "recovery": False, "name": "Breeze release source",
                         "resolved_url": "https://codeload.github.com/ponywizard/breeze-tts-pny/zip/21acf84843ae7a771a77a32263c396e882eb422e"},
}


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise RuntimeError("Expected bounded regular file: " + path.name)
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise RuntimeError("File grew beyond limit")
        return data


def save(path, data, uid, gid, mode):
    fd, name = tempfile.mkstemp(prefix=".multi-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def values(raw):
    result = {}
    for line in raw.decode().splitlines():
        key, sep, value = line.strip().removeprefix("export ").partition("=")
        if sep:
            result[key.strip()] = value.strip().strip("\"'")
    return result


def verified_bundle(bundle):
    manifest = json.loads(read_regular(bundle / "manifest.json", 65536))
    pilot = PILOTS.get(manifest.get("pilot", "mirror"))
    if pilot is None:
        raise RuntimeError("Unexpected pilot")
    if set(manifest["files"]) != {"he-mod-index", pilot["file"]}:
        raise RuntimeError("Unexpected bundle files")
    if type(manifest.get("resume_note_overflow", False)) is not bool:
        raise RuntimeError("Invalid continuation mode")
    if type(manifest.get("resume_citation_case", False)) is not bool:
        raise RuntimeError("Invalid citation continuation mode")
    if type(manifest.get("resume_wide_final", False)) is not bool:
        raise RuntimeError("Invalid wide-final continuation mode")
    if manifest.get("resume_wide_final") and (manifest.get("resume_citation_case") or manifest.get("resume_note_overflow") or manifest.get("pilot") != "breeze-source-v1"):
        raise RuntimeError("Unexpected wide-final continuation")
    if manifest.get("resume_citation_case") and (manifest.get("resume_note_overflow") or manifest.get("pilot") != "breeze-source-v1"):
        raise RuntimeError("Unexpected citation continuation")
    if manifest.get("resume_note_overflow") and not pilot["recovery"]:
        raise RuntimeError("Unexpected source-pilot continuation")
    blobs = {}
    for name, digest in manifest["files"].items():
        data = read_regular(bundle / name, 128 << 20 if name == "he-mod-index" else 64 << 20)
        if hashlib.sha256(data).hexdigest() != digest:
            raise RuntimeError("Checksum mismatch: " + name)
        blobs[name] = data
    if manifest["artifact_sha256"] != hashlib.sha256(blobs[pilot["file"]]).hexdigest():
        raise RuntimeError("Artifact identity mismatch")
    if manifest["mod_id"] != pilot["mod_id"] or manifest["url"] != pilot["url"]:
        raise RuntimeError("Unexpected pilot listing")
    return manifest, blobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    bundle = Path(__file__).resolve().parent
    manifest, blobs = verified_bundle(bundle)
    pilot = PILOTS[manifest.get("pilot", "mirror")]
    if args.check_only:
        print(json.dumps({"bundle_verified": True, "model_calls": 0}))
        return
    if os.geteuid() != 0:
        raise RuntimeError("Sudo is required for the private service ledger and credentials")
    service, operator = pwd.getpwnam("he-mod-index"), pwd.getpwnam("nak")
    config_path = Path("/etc/he-mod-index.env")
    config_bytes = read_regular(config_path, 1 << 20)
    config = values(config_bytes)
    production_cap = decimal.Decimal(config.get("INGEST_BUDGET_USD", "0"))
    if not production_cap.is_finite() or not 20 <= production_cap <= decimal.Decimal("58.50"):
        raise RuntimeError("Expected the configured production cap")
    work = Path("/srv/he-mod-index/audit-pilot") / pilot["work"]
    work.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(work, 0, service.pw_gid)
    os.chmod(work, 0o750)
    for name, data in blobs.items():
        save(work / name, data, 0, service.pw_gid, 0o550 if name == "he-mod-index" else 0o440)
    env = {"PATH": "/usr/bin:/bin", "HOME": "/srv/he-mod-index/data/audit-home", "DATA_DIR": "/srv/he-mod-index/data"}
    for key in ("OPENAI_KEY", "OPENAI_API_KEY"):
        if config.get(key):
            env[key] = config[key]
    if not any(key in env for key in ("OPENAI_KEY", "OPENAI_API_KEY")):
        raise RuntimeError("Service API key missing")

    def command(arguments, timeout=5400):
        return subprocess.run([str(work / "he-mod-index"), "audit", *arguments], cwd=work,
                              env=env, user=service.pw_uid, group=service.pw_gid,
                              extra_groups=[], text=True, capture_output=True, timeout=timeout)

    def status():
        result = command(["status"], 60)
        if result.returncode:
            raise RuntimeError("Cannot read shared ledger")
        return json.loads(result.stdout)["spent_or_reserved_micros"]

    before = status()
    if pilot.get("resolved_url"):
        resolution = command(["resolve", "--url", manifest["url"]], 120)
        if resolution.returncode or json.loads(resolution.stdout).get("resolved_url") != pilot["resolved_url"]:
            raise RuntimeError("Release tag changed or resolution failed; no model calls made")
    arguments = ["multipass", "--file", str(work / pilot["file"]), "--mod", str(pilot["mod_id"]),
                 "--url", manifest["url"], "--budget", "20", "--allowance", pilot["allowance"]]
    if pilot["recovery"]:
        arguments += ["--recover-scenes",
                 "--python", "/srv/he-mod-index/audit-tools/venv/bin/python",
                 "--bridge", "/srv/he-mod-index/audit-tools/modal-recovery.py",
                 "--gdre-zip", "/srv/he-mod-index/audit-tools/gdre.zip",
                 "--modal-env-file", "/etc/he-mod-index-modal.env"]
    if manifest.get("resume_wide_final"):
        arguments.append("--resume-wide-final")
        print("Validating all saved source passes; at most one new bounded final synthesis call. Original reports, citations and attempts are preserved. Reservation includes the long-context pricing tier and stays within the original $6.081920 allowance and shared $20 cap. No Modal jobs. Site remains online.", flush=True)
    elif manifest.get("resume_citation_case"):
        arguments.append("--resume-citation-case")
        print("Validating saved source passes and exact documentation quote correction; only unattempted passes may run. Original reports and attempts are preserved; the original $6.081920 plan allowance and shared $20 cap remain in force. No Modal jobs. Site remains online.", flush=True)
    elif manifest.get("resume_note_overflow"):
        arguments.append("--resume-note-overflow")
        print("Validating both saved source passes; at most one new cross-file call. Original reports and attempts are preserved. Site remains online.", flush=True)
    else:
        print(f"{pilot['name']} multi-pass dry run; site remains online. Up to ${pilot['allowance']} reserved within the shared $20 cap; "
              + ("Modal retains its $15 monthly cap." if pilot["recovery"] else "no Modal jobs."), flush=True)
    prepare = command([*arguments, "--prepare-only"])
    if prepare.returncode:
        raise RuntimeError(prepare.stderr.strip() or "Preparation failed")
    print(prepare.stdout.strip(), flush=True)
    result = command(arguments)
    if result.stderr:
        print(result.stderr.strip(), flush=True)
    report = json.loads(result.stdout) if result.stdout.strip() else {}
    cache = Path(env["DATA_DIR"]) / "audits/multipass-sol-xhigh-v1" / manifest["artifact_sha256"]
    if manifest.get("resume_note_overflow"):
        cache = cache / "flow-overflow-continuation-v1"
    if manifest.get("resume_citation_case"):
        cache = cache / "citation-case-continuation-v1"
    if manifest.get("resume_wide_final"):
        cache = cache / "wide-final-continuation-v1"
    export = bundle / "results"
    export.mkdir(mode=0o700, exist_ok=True)
    os.chown(export, operator.pw_uid, operator.pw_gid)
    # Export reports with short finding/flow quotations; never export the source
    # snapshot, credentials, account records, database or full model inputs.
    report_names = ["report.json", "validation.json", "final.json"] if manifest.get("resume_note_overflow") or manifest.get("resume_wide_final") else ["report.json", *[f"pass-{n:02d}.json" for n in range(1, 18)]]
    if manifest.get("resume_citation_case"):
        report_names.append("validation.json")
    for name in report_names:
        path = cache / name
        if path.exists():
            save(export / name, read_regular(path, 2 << 20), operator.pw_uid, operator.pw_gid, 0o600)
    after = status()
    summary = {"revision": manifest["revision"], "command_ok": result.returncode == 0,
               "state": report.get("state"), "continuation": report.get("continuation"),
               "source_passes": report.get("source_passes"),
               "completed_source_passes": report.get("completed_source_passes"),
               "cross_file_completed": report.get("cross_file_completed"),
               "findings": len(report.get("findings", [])),
               "shared_spent_or_reserved_usd": after / 1_000_000,
               "shared_change_since_start_usd": (after - before) / 1_000_000,
               "configuration_preserved": read_regular(config_path, 1 << 20) == config_bytes,
               "application_cap_usd": float(production_cap), "modal_monthly_cap_usd": 15,
               "listings_changed_by_pilot": False, "public_badges_changed_by_pilot": False}
    save(export / "run.json", json.dumps(summary, indent=2).encode(), operator.pw_uid, operator.pw_gid, 0o600)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Multi-pass pilot stopped: " + str(error))
