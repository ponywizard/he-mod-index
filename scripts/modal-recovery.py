#!/usr/bin/env python3
"""Modal scene recovery bridge. One durable attempt per artifact/tool version.

Infrastructure ledger reserves $0.10 per image build and $0.01 per sandbox;
reservations are never refunded automatically. Default and maximum: $15/UTC month.
No OpenAI key, listing database, or model request is used here.
"""
import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

GDRE_SHA = '3dc4f1244dda62e41e0c952ac00a69e60e07f3b0d5a211164806bf9d41a54758'
POLICY = 'gdre-scenes-v1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(name): os.unlink(name)


def reserve_monthly(path, month, cents, kind, digest, cap):
    """Caller holds the cache-wide lock; reserve before external mutations."""
    if not 1 <= cap <= 15 or cents <= 0:
        raise ValueError('Invalid Modal budget reservation')
    ledger = json.loads(path.read_text()) if path.exists() else {}
    rows = ledger.setdefault(month, [])
    if any(not isinstance(r['reserved_cents'], int) or r['reserved_cents'] < 0 for r in rows):
        raise ValueError('Invalid Modal usage ledger')
    # Four short, hard-limited scan VMs share a prepaid cent. Old readers still
    # see the full commitment. Failed dispatches permanently consume their slot.
    short = kind == 'clamav_scan_40s'
    if short:
        if cents != 1:
            raise ValueError('Invalid short scan reservation')
        for row in reversed(rows):
            if row['kind'] == kind and row['reserved_cents'] == 1 and 0 < len(row['artifacts']) < 4:
                row['artifacts'].append(digest)
                save(path, ledger)
                return
    if sum(r['reserved_cents'] for r in rows) + cents > cap * 100:
        raise RuntimeError('Modal monthly cap reached')
    rows.append({'reserved_cents': cents, 'kind': kind, 'artifact': digest,
                 'at': datetime.now(timezone.utc).isoformat()})
    if short:
        rows[-1]['artifacts'] = [digest]
    save(path, ledger)


def credentials(path):
    text = Path(path).read_text() if path and Path(path).exists() else ''
    # Only Modal values; never source arbitrary .env shell commands.
    values = '\n'.join(s for s in text.splitlines() if s.startswith(('MODAL_KEY=', 'MODAL_TOKEN_ID=', 'MODAL_TOKEN_SECRET=')))
    for key, prefix in [('MODAL_TOKEN_ID', 'ak-'), ('MODAL_TOKEN_SECRET', 'as-')]:
        if not os.environ.get(key):
            matches = re.findall(r'\b' + prefix + r'[A-Za-z0-9_-]+', values)
            if len(set(matches)) != 1: raise ValueError('Modal token ID and secret are required')
            os.environ[key] = matches[0]


def require(condition):
    if not condition:
        raise ValueError("Recovery input or output validation failed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--request', type=Path)
    ap.add_argument('--clamav', type=Path, help='scan one exact package in the isolated Modal antivirus worker')
    ap.add_argument('--out', type=Path)
    ap.add_argument('--cache', type=Path, required=True)
    ap.add_argument('--gdre-zip', type=Path)
    ap.add_argument('--env-file', default='.env')
    ap.add_argument('--monthly-cap', type=int, default=15, choices=range(1, 16))
    ap.add_argument('--status', action='store_true', help='Print monthly reservations only; no API calls')
    args = ap.parse_args()
    if args.status:
        ledger_path = args.cache / 'usage.json'
        ledger = json.loads(ledger_path.read_text()) if ledger_path.exists() else {}
        month = datetime.now(timezone.utc).strftime('%Y-%m')
        print(json.dumps({'month': month, 'reserved_usd': sum(r['reserved_cents'] for r in ledger.get(month, [])) / 100, 'cap_usd': args.monthly_cap, 'entries': ledger.get(month, [])}))
        return
    if args.clamav:
        if not args.out:
            ap.error('--clamav requires --out')
        from modal_clamav import scan_package
        scan_package(args, save, credentials, reserve_monthly)
        return
    if not args.request or not args.out or not args.gdre_zip:
        ap.error('--request, --out and --gdre-zip are required for recovery')
    require(args.request.stat().st_size <= 16 << 20)
    request = json.loads(args.request.read_text())
    digest = request['inspection']['sha256']
    require(re.fullmatch('[a-f0-9]{64}', digest))
    require(0 < len(request['resources']) <= 128)
    for issue in request['inspection']['issues']:
        require(issue['code'] not in ('encrypted', 'malformed', 'unsafe_path', 'limit'))
    inventory = {f['path']: f for f in request['inspection']['files']}
    total = 0
    seen = set()
    for entry in request['resources']:
        data = base64.b64decode(entry['data'], validate=True)
        total += len(data)
        require(entry['path'] not in seen and entry['path'].endswith('.scn'))
        seen.add(entry['path'])
        require(sha(data) == entry['sha256'] == inventory[entry['path']]['sha256'])
        require(len(data) == inventory[entry['path']]['size'] and len(data) <= 2 << 20)
    require(total <= 8 << 20)
    require(sha(args.gdre_zip.read_bytes()) == GDRE_SHA)
    worker = Path(__file__).with_name('modal-recovery-worker.py')
    tool_id = sha(worker.read_bytes() + GDRE_SHA.encode())
    cache = args.cache.resolve(); cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (cache / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = cache / tool_id / digest
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        result_path = directory / 'result.json'
        if result_path.exists():
            save(args.out, json.loads(result_path.read_text())); return
        marker = directory / 'attempt.json'
        if marker.exists(): raise RuntimeError('Recovery previously attempted; inspect durable state before any explicit retry')
        ledger_path = cache / 'usage.json'
        month = datetime.now(timezone.utc).strftime('%Y-%m')
        def reserve(cents, kind):
            reserve_monthly(ledger_path, month, cents, kind, digest, args.monthly_cap)
        credentials(args.env_file)
        import modal
        app = modal.App.lookup('he-mod-index-audit-recovery', create_if_missing=True)
        state = {'sha256': digest, 'tool_id': tool_id, 'policy': POLICY, 'app_id': app.app_id}
        image_path = directory.parent / 'image.json'
        if image_path.exists():
            image = modal.Image.from_id(json.loads(image_path.read_text())['image_id'])
        else:
            build_marker = directory.parent / 'image-attempt.json'
            if build_marker.exists(): raise RuntimeError('Image build already attempted; inspect state before retry')
            reserve(10, 'image_build')
            save(build_marker, state)
            tools = directory.parent / 'tools'; tools.mkdir(exist_ok=True)
            with zipfile.ZipFile(args.gdre_zip) as archive:
                for name in ['gdre_tools.x86_64', 'gdre_tools.pck', 'libGodotMonoDecompNativeAOT.so']:
                    p = tools / name; p.write_bytes(archive.read(name)); p.chmod(0o555)
            image = (modal.Image.debian_slim(python_version='3.12').apt_install('libfontconfig1')
                     .add_local_dir(tools, '/opt/gdre', copy=True)
                     .add_local_file(worker, '/worker.py', copy=True)).build(app)
            save(image_path, {'image_id': image.object_id, 'tool_id': tool_id})
        reserve(1, 'sandbox')
        save(marker, state)
        sb = None
        try:
            sb = modal.Sandbox.create('sleep', '120', app=app, image=image, runtime='vm',
                                      cpu=(1, 1), memory=(2048, 2048), timeout=120,
                                      block_network=True, secrets=[], include_oidc_identity_token=False,
                                      tags={'artifact': digest, 'policy': POLICY})
            state['sandbox_id'] = sb.object_id; save(marker, state)
            sb.filesystem.make_directory('/input')
            # Inventory and package source text stay outside the VM; send only scene bytes and identity.
            payload = {'inspection': {'sha256': digest}, 'resources': request['resources']}
            sb.filesystem.write_text(json.dumps(payload), '/input/request.json')
            proc = sb.exec('python', '/worker.py', timeout=90)
            raw = proc.stdout.read(); errors = proc.stderr.read(); proc.wait()
            (directory / 'stderr.log').write_text(errors[:16384])
            if proc.returncode != 0: raise RuntimeError('Isolated conversion failed; see cached stderr.log')
            require(len(raw) <= 16 << 20)
            result = json.loads(raw)
            require(result['policy'] == POLICY and result['sha256'] == digest)
            remaining = {r['path']: r['sha256'] for r in request['resources']}
            for file in result['files']:
                require(remaining.pop(file['path']) == file['source_sha256'])
                require(sha(file['text'].encode()) == file['sha256'])
            require(not remaining)
            save(result_path, result)
            save(args.out, result)
        finally:
            if sb:
                sb.terminate(); state['terminated'] = True
            save(marker, state)


if __name__ == '__main__':
    main()
