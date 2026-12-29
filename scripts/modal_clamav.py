"""Run a release-byte scan using the recovery controller's shared ledger."""
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import time

APP = 'he-mod-index-clamav'
BASE = 'clamav/clamav-debian@sha256:fdb7129e61eeda80ae2f259c8bacc86d022c5d1de211c72e8a80866fd37c3efc'
GUEST = Path(__file__).with_name('modal-clamav-worker.py')
MAX_PACKAGE = 64 << 20


def utc_now():
    return datetime.now(timezone.utc)


def read_json(path):
    if path.stat().st_size > 32 << 10:
        raise ValueError('Unexpected scanner state size')
    return json.loads(path.read_text())


def dispatch_marker(path, details, reserve, cents, kind, digest, save):
    if path.exists():
        raise RuntimeError('Previous Modal attempt held: ' + path.name)
    complete = reserve(cents, kind, digest)
    save(path, details)
    return complete


def daily_image(modal, day, directory, reserve, save):
    result = directory / 'image.json'
    if result.exists():
        record = read_json(result)
        if record['day'] != day or record['base'] != BASE:
            raise ValueError('Daily scanner image identity mismatch')
        return modal.Image.from_id(record['image_id'])
    marker = directory / 'build-attempt.json'
    dispatch_marker(marker, {'day': day, 'base': BASE}, reserve, 10, 'clamav_image', day, save)
    app = modal.App.lookup(APP, create_if_missing=True)
    image = (modal.Image.from_registry(BASE, add_python='3.12',
                 setup_dockerfile_commands=['USER root', 'ENTRYPOINT []', 'CMD []'])
             .add_local_file(GUEST, '/opt/clamav-worker.py', copy=True)
             .run_commands('python /opt/clamav-worker.py refresh ' + day).build(app))
    save(result, {'image_id': image.object_id, 'day': day, 'base': BASE})
    return image


def validate_response(response, digest, size):
    if (response.get('sha256') != digest or response.get('size') != size
            or type(response.get('exit_code')) is not int or response['exit_code'] not in (0, 1)
            or not isinstance(response.get('output'), str) or not isinstance(response.get('diagnostics'), str)
            or len(response['output']) + len(response['diagnostics']) > 9000):
        raise ValueError('Incomplete or mismatched ClamAV evidence')


def scan_package(args, save, credentials, reserve_monthly):
    artifact = args.clamav
    size = artifact.stat().st_size
    if not artifact.is_file() or size > MAX_PACKAGE:
        raise ValueError('Expected a bounded package')
    with artifact.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    tool = hashlib.sha256(GUEST.read_bytes() + BASE.encode() + Path(__file__).read_bytes()).hexdigest()
    cache = args.cache.resolve()
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (cache / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        day = utc_now().date().isoformat()
        directory = cache / 'clamav' / tool / day
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        result = directory / (digest + '.json')
        marker = directory / (digest + '.attempt.json')
        if result.exists():
            saved = read_json(result)
            image = read_json(directory / 'image.json')
            attempt = read_json(marker)
            if (image['day'] != day or image['base'] != BASE or saved['image_id'] != image['image_id']
                    or attempt['image_id'] != saved['image_id'] or attempt['sha256'] != digest
                    or not attempt.get('terminated') or not attempt.get('sandbox_id')):
                raise ValueError('Cached scanner image mismatch')
            validate_response(saved['scan'], digest, size)
            save(args.out, saved['scan'])
            return

        def reserve(cents, kind, identity):
            return reserve_monthly(cache / 'usage.json', utc_now().strftime('%Y-%m'), cents, kind, identity, args.monthly_cap)

        credentials(args.env_file)
        import modal
        # Existing image/cache entries can be inspected without an app mutation.
        # Reserve the first build before creating the app or requesting an image.
        if marker.exists():
            raise RuntimeError('Previous scan attempt held')
        image = daily_image(modal, day, directory, reserve, save)
        timeout = 40 if size <= 1 << 20 else 150
        kind = f'clamav_scan_{timeout}s'
        details = {'sha256': digest, 'image_id': image.object_id, 'timeout': timeout}
        complete = dispatch_marker(marker, details, reserve, 1, kind, digest, save)
        app = modal.App.lookup(APP, create_if_missing=False)
        started = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        sb = modal.Sandbox.create('sleep', str(timeout), app=app, image=image, runtime='vm',
                                  cpu=(1, 1), memory=(2048, 2048), timeout=timeout,
                                  block_network=True, secrets=[], include_oidc_identity_token=False,
                                  tags={'sha256': digest, 'worker': 'clamav'})
        try:
            details['sandbox_id'] = sb.object_id
            save(marker, details)
            sb.filesystem.copy_from_local(artifact, '/tmp/package')
            proc = sb.exec('python', '/opt/clamav-worker.py', 'scan', digest, timeout=timeout)
            output = ''
            for chunk in proc.stdout:
                if len(output) + len(chunk) > 16 << 10:
                    raise ValueError('Oversized scan response')
                output += chunk
            proc.wait()
            details['worker_exit'] = proc.returncode
            if proc.returncode:
                raise RuntimeError('Isolated scanner failed')
            response = json.loads(output)
            validate_response(response, digest, size)
            save(result, {'image_id': image.object_id, 'scan': response})
        finally:
            if type(sb.terminate(wait=True)) is not int:
                raise RuntimeError('Unconfirmed scanner termination')
            details['terminated'] = True
            save(marker, details)
        # Only a validated scan and confirmed shutdown reach here. Include
        # creation, transfers and shutdown, round up and pad by two seconds.
        elapsed = time.clock_gettime_ns(time.CLOCK_BOOTTIME) - started
        if elapsed > 0 and complete is not None:
            complete((elapsed + 999_999_999) // 1_000_000_000 + 2)
        save(args.out, response)
