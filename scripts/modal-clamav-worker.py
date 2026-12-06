"""Trusted ClamAV image builder and unprivileged scan entry point."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tempfile

SOURCE_DB = Path('/var/lib/clamav')
SCAN_DB = Path('/opt/clamav-signatures')
INPUT = Path('/tmp/package')
MAX_PACKAGE = 64 << 20
DATABASE = re.compile(r'(main|daily|bytecode)(\.(?:cvd|cld)|-[0-9]+\.(?:cvd|cld)\.sign)')


def refresh():
    # Only the builder has networking. It never receives a package.
    with tempfile.NamedTemporaryFile(mode='w', suffix='.conf') as config:
        config.write('DatabaseDirectory /var/lib/clamav\nDatabaseOwner clamav\n'
                     'DatabaseMirror database.clamav.net\nMaxAttempts 2\n')
        config.flush()
        os.fchmod(config.fileno(), 0o644)
        subprocess.run(['freshclam', '--config-file=' + config.name, '--stdout'], check=True, timeout=240)
    SCAN_DB.mkdir(mode=0o755)
    databases = set()
    for source in SOURCE_DB.iterdir():
        match = DATABASE.fullmatch(source.name)
        if match and source.is_file():
            target = SCAN_DB / source.name
            shutil.copyfile(source, target)
            target.chmod(0o444)
            if match[2] in ('.cvd', '.cld'):
                databases.add(match[1])
    if databases != {'daily', 'main', 'bytecode'}:
        raise RuntimeError('Missing official ClamAV definitions')
    SCAN_DB.chmod(0o555)
    # Check the actual scan identity can read the snapshot during the build.
    drop_privileges()
    for database in SCAN_DB.iterdir():
        with database.open('rb') as stream:
            if not stream.read(1) or os.access(database, os.W_OK):
                raise RuntimeError('Unusable read-only definitions')
    print(version(), flush=True)


def drop_privileges():
    # Prevent helpers in the base image from regaining privileges after exec.
    if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), 'Cannot restrict scanner privileges')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    os.environ.clear()
    os.environ.update(PATH='/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C', TZ='UTC')
    os.chdir('/')


def version():
    return subprocess.check_output(['clamscan', '--database=' + str(SCAN_DB), '--version'],
                                   text=True, timeout=5).strip()


def scan(expected):
    # Keep the verified file open throughout. Only stdin reaches ClamAV.
    with INPUT.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > MAX_PACKAGE:
            raise ValueError('Package too large')
        drop_privileges()
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest != expected:
            raise ValueError('Different package bytes')
        stream.seek(0)
        engine = version()
        args = ['clamscan', '--database=' + str(SCAN_DB), '--official-db-only',
                '--fail-if-cvd-older-than=7', '--no-summary', '--stdout', '--tempdir=/tmp',
                '--max-filesize=201326592', '--max-scansize=268435456', '--max-scantime=0',
                '--alert-exceeds-max', '-']
        result = subprocess.run(args, stdin=stream, capture_output=True, timeout=120)
        if len(result.stdout) + len(result.stderr) > 8192:
            raise ValueError('Unexpected scanner output size')
        print(json.dumps({'sha256': digest, 'size': size, 'exit_code': result.returncode,
                          'output': engine + '\n' + result.stdout.decode(), 'diagnostics': result.stderr.decode()}))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'refresh':
        refresh()
    elif len(sys.argv) == 3 and sys.argv[1] == 'scan' and re.fullmatch('[0-9a-f]{64}', sys.argv[2]):
        scan(sys.argv[2])
    else:
        raise SystemExit('Expected refresh DAY or scan SHA256')
