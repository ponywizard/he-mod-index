#!/usr/bin/env python3
"""Trusted data-only scene converter. Runs inside a network-blocked Modal VM."""
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess


def require(condition):
    if not condition:
        raise ValueError("Recovery input or output validation failed")


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    request = json.loads(Path('/input/request.json').read_text())
    require(0 < len(request['resources']) <= 128)
    work = Path('/work')
    work.mkdir()
    os.chown(work, 65534, 65534)
    args = []
    sources = []
    total = 0
    for i, entry in enumerate(request['resources']):
        data = base64.b64decode(entry['data'], validate=True)
        total += len(data)
        require(len(data) <= 2 << 20 and total <= 8 << 20)
        require(hashlib.sha256(data).hexdigest() == entry['sha256'])
        src = Path('/input') / f'{i:04d}.scn'
        src.write_bytes(data)
        src.chmod(0o444)
        sources.append(src)
        args.append('--bin-to-txt=' + str(src))
    Path('/input/request.json').chmod(0o400)
    with (work / 'converter.log').open('wb') as log:
        subprocess.run(['/opt/gdre/gdre_tools.x86_64', '--headless', '--output=/work', *args],
                       cwd=work, env={'PATH': '/usr/bin:/bin', 'HOME': '/work', 'LD_LIBRARY_PATH': '/opt/gdre'},
                       user=65534, group=65534, extra_groups=[], stdout=log, stderr=log,
                       timeout=60, check=True)
    files = []
    total = 0
    for src, entry in zip(sources, request['resources']):
        dest = work / src.name
        require(not dest.is_symlink() and dest.is_file() and dest.stat().st_size <= 2 << 20)
        data = dest.read_bytes()
        total += len(data)
        require(total <= 12 << 20)
        require(data.startswith(b'[gd_resource type="PackedScene" ') or data.startswith(b'[gd_scene '))
        files.append({'path': entry['path'], 'source_sha256': entry['sha256'],
                      'sha256': hashlib.sha256(data).hexdigest(), 'text': data.decode('utf-8')})
    print(json.dumps({'policy': 'gdre-scenes-v1', 'sha256': request['inspection']['sha256'], 'files': files}))


if __name__ == '__main__':
    main()
