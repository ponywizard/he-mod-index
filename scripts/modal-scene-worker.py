#!/usr/bin/env python3
"""Trusted conversion entrypoint, executed only inside the Modal VM sandbox."""
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import time

TEA_SHA = 'df118b2bb0eb38cb503ab39e84b954921f7b777f8dee2e86ff91a8d5e3dfbd0f'


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    package = Path('/input/tea.pck')
    assert hashlib.sha256(package.read_bytes()).hexdigest() == TEA_SHA
    package.chmod(0o444)
    work = Path('/work')
    work.mkdir()
    os.chown(work, 65534, 65534)
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/work', 'LD_LIBRARY_PATH': '/opt/gdre'}
    start = time.monotonic()

    def run(args, log):
        with (work / log).open('wb') as f:
            subprocess.run(['/opt/gdre/gdre_tools.x86_64', '--headless', *args],
                           cwd=work, env=env, user=65534, group=65534, extra_groups=[],
                           stdout=f, stderr=subprocess.STDOUT, timeout=35, check=True)

    run(['--extract=/input/tea.pck', '--output=/work/extracted'], 'extract.log')
    scenes = sorted((work / 'extracted').rglob('*.scn'))
    assert len(scenes) == 9
    output = work / 'recovered'
    output.mkdir()
    os.chown(output, 65534, 65534)
    run(['--output=/work/recovered', *['--bin-to-txt=' + str(p) for p in scenes]], 'convert.log')
    files = []
    for src in scenes:
        dest = output / src.name
        assert dest.is_file() and not dest.is_symlink() and dest.stat().st_size < 2 << 20
        body = dest.read_bytes()
        assert body.startswith(b'[gd_resource type="PackedScene" ') or body.startswith(b'[gd_scene ')
        files.append({'source_path': str(src.relative_to(work / 'extracted')),
                      'source_sha256': hashlib.sha256(src.read_bytes()).hexdigest(),
                      'sha256': hashlib.sha256(body).hexdigest(),
                      'body_base64': base64.b64encode(body).decode()})
    print(json.dumps({'files': files, 'conversion_seconds': time.monotonic() - start,
                      'model_calls': 0, 'converter_uid': 65534}))


if __name__ == '__main__':
    main()
