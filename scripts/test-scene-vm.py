#!/usr/bin/env python3
"""Local, unpaid Tea scene recovery experiment. Never opens the site database.

Requires Linux x86_64, QEMU, cpio, host coreutils, and a readable Linux kernel.
The official GDRE ZIP must be downloaded separately; its digest is pinned below.
Results remain untrusted evidence, not an audit approval.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import zipfile

GDRE_SHA = '3dc4f1244dda62e41e0c952ac00a69e60e07f3b0d5a211164806bf9d41a54758'
TEA_SHA = 'df118b2bb0eb38cb503ab39e84b954921f7b777f8dee2e86ff91a8d5e3dfbd0f'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel', type=Path, required=True)
    ap.add_argument('--gdre-zip', type=Path, required=True)
    ap.add_argument('--package', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    if digest(args.gdre_zip) != GDRE_SHA or digest(args.package) != TEA_SHA:
        raise SystemExit('This experiment accepts only the pinned GDRE release and Tea artifact')
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    root = out / 'root'
    for directory in ['bin', 'proc', 'sys', 'dev', 'tmp', 'work', 'input', 'tools', 'etc']:
        (root / directory).mkdir(parents=True)

    def copy_file(src, dest):
        target = root / dest.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        target.chmod(0o755)

    def libraries(binary):
        # Only trusted host tools and checksum-verified GDRE enter ldd.
        env = dict(os.environ, LD_LIBRARY_PATH=str(root / 'tools'))
        p = subprocess.run(['ldd', str(binary)], env=env, capture_output=True, text=True, check=True)
        if 'not found' in p.stdout:
            raise RuntimeError(p.stdout)
        for lib in re.findall(r'(?:=>\s+|^\s*)(/[^\s]+)', p.stdout, re.M):
            if str(root) not in lib:
                copy_file(lib, lib)

    with zipfile.ZipFile(args.gdre_zip) as z:
        for name in ['gdre_tools.x86_64', 'gdre_tools.pck', 'libGodotMonoDecompNativeAOT.so']:
            p = root / 'tools' / name
            p.write_bytes(z.read(name))
            p.chmod(0o755)
    libraries(root / 'tools/gdre_tools.x86_64')
    libraries(root / 'tools/libGodotMonoDecompNativeAOT.so')
    for tool in ['dash', 'mount', 'mkdir', 'find', 'base64', 'cat', 'sleep']:
        src = shutil.which(tool)
        copy_file(src, '/bin/' + tool)
        libraries(src)
    (root / 'bin/sh').symlink_to('dash')
    shutil.copyfile('/etc/ld.so.cache', root / 'etc/ld.so.cache')
    shutil.copyfile(args.package, root / 'input/tea.pck')
    # Use fixed paths, never execute a project or any package-supplied script.
    init = '''#!/bin/sh
set -e
export PATH=/bin LD_LIBRARY_PATH=/tools HOME=/work GODOT_SILENCE_ROOT_WARNING=1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=512m,nosuid,nodev tmpfs /work
mount --bind /input /input
mount -o remount,bind,ro /input
mount --bind /tools /tools
mount -o remount,bind,ro /tools
ulimit -c 0
ulimit -f 32768
cd /work
echo VM_BEGIN
cat /proc/net/dev
cat /proc/mounts
/tools/gdre_tools.x86_64 --headless --extract=/input/tea.pck --output=/work/extracted
echo EXTRACT_EXIT:0
set --
for scene in /work/extracted/.godot/imported/*.scn /work/extracted/mods/tea_time/models/*.scn; do
    set -- "$@" "--bin-to-txt=$scene"
done
mkdir /work/recovered
if /tools/gdre_tools.x86_64 --headless --output=/work/recovered "$@"; then
    echo CONVERT_EXIT:0
else
    echo CONVERT_EXIT:$?
fi
# GDRE 2.7.4's CLI retains the .scn suffix even though to_text writes text.
find /work/recovered -type f -name '*.scn' | while IFS= read -r scene; do
    echo FILE_BEGIN
    printf '%s' "$scene" | base64 -w0
    echo
    base64 -w0 "$scene"
    echo
    echo FILE_END
done
echo VM_DONE
echo o > /proc/sysrq-trigger
while :; do sleep 1; done
'''
    (root / 'init').write_text(init)
    (root / 'init').chmod(0o755)
    names = ['.'] + [str(p.relative_to(root)) for p in sorted(root.rglob('*'))]
    archive = subprocess.run(['cpio', '--null', '-o', '-H', 'newc', '--owner=0:0'],
                             input=('\0'.join(names) + '\0').encode(), cwd=root,
                             capture_output=True, check=True).stdout
    initrd = out / 'initramfs.gz'
    initrd.write_bytes(gzip.compress(archive, compresslevel=1, mtime=0))
    cmd = ['qemu-system-x86_64', '-machine', 'q35,accel=tcg', '-cpu', 'max',
           '-m', '2048', '-smp', '1', '-nodefaults', '-nic', 'none',
           '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
           '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
           '-kernel', str(args.kernel.resolve()), '-initrd', str(initrd),
           '-append', 'console=ttyS0 rdinit=/init panic=1 quiet']
    start = time.monotonic()
    log = out / 'serial.log'
    # Bound host output as well as guest RAM/runtime. Never mount guest filesystems.
    import resource
    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with log.open('wb') as f:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=f,
                             env={'PATH': os.environ['PATH']}, preexec_fn=limit_output)
        try:
            status = p.wait(timeout=300)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            status = 'timeout'
        except BaseException:
            p.kill()
            p.wait()
            raise
    raw = log.read_bytes().replace(b'\r\n', b'\n')
    recovered = out / 'recovered'
    recovered.mkdir()
    files = []
    for path64, body64 in re.findall(rb'\nFILE_BEGIN\n([^\n]+)\n([^\n]*)\nFILE_END(?=\n)', raw):
        name = base64.b64decode(path64, validate=True).decode('utf-8')
        body = base64.b64decode(body64, validate=True)
        if body.startswith(b'[gd_scene '):
            suffix = '.tscn'
        elif body.startswith(b'[gd_resource type="PackedScene" '):
            suffix = '.tres'
        else:
            raise RuntimeError('Recovered scene has no recognized text resource header')
        # Never trust guest paths for host writes. Flatten to numbered evidence.
        dest = recovered / f'{len(files):02d}{suffix}'
        dest.write_bytes(body)
        files.append({'guest_path': name, 'evidence': str(dest.relative_to(out)),
                      'sha256': digest(dest), 'bytes': len(body)})
    summary = {'package_sha256': TEA_SHA, 'gdre_zip_sha256': GDRE_SHA,
               'initramfs_sha256': digest(initrd),
               'kernel_sha256': digest(args.kernel), 'qemu_command': cmd,
               'elapsed_seconds': round(time.monotonic() - start, 2),
               'exit_status': status, 'completed': b'\nVM_DONE\n' in raw,
               'extraction_ok': b'\nEXTRACT_EXIT:0\n' in raw,
               'conversion_exit_codes': re.findall(r'CONVERT_EXIT:(\d+)', raw.decode(errors='replace')),
               'files': files, 'model_calls': 0, 'audit_status': 'experimental_recovery_only'}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
    return 0 if status == 0 and summary['completed'] and summary['extraction_ok'] and len(files) == 9 and summary['conversion_exit_codes'] == ['0'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
