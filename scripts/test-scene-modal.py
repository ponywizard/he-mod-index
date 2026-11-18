#!/usr/bin/env python3
"""One checksum-pinned Tea recovery in a bounded Modal VM; no model calls.

Use --stats with the same output directory to refresh delayed provider billing
without starting another sandbox. Credentials stay in this controller process.
"""
import argparse
import base64
from datetime import datetime, timezone, timedelta
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import time
import zipfile

GDRE_SHA = '3dc4f1244dda62e41e0c952ac00a69e60e07f3b0d5a211164806bf9d41a54758'
TEA_SHA = 'df118b2bb0eb38cb503ab39e84b954921f7b777f8dee2e86ff91a8d5e3dfbd0f'
APP = 'he-mod-index-scene-pilot'


def auth():
    # Accept the operator's pasted token command, without executing shell text.
    line = next((s.partition('=')[2] for s in Path('.env').read_text().splitlines()
                 if s.startswith('MODAL_KEY=')), '')
    for key, prefix in [('MODAL_TOKEN_ID', 'ak-'), ('MODAL_TOKEN_SECRET', 'as-')]:
        if not os.environ.get(key):
            values = re.findall(r'\b' + prefix + r'[A-Za-z0-9_-]+', line)
            if len(values) != 1:
                raise SystemExit('Modal requires both a token ID and token secret in environment or MODAL_KEY')
            os.environ[key] = values[0]


def save(path, data):
    path.write_text(json.dumps(data, indent=2, default=str) + '\n')


def costs(app, out):
    import modal
    meta = json.loads((out / 'attempt.json').read_text())
    since = datetime.fromisoformat(meta['started']).replace(minute=0, second=0, microsecond=0)
    rows = [{'cost_usd': str(g.cost), 'resources_usd': {k: str(v) for k, v in g.cost_by_resource.items()}}
            for g in app.sandboxes.stats(since=since, tags={'pilot_run': out.name})]
    # Include the current hour as an explicitly provisional bucket.
    workspace = modal.Workspace.from_context()
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    billing = workspace.billing.report(start=since, end=end, resolution='h')
    try:
        sandbox_usage = asdict(modal.Sandbox.from_id(meta['sandbox_id'])._experimental_stats())
    except modal.exception.PermissionDeniedError:
        sandbox_usage = {'unavailable': 'Per-sandbox statistics are not enabled for this workspace'}
    result = {'queried_at': datetime.now(timezone.utc).isoformat(), 'sandbox_costs': rows,
              'sandbox_usage': sandbox_usage,
              'app_billing': [asdict(r) for r in billing if r.object_id == meta['app_id']],
              'workspace_month': asdict(workspace.billing.summary()),
              'note': 'Current-hour costs are provisional and can be delayed; empty results do not mean zero cost. Credits are applied separately.'}
    save(out / 'costs.json', result)
    with (out / 'costs-history.jsonl').open('a') as f:
        f.write(json.dumps(result, default=str) + '\n')
    print(json.dumps(result, default=str))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--stats', action='store_true')
    args = ap.parse_args()
    auth()
    import modal
    out = args.output.resolve()
    if args.stats:
        costs(modal.App.lookup(APP), out)
        return
    package = Path('data/audit-pilot-20261118/tea.pck')
    archive = Path('data/scene-vm-pilot/gdre.zip')
    assert hashlib.sha256(package.read_bytes()).hexdigest() == TEA_SHA
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == GDRE_SHA
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    app = modal.App.lookup(APP, create_if_missing=True)
    meta = {'app_id': app.app_id, 'started': datetime.now(timezone.utc).isoformat(),
            'sdk': modal.__version__, 'package_sha256': TEA_SHA, 'gdre_sha256': GDRE_SHA,
            'runtime': 'vm', 'block_network': True, 'cpu_limit': 1, 'memory_limit_mib': 2048,
            'sandbox_timeout_seconds': 120, 'model_calls': 0}
    save(out / 'attempt.json', meta)
    tools = out / 'tools'
    tools.mkdir()
    with zipfile.ZipFile(archive) as z:
        for name in ['gdre_tools.x86_64', 'gdre_tools.pck', 'libGodotMonoDecompNativeAOT.so']:
            p = tools / name
            p.write_bytes(z.read(name))
            p.chmod(0o555)
    # Never send the repository, .env, or a home directory as a build context.
    image = (modal.Image.debian_slim(python_version='3.12').apt_install('libfontconfig1')
             .add_local_dir(tools, '/opt/gdre', copy=True)
             .add_local_file(Path(__file__).with_name('modal-scene-worker.py'), '/worker.py', copy=True))
    print('Building trusted converter image', flush=True)
    build_start = time.monotonic()
    image = image.build(app)
    meta['build_seconds'] = time.monotonic() - build_start
    meta['image_id'] = image.object_id
    save(out / 'attempt.json', meta)
    sb = None
    start = time.monotonic()
    try:
        # Exactly one creation attempt. Reusing an output directory is rejected.
        sb = modal.Sandbox.create('sleep', '120', app=app, image=image, runtime='vm',
                                  cpu=(1, 1), memory=(2048, 2048), timeout=120,
                                  block_network=True, secrets=[], include_oidc_identity_token=False,
                                  tags={'pilot_run': out.name})
        meta['sandbox_id'] = sb.object_id
        save(out / 'attempt.json', meta)
        print('Sandbox created:', sb.object_id, flush=True)
        sb.filesystem.make_directory('/input')
        sb.filesystem.copy_from_local(package, '/input/tea.pck')
        p = sb.exec('python', '/worker.py', timeout=90)
        stdout = p.stdout.read()
        stderr = p.stderr.read()
        p.wait()
        (out / 'worker-stderr.log').write_text(stderr)
        if p.returncode != 0:
            raise RuntimeError('Conversion failed; inspect private worker-stderr.log')
        assert len(stdout) < 32 << 20
        result = json.loads(stdout)
        original = json.loads(Path('data/audit-pilot-20261118/tea.pck.inspection.json').read_text())
        expected = {f['path'].removeprefix('package!/'): f['sha256'] for f in original['files'] if f['path'].endswith('.scn')}
        assert len(result['files']) == len(expected) == 9
        recovered = out / 'recovered'
        recovered.mkdir()
        for i, f in enumerate(result['files']):
            assert expected.pop(f['source_path']) == f['source_sha256']
            body = base64.b64decode(f.pop('body_base64'), validate=True)
            assert len(body) < 2 << 20 and hashlib.sha256(body).hexdigest() == f['sha256']
            assert body.startswith(b'[gd_resource type="PackedScene" ') or body.startswith(b'[gd_scene ')
            dest = recovered / f'{i:02d}.tres'
            dest.write_bytes(body)
            f['evidence'] = str(dest.relative_to(out))
        assert not expected
        save(out / 'result.json', result)
    finally:
        if sb is not None:
            sb.terminate()
            meta['terminated'] = True
        meta['sandbox_wall_seconds'] = time.monotonic() - start
        save(out / 'attempt.json', meta)
    print('Recovered nine scenes; sandbox terminated.', flush=True)
    costs(app, out)


if __name__ == '__main__':
    main()
