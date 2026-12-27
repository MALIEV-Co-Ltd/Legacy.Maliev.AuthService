"""Build one exact, unpublished Auth candidate in a disposable GitHub-hosted runner."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

SOURCES = {
    'subject': ('442071e34cc5c61f2006651dff7d59df04a74048',
                '5d73bc3cb2c2d04476845476c850f9467d5bfff0',
                '1a131316b95c2a0cf678c15fe82d76a631471d7c2c6b412259f80f970fa450d2', 423),
    'defaults': ('e1c445f79b6be848a70d8da5fa534cfda1386b86',
                 'd522c7c5df67cbec0c29e84b139ace7f1570ebdc',
                 '6762289869d9b6f81a490a2c356fad5ca8755cfefe711380ab31a289ae5bbb3b', 194),
    'contracts': ('78e48ffc4ee000df0510cba5e7c7a3c4c4d539d7',
                  'b8172e57562f2e276554e47d4fa0964736c8cbe8',
                  '2d1424ad7f128fe9b75cc39f81f3b7bced2246ae44a836e67197427a393871d9', 19),
}
DOCKERFILE = 'Legacy.Maliev.AuthService.Api/Dockerfile'
RECIPE = '312b419c79f783bd71e1700fb36d1f2345b4056928b6cf047c3e7b7e21c19e4a'
EXCLUSIONS = '3e60e39aaafbb0027f32fed78800fa25dd03782f4be766b83013d419136d9435'
ENDPOINT = 'unix:///var/run/docker.sock'
PLATFORM = 'linux/amd64'
PINNED_IMAGES = {
    'sdk': ('11.0.101-alpine3.24', '92a0af16d2c12d44bcbac29e985153764654e7242a42f3627cb5e03aa0a71a73',
            'f89d264927e35fc506a9cf49ce0cef3aacc86285e100b3d7fde582858d36bad0'),
    'aspnet': ('11.0.1-alpine3.24', '2ed709f1f77e0d3fd033bbf28d8b183ad636e0fe7aae11eb6a58c78b5d5ea11c',
               'f7c26a053cfd40bc7e108a68b22e0aaa61e03d4b58012af4f1976012959fc04d'),
}
SAFE_PATH = '/usr/local/bin:/usr/bin:/bin'


def require(condition):
    if not condition:
        raise ValueError('image proof refused')


def digest(value):
    return hashlib.sha256(value).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def run(argv, env, cwd, timeout=60, limit=16384):
    # Docker, Git, build output and application logs must stay off the published stream.
    with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if limit else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,
                          start_new_session=True) as child:
        try:
            output = child.communicate(timeout=timeout)[0] or b''
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            # The probe has its own signal handler and cleanup. Give its local
            # Docker operations up to 75 seconds to stop and remove the fixture.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
            try:
                child.communicate(timeout=75)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.communicate(timeout=8)
            raise
    require(child.returncode == 0 and len(output) <= limit)
    return output


def identify(folder, role, env):
    commit, tree, roster, count = SOURCES[role]
    require(folder.is_dir() and folder.resolve() == folder)

    def git(*args):
        return run(['/usr/bin/git', *args], env, folder, limit=512_000)

    require(git('rev-parse', 'HEAD', 'HEAD^{tree}').decode().splitlines() == [commit, tree])
    require(not git('status', '--porcelain', '--ignored=matching', '--untracked-files=all'))
    raw = git('ls-tree', '-rz', 'HEAD')
    require(digest(raw) == roster and raw.count(b'\0') == count)
    if role == 'subject':
        require(digest((folder / DOCKERFILE).read_bytes()) == RECIPE)
        require(digest((folder / '.dockerignore').read_bytes()) == EXCLUSIONS)
        require(not (folder / (DOCKERFILE + '.dockerignore')).exists())
        # Git may convert ignored PowerShell scripts to CRLF. All COPY inputs must
        # match the committed bytes, including paths where Git normalizes endings.
        for line in raw.removesuffix(b'\0').split(b'\0'):
            info, path = line.split(b'\t', 1)
            target = folder / path.decode()
            require(info.startswith(b'100644 blob ') and target.resolve() == target and target.is_file())
            blob = target.read_bytes()
            oid = info.split()[-1].decode()
            if target.suffix == '.ps1':
                original = git('cat-file', 'blob', oid)
                require(blob in (original, original.replace(b'\n', b'\r\n')))
            else:
                require(git('hash-object', '--no-filters', '--', str(target)).decode().strip() == oid)
    return {'commit': commit, 'tree': tree, 'indexSHA256': roster, 'files': count}


def builder(inspection):
    require(0 < len(inspection) <= 16384)
    require(all(c.isprintable() or c in '\r\n\t' for c in inspection))
    lines = inspection.splitlines()
    headers = lines[:lines.index('Nodes:')]
    require(all(not s or s.startswith(('Name:', 'Driver:', 'Last Activity:')) for s in headers))
    for field, required in [('Name:', 'default'), ('Driver:', 'docker')]:
        require([s[len(field):].strip() for s in headers if s.startswith(field)] == [required])


def resolve(role, fetch):
    tag, index_digest, manifest_digest = PINNED_IMAGES[role]
    index = fetch(role, index_digest)
    require(digest(index) == index_digest)
    selected = [m for m in json.loads(index)['manifests']
                if m['platform']['os'] == 'linux' and m['platform']['architecture'] == 'amd64']
    require(len(selected) == 1 and selected[0]['digest'] == 'sha256:' + manifest_digest)
    manifest = fetch(role, manifest_digest)
    require(digest(manifest) == manifest_digest and len(manifest) == selected[0]['size'])
    config = json.loads(manifest)['config']['digest']
    require(re.fullmatch(r'sha256:[a-f0-9]{64}', config))
    return {'tag': tag, 'indexSHA256': index_digest, 'manifestSHA256': manifest_digest, 'config': config}


def binding(iid, observed, metadata):
    config = metadata['containerimage.config.digest']
    manifest = metadata['containerimage.digest']
    for value in (iid, observed, config, manifest):
        require(re.fullmatch(r'sha256:[0-9a-f]{64}', value))
    require(iid in (config, manifest) and observed in (config, manifest))
    return {'id': observed, 'config': config, 'manifest': manifest}


def qualify(work, scratch, report, info):
    env = {'HOME': str(scratch), 'DOCKER_CONFIG': str(scratch / 'docker'), 'PATH': SAFE_PATH,
           'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1', 'LANG': 'C.UTF-8'}
    (scratch / 'docker').mkdir(mode=0o700)
    src = work / 'subject'
    binary = Path(shutil.which('docker', path=SAFE_PATH)).resolve()
    command = [str(binary), '--host', ENDPOINT]

    def docker(*args, **kwargs):
        return run(command + list(args), env, src, **kwargs).decode().strip()

    def fetch(component, sha):
        url = f'https://mcr.microsoft.com/v2/dotnet/{component}/manifests/sha256:{sha}'
        headers = ('application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, '
                   'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json')
        return run(['/usr/bin/curl', '--proto', '=https', '--silent', '--fail', '--max-time', '20',
                    '--retry', '1', '-H', 'Accept: ' + headers, url], env, scratch, limit=65536)

    info['stage'] = 'source'
    info['inputs'] = {k: identify(work / k, k, env) for k in SOURCES}
    info['dockerfileSHA256'] = RECIPE
    info['dockerignoreSHA256'] = EXCLUSIONS
    info['stage'] = 'local-builder'
    require(docker('version', '--format', '{{.Server.Os}}/{{.Server.Arch}}') == PLATFORM)
    builder(docker('buildx', 'inspect', 'default'))
    version = docker('version', '--format', '{{.Client.Version}} {{.Server.Version}}')
    buildx = docker('buildx', 'version')
    require(all(re.fullmatch(r'[A-Za-z0-9._/+ -]{1,256}', s) for s in (version, buildx)))
    info.update(versions=version, buildx=buildx, dockerSHA256=digest(binary.read_bytes()), platform=PLATFORM)
    info['stage'] = 'image-pins'
    info['registry'] = {k: resolve(k, fetch) for k in PINNED_IMAGES}
    tag = 'maliev-auth-local:smoke-' + secrets.token_hex(12)

    def by_tag():
        return docker('image', 'ls', '--no-trunc', '--filter', 'reference=' + tag, '--format', '{{.ID}}')

    require(not by_tag())
    info['stage'] = 'build'
    try:
        docker('buildx', 'build', '--builder', 'default', '--platform', PLATFORM, '--progress', 'plain',
               '--load', '--no-cache', '--file', DOCKERFILE, '--metadata-file', str(scratch / 'result.json'),
               '--iidfile', str(scratch / 'iid'), '--tag', tag, '.', timeout=840, limit=0)
        info['stage'] = 'image-identity'
        image = docker('image', 'inspect', '--format', '{{.Id}}', tag)
        require(by_tag() == image)
        info['image'] = binding((scratch / 'iid').read_text().strip(), image,
                                json.loads((scratch / 'result.json').read_bytes()))
        require(identify(src, 'subject', env) == info['inputs']['subject'])
        info['stage'] = 'startup'
        receipt = report / 'probe.json'
        info['probeCleanupVerified'] = False
        try:
            run([sys.executable, '-I', '-B', str(Path(__file__).with_name('probe.py')), image, str(receipt)],
                env, scratch, timeout=300, limit=0)
        finally:
            if receipt.is_file() and not receipt.is_symlink():
                payload = receipt.read_bytes()
                info['probeSHA256'] = digest(payload)
                probe = json.loads(payload)
                info['probeCleanupVerified'] = (probe.get('containerCleanup') is True
                                                and probe.get('fixtureCleanup') is True)
        require(info['probeCleanupVerified'] and probe.get('passed') is True)
        info['stage'] = 'image-cleanup'
    finally:
        info['ownedTagRemoved'] = False
        current = by_tag()
        if current:
            require(re.fullmatch('sha256:[a-f0-9]{64}', current))
            require(docker('image', 'inspect', '--format', '{{.Id}}', tag) == current)
            docker('image', 'rm', '--no-prune', tag)
        info['ownedTagRemoved'] = not by_tag()
        require(info['ownedTagRemoved'])
    info['stage'] = 'complete'


def main():
    os.umask(0o077)
    work = Path.cwd().resolve()
    report = Path(sys.argv[1]).absolute()
    require(not report.is_relative_to(work) and report.resolve() == report)
    report.mkdir(mode=0o700)
    info = {'started': now(), 'stage': 'setup', 'success': False, 'published': False,
            'deployed': False, 'protectedRevisionVerified': False}
    try:
        with tempfile.TemporaryDirectory(dir=report.parent, prefix='image-') as private:
            qualify(work, Path(private), report, info)
        info['success'] = True
    except (Exception, KeyboardInterrupt):
        print('Isolated image proof stopped at ' + info['stage'] + '. Details withheld.', file=sys.stderr)
    finally:
        info['end'] = now()
        with (report / 'build.json').open('x') as output:
            json.dump(info, output, sort_keys=True, indent=2)
            output.write('\n')
    return 0 if info['success'] else 1


if __name__ == '__main__':
    def stop(*_):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    raise SystemExit(main())
