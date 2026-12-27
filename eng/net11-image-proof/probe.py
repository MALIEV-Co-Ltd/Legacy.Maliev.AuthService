"""Local immutable Auth image liveness only. The build owner binds and removes the image."""
import json
import os
import re
import secrets
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SHM = Path('/dev/shm')
ENDPOINT = 'unix:///var/run/docker.sock'
PATH = '/usr/local/bin:/usr/bin:/bin'
APP = 'Legacy.Maliev.AuthService.Api'
ENTRY = ['dotnet', APP + '.dll']
CONFIG = '/app/appsettings.Production.json'
PROJECTS = [f'Legacy.Maliev.AuthService.{role}' for role in ('Api', 'Application', 'Domain', 'Infrastructure')]
PROJECTS += ['Legacy.Maliev.ServiceDefaults', 'Legacy.Maliev.CompatibilityContracts']
PACKAGES = {'Microsoft.AspNetCore.OpenApi': '10.0.12', 'Microsoft.OpenApi': '2.12.2',
            'Microsoft.Bcl.Cryptography': '10.0.16'}
FRAMEWORKS = {'Microsoft.NETCore.App': '11.0.1', 'Microsoft.AspNetCore.App': '11.0.1'}
REQUEST = b'GET /auth/liveness HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n'
LABEL = 'org.maliev.auth-smoke'


def require(condition):
    if not condition:
        raise ValueError('runtime condition not established')


def decode(raw):
    def unique(pairs):
        data = dict(pairs)
        require(len(data) == len(pairs))
        return data
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def command(work, args, *, timeout=8, stdin=None):
    """Exclude ambient Docker, proxy and authentication settings. Discard all diagnostics."""
    env = {'PATH': PATH, 'HOME': str(work), 'DOCKER_CONFIG': str(work), 'LANG': 'C'}
    deadline = time.monotonic() + timeout
    buf = bytearray()
    with subprocess.Popen(args, cwd=work, env=env, start_new_session=True,
                          stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            if stdin:
                proc.stdin.write(stdin)
                proc.stdin.flush()
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and select.select([proc.stdout], [], [], remaining)[0])
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf.extend(chunk)
                require(len(buf) <= 1024 * 1024)
            if stdin:
                proc.stdin.close()
            return proc.wait(timeout=max(0, deadline - time.monotonic())), bytes(buf)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)


def private_directory():
    info = SHM.stat()
    dev = f'{os.major(info.st_dev)}:{os.minor(info.st_dev)}'
    mounts = [s for s in Path('/proc/self/mountinfo').read_text().splitlines()
              if s.split()[2:5:2] == [dev, str(SHM)]]
    require(SHM.resolve() == SHM and len(mounts) == 1 and ' - tmpfs ' in mounts[0])
    return Path(tempfile.mkdtemp(prefix='.auth-', dir=SHM))


def fixture(work, path, uid):
    """A single read-only file, private to the runner and the image's numeric user."""
    meta = work.stat()
    require(meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700)
    rc, pem = command(work, ['/usr/bin/openssl', 'genpkey', '-algorithm', 'RSA',
                             '-pkeyopt', 'rsa_keygen_bits:2048'], timeout=15)
    require(rc == 0 and pem.startswith(b'-----BEGIN PRIVATE KEY-----\n')
            and pem.rstrip().endswith(b'-----END PRIVATE KEY-----'))
    settings = {
        'CORS': {'AllowedOrigins': 'https://localhost'},
        'ConnectionStrings': {k: 'Host=127.0.0.1;Port=1;Database=unused;Username=fixture;Pooling=false'
                              for k in ('CustomerIdentity', 'EmployeeIdentity', 'RefreshSessions')},
        'Jwt': {'Issuer': 'https://auth-observation.invalid', 'Audience': 'auth-observation-fixture',
                'KeyId': 'auth-observation-fixture', 'PrivateKeyPem': pem.decode('ascii')},
        'EmployeeRecovery': {'Enabled': False}, 'QualificationIntrospection': {'Enabled': False},
        'Observability': {'TracingEnabled': False, 'RuntimeMetricsEnabled': False},
        'OTEL_EXPORTER_OTLP_ENDPOINT': '',
    }
    with os.fdopen(os.open(path, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'w') as stream:
        json.dump(settings, stream)
    path.chmod(0o400)
    if uid != meta.st_uid:
        # Linux POSIX_ACL_XATTR_VERSION 2. Only the individual user has masked read access.
        none = 0xffffffff
        rows = [(1, 4, none), (2, 4, uid), (4, 0, none), (16, 4, none), (32, 0, none)]
        acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in rows)
        os.setxattr(path, 'system.posix_acl_access', acl)
        require(os.getxattr(path, 'system.posix_acl_access') == acl)
    created = path.lstat()
    require(stat.S_ISREG(created.st_mode) and created.st_uid == meta.st_uid and created.st_nlink == 1
            and stat.S_IMODE(created.st_mode) == (0o400 if uid == meta.st_uid else 0o440))


def packages(raw, sums):
    deps = decode(raw)
    target = deps['runtimeTarget']['name']
    tfm = '.NETCoreApp,Version=v11.0'
    require(target in (tfm, tfm + '/linux-musl-x64'))
    runtime = deps['targets'][target]
    output = {}
    lines = sums.decode('ascii').splitlines()
    required = {**dict.fromkeys(PROJECTS, '1.0.0'), **PACKAGES}
    for (name, version), line in zip(required.items(), lines, strict=True):
        identity = f'{name}/{version}'
        for group in (deps['libraries'], runtime):
            require([k for k in group if k.partition('/')[0].casefold() == name.casefold()] == [identity])
        kind = 'project' if name in PROJECTS else 'package'
        require(deps['libraries'][identity]['type'] == kind)
        library = name + '.dll'
        require([p.split('/')[-1] for p in runtime[identity]['runtime']] == [library])
        digest, filepath = line.split()
        require(re.fullmatch('[a-f0-9]{64}', digest) and filepath == '/app/' + library)
        output[name] = dict(version=version, kind=kind, dllSha256=digest)
    return output


def runtimes(raw):
    records = {}
    for line in raw.decode('ascii').splitlines():
        item = re.fullmatch(r'(Microsoft\.(?:NETCore|AspNetCore)\.App) (\d+\.\d+\.\d+) '
                            r'\[/usr/share/dotnet/shared/\1\]', line)
        require(item and item[1] not in records)
        records[item[1]] = item[2]
    require(records == FRAMEWORKS)
    return records


def response(raw):
    """HTTP/1.0 requests use a close-delimited or exact length body, never a redirect client."""
    headers, separator, body = raw.partition(b'\r\n\r\n')
    lines = headers.split(b'\r\n')
    first = re.fullmatch(rb'HTTP/1\.[01] ([1-5][0-9]{2})( [^\r\n]*)?', lines[0])
    require(first and separator and len(headers) < 16384)
    status = int(first[1])
    length = None
    for line in lines[1:]:
        name, colon, value = line.partition(b':')
        name = name.lower()
        require(colon and re.fullmatch(b'[a-z0-9-]+', name))
        if name == b'content-length':
            require(length is None and value.strip().isdigit())
            length = int(value.strip())
        if name in (b'transfer-encoding', b'content-encoding', b'location', b'set-cookie'):
            return status, False
    return status, status == 200 and length in (None, 7) and body == b'Healthy'


class Session:
    def __init__(self, work, image):
        self.work = work
        self.path = work / 'fixture'
        self.image = image
        self.cli = [shutil.which('docker', path=PATH), '--host', ENDPOINT]
        self.owner = secrets.token_hex(18)
        self.name = 'auth-liveness-' + self.owner
        self.label = LABEL + '=' + self.owner
        self.cid = None
        self.attempted = False

    def docker(self, *args):
        status, output = command(self.work, self.cli + list(args))
        require(status == 0)
        return output

    def inspect(self, kind, identity, fields):
        # Docker omits unset Config.Cmd and Config.Volumes. Go's index
        # returns null for those optional keys without accepting any values.
        optional = {'Config.Cmd', 'Config.Volumes'}
        template = '\n'.join(
            '{{json (index .Config "' + key.split('.')[1] + '")}}'
            if key in optional else '{{json .' + key + '}}'
            for key in fields.split()
        )
        raw = self.docker(kind, 'inspect', '--format', template, identity)
        rows = raw.splitlines()
        require(len(rows) == len(fields.split()))
        return [decode(row) for row in rows]

    def check_image(self):
        iid, system, cpu, user, entry, args, cwd, volumes = self.inspect(
            'image', self.image, 'Id Os Architecture Config.User Config.Entrypoint Config.Cmd '
                                'Config.WorkingDir Config.Volumes')
        require((iid, system, cpu, entry, cwd) == (self.image, 'linux', 'amd64', ENTRY, '/app'))
        require(not args and not volumes and re.fullmatch('[1-9][0-9]{0,8}', user))
        # Project only names and two known public constants. No environment values are retained.
        projection = ('{{range .Config.Env}}{{if or (eq . "ASPNETCORE_HTTP_PORTS=8080") '
                      '(eq . "DOTNET_EnableDiagnostics=0")}}{{println .}}{{else}}'
                      '{{println (index (split . "=") 0)}}{{end}}{{end}}')
        keys = self.docker('image', 'inspect', '--format', projection, self.image).split()
        required = {b'ASPNETCORE_HTTP_PORTS=8080', b'DOTNET_EnableDiagnostics=0'}
        allowed = required | {b'PATH', b'APP_UID', b'DOTNET_VERSION', b'ASPNET_VERSION',
                              b'DOTNET_RUNNING_IN_CONTAINER', b'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT',
                              b'LANG', b'LC_ALL', b'LANGUAGE', b'HOME', b'TZ'}
        require(len(keys) == len(set(keys)) and required <= set(keys) <= allowed)
        self.user = user

    def owned(self):
        ids = self.docker('container', 'ls', '--all', '--no-trunc', '--filter', 'label=' + self.label,
                          '--format', '{{.ID}}').decode('ascii').splitlines()
        require(len(ids) <= 1 and all(re.fullmatch('[a-f0-9]{64}', i) for i in ids))
        return ids

    def check_owner(self, cid):
        iid, name, image = self.inspect('container', cid, 'Id Name Image')
        require([iid, name, image] == [cid, '/' + self.name, self.image])

    def create(self):
        require(not self.owned())
        self.attempted = True
        observed = self.docker(
            'container', 'create', '--pull=never', '--name', self.name, '--label', self.label,
            '--network', 'none', '--log-driver', 'none', '--restart', 'no', '--no-healthcheck',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '128',
            '--mount', f'type=bind,src={self.path},dst={CONFIG},readonly', self.image
        ).decode('ascii').strip()
        require(re.fullmatch('[a-f0-9]{64}', observed))
        self.cid = observed
        require(self.owned() == [self.cid])
        self.check_owner(self.cid)
        self.check_container(False)

    def check_container(self, running):
        (uid, program, args, net, bindings, publish, ports, privileged, logging, mounts,
         state, restarts) = self.inspect(
            'container', self.cid, 'Config.User Path Args HostConfig.NetworkMode HostConfig.PortBindings '
                                   'HostConfig.PublishAllPorts NetworkSettings.Ports HostConfig.Privileged '
                                   'HostConfig.LogConfig.Type Mounts State.Status RestartCount')
        require(uid == self.user and [program] + args == ENTRY and net == 'none')
        require(not bindings and publish is False and not any((ports or {}).values())
                and privileged is False and logging == 'none')
        mount, = mounts
        require(mount['Type'] == 'bind' and mount['Source'] == str(self.path)
                and mount['Destination'] == CONFIG and mount['RW'] is False)
        require(state == ('running' if running else 'created') and restarts == 0)

    def busybox(self, *args):
        return self.docker('exec', self.cid, '/bin/busybox', *args)

    def check_process(self):
        self.check_container(True)
        status = self.busybox('cat', '/proc/1/status')
        require(re.findall(rb'^Name:\s+(\S+)$', status, re.M) == [b'dotnet'])
        uid, = re.findall(rb'^Uid:[ \t]+(.+)$', status, re.M)
        require(uid.split() == [self.user.encode()] * 4)
        require(self.busybox('cat', '/proc/1/cmdline') == ('\0'.join(ENTRY) + '\0').encode())

    def inventory(self):
        versions = runtimes(self.docker('exec', self.cid, 'dotnet', '--list-runtimes'))
        deps = self.busybox('cat', f'/app/{APP}.deps.json')
        paths = ['/app/' + name + '.dll' for name in PROJECTS + list(PACKAGES)]
        return versions, packages(deps, self.busybox('sha256sum', *paths))

    def liveness(self, record):
        require(b'nc' in self.busybox('--list').splitlines())
        deadline = time.monotonic() + 35
        for attempt in range(1, 31):
            left = deadline - time.monotonic()
            require(left > 0)
            record['attempts'] = attempt
            status, raw = command(self.work, self.cli + [
                'exec', '-i', self.cid, '/bin/busybox', 'nc', '-w', '2', '127.0.0.1', '8080'
            ], stdin=REQUEST, timeout=min(5, left))
            if status == 1 and not raw:
                time.sleep(0.5)
                continue
            require(status == 0)
            record['httpStatus'], record['exactResponse'] = response(raw)
            require(record['exactResponse'])
            return
        raise TimeoutError

    def cleanup(self):
        if not self.attempted:
            return
        ids = self.owned()
        if ids:
            cid, = ids
            require(self.cid is None or self.cid == cid)
            self.check_owner(cid)
            self.docker('container', 'rm', '--force', cid)
        require(not self.owned())
        # An interrupted create with no observable owned ID cannot prove removal.
        require(self.cid is not None or ids)


def probe(image):
    require(re.fullmatch('sha256:[a-f0-9]{64}', image))
    start = time.monotonic()
    work = session = None
    record = dict(scope='isolated-liveness-only', passed=False, phase='workspace',
                  attempts=0, httpStatus=None, exactResponse=False, dependencyReadiness=None,
                  containerCleanup=None, fixtureCleanup=None, imageCleanup='caller')
    try:
        work = private_directory()
        session = Session(work, image)
        record['phase'] = 'image'
        session.check_image()
        record.update(platform='linux/amd64', nonRootUser=True, defaultEntrypoint=True)
        record['phase'] = 'fixture'
        fixture(work, session.path, int(session.user))
        record['phase'] = 'isolation'
        session.create()
        record.update(networkNone=True, publishedPorts=False, readOnlyFixture=True)
        record['phase'] = 'startup'
        session.docker('container', 'start', session.cid)
        session.check_process()
        record['pid1NonrootBefore'] = True
        record['phase'] = 'dependencies'
        record['frameworks'], record['deployed'] = session.inventory()
        record['phase'] = 'liveness'
        session.liveness(record)
        record['phase'] = 'postcheck'
        session.check_process()
        record['pid1NonrootAfter'] = True
        record['phase'] = 'cleanup'
    except (Exception, KeyboardInterrupt):
        pass  # Retain only the allowlisted phase and verified observations.
    finally:
        if session and session.attempted:
            record['containerCleanup'] = False
            try:
                session.cleanup()
                record['containerCleanup'] = True
            except (Exception, KeyboardInterrupt):
                pass
        if work:
            record['fixtureCleanup'] = False
            try:
                shutil.rmtree(work)
                record['fixtureCleanup'] = not os.path.lexists(work)
            except (Exception, KeyboardInterrupt):
                pass
    if record['phase'] == 'cleanup' and record['fixtureCleanup'] and record['containerCleanup']:
        record.update(phase='complete', passed=True)
    record['elapsedMs'] = int((time.monotonic() - start) * 1000)
    return record


def main(args):
    if len(args) != 2 or not re.fullmatch('sha256:[a-f0-9]{64}', args[0]):
        return 2
    with open(os.open(args[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w') as stream:
        receipt = probe(args[0])
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write('\n')
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    def stop(*_):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        raise KeyboardInterrupt

    try:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, stop)
        code = main(sys.argv[1:])
    except (Exception, KeyboardInterrupt):
        code = 2  # No exception text, command, environment, process or host diagnostic is exported.
    raise SystemExit(code)
