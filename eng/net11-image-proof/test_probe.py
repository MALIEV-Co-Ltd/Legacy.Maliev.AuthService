"""Offline Docker protocol fixtures. No daemon, identity service, key generation or network."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import probe


ROOT = Path(__file__).resolve().parent
IMAGE = 'sha256:' + '1' * 64
CID = '2' * 64
HEALTHY = b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nHealthy'
MARK = b'inert-unit-test-placeholder'
USER = '1654' if os.geteuid() != 1654 else '1655'


def deployment():
    tfm = '.NETCoreApp,Version=v11.0'
    libraries, targets, hashes = {}, {}, []
    for name in probe.PROJECTS + list(probe.PACKAGES):
        key = name + '/' + probe.PACKAGES.get(name, '1.0.0')
        project = name in probe.PROJECTS
        libraries[key] = {'type': 'project' if project else 'package'}
        prefix = '' if project else 'lib/net10.0/'
        targets[key] = {'runtime': {prefix + name + '.dll': {}}}
        hashes.append('a' * 64 + '  /app/' + name + '.dll')
    return {'runtimeTarget': {'name': tfm}, 'targets': {tfm: targets}, 'libraries': libraries}, hashes


class LocalImage:
    """Implement just the read-only metadata, create/start/remove, and data-producing exec calls."""
    def __init__(self):
        self.live = False
        self.requests = []
        self.calls = []
        self.issue = None
        self.image_keys = [b'PATH', b'APP_UID', b'ASPNETCORE_HTTP_PORTS=8080', b'DOTNET_EnableDiagnostics=0',
                           b'DOTNET_VERSION', b'ASPNET_VERSION', b'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT']
        self.replies = [(0, HEALTHY)]
        self.image = [IMAGE, 'linux', 'amd64', USER, probe.ENTRY, None, '/app', None]
        self.deps, self.sums = deployment()
        self.frameworks = [f'{name} {version} [/usr/share/dotnet/shared/{name}]'
                           for name, version in probe.FRAMEWORKS.items()]
        self.info = [USER, *[probe.ENTRY[0], probe.ENTRY[1:]], 'none', {}, False, {}, False,
                     'none', [], 'created', 0]

    def run(self, work, command, *, stdin=None, timeout=8):
        args = command[3:]
        self.calls.append(command)
        if command[0] == '/usr/bin/openssl':
            if self.issue == 'pem':
                return 1, MARK
            return 0, b'-----BEGIN PRIVATE KEY-----\n' + MARK + b'\n-----END PRIVATE KEY-----\n'
        if command[1:3] != ['--host', 'unix:///var/run/docker.sock']:
            raise RuntimeError
        if args[:2] == ['container', 'ls']:
            return 0, CID.encode() + b'\n' if self.live else b''
        if args[1] == 'inspect' and '.Config.Env' in args[3]:
            return 0, b'\n'.join(self.image_keys) + b'\n'
        if args[1] == 'inspect':
            if args[0] == 'image':
                # Empty command and volume settings are omitted by the Docker
                # image API. Direct template lookup of an absent key fails.
                for value, key in [(self.image[5], 'Cmd'), (self.image[7], 'Volumes')]:
                    if value is None and '.Config.' + key in args[3]:
                        return 1, b''
                data = self.image
            elif 'Name' in args[3]:
                data = [CID, '/' + self.name, IMAGE if self.issue != 'foreign' else 'foreign']
            else:
                data = self.info
            return 0, b'\n'.join(json.dumps(x).encode() for x in data) + b'\n'
        if args[:2] == ['container', 'create']:
            self.name = args[args.index('--name') + 1]
            self.mount = args[args.index('--mount') + 1]
            file = work / 'fixture'
            self.work = work
            self.config = json.loads(file.read_bytes())
            self.mode = file.stat().st_mode & 0o777
            self.directory = work.stat().st_mode & 0o777
            self.acl = os.getxattr(file, 'system.posix_acl_access')
            self.info[9] = [dict(Type='bind', Source=str(file), Destination=probe.CONFIG, RW=False)]
            self.live = True
            if self.issue == 'interrupt':
                raise KeyboardInterrupt
            return 0, b'unknown' if self.issue == 'interrupted-id' else CID.encode()
        if args[:2] == ['container', 'start']:
            self.info[10] = 'running'
            if self.issue == 'startup':
                raise RuntimeError(MARK)
            return 0, b''
        if args[:2] == ['container', 'rm']:
            if self.issue == 'removal':
                return 1, MARK
            self.live = False
            return 0, b''
        if args[:2] == ['exec', '-i']:
            self.requests.append(stdin)
            if self.issue == 'timeout':
                return 1, b''
            return self.replies.pop(0)
        if args[2:] == ['dotnet', '--list-runtimes']:
            return 0, '\n'.join(self.frameworks).encode()
        if args[3:] == ['--list']:
            return 0, b'' if self.issue == 'missing' else b'cat\nnc\nsha256sum\n'
        if args[3:] == ['cat', '/proc/1/status']:
            uid = '0' if self.issue == 'pid' or (self.issue == 'after' and self.requests) else USER
            return 0, ('Name:\tdotnet\nUid:\t' + '\t'.join([uid] * 4) + '\n').encode()
        if args[3:] == ['cat', '/proc/1/cmdline']:
            return 0, ('\0'.join(probe.ENTRY) + '\0').encode()
        if args[3:] == ['cat', '/app/' + probe.APP + '.deps.json']:
            return 0, json.dumps(self.deps).encode()
        if args[3] == 'sha256sum':
            return 0, '\n'.join(self.sums).encode()
        raise RuntimeError


class Smoke(unittest.TestCase):
    def run_probe(self, fake):
        with patch.object(probe, 'private_directory', lambda: Path(tempfile.mkdtemp(dir=ROOT))), \
             patch.object(probe, 'command', fake.run), patch.object(probe.time, 'sleep'), \
             patch('subprocess.Popen', side_effect=AssertionError('no processes')) as proc:
            receipt = probe.probe(IMAGE)
            proc.assert_not_called()
        self.assertNotIn(MARK, repr(fake.calls).encode())
        raw = json.dumps(receipt).encode()
        for entry in (MARK, IMAGE.encode(), CID.encode(), USER.encode(), b'connection', b'hostname',
                      b'.invalid', b'appsettings', b'sha256:', b'pid:', str(ROOT).encode()):
            self.assertNotIn(entry, raw.lower())
        if hasattr(fake, 'work'):
            self.assertFalse(fake.work.exists())
            self.assertTrue(receipt['fixtureCleanup'])
        return receipt

    def test_exact_default_start_and_custody(self):
        fake = LocalImage()
        receipt = self.run_probe(fake)
        self.assertTrue(receipt['passed'], receipt)
        self.assertFalse(fake.live)
        self.assertTrue(receipt['containerCleanup'])
        self.assertEqual(9, len(receipt['deployed']))
        self.assertEqual(probe.FRAMEWORKS, receipt['frameworks'])
        self.assertEqual(200, receipt['httpStatus'])
        self.assertIsNone(receipt['dependencyReadiness'])
        self.assertEqual([b'GET /auth/liveness HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n'],
                         fake.requests)
        create, = [c for c in fake.calls if 'create' in c]
        self.assertEqual(IMAGE, create[-1])
        self.assertIn('--pull=never', create)
        self.assertEqual('none', create[create.index('--network') + 1])
        self.assertEqual('none', create[create.index('--log-driver') + 1])
        self.assertFalse({'--publish', '-p', '--env', '-e', '--privileged', '--entrypoint', '--user'} & set(create))
        self.assertEqual(f'type=bind,src={fake.work}/fixture,dst={probe.CONFIG},readonly', fake.mount)
        self.assertEqual((0o700, 0o440), (fake.directory, fake.mode))
        self.assertEqual(44, len(fake.acl))
        self.assertFalse(fake.config['QualificationIntrospection']['Enabled'])
        self.assertFalse(fake.config['EmployeeRecovery']['Enabled'])
        self.assertFalse(any(fake.config['Observability'].values()))
        self.assertEqual('', fake.config['OTEL_EXPORTER_OTLP_ENDPOINT'])
        self.assertEqual({'https://localhost'}, set(fake.config['CORS'].values()))
        self.assertNotIn('ServiceClients', fake.config)
        self.assertEqual(3, len(fake.config['ConnectionStrings']))
        self.assertTrue(all('Host=127.0.0.1;Port=1;' in x for x in fake.config['ConnectionStrings'].values()))

    def test_refused_connection_only_then_success(self):
        fake = LocalImage()
        fake.replies.insert(0, (1, b''))
        self.assertEqual(2, self.run_probe(fake)['attempts'])
        self.assertEqual([probe.REQUEST] * 2, fake.requests)

    def test_no_redirects_cookies_or_nonexact_bodies(self):
        for raw in (b'HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\n\r\nHealthy',
                    HEALTHY + b'\n', HEALTHY.replace(b': 7', b': 8'), b'Healthy',
                    HEALTHY.replace(b'200 OK', b'503 Unavailable'),
                    HEALTHY.replace(b'Content-Length', b'Set-Cookie: a=b\r\nContent-Length'),
                    HEALTHY.replace(b'Content-Length', b'Content-Length: 7\r\nContent-Length')):
            with self.subTest():
                fake = LocalImage()
                fake.replies = [(0, raw)]
                receipt = self.run_probe(fake)
                self.assertFalse(receipt['passed'])
                self.assertEqual([probe.REQUEST], fake.requests)
                self.assertTrue(receipt['containerCleanup'])

    def test_image_id_platform_entrypoint_user_or_working_dir_changed(self):
        for i, value in enumerate(('other', 'windows', 'arm64', '0', ['sh'], ['--help'], '/tmp', {'/v': {}})):
            fake = LocalImage()
            fake.image[i] = value
            receipt = self.run_probe(fake)
            self.assertEqual('image', receipt['phase'])
            self.assertFalse(fake.live)
            self.assertTrue(receipt['fixtureCleanup'])

    def test_image_configuration_may_not_replace_the_synthetic_fixture(self):
        for extra in [b'ASPNETCORE_ENVIRONMENT', b'DOTNET_STARTUP_HOOKS', b'Jwt__PrivateKeyPem',
                      b'ConnectionStrings__CustomerIdentity', b'ASPNETCORE_HTTP_PORTS', b'PATH']:
            fake = LocalImage()
            fake.image_keys.append(extra)
            self.assertEqual('image', self.run_probe(fake)['phase'])
            self.assertFalse(any('create' in c for c in fake.calls))

    def test_prestart_isolation_and_default_command_drift(self):
        for key, value in [(0, '0'), (1, 'sh'), (2, ['other']), (3, 'host'), (4, {'x': []}),
                           (5, True), (6, {'x': [1]}), (7, True), (8, 'json-file'), (11, 1)]:
            fake = LocalImage()
            fake.info[key] = value
            receipt = self.run_probe(fake)
            self.assertEqual('isolation', receipt['phase'])
            self.assertFalse(any('start' in c for c in fake.calls))
            self.assertTrue(receipt['containerCleanup'])

    def test_cleanup_after_interruption_and_failure(self):
        for event in ('interrupted-id', 'interrupt', 'startup', 'pid', 'after', 'missing', 'timeout'):
            with self.subTest(event=event):
                fake = LocalImage()
                fake.issue = event
                receipt = self.run_probe(fake)
                self.assertFalse(receipt['passed'])
                self.assertTrue(receipt['containerCleanup'])
                self.assertFalse(fake.live)
                self.assertEqual({'timeout': 30, 'after': 1}.get(event, 0), len(fake.requests))

    def test_custody_failure_or_removal_failure_cannot_pass(self):
        for event in ('foreign', 'removal'):
            fake = LocalImage()
            fake.issue = event
            receipt = self.run_probe(fake)
            self.assertFalse(receipt['passed'])
            self.assertFalse(receipt['containerCleanup'])
            self.assertTrue(fake.live)
            if event == 'foreign':
                self.assertFalse(any('rm' in c for c in fake.calls))

    def test_dependency_or_framework_mismatch(self):
        for event in ('wrong-graph', 'wrong-role', 'missing-dll', 'duplicate-runtime', 'other-runtime'):
            fake = LocalImage()
            if event == 'wrong-graph':
                fake.deps['libraries'].pop('Microsoft.Bcl.Cryptography/10.0.16')
            elif event == 'wrong-role':
                fake.deps['libraries']['Legacy.Maliev.ServiceDefaults/1.0.0']['type'] = 'package'
            elif event == 'missing-dll':
                fake.sums.pop()
            elif event == 'duplicate-runtime':
                fake.frameworks += fake.frameworks
            else:
                fake.frameworks[0] = fake.frameworks[0].replace('11.0.1', '11.0.0')
            receipt = self.run_probe(fake)
            self.assertEqual('dependencies', receipt['phase'])
            self.assertFalse(fake.requests)
            self.assertTrue(receipt['containerCleanup'])

    def test_fixture_generation_failure(self):
        fake = LocalImage()
        fake.issue = 'pem'
        receipt = self.run_probe(fake)
        self.assertFalse(receipt['passed'])
        self.assertEqual('fixture', receipt['phase'])
        self.assertTrue(receipt['fixtureCleanup'])
        self.assertFalse(fake.live)

    def test_cli_rejects_tags_and_existing_paths_without_running(self):
        with patch.object(probe, 'probe', side_effect=AssertionError):
            self.assertEqual(2, probe.main(['app:latest', 'unused']))
            with self.assertRaises(FileExistsError):
                probe.main([IMAGE, __file__])


class Transport(unittest.TestCase):
    def test_clean_environment_bounded_pipe_and_private_claim(self):
        import io
        import subprocess
        from unittest.mock import MagicMock
        process = MagicMock()
        process.__enter__.return_value = process
        process.stdin = io.BytesIO()
        process.wait.return_value = 0
        process.poll.return_value = 0
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as reader:
            process.stdout = reader
            os.write(write_fd, HEALTHY)
            os.close(write_fd)
            with patch('subprocess.Popen', return_value=process) as start:
                self.assertEqual((0, HEALTHY), probe.command(ROOT, ['unit'], stdin=probe.REQUEST))
        kw = start.call_args.kwargs
        self.assertEqual({'PATH', 'LANG', 'DOCKER_CONFIG', 'HOME'}, set(kw['env']))
        self.assertEqual(str(ROOT), kw['env']['DOCKER_CONFIG'])
        self.assertEqual(subprocess.DEVNULL, kw['stderr'])
        self.assertTrue(kw['start_new_session'])
        process.wait.assert_called_once()
        self.assertLessEqual(process.wait.call_args.kwargs['timeout'], 8)

    def test_subprocess_deadline_kills_only_the_owned_group(self):
        from unittest.mock import MagicMock
        process = MagicMock()
        process.__enter__.return_value = process
        process.poll.return_value = None
        process.pid = 12345
        with patch('subprocess.Popen', return_value=process), patch('os.killpg') as killed, \
             patch('select.select', return_value=([], [], [])):
            with self.assertRaises(ValueError):
                probe.command(ROOT, ['unit'])
        killed.assert_called_once_with(process.pid, probe.signal.SIGKILL)

    def test_receipt_exclusive_and_private_on_failure(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            receipt = Path(d) / 'result.json'
            with patch.object(probe, 'probe', return_value={'passed': False, 'phase': 'image'}):
                self.assertEqual(1, probe.main([IMAGE, str(receipt)]))
                self.assertEqual(0o600, receipt.stat().st_mode & 0o777)
                self.assertEqual({'passed': False, 'phase': 'image'}, json.loads(receipt.read_bytes()))
                with self.assertRaises(FileExistsError):
                    probe.main([IMAGE, str(receipt)])

    def test_tmpfs_mount_required_before_preparation(self):
        with patch.object(Path, 'read_text', return_value=''), patch('tempfile.mkdtemp') as create:
            with self.assertRaises(ValueError):
                probe.private_directory()
            create.assert_not_called()
