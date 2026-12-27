"""Exercise the Docker and checkout boundaries without starting an image."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import image


class ImageTests(unittest.TestCase):
    def test_timeout_gives_the_child_time_to_remove_its_private_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            task = """import signal
from pathlib import Path
marker = Path('owned')
def stop(*_):
    raise SystemExit(1)
signal.signal(signal.SIGTERM, stop)
marker.touch()
try:
    signal.pause()
finally:
    marker.unlink()
    Path('cleanup').touch()
"""
            with self.assertRaises(subprocess.TimeoutExpired):
                image.run([sys.executable, '-I', '-B', '-c', task], {'PATH': image.SAFE_PATH}, root, timeout=1)
            self.assertFalse((root / 'owned').exists())
            self.assertTrue((root / 'cleanup').exists())

    def test_admit_only_the_local_default_docker_driver(self):
        for ending in ('\n', '\r\n'):
            image.builder(ending.join(['Name:   default', 'Driver: docker', '', 'Nodes:', 'Name: local']))
        for prefix in ('', 'Name: default\n', 'Name: a\nDriver: docker\n',
                       'Name: default\nDriver: docker-container\n',
                       'Error: offline\nName: default\nDriver: docker\n',
                       'Name: default\nDriver: docker\nName: default\n',
                       'Name: default\nDriver: docker\nDriver: docker\n'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                image.builder(prefix + 'Nodes:\n')

    def test_inspected_image_must_be_a_reported_digest(self):
        config, manifest, other = ['sha256:' + str(i) * 64 for i in (1, 2, 3)]
        meta = {'containerimage.config.digest': config, 'containerimage.digest': manifest}
        result = image.binding(config, manifest, meta)
        self.assertEqual(manifest, result['id'])
        for pair in ((config, other), (other, manifest), (config, config[:-2]), (config, 'latest')):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                image.binding(*pair, meta)

    def test_registry_resolution_requires_one_matching_platform_and_both_digests(self):
        manifest = json.dumps({'config': {'digest': 'sha256:' + 'b' * 64}}).encode()
        checksum = image.digest(manifest)
        def verify(platforms, changed=False):
            index = json.dumps({'manifests': [
                {'platform': {'os': 'linux', 'architecture': architecture},
                 'digest': 'sha256:' + checksum, 'size': len(manifest)} for architecture in platforms]}).encode()
            with patch.dict(image.PINNED_IMAGES, {'sdk': ('fixture', image.digest(index), checksum)}):
                return image.resolve('sdk', lambda _, value: index if value == image.digest(index)
                                     else (b'{}' if changed else manifest))
        self.assertEqual(checksum, verify(['arm64', 'amd64'])['manifestSHA256'])
        for targets, changed in ((['arm64'], False), (['amd64'] * 2, False), (['amd64'], True)):
            with self.subTest(targets=targets, changed=changed), self.assertRaises(ValueError):
                verify(targets, changed)

    def test_modified_index_extra_ignored_file_and_changed_checkout_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env = dict(HOME=tmp, PATH=image.SAFE_PATH, GIT_CONFIG_NOSYSTEM='1', LANG='C.UTF-8')
            def git(*args):
                return subprocess.check_output(['/usr/bin/git', *args], cwd=root, env=env)
            git('init', '-q', '-b', 'main')
            source = root / 'source'
            source.write_bytes(b'baseline\n')
            (root / '.gitignore').write_bytes(b'bin/\n')
            git('add', '.')
            git('-c', 'user.email=proof@example.invalid', '-c', 'user.name=Fixture', 'commit', '-qm', 'baseline')
            head, tree = git('rev-parse', 'HEAD', 'HEAD^{tree}').decode().splitlines()
            roster = hashlib.sha256(git('ls-tree', '-rz', 'HEAD')).hexdigest()
            with patch.dict(image.SOURCES, {'defaults': (head, tree, roster, 2)}):
                self.assertEqual(tree, image.identify(root, 'defaults', env)['tree'])
                (root / 'bin').mkdir()
                (root / 'bin/extra').write_bytes(b'x')
                with self.assertRaises(ValueError):
                    image.identify(root, 'defaults', env)
                (root / 'bin/extra').unlink()
                source.write_bytes(b'modified\n')
                with self.assertRaises(ValueError):
                    image.identify(root, 'defaults', env)
                git('add', 'source')
                source.write_bytes(b'baseline\n')
                with self.assertRaises(ValueError):
                    image.identify(root, 'defaults', env)


if __name__ == '__main__':
    unittest.main()
