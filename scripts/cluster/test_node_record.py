"""Portable real-filesystem checks; never activate the user's node record."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name('publish-node-record.py')
spec = importlib.util.spec_from_file_location('node_record', SOURCE)
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

RECORD = dict(version=1, endpoint='127.0.0.1:2126',
              agents_dir='/example/agents', role='founder', zone='sharedzone')


class Publication(unittest.TestCase):
    def test_discovery_uses_the_receiver_home(self):
        first, second = (Path.cwd() / name for name in ('home', 'profile'))
        with patch.dict(os.environ, {'HOME': str(first), 'USERPROFILE': str(second)}, clear=True):
            self.assertEqual(publisher.discovery_path(), first / '.nexus/run/node.json')
            del os.environ['HOME']
            self.assertEqual(publisher.discovery_path(), second / '.nexus/run/node.json')
            for invalid in ('', 'relative'):
                os.environ['HOME'] = invalid
                with self.assertRaises(ValueError):
                    publisher.discovery_path()

    def test_owner_endpoint_is_a_canonical_loopback_socket(self):
        for value, expected in [('127.0.0.1:2126', '127.0.0.1:2126'),
                                ('127.0.0.2:0042', '127.0.0.2:42'),
                                ('[0:0:0:0:0:0:0:1]:65535', '[::1]:65535')]:
            self.assertEqual(publisher.dial_endpoint(value, local_node=True), expected)
        for value in ['127.0.0.1:0', '[::1]:65536', '::1:2126', 'localhost:2126',
                      '192.0.2.7:2126', '0.0.0.0:2126', '[::]:2126', 'https://127.0.0.1:2126',
                      '[::1%lo]:2126', '127.0.0.1:+80', '127.0.0.1:42/path']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                publisher.dial_endpoint(value, local_node=True)

    def test_client_endpoint_can_identify_a_remote_service(self):
        for value, expected in [('Zone.Example:443', 'zone.example:443'),
                                ('[2001:db8::1]:2126', '[2001:db8::1]:2126'),
                                ('192.0.2.10:2126', '192.0.2.10:2126')]:
            self.assertEqual(publisher.dial_endpoint(value, local_node=False), expected)
        for value in ['@zone:443', 'https://zone:443', 'zone/path:443', 'zone:443?user',
                      '[::]:1', '0.0.0.0:2126', '*.example:443', '', 'zone', 'zone:0',
                      'zone:65536', 'zone:42\n', 'unbracketed::1:23', 'zone%00:443']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                publisher.dial_endpoint(value, local_node=False)

    def test_client_mount_declarations_are_exact_and_unique(self):
        self.assertEqual(publisher.expected_stat_zones('shared', ['/agents=root']),
                         {'/agents': 'root', '/conversations': 'shared', '/sessions': 'shared'})
        for declarations in [['/agents='], ['/other=root'], ['/agents'], ['/agents=root', '/agents=root']]:
            with self.subTest(declarations=declarations), self.assertRaises(ValueError):
                publisher.expected_stat_zones('shared', declarations)

    @unittest.skipUnless(os.name == 'nt', 'Windows PowerShell module discovery')
    def test_windows_acl_ignores_parent_powershell_module_path(self):
        with tempfile.TemporaryDirectory(prefix='nexus-record-modules-') as temporary:
            module = Path(temporary) / 'Microsoft.PowerShell.Security'
            module.mkdir()
            (module / 'Microsoft.PowerShell.Security.psd1').write_text(
                "@{RootModule='missing.psm1';ModuleVersion='99.0';"
                "GUID='ce5b150c-b777-4426-822d-a714f62f2a02';"
                "CmdletsToExport=@('Get-Acl')}\n", encoding='utf-8')
            # A pwsh parent can export modules that Windows PowerShell cannot
            # load. The publisher must use its own native module environment.
            with patch.dict(os.environ, {'PSModulePath': temporary}):
                self.assertTrue(publisher.windows_acl(Path(temporary))['current'])

    def test_private_idempotent_and_no_clobber(self):
        with tempfile.TemporaryDirectory(prefix='nexus-record-') as temporary:
            target = Path(temporary) / '.nexus' / 'run' / 'node.json'
            self.assertEqual(publisher.publish(RECORD, target), 'published')
            publisher.assert_private(target.parent.parent)
            publisher.assert_private(target.parent)
            publisher.assert_private(target)
            original = target.read_bytes()
            self.assertEqual(json.loads(original), RECORD)
            self.assertEqual(publisher.publish(RECORD, target), 'already-published')
            with self.assertRaisesRegex(ValueError, 'refusing to retarget'):
                publisher.publish({**RECORD, 'zone': 'different'}, target)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_public_existing_parent_is_refused(self):
        with tempfile.TemporaryDirectory(prefix='nexus-record-') as temporary:
            parent = Path(temporary) / 'run'
            parent.mkdir(mode=0o700)
            if os.name == 'nt':
                # Modify only this fixture DACL, without querying or setting SACL.
                subprocess.run(['icacls.exe', str(parent), '/grant', '*S-1-1-0:(RX)'],
                               check=True, capture_output=True)
            else:
                parent.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'not private'):
                publisher.publish(RECORD, parent / 'node.json')
            self.assertFalse((parent / 'node.json').exists())

    def competing_publishers(self, zones):
        with tempfile.TemporaryDirectory(prefix='nexus-record-race-') as temporary:
            parent = Path(temporary) / '.nexus' / 'run'
            target = parent / 'node.json'
            processes = [subprocess.Popen([sys.executable, __file__, '--publish-child',
                                          str(target), zone], stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE) for zone in zones]
            results = [p.communicate(timeout=60) for p in processes]
            codes = [p.returncode for p in processes]
            self.assertTrue(all(code in (0, 2) for code in codes), (codes, results))
            self.assertIn(json.loads(target.read_bytes())['zone'], zones)
            publisher.assert_private(target)
            self.assertEqual(list(parent.iterdir()), [target])
            return codes.count(0)

    def test_competing_processes_cannot_replace_the_winner(self):
        self.assertEqual(self.competing_publishers(['0', '1', '2', '3']), 1)

    def test_competing_identical_declarations_are_idempotent(self):
        self.assertEqual(self.competing_publishers(['sharedzone'] * 4), 4)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--publish-child':
        try:
            publisher.publish({**RECORD, 'zone': sys.argv[3]}, Path(sys.argv[2]))
        except (ValueError, FileExistsError):
            sys.exit(2)
    else:
        unittest.main()
