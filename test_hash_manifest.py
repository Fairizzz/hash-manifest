import tempfile
import unittest
from pathlib import Path

from hash_manifest import inventory, verify


class ManifestTests(unittest.TestCase):
    def test_roundtrip_and_same_size_change(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'nested').mkdir()
            sample = root / 'nested' / 'file.bin'
            sample.write_bytes(b'abc')
            document = {'version': 1, 'algorithm': 'sha256', 'files': inventory(root)}
            self.assertEqual(verify(root, document), [])
            sample.write_bytes(b'xyz')
            self.assertEqual(verify(root, document), [('nested/file.bin', 'changed')])
            sample.unlink()
            self.assertEqual(verify(root, document), [('nested/file.bin', 'missing')])

    def test_rejects_traversal_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ['../secret', '/secret', 'C:/secret', '..\\secret']:
                document = {'version': 1, 'algorithm': 'sha256', 'files': [{'path': name}]}
                with self.assertRaises(ValueError):
                    verify(root, document)
            row = {'path': 'missing', 'size': 0, 'sha256': 'x'}
            with self.assertRaises(ValueError):
                verify(root, {'version': 1, 'algorithm': 'sha256', 'files': [row, row]})

    def test_excludes_output_and_git(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / '.git').mkdir()
            (root / '.git' / 'config').write_text('internal')
            output = root / 'manifest.json'
            output.write_text('{}')
            self.assertEqual(inventory(root, output.resolve()), [])


if __name__ == '__main__':
    unittest.main()
