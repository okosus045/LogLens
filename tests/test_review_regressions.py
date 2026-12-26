import tempfile
import unittest
from pathlib import Path
from loglens.redact import Redactor
from loglens.core import analyze_files

class ReviewRegression(unittest.TestCase):
    def test_equals_flags_and_escaped_home_path_are_masked(self):
        raw = r'ERROR --password=FIXTURE_ONLY_123 --api-key="FIXTURE_ONLY_456" path C:\\Users\\SyntheticFixture\\Desktop'
        for marker in ('FIXTURE_ONLY_123','FIXTURE_ONLY_456','SyntheticFixture'):
            self.assertNotIn(marker, Redactor().apply(raw))
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/"synthetic.log";p.write_text(raw+"\n",encoding="utf-8")
            output=analyze_files([p]).to_json()
        for marker in ('FIXTURE_ONLY_123','FIXTURE_ONLY_456','SyntheticFixture'):
            self.assertNotIn(marker,output)
        self.assertIn("<REDACTED>",output);self.assertIn("<PATH>",output)


class TestWindowsIdentity(unittest.TestCase):
    def test_creation_time_difference_is_not_content_change_on_windows(self):
        from types import SimpleNamespace
        from loglens.core import _key
        a=SimpleNamespace(st_dev=1,st_ino=12,st_size=41,st_mtime_ns=100,st_ctime_ns=300)
        b=SimpleNamespace(st_dev=1,st_ino=12,st_size=41,st_mtime_ns=100,st_ctime_ns=200)
        self.assertEqual(_key(a,'nt'),_key(b,'nt'))
        self.assertNotEqual(_key(a,'posix'),_key(b,'posix'))
        b.st_mtime_ns=101
        self.assertNotEqual(_key(a,'nt'),_key(b,'nt'))
