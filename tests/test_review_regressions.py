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
