import unittest
from unittest.mock import patch, Mock
import password_auditor as auditor


class AuditTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        report = auditor.audit("password")
        self.assertEqual(report.rating, "Very weak")
        self.assertLessEqual(report.score, 20)

    def test_long_mixed_password_scores_higher(self):
        report = auditor.audit("Violet!River9_Moon")
        self.assertGreater(report.score, 70)
        self.assertEqual(report.length, 18)

    def test_repeated_characters_are_flagged(self):
        report = auditor.audit("Abc!1111xyZ9")
        self.assertFalse(report.checks["no long repeated characters"])

    def test_sequence_is_flagged(self):
        report = auditor.audit("Abcdef!9087XYZ")
        self.assertFalse(report.checks["no obvious sequence"])

    def test_entropy_empty_password(self):
        self.assertEqual(auditor.estimate_entropy(""), 0.0)

    def test_report_does_not_contain_password(self):
        secret = "Unique!SamplePassword91"
        report = auditor.audit(secret)
        self.assertNotIn(secret, repr(report))

    @patch("password_auditor.urllib.request.urlopen")
    def test_hibp_uses_only_hash_prefix(self, mocked_urlopen):
        response = Mock()
        response.read.return_value = b"ABCDEF:2\\n"
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        mocked_urlopen.return_value = response
        auditor.hibp_count("sample")
        request = mocked_urlopen.call_args.args[0]
        self.assertIn("/range/", request.full_url)
        self.assertEqual(len(request.full_url.rsplit("/", 1)[-1]), 5)


if __name__ == "__main__":
    unittest.main()
