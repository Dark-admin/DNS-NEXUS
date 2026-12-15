"""Valida el ZIP en memoria, incluso al ejecutar la suite sin .git."""
import io
import unittest
from unittest.mock import patch
import warnings
import zipfile

from tools import package


class PackageTests(unittest.TestCase):
    commit = "a" * 40
    root = "DNS-NEXUS-4.8.0"

    def check_zip(self, entries, comment=commit, expected=b"original\n"):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.comment = comment.encode()
            archive.writestr(self.root + "/", b"")
            for name, data in entries:
                archive.writestr(self.root + "/" + name, data)
        with zipfile.ZipFile(stream) as archive:
            package.verify(archive, self.commit, self.root, {"file": expected})

    def test_exact_archive(self):
        self.check_zip([("file", b"original\n")])

    def test_rejects_missing_duplicate_extra_and_unsafe_paths(self):
        good = ("file", b"original\n")
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
            for entries in ([], [good, good], [good, (".env", b"x")],
                            [("../file", good[1])], [("sub\\file", good[1])]):
                with self.subTest(entries=entries), self.assertRaises(ValueError):
                    self.check_zip(entries)

    def test_rejects_wrong_commit_changed_bytes_and_crlf(self):
        with self.assertRaisesRegex(ValueError, "revisión"):
            self.check_zip([("file", b"original\n")], comment="b" * 40)
        with self.assertRaisesRegex(ValueError, "alterado"):
            self.check_zip([("file", b"modifica\n")])
        with self.assertRaisesRegex(ValueError, "LF"):
            self.check_zip([("file", b"x\r\n")], expected=b"x\r\n")

    def test_requires_full_sha_and_distribution_files(self):
        with self.assertRaises(ValueError):
            package.sources("HEAD")
        with patch.object(package, "git", side_effect=[self.commit.encode(), b""]):
            with self.assertRaisesRegex(ValueError, "Pi-hole-LICENSE.txt"):
                package.sources(self.commit)
