import os
import re

from version import __version__


def test_changelog_mentions_current_version():
    path = os.path.join(os.path.dirname(__file__), "CHANGELOG.md")
    with open(path, encoding="utf-8") as handle:
        first = re.search(r"^## (\d+\.\d+\.\d+)", handle.read(), re.M)
    assert first and first.group(1) == __version__
