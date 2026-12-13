"""Apply only to the pinned upstream checkout. Fail on upstream drift."""

from pathlib import Path
import sys


def patch(root):
    path = (
        Path(root)
        / "Sources/XKit/DeveloperServices/Certificates/DeveloperServicesFetchCertificateOperation.swift"
    )
    source = path.read_text()
    if source.count("requireConfirmation: false") != 1:
        raise RuntimeError("Review upstream certificate replacement")
    path.write_text(
        source.replace("requireConfirmation: false", "requireConfirmation: true")
    )


if __name__ == "__main__":
    patch(sys.argv[1])
