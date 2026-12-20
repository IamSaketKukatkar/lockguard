import pytest

from lockguard.cvss import base_score_v3, severity_from_score


@pytest.mark.parametrize(
    "vector,score",
    [
        # Scores as published on the NVD pages for these CVEs.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # CVE-2024-53899 (virtualenv)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4),  # CVE-2024-22195 (jinja2)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),  # CVE-2021-33503 (urllib3)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
    ],
)
def test_known_scores(vector, score):
    assert base_score_v3(vector) == score


@pytest.mark.parametrize(
    "vector",
    ["", "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X", "garbage"],
)
def test_unscorable_vectors(vector):
    assert base_score_v3(vector) is None


def test_bands():
    assert [severity_from_score(s) for s in (9.0, 7.0, 4.0, 0.1, 0.0)] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
