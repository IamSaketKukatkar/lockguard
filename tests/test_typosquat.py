import pytest

from lockguard.typosquat import build_index, check_name, default_index, describe_edit, osa_distance


@pytest.mark.parametrize(
    "name,target",
    [
        ("reqeusts", "requests"),  # transposition
        ("requets", "requests"),  # missing letter
        ("python-dateutils", "python-dateutil"),  # extra letter
        ("dateutil", "python-dateutil"),  # prefix removed
        ("py-yaml", "pyyaml"),  # separator only
        ("Py_YAML", "pyyaml"),  # normalisation plus separator
        ("djang0", "django"),  # 0 for o
        ("crypt0graphy", "cryptography"),
        ("rnatplotlib", "matplotlib"),  # rn for m
        ("matplot1ib", "matplotlib"),  # 1 for l
        ("urlib3", "urllib3"),
        ("colourama", "colorama"),
        ("setup-tools", "setuptools"),
        ("numpi", "numpy"),
    ],
)
def test_true_positives(name, target):
    sus = check_name(name)
    assert sus is not None, name
    assert sus.target == target
    assert target in sus.explain() and "#" in sus.explain()


@pytest.mark.parametrize(
    "name",
    [
        "requests",
        "Requests",
        "python_dateutil",
        "flask",
        "numpy",  # popular names themselves
        "boto",
        "pyqt5",
        "attr",  # short names / version digits
        "sphinxcontrib-log-cabinet",
        "pallets-sphinx-themes",
        "typed-ast",
        "pep517",
        "mypy-boto3-iot",  # plugin family: one short word differs
        "my-company-internal-tool",
        "",
    ],
)
def test_false_positives_are_not_flagged(name):
    assert check_name(name) is None


def test_explanations_describe_the_edit():
    assert describe_edit("reqeusts", "requests") == "letters 'ue' swapped to 'eu'"
    assert describe_edit("requets", "requests") == "missing 's' at position 6"
    assert describe_edit("numpi", "numpy") == "'y' replaced by 'i' at position 5"
    assert describe_edit("colourama", "colorama") == "extra 'u' at position 5"


def test_osa_distance():
    assert osa_distance("abcd", "abdc") == 1
    assert osa_distance("kitten", "sitting") == 3
    assert osa_distance("same", "same") == 0
    assert osa_distance("a", "abcdefgh", limit=2) == 3  # early exit


def test_bundled_list_metadata():
    idx = default_index()
    assert idx.size == 5000
    assert idx.source.startswith("https://hugovk.github.io/top-pypi-packages/")
    assert idx.downloaded == "2026-12-20"


def test_skipped_ranks_keep_true_ranks():
    idx = build_index(["first", "third"], skipped_ranks=[2])
    assert idx.ranks == {"first": 1, "third": 3}
    assert default_index().ranks["requests"] == 8  # rank in the source list


def test_custom_index_picks_most_popular_match():
    idx = build_index(["alphabet", "alphabot"])
    sus = check_name("alphabat", idx)
    assert sus.target == "alphabet" and sus.rank == 1
