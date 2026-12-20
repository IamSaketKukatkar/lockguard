import pytest

from lockguard.pep440 import (
    InvalidSpecifier,
    InvalidVersion,
    SpecifierSet,
    Version,
    newest_allowed,
    oldest_allowed,
)


def V(s):
    return Version.parse(s)


def test_ordering_follows_pep440():
    ordered = [
        "1.0.dev0",
        "1.0a1",
        "1.0a2.dev1",
        "1.0a2",
        "1.0b1",
        "1.0rc1",
        "1.0",
        "1.0+local",
        "1.0.post1.dev0",
        "1.0.post1",
        "1.1",
        "2!0.1",
    ]
    assert sorted(ordered, key=V) == ordered


def test_normalisation_and_equality():
    assert V("1.0") == V("1.0.0")
    assert V("1.0RC1") == V("1.0rc1") == V("1.0-c1")
    assert V("v2.0") == V("2.0")
    assert V("1.0-1") == V("1.0.post1")
    assert V("2020.12.5") < V("2024.7.4")


@pytest.mark.parametrize("bad", ["", "abc", "1..0", "1.0+", "latest"])
def test_invalid_versions(bad):
    with pytest.raises(InvalidVersion):
        V(bad)


@pytest.mark.parametrize(
    "spec,version,ok",
    [
        (">=1.4,<2", "1.9.9", True),
        (">=1.4,<2", "2.0", False),
        ("<2", "2.0rc1", False),
        ("~=1.4.2", "1.4.9", True),
        ("~=1.4.2", "1.5.0", False),
        ("~=1.4", "1.9", True),
        ("==1.2.*", "1.2.7", True),
        ("==1.2.*", "1.3.0", False),
        ("!=1.2.*", "1.3.0", True),
        ("==1.0", "1.0+local", True),
        (">1.0", "1.0.post1", False),
        ("===1.0", "1.0", True),
        ("===1.0", "1.0.0", False),
        (">=1.0", "2.0b1", False),
        (">=2.0b1", "2.0b2", True),
    ],
)
def test_specifier_contains(spec, version, ok):
    assert SpecifierSet.parse(spec).contains(V(version)) is ok


def test_pinned_version_and_lower_bound():
    assert SpecifierSet.parse("==2.31.0").pinned_version() == "2.31.0"
    assert SpecifierSet.parse("==2.*").pinned_version() is None
    assert SpecifierSet.parse(">=1,<2").pinned_version() is None
    assert SpecifierSet.parse(">=0.110,>=0.111").lower_bound() == "0.111"
    assert SpecifierSet.parse("<3").lower_bound() is None


@pytest.mark.parametrize("bad", [">= banana", "=>1.0", "~=1", ">=1.*", "1.0"])
def test_invalid_specifiers(bad):
    with pytest.raises((InvalidSpecifier, InvalidVersion)):
        SpecifierSet.parse(bad)


def test_newest_and_oldest_allowed_skip_prereleases_and_junk():
    versions = ["0.9", "1.0", "1.5", "2.0rc1", "not-a-version", "1.10"]
    spec = SpecifierSet.parse(">=1.0,<2")
    assert newest_allowed(spec, versions) == "1.10"
    assert oldest_allowed(spec, versions) == "1.0"
    assert newest_allowed(SpecifierSet.parse(">=5"), versions) is None
