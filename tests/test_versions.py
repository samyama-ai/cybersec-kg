from etl.versions import affected, key

R = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.5.13"}]}]


def test_basic_fixed_range():
    assert affected("2.5.10", R, "Maven") is True
    assert affected("2.5.13", R, "Maven") is False
    assert affected("2.6.0", R, "Maven") is False


def test_prerelease_sorts_before_release():
    assert key("1.0.0-rc1", "npm") < key("1.0.0", "npm") < key("1.0.1", "npm")
    rng = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}]}]
    assert affected("1.0.0-rc1", rng, "npm") is False and affected("1.0.0", rng, "npm") is True


def test_last_affected_and_two_windows():
    rng = [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"},
                                            {"introduced": "2.0"}, {"fixed": "2.2"}]}]
    assert [affected(v, rng, "crates.io") for v in ("0.9", "1.4", "1.5", "2.1", "2.2")] == [False, True, False, True, False]


def test_pypi_uses_pep440():
    rng = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0rc1"}]}]
    assert affected("2.0.0b3", rng, "PyPI") is True and affected("2.0.0", rng, "PyPI") is False


def test_unparseable_version_is_unknown_not_guessed():
    assert affected("latest", R, "Maven") is None
