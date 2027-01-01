from secaudit_core.canary import next_wave_hosts, split_canary_waves, wave_over_threshold


def test_empty_environment_starts_with_one_host_then_percent_then_rest():
    hosts = [(5, "prod"), (1, "prod"), (3, "staging"), (2, "prod")]
    waves = split_canary_waves(hosts, environment=None, second_percent=10)
    assert waves[0] == [1]
    assert waves[1] == [2]
    assert waves[2] == [3, 5]


def test_environment_filter_is_wave_one():
    hosts = [(1, "prod"), (2, "staging"), (3, "staging"), (4, "prod")]
    waves = split_canary_waves(hosts, environment="staging", second_percent=50)
    assert waves[0] == [2, 3]
    assert waves[1] == [1]
    assert waves[2] == [4]


def test_unknown_environment_has_no_wave():
    assert split_canary_waves([(1, "prod")], environment="staging", second_percent=10) == []


def test_stop_line_is_strict():
    assert wave_over_threshold(1, 10, 10) is False
    assert wave_over_threshold(2, 10, 10) is True
    assert wave_over_threshold(0, 0, 10) is False


def test_next_wave_hosts():
    plan = [[1], [2], [3, 4]]
    assert next_wave_hosts(plan, 1) == [2]
    assert next_wave_hosts(plan, 3) is None
