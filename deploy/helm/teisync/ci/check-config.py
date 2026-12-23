"""The chart's TOML says what the values say.

    check-config.py <rendered.toml> <values-config.json> <values.json>

The rendered teisync.toml must parse, hold every key of the values' `config` with the same value and type (an
integer stays an integer, a table a table, a list of tables an array of tables), and the keys the chart owns:
listen, metrics.listen and shutdown from `ports` and `shutdown`.
"""

import json
import sys
import tomllib


def subset(want, got, path):
    if want is None:
        return
    if isinstance(want, dict):
        assert isinstance(got, dict), f"{path}: a table, got {got!r}"
        for k, v in want.items():
            if v is not None:
                assert k in got, f"{path}.{k}: missing"
                subset(v, got[k], f"{path}.{k}")
    elif isinstance(want, list):
        assert isinstance(got, list) and len(got) == len(want), f"{path}: {want!r}, got {got!r}"
        for i, (w, g) in enumerate(zip(want, got)):
            subset(w, g, f"{path}[{i}]")
    else:
        assert type(want) is type(got) and want == got, f"{path}: {want!r} ({type(want).__name__}), got {got!r} ({type(got).__name__})"


def main():
    with open(sys.argv[1], "rb") as f:
        toml = tomllib.load(f)
    with open(sys.argv[2]) as f:
        config = json.load(f) or {}
    with open(sys.argv[3]) as f:
        values = json.load(f)
    subset(config, toml, "config")
    host = values.get("listenAddress", "0.0.0.0")
    host = f"[{host}]" if ":" in host else host
    ports = values.get("ports", {})
    assert toml["listen"] == f"{host}:{ports.get('http', 8080)}", toml["listen"]
    assert toml["metrics"]["listen"] == f"{host}:{ports.get('metrics', 9464)}", toml["metrics"]
    shutdown = values.get("shutdown", {})
    assert toml["shutdown"] == {
        "delay_secs": shutdown.get("delaySeconds", 10),
        "drain_secs": shutdown.get("drainSeconds", 25),
    }, toml["shutdown"]
    print(f"{sys.argv[1]}: {len(toml)} top-level keys as the values say")


main()
