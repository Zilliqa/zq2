# ABOUTME: Integration tests for the self-recovery scripts of the nodes: zq2-disk-restart.sh and zq2-rpc-unstick.sh.
# ABOUTME: Runs the real scripts against stub df/docker/systemctl/curl/ss; run: uv run --with pytest pytest infra/ansible/tests

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

FILES = Path(__file__).resolve().parents[1] / "playbooks" / "files"
RESTART = ["docker stop", "systemctl stop", "systemctl start"]


@dataclass
class Result:
    returncode: int
    calls: list[str]
    output: str


class Host:
    """A node with stub commands: each stub logs its call and follows the state files in `root`."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.stamp = root / "last-restart"
        self.unfinished = root / "unfinished"
        (root / "bin").mkdir()
        (root / "calls").touch()
        self.set(free=277, running=1, stop_fails=0, start_failures=0, codes="200")
        self.stub("df", 'printf "Avail\\n %sG\\n" "$(cat free)"')
        self.stub(
            "docker",
            "if [[ $1 == ps ]]; then [[ $(cat running) == 1 ]] && echo zilliqa-v0.24.0; exit 0; fi\n"
            'echo "docker $1" >> calls\n[[ $(cat stop_fails) == 0 ]] || exit 1\necho 0 > running; echo 277 > free',
        )
        self.stub(
            "systemctl",
            'echo "systemctl $1" >> calls\n[[ $1 == start ]] || exit 0\nn=$(cat start_failures)\n'
            "if (( n > 0 )); then echo $(( n - 1 )) > start_failures; exit 1; fi\necho 1 > running",
        )
        # Answers the codes in order and repeats the last one.
        self.stub(
            "curl",
            'echo curl >> calls\nread -r code rest < codes\n[[ -z $rest ]] || echo "$rest" > codes\n'
            'printf %s "$code"\n[[ $code != 000 ]]',
        )
        self.stub("ss", 'if [[ $1 == -K ]]; then echo "ss -K" >> calls; else printf "a\\nb\\n"; fi')

    def set(self, **state: int | str) -> None:
        for name, value in state.items():
            (self.root / name).write_text(f"{value}\n")

    def stub(self, name: str, body: str) -> None:
        path = self.root / "bin" / name
        path.write_text(f"#!/bin/bash\ncd {self.root}\n{body}\n")
        path.chmod(0o755)

    def run(self, script: str, **env: str) -> Result:
        done = subprocess.run(
            ["bash", str(FILES / script)],
            env={"PATH": f"{self.root / 'bin'}:/usr/bin:/bin", **env},
            capture_output=True,
            text=True,
            check=False,
        )
        return Result(done.returncode, (self.root / "calls").read_text().splitlines(), done.stdout + done.stderr)

    def disk_restart(self, peer: str = "http://peer:8080/health") -> Result:
        return self.run(
            "zq2-disk-restart.sh",
            STAMP=str(self.stamp),
            UNFINISHED=str(self.unfinished),
            PEER_HEALTH_URL=peer,
            PEER_PROBE_INTERVAL="0",
            START_RETRY_DELAY="0",
        )

    def rpc_unstick(self) -> Result:
        return self.run("zq2-rpc-unstick.sh", PROBE_INTERVAL="0", SS_BIN=str(self.root / "bin" / "ss"))


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def test_enough_free_space_does_nothing(host: Host) -> None:
    host.set(free=61)
    assert host.disk_restart().calls == []


@pytest.mark.parametrize("free", [60, 0])
def test_low_space_with_a_healthy_peer_restarts(host: Host, free: int) -> None:
    host.set(free=free)
    result = host.disk_restart()
    assert (result.returncode, result.calls) == (0, ["curl"] * 3 + RESTART)
    assert host.stamp.exists()


@pytest.mark.parametrize(("codes", "probes"), [("503", 1), ("000", 1), ("200 200 503", 3)])
def test_an_unhealthy_peer_postpones_without_starting_the_interval(host: Host, codes: str, probes: int) -> None:
    host.set(free=50, codes=codes)
    result = host.disk_restart()
    assert (result.returncode, result.calls) == (0, ["curl"] * probes)
    assert not host.stamp.exists()


def test_the_run_after_an_unhealthy_peer_restarts(host: Host) -> None:
    host.set(free=50, codes="503")
    host.disk_restart()
    host.set(codes="200")
    assert host.disk_restart().calls == ["curl"] * 4 + RESTART


@pytest.mark.parametrize(("minutes_ago", "restarts"), [(30, False), (61, True)])
def test_one_hour_between_restarts(host: Host, minutes_ago: int, restarts: bool) -> None:
    host.set(free=50)
    host.stamp.write_text(f"{int(time.time()) - minutes_ago * 60}\n")
    assert ("docker stop" in host.disk_restart().calls) is restarts


def test_a_node_that_is_already_down_is_left_alone(host: Host) -> None:
    host.set(free=50, running=0)
    assert host.disk_restart().calls == []


def test_a_failed_stop_never_starts_a_second_container(host: Host) -> None:
    host.set(free=50, stop_fails=1)
    result = host.disk_restart()
    assert (result.returncode, result.calls) == (1, ["curl"] * 3 + ["docker stop"])


@pytest.mark.parametrize(("failures", "returncode"), [(2, 0), (9, 1)])
def test_the_start_is_tried_three_times(host: Host, failures: int, returncode: int) -> None:
    host.set(free=50, start_failures=failures)
    result = host.disk_restart()
    assert (result.returncode, result.calls.count("systemctl start")) == (returncode, 3)


def test_a_restart_that_could_not_start_the_node_is_finished_by_the_next_run(host: Host) -> None:
    host.set(free=50, start_failures=3)
    assert host.disk_restart().returncode == 1
    # The stop has freed the space and the peer may be down too: neither may keep this node down.
    host.set(codes="503")
    assert host.disk_restart().returncode == 0
    assert (host.root / "running").read_text() == "1\n"
    assert not host.unfinished.exists()


def test_a_container_that_stops_late_is_started_again(host: Host) -> None:
    host.set(free=50, stop_fails=1)
    host.disk_restart()
    host.set(free=277, running=0)
    host.disk_restart()
    assert (host.root / "running").read_text() == "1\n"


def test_an_old_unfinished_restart_does_not_undo_a_manual_stop(host: Host) -> None:
    host.unfinished.touch()
    two_hours_ago = time.time() - 7200
    os.utime(host.unfinished, (two_hours_ago, two_hours_ago))
    host.set(running=0)
    assert "systemctl start" not in host.disk_restart().calls


def test_a_finished_restart_leaves_no_marker(host: Host) -> None:
    host.set(free=50)
    host.disk_restart()
    assert not host.unfinished.exists()


def test_a_node_outside_the_load_balancer_needs_no_peer(host: Host) -> None:
    host.set(free=50, codes="503")
    assert host.disk_restart(peer="none").calls == RESTART


def test_the_peer_setting_is_mandatory(host: Host) -> None:
    host.set(free=50)
    result = host.disk_restart(peer="")
    assert result.returncode != 0
    assert result.calls == []


@pytest.mark.parametrize("codes", ["200", "000", "429 429 200"])
def test_connections_stay_unless_every_probe_gets_429(host: Host, codes: str) -> None:
    host.set(codes=codes)
    result = host.rpc_unstick()
    assert result.returncode == 0
    assert "ss -K" not in result.calls


def test_repeated_429_closes_the_connections(host: Host) -> None:
    host.set(codes="429 429 429 200")
    result = host.rpc_unstick()
    assert result.calls == ["curl"] * 3 + ["ss -K", "curl"]
    # BSD wc pads the count with spaces.
    assert "closed 2 established sockets; now answers 200" in " ".join(result.output.split())
