# ABOUTME: Checks that node provisioning can leave out the stats dashboard, the stats agent and the metrics exporter.
# ABOUTME: Mainnet turns them off after sunset_zq2; run: uv run --with pytest --with pyyaml pytest infra/ansible/tests

from pathlib import Path
from typing import Any

import pytest
import yaml

ANSIBLE = Path(__file__).resolve().parents[1]
NODE_PROVISION = ANSIBLE / "playbooks" / "node_provision.yml"
MAINNET_VARS = ANSIBLE / "group_vars" / "network_zq2_mainnet" / "all.yml"

STATS_PLAYBOOKS = ["install_stats_dashboard.yml", "install_stats_agent.yml"]


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f)


def import_of(playbook: str) -> dict[str, Any]:
    imports = [
        step
        for step in load_yaml(NODE_PROVISION)
        if step.get("ansible.builtin.import_playbook") == playbook
    ]
    assert len(imports) == 1, f"{playbook} is imported {len(imports)} times"
    return imports[0]


@pytest.mark.parametrize("playbook", STATS_PLAYBOOKS)
def test_stats_import_is_gated_on_enable_stats(playbook: str) -> None:
    # Defaults to on, so the other networks keep stats without setting anything.
    assert import_of(playbook).get("when") == "enable_stats | default(true)"


def test_mainnet_turns_stats_off() -> None:
    assert load_yaml(MAINNET_VARS)["enable_stats"] is False


def test_mainnet_drops_the_metrics_exporter() -> None:
    # install_ethereum_metrics_exporter.yml and the Ops Agent scrape job both skip an empty image.
    assert load_yaml(MAINNET_VARS)["ethereum_metrics_exporter_image"] == ""
