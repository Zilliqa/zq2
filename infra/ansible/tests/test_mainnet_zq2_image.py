# ABOUTME: Checks that the mainnet zq2_image is not older than the release the mainnet nodes run since the final forks.
# ABOUTME: A playbook run with an older image would put nodes on a build with other fork heights; run: uv run --with pytest --with pyyaml pytest infra/ansible/tests

from pathlib import Path

import yaml

MAINNET_VARS = (
    Path(__file__).resolve().parents[1]
    / "group_vars"
    / "network_zq2_mainnet"
    / "all.yml"
)

# v0.24.0 moves escrow_lodge_002 to block 42,940,799 (#3872), just before sunset_zq2 at 42,940,800;
# v0.23.0 activates it at 42,680,404 and would disagree with the chain about its state.
SUNSET_RELEASE = (0, 24, 0)


def version_of(image: str) -> tuple[int, ...]:
    tag = image.rsplit(":", 1)[-1]
    return tuple(int(part) for part in tag.removeprefix("v").split("."))


def test_version_of_reads_the_image_tag() -> None:
    assert version_of("asia-docker.pkg.dev/p/zilliqa-public/zq2:v0.24.0") == (0, 24, 0)


def test_mainnet_image_has_the_sunset_fork() -> None:
    with MAINNET_VARS.open(encoding="utf-8") as f:
        image = yaml.safe_load(f)["zq2_image"]
    assert version_of(image) >= SUNSET_RELEASE, f"{image} predates sunset_zq2"
