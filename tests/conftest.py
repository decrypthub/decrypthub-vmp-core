"""Pytest session isolation so developer `~/.decrypthub/vmp-patches/` files never pollute unit tests."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolate_default_user_patch_dir(tmp_path_factory: pytest.TempPathFactory) -> None:
    if os.environ.get("DECRYPTHUB_VMP_PATCH_DIR"):
        return
    clean_dir: Path = tmp_path_factory.mktemp("vmp_patches_hermetic")
    os.environ["DECRYPTHUB_VMP_PATCH_DIR"] = str(clean_dir)
