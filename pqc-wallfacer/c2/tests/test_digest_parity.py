"""Section 9: Digest parity between c2/probe/probe.py and infrastructure/gatekeeper/gatekeeper.py."""

from __future__ import annotations

import importlib.util
import os
import random
import string
import sys
import tempfile
import unittest
from pathlib import Path

C2_DIR = Path(__file__).resolve().parent.parent
INFRA_GK_DIR = C2_DIR.parent / "infrastructure" / "gatekeeper"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _random_value(rng: random.Random, depth: int = 0):
    if depth >= 3:
        return rng.choice([
            rng.randint(-10000, 10000),
            round(rng.uniform(-100, 100), 4),
            rng.choice([True, False, None]),
            "".join(rng.choices(string.ascii_letters + string.digits + " _-:/", k=rng.randint(0, 24))),
        ])
    kind = rng.randint(0, 4)
    if kind == 0:
        return {
            "".join(rng.choices(string.ascii_lowercase, k=rng.randint(1, 8))): _random_value(rng, depth + 1)
            for _ in range(rng.randint(1, 5))
        }
    if kind == 1:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return _random_value(rng, depth=3)


class TestDigestParity(unittest.TestCase):
    def test_100_random_bodies_match_gatekeeper_digest(self) -> None:
        probe_mod = _load_module("wf_c2_probe", C2_DIR / "probe" / "probe.py")

        # gatekeeper.py loads POLICY at import time; point WF_POLICY to policy.example.json
        old_policy = os.environ.get("WF_POLICY")
        os.environ["WF_POLICY"] = str(INFRA_GK_DIR / "policy.example.json")
        sys.path.insert(0, str(INFRA_GK_DIR))
        try:
            gk_mod = _load_module("wf_gatekeeper", INFRA_GK_DIR / "gatekeeper.py")
        finally:
            sys.path.remove(str(INFRA_GK_DIR))
            if old_policy is None:
                os.environ.pop("WF_POLICY", None)
            else:
                os.environ["WF_POLICY"] = old_policy

        rng = random.Random(20261202)
        for i in range(100):
            body = {
                "messages": [
                    {"role": "user", "content": f"msg-{i}-" + "".join(rng.choices(string.printable[:62], k=20))}
                ],
                "meta": _random_value(rng, depth=0),
                "n": i,
            }
            self.assertEqual(
                probe_mod.compute_digest(body),
                gk_mod.digest(body),
                f"digest mismatch on sample {i}",
            )


if __name__ == "__main__":
    unittest.main()
