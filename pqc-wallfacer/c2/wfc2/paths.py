"""Path resolution for Wallfacer C2."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class C2Paths:
    repo_root: Path        # pqc-wallfacer/
    c2_dir: Path           # pqc-wallfacer/c2/
    infra_dir: Path        # pqc-wallfacer/infrastructure/
    demo_dir: Path         # pqc-wallfacer/infrastructure/runtime-demo/
    c2_state_dir: Path     # pqc-wallfacer/infrastructure/runtime-demo/c2/
    state_file: Path       # .../c2/state.json
    audit_file: Path       # .../c2/audit.jsonl
    demo_env_file: Path    # .../c2/demo.env
    compose_file: Path     # pqc-wallfacer/c2/compose.demo.yaml
    compose_cpu_file: Path # pqc-wallfacer/c2/compose.demo.cpu.yaml
    helpers_dir: Path      # pqc-wallfacer/c2/helpers/
    probe_dir: Path        # pqc-wallfacer/c2/probe/
    static_dir: Path       # pqc-wallfacer/c2/static/
    infra_env_file: Path   # pqc-wallfacer/infrastructure/.env

    @classmethod
    def from_default(cls, demo_dir_override: Path | None = None) -> "C2Paths":
        c2_dir = Path(__file__).resolve().parent.parent
        repo_root = c2_dir.parent
        infra_dir = repo_root / "infrastructure"
        demo_dir = (demo_dir_override or (infra_dir / "runtime-demo")).resolve()
        c2_state_dir = demo_dir / "c2"
        return cls(
            repo_root=repo_root,
            c2_dir=c2_dir,
            infra_dir=infra_dir,
            demo_dir=demo_dir,
            c2_state_dir=c2_state_dir,
            state_file=c2_state_dir / "state.json",
            audit_file=c2_state_dir / "audit.jsonl",
            demo_env_file=c2_state_dir / "demo.env",
            compose_file=c2_dir / "compose.demo.yaml",
            compose_cpu_file=c2_dir / "compose.demo.cpu.yaml",
            helpers_dir=c2_dir / "helpers",
            probe_dir=c2_dir / "probe",
            static_dir=c2_dir / "static",
            infra_env_file=infra_dir / ".env",
        )
