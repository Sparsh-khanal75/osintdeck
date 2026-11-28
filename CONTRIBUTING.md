# Contributing

Thanks for helping improve OSINTdeck!

## Setup

```bash
git clone https://github.com/Sparsh-khanal75/osintdeck
cd osintdeck
python -m venv .venv && source .venv/bin/activate
make dev            # pip install -e ".[dev]"
pre-commit install  # optional, runs ruff on commit
```

## Workflow

1. Create a branch: `git switch -c feat/my-module`.
2. Make your change. New OSINT sources go in `src/osintdeck/modules/` —
   see [docs/writing-a-module.md](docs/writing-a-module.md).
3. `make lint test` must pass. Tests must not touch the real network.
4. Use [Conventional Commits](https://www.conventionalcommits.org/)
   (`feat:`, `fix:`, `docs:`, `test:`, `ci:` …).
5. Open a pull request and fill in the checklist.

## Data sources

Only add sources whose terms permit automated queries, and prefer ones that
serve defenders (infrastructure, reputation, exposure). Modules that profile
private individuals — username enumeration, people search, phone lookups —
are out of scope for this project.
