# Jupyter research notebooks

These notebooks are optional research interfaces over ATI's existing, tested APIs and CLI. They are not part of the runtime package and must not become a second implementation of production detection.

## Start here

- [ATI-PF-2 adversarial ML and transfer evaluation](01_ati_pf2_ml_research.ipynb): run synthetic timer, imitation, content-aware and overreading adversary transfer experiments; compare AUC and inversion rates.

## Setup

From the repository root:

```bash
python -m pip install -e ".[research]"
jupyter lab notebooks/01_ati_pf2_ml_research.ipynb
```

The `research` extra is optional. The default runtime remains dependency-free.

## Research rules

- Clearly label synthetic fixtures; they are not real traffic or human ground truth.
- Record commit SHA, seed, parameters and package version.
- Do not export raw logs, IPs, cookies, request bodies, participant identifiers or session pseudonyms into notebook outputs.
- Never feed labels, task, participant, session or collection-window metadata to estimators.
- Use the repository's grouped and temporal holdouts; never randomly split correlated sessions.
- For authorized real-world corpora, use `ati pf2-preflight` and `ati pf2-baseline`. Read `docs/evaluation.md` and ADR 0007 first.
- Clear notebook outputs before committing if they contain local paths, sensitive metadata or non-reproducible results.
