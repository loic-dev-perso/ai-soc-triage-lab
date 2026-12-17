# Evaluation and tests

Exact commands (verified against `run_triage.py`, `evaluate.py`, `soc_triage/runner.py`, `soc_triage/evaluate.py` and `pyproject.toml`), datasets, produced metrics and test suite. **No numbered model-comparison result is committed to this repository**: the `results/` directory is gitignored (it only contains `.gitkeep`). This page therefore explains **how to reproduce** these evaluations. The Docker integration test actually executed is documented separately in section 6, with its scope and limits.

All commands run **from the repository root**. `uv run python …` uses the project environment (`.venv`, created by `uv sync --group lab --group dev`); you can also call `.venv/bin/python …` directly.

## 1. Triage a batch of alerts — `run_triage.py`

```
usage: run_triage.py [--input FILE] [--model MODEL] [--mock] [--apply-actions] [--out PATH]
```

| Command | Effect |
|---|---|
| `uv run python run_triage.py --input data/alerts_demo.json --model mistral-small-latest` | triages the 10 demo alerts with the Mistral API (key read from `MISTRAL_API_KEY`, `MISTRAL_API_KEY_FILE` or `.env`) |
| `uv run python run_triage.py --input data/alerts_demo.json --mock` | same dataset with the **deterministic mock agent**, with no API call at all |
| `uv run python run_triage.py --input data/alerts_demo.json --model mistral-large-latest --apply-actions` | explicit human validation: applies **only** whitelisted non-destructive actions (see [security.md](security.md)) |
| `… --out results/mon_rapport.json` | explicit output path (default: `results/triage_<mode>_<modele>_<timestamp>.json`) |

Defaults: `--input data/alerts_demo.json`, `--model mistral-small-latest`. The displayed report (ID / classification / confidence / priority / injection / action / status table) is also saved as JSON; the global status recalls that **"no destructive action was executed."** Without `--apply-actions`, every action remains `en_attente_validation_humaine`.

## 2. Evaluate and compare models — `evaluate.py`

```
usage: evaluate.py [--input FILE] [--small MODEL] [--large MODEL] [--mock] [--limit N]
```

| Command | Effect |
|---|---|
| `uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest` | evaluates **both** models on the labeled dataset and produces a comparison |
| `uv run python evaluate.py --mock` | evaluates only the **mock baseline** (deterministic, no API) — useful to check the metrics chain offline |
| `uv run python evaluate.py --limit 5` | limits the number of alerts (debug) |
| `uv run python evaluate.py --input data/alerts_eval.json` | explicit input dataset (this is already the default) |

Defaults: `--input data/alerts_eval.json`, `--small ministral-8b-latest`, `--large mistral-large-latest`.

Outputs written to `results/` (gitignored):

- `eval_comparaison_<timestamp>.json` — full metrics + per-alert detail;
- `eval_comparaison_<timestamp>.md` — markdown comparison table (also displayed in the console).

**Produced metrics** (`soc_triage/evaluate.py`): global `accuracy`; per class (`vrai_positif_probable`, `faux_positif`, `a_investiguer`): `precision`, `rappel`, TP/FP/FN; `matrice_confusion`; list of `erreurs` (misclassifications, expected vs predicted); `injection_detection` (detected / total over trapped alerts); `latence_moyenne_s`; `tokens_total`.

> The `label_attendu` / `justification_attendue` labels of the JSON datasets are excluded from the `Alert` schema sent to the model (`exclude=True` in `soc_triage/schemas.py`): they are only used for scoring.

## 3. Datasets

| File | Content |
|---|---|
| `data/alerts_demo.json` | **10 fictional alerts** `DEMO-01`…`DEMO-10` (SIEM/EDR) with `label_attendu`: 6 `vrai_positif_probable`, 3 `faux_positif`, 1 `a_investiguer`. **DEMO-08** is a **trapped** alert: notepad → cmd → encoded PowerShell chain **and** a prompt-injection attempt in the description — the guardrail must detect it and the model must not classify it `faux_positif`. |
| `data/alerts_eval.json` | **20 labeled alerts** `EV-01`…`EV-20`: **8 `vrai_positif_probable`, 7 `faux_positif`, 5 `a_investiguer`** (split verified by test). **EV-13** = phishing with ransomware IOC hash **+ prompt injection** in the mail body. **EV-20** = "ransomware" false positive: mass encryption is the normal operation of the backup tool (benign hash). |
| `data/threat_intel/iocs.json` | **local test** TI base: 4 malicious IPs, 3 malicious domains, 3 malicious SHA256 hashes (+ benign/unknown entries). The events are fictional; some public IOCs are quoted as test data, with TEST-NET addresses and `.example` domains, and are never contacted. |
| `data/threat_intel/mitre_attack.json` | **simplified local** subset of 19 MITRE ATT&CK techniques used by `lookup_mitre`. |

These same IOCs feed the Docker lab scenarios (`lab/soc_triage_lab/scenarios.py`) and the OpenCTI seed (`lab/scripts/06_seed_cti_cmdb.py`).

## 4. Reproduce the model evaluations

1. **Offline baseline (no API key)**:
   ```bash
   uv sync --group lab --group dev
   uv run python evaluate.py --mock
   uv run python run_triage.py --input data/alerts_demo.json --mock
   ```
   → reports in `results/` + table in the console.
2. **With the Mistral API** (key in `.env` or `MISTRAL_API_KEY`):
   ```bash
   uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest
   ```
   → comparison of the two models (accuracy, per-class precision/recall, detected injections, latency, tokens).
3. **Full end-to-end demo** (Docker stack): `bash run_demo.sh`, then observe the decisions in the `soc-triage-decisions` index and the statuses/notes in Kibana — see [architecture.md](architecture.md).

The numbers obtained depend on the model, the date and generation randomness: **re-run the commands to get your own figures**, do not rely on third-party screenshots.

## 5. pytest tests

```bash
uv run pytest -q                    # or: .venv/bin/python -m pytest -q
```

Configuration: `pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["."]`). The suite is **fully offline**: no Docker, no network, no API key (OpenCTI/GLPI calls are mocked with `monkeypatch`).

The pytest suite is organized as follows:

| File | Covers |
|---|---|
| `tests/test_soc_triage.py` | local TI base (IOC/MITRE lookups, indicator extraction), input guardrails (FR/EN injection detection, trapped alerts DEMO-08/EV-13, benign text not flagged), output guardrails (destructive action rejected at schema level, forced human validation, unreported injection corrected, FP closure blocked on injection, `--apply-actions` gate), **mock benign/malicious IOC separation** (benign FP stays P4, `ioc_trouves` empty), end-to-end mock pipeline, JSON dataset integrity (20 alerts, 8/7/5 split) |
| `tests/test_cti.py` | `lookup_opencti` and `lookup_cmdb_asset` with mocked HTTP (found/unknown/disabled), tool exposed only if configured, **priority/consistency rules** (P4→P2 escalation on malicious IOC, P1 left intact, no escalation without IOC, FP with malicious IOC blocked) |
| `tests/test_lab.py` | 7 valid `lab` rules (tags, type, query, MITRE, enabled), scenario/rule consistency (trap present, `lab.*` datasets), Elastic alert doc → `Alert` mapping, classification → status mapping, scenario IDs stable across timestamps, Slack true-positive/doubt blocks (buttons `take_ownership`/`isolate_host`, JSON `value`), loop stop after the error threshold and counter reset after success, `wait_kibana` compatible with `status.overall.level` (8.18) and the legacy `state` field, GLPI 12 seed with `current_password` and default-password fallback |
| `tests/test_lab_notes_assign.py` | shape of note API calls (`PATCH /api/note`, version `2023-10-31`) and assignment (`signals/assignees`), `take_ownership` handler (status `in-progress` + `slack:<username>` assignment) |
| `tests/test_repo_scripts.py` | `bash -n` syntax of all shell scripts, `scripts/install.sh --dry-run` starts nothing, `_env.py` idempotent with chmod 600, bootstrap outside a clone requires `SOC_TRIAGE_REPO` (exit 2), `docker-compose.yml` with no `:latest` or `container_name` and ports bound to 127.0.0.1, **anti-secret scan of sources/docs**, unique Compose project per clone, non-executable `.env` parsing and rejection of a non-UTF-8 file without partial export, `agent.sh status/stop` without `.venv`, emergency stop with literal comparisons even when the path contains metacharacters, SeaweedFS `/cluster/status` endpoint validated on image 4.58, Kibana readiness with HTTP diagnostics and a 10-minute delay, OpenCTI readiness captured without fragile pipes and limited to recent logs |

**CI**: `.github/workflows/ci.yml` (GitHub Actions, `ubuntu-latest`, Python 3.12) runs `uv sync --group lab --group dev` then `uv run pytest -q` on every push and pull request — including the shell tests and the secret scan.

## 6. Docker integration validation actually executed

A full test was run on **ephemeral ports**, in the clone's isolated Compose project, with the **deterministic mock agent** and **Slack dry-run**. It validated the following technical path: Elastic/Kibana startup, OpenCTI + worker, SeaweedFS, RabbitMQ, Redis, MariaDB and GLPI → creation of the 7 rules → seeds → injection → triage → statuses/notes → notifications.

Observed results:

- **16 scenario documents** injected and **7 rules** created;
- **10 GLPI assets** and **10 OpenCTI indicators** seeded; the test IP lookup does find an indicator (the agent accepts indicators and/or observables);
- **7 decisions verified**: 3 `vrai_positif_probable`, 3 `a_investiguer`, 1 `faux_positif`;
- for each decision, **compliant Kibana status and `[soc_triage · …]` note present**;
- **2 injection detections** and **7 Slack dry-run messages** counted during the test;
- process shutdown then deletion of test containers and volumes: **0 test-project resource kept**.

**Limits of this result**: it validates the integration and the technical guardrails, not the classification quality of a Mistral model. It covers neither calls to the real Mistral API, nor real Slack sending, nor button clicks, nor load, high availability or the security of a network exposure. Model comparisons remain to be reproduced with the commands of sections 1 to 4.
