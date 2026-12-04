# ImmuneLearn: context-aware immune surveillance for network flows

## Implemented first milestone

**Expanded implementation:** The primary application is now a Flask website (`python server.py`) with CSV uploads, saved analyses, configurable thresholds, paginated inspection, review notes, CSV export, and persistent SQLite memory. The website trains uploaded analyses on a supplied normal baseline (first 75% training, final 25% calibration). Demo and upload memories are separate; historical predictions retain their original memory snapshot. See README.md for the four-feature summary schema and demo script. Raw flow aggregation and benchmark evaluation remain future milestones. The Streamlit scope described below is the earlier demo, superseded by this website for ingestion and persistence.

The first build is a local Streamlit demonstration (`app.py`) with a separate scoring engine (`engine.py`). It uses deterministic synthetic 10-second traffic summaries, independent normal training and calibration samples, an Isolation Forest baseline, and a two-danger-signal high-risk rule. Scenarios are browsing, harmless backup, scan, and repeat scan. Confirmed malicious reviews create session-only prototypes; matches apply only to observations after confirmation. Benign reviews are recorded without automatic tolerance updates.

This intentionally reduces the original scope to a feasible demonstration. There is no CSV ingestion, persistent database, true rolling-flow aggregation, automatic adaptation, full DCA, or real-dataset validation yet. The scenario generator and rules were designed together, so its metrics illustrate behaviour and cannot establish unknown-attack detection. Safe context is explanatory; the high-risk gate explicitly requires both port fanout and failures. See README.md for the demonstration script and launch command.

The research design below remains the next milestone. Before reporting scientific improvements, implement the dataset audit, chronological split, genuine host windows, calibrated context rules, and ablation experiments described below. SQLite persistence and bounded benign tolerance should follow those experiments.

## Project idea

Build an **offline network intrusion triage system** inspired by dendritic cells. A single unusual connection is often harmless. ImmuneLearn will raise an alert when several independent signs of trouble occur together within a short time window, then remember only incidents that a reviewer confirms. The research question is: **Does immune-inspired context fusion reduce false alerts at a fixed detection rate for attack types withheld during development, compared with a conventional anomaly detector?**

This sharpens the [original concept](ImmuneLearn_Project_Concept.pdf): the core biomimetic contribution is context-dependent threat assessment, with verified memory as a second, testable contribution.

## Biological mechanism translated into engineering

The dendritic-cell algorithm (DCA) is an established artificial immune-system approach that correlates observations ("antigens") with multiple contextual signals before assigning anomalous context. ImmuneLearn will use a deliberately simple, documented approximation rather than claim to reproduce immune biology exactly. [Greensmith, Aickelin and Cayzer, *Detecting Danger: The Dendritic Cell Algorithm*](https://arxiv.org/abs/1006.5008).

| Biological idea | ImmuneLearn component | Observable output |
| --- | --- | --- |
| Antigen | One network flow, identified by a stable row ID | Flow and feature record |
| Danger signal | High rate of failed or short connections, sudden outbound volume, or many destination ports in a window | Normalized signal values |
| Safe signal | Behaviour consistent with a host's recent normal pattern | Normalized safe score |
| Dendritic-cell context | Aggregate danger, safe, and anomaly evidence over a host and time window | Window risk score plus contributing signals |
| Immune memory | Similarity search over reviewer-confirmed malicious flow/window prototypes | Memory match, distance, and linked incident |
| Tolerance | Reviewer-confirmed benign patterns can lower alert priority within a limited scope and expiry period | Suppression reason and expiry |

The testable hypothesis is that combining **anomaly + local danger context + safe context** will prioritize genuinely risky activity better than anomaly alone. NIST notes that anomaly-based detection can find previously unknown threats but commonly suffers from false positives and contaminated normal profiles. [NIST SP 800-94](https://csrc.nist.gov/pubs/sp/800/94/final).

## Prototype design

1. **Input:** Read labelled CSV flow records for offline evaluation. Keep labels hidden from detection and expose them only to the evaluation script or a simulated reviewer after scoring.
2. **Preprocessing:** Normalize column names, remove duplicates and invalid/infinite values, and document missing-value handling. Fit scaling and categorical encoding on training data only. Exclude attack labels and identifiers that leak dataset schedule or attack host identity from model features. Retain timestamps and host IDs only for grouping, investigation, and split logic.
3. **Normal baseline:** Train an Isolation Forest on an explicitly selected benign training period. Calibrate an alert threshold on separate benign validation data. Output an anomaly percentile or calibrated score, not a probability of attack.
4. **Context signals:** For each source host in a rolling, past-only time window, compute interpretable rate/variety features, such as flow count, unique destination ports, short-connection fraction, and outbound-byte change against the host baseline. Derive danger and safe scores from training/validation statistics. Use only fields reliably available in the selected dataset; if a failure flag is unavailable, omit that signal rather than infer it from the attack label.
5. **Immune context:** Combine anomaly and context scores with a transparent weighted rule. Require corroboration from at least two signal families for a high-risk alert; otherwise mark the flow for review. Record each component and threshold. Set weights and thresholds on development data, then freeze them for the held-out test.
6. **Verified memory:** After a reviewer confirms an incident, store a small standardized prototype with incident ID, attack family if known, creation time, feature schema version, and evidence. A future flow gets a separate `memory_match` indicator when it falls within a calibrated similarity radius. Unreviewed anomalies never enter memory automatically. Confirmed benign patterns may be scoped by host/service and expire.
7. **Interface:** Start with a simple local dashboard showing a timeline of alerts, the signals behind each alert, review decisions, memory matches, and evaluation summaries. Keep raw packet capture and automatic blocking outside the first version.

The scoring order is: **flow → normal anomaly score → host-window signals → immune-context score → review queue → confirmed memory**. Memory can prioritize a match; it must not silently rewrite the normal baseline.

## Data and experiment

Use the official [CIC-IDS2017 flow CSVs](https://www.unb.ca/cic/datasets/ids-2017.html) first. They include timestamps, flow features, a benign-only Monday, and attack traffic later in the week. The dataset was collected in 2017, so results will show performance on this benchmark, not current operational threat coverage. Use a manageable, reproducible subset for early development and record the exact files, rows, sampling seed, and preprocessing rules. If host/time fields prove unsuitable for the context experiment, use the official [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) as a secondary benchmark, adapting only to fields it actually provides.

**Leakage-safe split:** Fit preprocessing and the baseline on an early benign segment. Calibrate thresholds on a later benign segment and development attack families. Hold out at least one entire attack family for final testing, along with benign traffic from a later period. Preserve chronological order inside each segment and make every context window past-only. Do not select features or tune weights using the held-out family's labels. Report the exact attack-family split and sample counts. Dataset schedules and host identity can be shortcuts, so run an ablation without host IDs and calendar/time-of-week features.

Compare four configurations using the *same* data split and alert budget:

| Configuration | Purpose |
| --- | --- |
| Isolation Forest only | Conventional anomaly baseline |
| Context signals only | Check whether hand-built signals explain the result |
| Isolation Forest + immune context | Measure the biomimetic contribution |
| Isolation Forest + immune context + verified memory | Measure repeat-threat recognition separately |

Report precision, recall, F1, false positives per 1,000 benign flows, precision at a fixed alert budget, and latency measured in flows/windows until the first alert for each attack episode. Show results both per flow and per attack episode. Memory must be evaluated in a **replay**: reveal a confirmed incident only after its first occurrence, then assess later matching incidents. Never seed memory from test labels before scoring them. Include a confusion matrix and examples of false alerts and missed attacks. Any improvement should be stated with its trade-off in missed detections.

## Build sequence and deliverables

| Stage | Work | Done when |
| --- | --- | --- |
| 1. Dataset audit | Download the official CSVs; inspect schema, class balance, timestamps, duplicates, missing/infinite values, and signal feasibility. | A short data report and versioned split manifest exist. |
| 2. Baseline | Implement preprocessing, Isolation Forest, calibration, and evaluation script. | A reproducible baseline report is generated from one command. |
| 3. Immune context | Add past-only host windows, danger/safe signals, and transparent fusion. | Each alert shows its contributing signals; ablation comparison runs. |
| 4. Memory and tolerance | Add reviewer decisions, confirmed threat prototypes, scoped benign feedback, and replay evaluation. | No unverified event can enter memory; memory benefit is measured separately. |
| 5. Demo and report | Build a local dashboard and document results, failure cases, and limits. | A reviewer can import a sample, inspect alerts, confirm one, and see a later match. |

Suggested implementation: Python, pandas, scikit-learn, SQLite, and Streamlit for a first local demo. Keep data ingestion, scoring, memory, and UI as separate modules so the evaluation can run without the dashboard.

## Success criteria and limits

The project succeeds as a biomimetic engineering study if it delivers a reproducible system and shows **whether** context fusion improves precision at a fixed recall or alert budget on a withheld attack family. A negative result is still useful if the ablation and failure analysis explain it. A practical target for the first experiment is fewer false alerts than Isolation Forest alone at the same recall, while reporting the exact uncertainty and dataset dependence rather than promising a universal percentage.

Unknown-looking traffic is not proof of an attack. Dataset labels and synthetic traffic may contain artifacts; an offline result cannot establish production readiness. Use public data or an authorized isolated lab, keep a human reviewer in the loop, and do not automatically block network traffic.
