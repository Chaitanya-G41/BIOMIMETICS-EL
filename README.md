# ImmuneLearn

## Full website (primary application)

```powershell
python -m pip install -r requirements.txt
python server.py
```

Open **http://127.0.0.1:5000**. The website includes CSV uploads, configurable thresholds, saved analyses, paginated inspection, review notes, persistent threat memory, and CSV export. SQLite data is created at `data/immunelearn.sqlite3`; set `IMMUNELEARN_DB` for another path. This is a local single-user application. Shared deployment would require authentication and a production server.

### Website demonstration

1. Run a Synthetic demonstration from New analysis.
2. Inspect backup windows 30–59: unusual volume receives Review without scan danger signals.
3. Inspect scan window 60 and save Confirmed malicious with evidence.
4. Run another demo; similar observations now match memory. Earlier results stay fixed.
5. Open Threat memory to forget patterns. Reviews and memories survive restarts.
6. Download example baseline and traffic CSVs from Upload mode and submit them. Both examples are synthetic.

### Upload contract

Supply a known-normal baseline (100–20,000 rows) and separate traffic (1–20,000 rows), up to 16 MB total. Each row summarizes one source host over a consistent fixed window, recommended 10 seconds. Required columns:

| Column | Definition |
| --- | --- |
| connections | Integer attempted connections |
| ports | Integer distinct destination ports; no greater than connections |
| failure_ratio | Failed attempts divided by total, between 0 and 1 |
| megabytes | Outbound bytes divided by 1,000,000 |

Optional `host` and `timestamp` are inspection metadata. Optional `malicious` labels (0/1 or true/false) are used only for metrics. Empty windows use zero values. Preserve chronological order, consistent units, and disjoint baseline/analysis observations. The first 75% of baseline rows trains the model; the final 25% calibrates its threshold. Schema is validated, but baseline cleanliness and absence of overlap remain the user's responsibility. Raw benchmark flow CSVs need aggregation before upload.

High risk requires anomaly plus both configured danger signals. Other anomalies remain Review. Memory uses fixed-scale Euclidean similarity (`engine.py`) as supporting evidence. Demo and upload memory are separated. For different network environments, remove inappropriate uploaded prototypes using Forget pattern. Changing a confirmed malicious review to another verdict removes its prototype. Saved analyses retain their original memory snapshot.

### Application structure

- `server.py`: Flask API, input validation, SQLite storage and analysis orchestration.
- `templates/index.html`, `static/`: responsive HTML/CSS/JavaScript website.
- `engine.py`: baseline detector, context rules, memory matching and metrics.
- `test_server.py`: upload, review, persistence, memory separation and export integration test.
- `app.py`: earlier optional Streamlit demo described below.

Run all checks with `python -m unittest -v`. This version implements the full local workflow; real benchmark evaluation, raw-flow aggregation and automatic tolerance learning remain research extensions.

## Earlier Streamlit demonstration

A local, reproducible biomimetics demonstration of contextual threat assessment and reviewer-confirmed memory. Uses synthetic 10-second network summaries, an Isolation Forest trained on separate normal samples, and an explicit danger-signal rule.

## Run

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (normally http://localhost:8501).

## Three-minute demonstration

1. Start at 60 windows. Inspect the backup: it is anomalous, but low port variety and few failures keep it out of the high-risk queue.
2. Advance to 90 windows. Inspect a scan: anomaly, many ports, and failed connections produce high risk.
3. In Review an incident, select window 60 and save Confirmed malicious.
4. Advance to 150 windows. Later scans match the verified memory. Earlier observations never receive retroactive memory matches.
5. Open Experiment results to compare baseline alerts with high-risk alerts, and export the CSV.

Memory is held in browser-session state; changing seed or clearing memory resets it. Reviewer mistakes can create bad memories; the system does not independently verify a verdict. Benign reviews are recorded but do not suppress future alerts.

## Verify

```powershell
python -m unittest -v
```

The detector never reads scenario labels or ground truth. Synthetic cases are intentionally separable and do not demonstrate generalization to unknown attacks. No public dataset performance claim is made. Review-only anomalies still contribute to investigation workload. The immune mechanism is a simplified context rule, not a full DCA implementation.
