"""Local web application. Run: python server.py."""
import io
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from flask import Flask, jsonify, render_template, request, Response
from werkzeug.exceptions import HTTPException

from engine import Detector, FEATURES, experiment, metrics


def read_csv(upload, minimum=1):
    if not upload:
        raise ValueError('Choose both a known-normal baseline CSV and a traffic CSV.')
    try:
        frame = pd.read_csv(upload, nrows=20001)
    except (ValueError, UnicodeError, pd.errors.ParserError) as exc:
        raise ValueError('Could not read CSV. Use a UTF-8 CSV with a header row.') from exc
    frame.columns = frame.columns.str.strip().str.lower()
    if frame.columns.duplicated().any():
        raise ValueError('Column names must be unique.')
    missing = set(FEATURES) - set(frame.columns)
    if missing:
        raise ValueError('Missing columns: ' + ', '.join(sorted(missing)))
    if not minimum <= len(frame) <= 20000:
        raise ValueError(f'CSV must contain {minimum} to 20,000 rows.')
    for field in FEATURES:
        frame[field] = pd.to_numeric(frame[field], errors='coerce')
    values = frame[FEATURES].to_numpy()
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError('Feature values must be finite, nonnegative numbers without missing cells.')
    if (frame.failure_ratio > 1).any():
        raise ValueError('failure_ratio must be between 0 and 1.')
    if ((frame[['connections', 'ports']] % 1) != 0).any().any():
        raise ValueError('connections and ports must be whole-number counts.')
    if (frame.ports > frame.connections).any():
        raise ValueError('Unique ports cannot exceed connection count.')
    columns = FEATURES + [c for c in ['host', 'timestamp', 'malicious'] if c in frame]
    if 'malicious' in frame:
        labels = frame.malicious.astype(str).str.lower().map({'0': False, '1': True, 'false': False, 'true': True})
        if labels.isna().any():
            raise ValueError('Optional malicious labels must be 0/1 or true/false for every row.')
        frame['malicious'] = labels
    return frame[columns].reset_index(drop=True)


def create_app(database=None):
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
    path = Path(database or os.environ.get('IMMUNELEARN_DB', 'data/immunelearn.sqlite3'))
    path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def db():
        connection = sqlite3.connect(path)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    with db() as conn:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS runs (
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, created TEXT NOT NULL,
          mode TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS reviews (
          run_id INTEGER, row_id INTEGER, verdict TEXT, note TEXT, updated TEXT,
          PRIMARY KEY (run_id, row_id));
        CREATE TABLE IF NOT EXISTS memory (
          id INTEGER PRIMARY KEY, run_id INTEGER, row_id INTEGER, mode TEXT,
          features TEXT, created TEXT, UNIQUE(run_id, row_id));
        ''')

    @app.before_request
    def local_mutations():
        # Reject cross-origin form submissions to this local application.
        if request.method in ('POST', 'DELETE'):
            origin = request.headers.get('Origin')
            if origin and origin != request.host_url.rstrip('/'):
                return jsonify(error='Cross-origin changes are not allowed.'), 403

    @app.errorhandler(ValueError)
    def invalid(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    def get_run(run_id):
        with db() as conn:
            row = conn.execute('SELECT * FROM runs WHERE id=?', (run_id,)).fetchone()
        if row is None:
            from flask import abort
            abort(404, 'Analysis run not found.')
        return dict(row)

    @app.get('/')
    def home():
        return render_template('index.html')

    @app.get('/api/runs')
    def runs():
        with db() as conn:
            rows = conn.execute('SELECT id,name,created,mode FROM runs ORDER BY id DESC').fetchall()
        return jsonify([dict(row) for row in rows])

    @app.post('/api/runs')
    def analyze():
        mode = request.form.get('mode', 'demo')
        if mode not in ('demo', 'upload'):
            raise ValueError('Choose demo or upload mode.')
        try:
            quantile = float(request.form.get('quantile', .99))
            ports = int(request.form.get('ports', 20))
            failure = float(request.form.get('failure', .5))
            seed = int(request.form.get('seed', 42))
        except (TypeError, ValueError):
            raise ValueError('Thresholds and seed must be valid numbers.')
        if not (.9 <= quantile <= .999 and 2 <= ports <= 65535 and .01 <= failure <= 1 and 0 <= seed <= 999999):
            raise ValueError('Settings are outside the supported ranges.')
        if mode == 'demo':
            train, calibration, traffic = experiment(seed)
        else:
            baseline = read_csv(request.files.get('baseline'), minimum=100)
            if 'malicious' in baseline and baseline.malicious.any():
                raise ValueError('Baseline must contain only known-normal records.')
            traffic = read_csv(request.files.get('traffic'))
            # Preserve supplied order, reserve the last 25% for calibration.
            split = int(len(baseline) * .75)
            train, calibration = baseline.iloc[:split], baseline.iloc[split:]
        detector = Detector(train, calibration, quantile, ports, failure)
        scored = detector.score(traffic)
        scored['row_id'] = np.arange(len(scored))
        with db() as conn:
            memories = conn.execute('SELECT * FROM memory WHERE mode=?', (mode,)).fetchall()
        scored['memory_match'] = detector.matches(scored, [{'features': json.loads(m['features'])} for m in memories])
        evaluation = None
        if 'malicious' in traffic:
            evaluation = {'baseline': metrics(traffic.malicious, scored.baseline_alert),
                          'immune': metrics(traffic.malicious, scored.immune_alert)}
        payload = {'rows': json.loads(scored.to_json(orient='records')),
                   'settings': {'quantile': quantile, 'ports': ports, 'failure': failure, 'seed': seed},
                   'threshold': detector.threshold, 'training_rows': len(train),
                   'calibration_rows': len(calibration), 'evaluation': evaluation,
                   'memory_ids_at_analysis': [m['id'] for m in memories]}
        name = request.form.get('name', '').strip()[:100] or ('Synthetic demonstration' if mode == 'demo' else 'Uploaded traffic')
        with db() as conn:
            cursor = conn.execute('INSERT INTO runs(name,created,mode,payload) VALUES (?,?,?,?)',
                                  (name, datetime.now(timezone.utc).isoformat(), mode, json.dumps(payload)))
            run_id = cursor.lastrowid
        return jsonify(id=run_id), 201

    @app.get('/api/runs/<int:run_id>')
    def detail(run_id):
        result = get_run(run_id)
        result.update(json.loads(result.pop('payload')))
        with db() as conn:
            result['reviews'] = [dict(r) for r in conn.execute('SELECT * FROM reviews WHERE run_id=?', (run_id,))]
        return jsonify(result)

    @app.get('/api/runs/<int:run_id>/export')
    def export(run_id):
        result = json.loads(get_run(run_id)['payload'])
        return Response(pd.DataFrame(result['rows']).to_csv(index=False), mimetype='text/csv',
                        headers={'Content-Disposition': f'attachment; filename=immunelearn-{run_id}.csv'})

    @app.post('/api/runs/<int:run_id>/reviews')
    def review(run_id):
        run = get_run(run_id)
        body = request.get_json()
        if not isinstance(body, dict):
            raise ValueError('Review must be a JSON object.')
        row_id = body.get('row_id')
        rows = json.loads(run['payload'])['rows']
        if type(row_id) is not int or not 0 <= row_id < len(rows):
            raise ValueError('Select a valid row.')
        verdict = body.get('verdict')
        if verdict not in ('Uncertain', 'Confirmed benign', 'Confirmed malicious'):
            raise ValueError('Select a valid verdict.')
        note = str(body.get('note', ''))[:1000]
        now = datetime.now(timezone.utc).isoformat()
        with db() as conn:
            conn.execute('INSERT OR REPLACE INTO reviews VALUES (?,?,?,?,?)', (run_id, row_id, verdict, note, now))
            conn.execute('DELETE FROM memory WHERE run_id=? AND row_id=?', (run_id, row_id))
            if verdict == 'Confirmed malicious':
                features = [rows[row_id][f] for f in FEATURES]
                conn.execute('INSERT INTO memory(run_id,row_id,mode,features,created) VALUES (?,?,?,?,?)',
                             (run_id, row_id, run['mode'], json.dumps(features), now))
        return jsonify(saved=True)

    @app.get('/api/memory')
    def memory():
        with db() as conn:
            rows = conn.execute('SELECT * FROM memory ORDER BY id DESC').fetchall()
        return jsonify([dict(row) for row in rows])

    @app.delete('/api/memory/<int:memory_id>')
    def forget(memory_id):
        with db() as conn:
            conn.execute('DELETE FROM memory WHERE id=?', (memory_id,))
        return jsonify(deleted=True)

    @app.get('/api/sample/<kind>')
    def sample(kind):
        if kind not in ('baseline', 'traffic'):
            raise ValueError('Choose baseline or traffic sample.')
        train, _, traffic = experiment()
        frame = train if kind == 'baseline' else traffic.drop(columns='scenario')
        return Response(frame.to_csv(index=False), mimetype='text/csv',
                        headers={'Content-Disposition': f'attachment; filename={kind}.csv'})

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000, debug=False)
