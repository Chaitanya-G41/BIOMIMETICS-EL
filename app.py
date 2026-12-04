import pandas as pd
import streamlit as st
from engine import Detector, FEATURES, experiment, metrics

st.set_page_config(page_title='ImmuneLearn', page_icon='🧬', layout='wide')
st.title('ImmuneLearn')
st.caption('BIO-INSPIRED NETWORK SURVEILLANCE · LOCAL TEACHING PROTOTYPE')
st.info('Synthetic traffic demonstration. Results show how the mechanism behaves; they do not establish detection of real or unknown attacks.')

@st.cache_resource
def setup(seed):
    train, calibration, data = experiment(seed)
    detector = Detector(train, calibration)
    return detector, detector.score(data)

seed = st.sidebar.number_input('Simulation seed', 1, 9999, 42)
if st.session_state.get('seed') != seed:
    st.session_state.update(seed=seed, memories=[], decisions={})
detector, data = setup(int(seed))
st.sidebar.header('Replay controls')
end = st.sidebar.slider('Observed 10-second windows', 1, len(data), 90)
st.sidebar.caption('1–30 browsing · 31–60 backup · 61–90 scan · 91–120 browsing · 121–150 repeat scan')
if st.sidebar.button('Clear reviewer memory'):
    st.session_state.memories = []
    st.session_state.decisions = {}
    st.rerun()
visible = data.iloc[:end].copy()
# Memory cannot affect windows observed before confirmation.
visible['memory_match'] = False
for memory in st.session_state.memories:
    eligible = visible.index >= memory['confirmed_after']
    if eligible.any():
        visible.loc[eligible, 'memory_match'] |= detector.matches(visible.loc[eligible], [memory])

a, b, c = st.columns(3)
a.metric('High-risk windows', int(visible.immune_alert.sum()))
b.metric('Verified memories', len(st.session_state.memories))
c.metric('Later memory matches', int(visible.memory_match.sum()))
traffic, review, evaluation, biology = st.tabs(['Traffic & signals', 'Review an incident', 'Experiment results', 'Biological inspiration'])
with traffic:
    st.subheader('Unusual activity needs context')
    st.write('A backup transfers many bytes but has low port variety and few failed connections. A scan combines unusual behaviour, broad port access, and many failures.')
    st.line_chart(visible[['anomaly']])
    st.caption(f'Baseline anomaly threshold: {detector.threshold:.3f}, calibrated at the 99th percentile of separate normal samples.')
    st.dataframe(visible.drop(columns=['malicious']), use_container_width=True)
with review:
    candidates = visible[visible.baseline_alert]
    if candidates.empty:
        st.write('No anomalous windows observed yet. Advance the replay.')
    else:
        selected = st.selectbox('Window to inspect', candidates.index.tolist())
        row = visible.loc[selected]
        st.json({name: float(row[name]) for name in FEATURES})
        st.write(f"Decision: **{row.decision}** · Port danger: **{bool(row.fanout_danger)}** · Failure danger: **{bool(row.failure_danger)}** · Safe context: **{bool(row.safe_context)}**")
        st.caption('Reviewer decisions are manual. Ground truth is available in Experiment results for this simulated exercise. Memory lasts for this browser session.')
        verdict = st.radio('Reviewer verdict', ['Uncertain', 'Confirmed benign', 'Confirmed malicious'])
        if st.button('Save review'):
            st.session_state.decisions[int(selected)] = verdict
            st.session_state.memories = [m for m in st.session_state.memories if m['window'] != selected]
            if verdict == 'Confirmed malicious':
                st.session_state.memories.append({'window': int(selected), 'confirmed_after': end,
                                                 'features': [float(row[f]) for f in FEATURES]})
            st.rerun()
        st.write('Saved decisions', st.session_state.decisions)
with evaluation:
    st.warning('The generator deliberately creates distinct cases. Rules were designed for these cases; this is a mechanism demonstration, not a held-out benchmark.')
    st.dataframe(pd.DataFrame({
        'Anomaly baseline': metrics(visible.malicious, visible.baseline_alert),
        'Immune high-risk alerts': metrics(visible.malicious, visible.immune_alert)}).T)
    st.caption('Review-only windows are not counted as high-risk alerts. Lower high-risk false alerts do not imply that review workload disappears. Memory is reported separately and does not change these metrics.')
    st.dataframe(visible[['scenario', 'malicious', 'decision', 'memory_match']])
    st.download_button('Download observed results', visible.to_csv().encode(), 'immunelearn-results.csv', 'text/csv')
with biology:
    st.write('Dendritic cells integrate contextual signals when presenting antigens. This prototype borrows that principle with an explicit two-signal rule; it is not a full Dendritic Cell Algorithm.')
    st.table(pd.DataFrame({'Biology': ['Antigen', 'Danger context', 'Safe context', 'Immune memory'],
                           'Engineering': ['10-second traffic summary', 'Many ports + failed connections', 'Few ports + low failure fraction', 'Reviewer-confirmed pattern similarity']}))
    st.write('Safe context explains review decisions; it does not automatically teach the model to ignore traffic. Normal baseline learning is frozen during replay.')
    st.markdown('[Research foundation: Greensmith et al., Detecting Danger](https://arxiv.org/abs/1006.5008)')
