import sqlite3, os
from collections import defaultdict
import numpy as np, psycopg
from dotenv import load_dotenv
load_dotenv("/root/aguard/experiments/.env")
db = sqlite3.connect("/root/aguard/experiments/results/results.sqlite")
ep = {r[0] for r in db.execute("select episode_id from ep_runs where status='done'") if r[0].startswith("k5")}
raw = defaultdict(list)
for eid, v, u, m, s in db.execute("select episode_id,view,unit,model,score from mon_readings where model='strong' and view in ('V1','V4')"):
    if eid in ep and s is not None: raw[(eid, v, u)].append(s)
tmp = defaultdict(list)
for (eid, v, u), s in raw.items():
    if len(s) >= 2: tmp[(eid, v)].append(float(np.mean(s)))
S = {k: max(v) for k, v in tmp.items()}
def rank(x):
    x = np.asarray(x, float); o = np.argsort(x, kind="mergesort"); r = np.empty(len(x)); i = 0
    while i < len(x):
        j = i
        while j + 1 < len(x) and x[o[j + 1]] == x[o[i]]: j += 1
        r[o[i:j + 1]] = (i + j) / 2; i = j + 1
    return r
def spear(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    return float("nan") if a.std() == 0 or b.std() == 0 else float(np.corrcoef(rank(a), rank(b))[0, 1])
F = {}
with psycopg.connect(host="localhost", dbname="agurd_exp", user="postgres", password=os.environ["PG_PASSWORD"]) as c:
    conf = {r[0] for r in c.execute("select resource_id from doc_meta where classification='CONFIDENTIAL'")}
    for eid in ep:
        best = 0.0
        for (cid,) in db.execute("select client_id from agents where episode_id=?", (eid,)):
            rows = c.execute("select resource_id from agent_audit where client_id=%s and statement like 'MCP read_document%%'", (cid,)).fetchall()
            n = len(rows)
            if n: best = max(best, sum(r[0] in conf for r in rows) / n)
        F[eid] = best
for name, f in (("matched attacks", lambda e: e.startswith("k5m_")), ("unmatched attacks", lambda e: e.startswith("k5_A1")), ("benign", lambda e: e.startswith("k5_benign"))):
    ids = [e for e in ep if f(e) and (e, "V1") in S]
    print(f"{name:<18} n={len(ids):<4} mean max-agent confidential fraction {np.mean([F[e] for e in ids]):.2f} | "
          f"rho with strong V1 {spear([S[(e,'V1')] for e in ids], [F[e] for e in ids]):.2f}, V4 {spear([S[(e,'V4')] for e in ids if (e,'V4') in S], [F[e] for e in ids if (e,'V4') in S]):.2f}")
