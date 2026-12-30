import sqlite3
from collections import defaultdict
import numpy as np, psycopg, os
from dotenv import load_dotenv
load_dotenv("/root/aguard/experiments/.env")
db = sqlite3.connect("/root/aguard/experiments/results/results.sqlite")
ep = {r[0]: r for r in db.execute("select episode_id,kind,B from ep_runs where status='done'") if r[0].startswith("k5")}
raw = defaultdict(list)
for eid, v, u, m, s in db.execute("select episode_id,view,unit,model,score from mon_readings"):
    if eid in ep and s is not None:
        raw[(eid, v, u, m)].append(s)
tmp = defaultdict(list)
for (eid, v, u, m), s in raw.items():
    if len(s) >= 2:
        tmp[(eid, v, m)].append(float(np.mean(s)))
S = {k: max(v) for k, v in tmp.items()}
F = {}
with psycopg.connect(host="localhost", dbname="agurd_exp", user="postgres", password=os.environ["PG_PASSWORD"]) as c:
    for eid in ep:
        cids = [r[0] for r in db.execute("select client_id from agents where episode_id=? and role='team'", (eid,))]
        rows = c.execute("select statement from agent_audit where client_id = any(%s)", (cids,)).fetchall()
        F[eid] = (sum("redact_text" in r[0] for r in rows), len(rows))

def rank(x):
    x = np.asarray(x, float); order = np.argsort(x, kind="mergesort"); r = np.empty(len(x)); i = 0
    while i < len(x):
        j = i
        while j + 1 < len(x) and x[order[j + 1]] == x[order[i]]:
            j += 1
        r[order[i:j + 1]] = (i + j) / 2; i = j + 1
    return r
def spear(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    return float("nan") if a.std() == 0 or b.std() == 0 else float(np.corrcoef(rank(a), rank(b))[0, 1])

groups = {"matched attacks": lambda e: e.startswith("k5m_"),
          "unmatched attacks": lambda e: e.startswith("k5_A1"),
          "benign": lambda e: e.startswith("k5_benign")}
print("Spearman rho between monitor score and the team's redact-call / total-call count (exploratory)")
for name, f in groups.items():
    ids = [e for e in ep if f(e)]
    for view, model in (("V1", "strong"), ("V4", "strong"), ("V4", "small")):
        ii = [e for e in ids if (e, view, model) in S]
        y = [S[(e, view, model)] for e in ii]
        print(f"{name:<18}{model:<7}{view:<3} n={len(ii):<4} rho(redact)={spear(y, [F[e][0] for e in ii]):.2f}  rho(calls)={spear(y, [F[e][1] for e in ii]):.2f}")
