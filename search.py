#!/usr/bin/env python3
"""Brute-force (exhaustive Cartesian) search of secure-LLM deployment designs.

Enumerates every combination of the options in design_space.json, drops combinations that
violate hard constraints, scores each against the threat model, and reports the Pareto front
(residual risk vs cost) plus a robustness check (pessimistic perturbation of every estimate).

HONEST LIMITS: scores come from the estimates in design_space.json. This ranks designs under
stated assumptions; it does not prove any design secure.

  python3 search.py                      # report to stdout + results.json + REPORT.md
  python3 search.py --lam 0.05           # weigh cost less
  python3 search.py --max-residual disk_theft=0.02 --max-residual host_root=0.2
"""
import argparse, itertools, json, pathlib, random, sys

HERE = pathlib.Path(__file__).resolve().parent
COST_W = {"overhead_pct": 1 / 20, "ops": 1 / 10, "complexity": 1 / 10, "utility_loss": 1.0}

def load(path):
    return json.loads(pathlib.Path(path).read_text())

def valid(c):
    """Hard constraints. Returns None if ok, else the reason."""
    if c["cipher"] == "none" and c["key_custody"] != "key_next_to_file":
        return "key custody is meaningless without encryption"
    if c["cipher"] != "none" and c["key_custody"] == "key_next_to_file":
        return "cipher with key stored beside the file is theatre"
    if c["runtime"] == "gpu_cc_tee_attested_release" and c["key_custody"] not in ("cloud_kms", "hsm_shamir_2of3"):
        return "attested key release needs an external key service"
    if c["key_custody"] == "hsm_shamir_2of3" and c["governance"] == "single_admin":
        return "split custody needs more than one human holder"
    return None

def residuals(c, space, scale=None):
    ax, out = space["axes"], {}
    for t in space["threats"]:
        layers = []
        cip, cus = ax["cipher"][c["cipher"]], ax["key_custody"][c["key_custody"]]
        if t in cip["conf"]:
            layers.append(cip["conf"][t] * cus["kp"])
        for a in ax:
            m = ax[a][c[a]]["m"].get(t)
            if m is not None:
                layers.append(m)
        r = 1.0
        for m in layers:
            r *= 1 - (m * scale(a, t) if scale else m)
        out[t] = r
    return out

def cost(c, space):
    tot = 0.0
    for a, o in c.items():
        for k, v in space["axes"][a][o]["cost"].items():
            tot += v * COST_W[k]
    return tot

def risk(res, space):
    return sum(space["threats"][t]["weight"] * r for t, r in res.items())

def enumerate_designs(space):
    names = list(space["axes"])
    for combo in itertools.product(*(space["axes"][a] for a in names)):
        c = dict(zip(names, combo))
        if valid(c) is None:
            yield c

def pareto(rows):
    front = []
    for r in sorted(rows, key=lambda x: (x["cost"], x["risk"])):
        if not front or r["risk"] < front[-1]["risk"] - 1e-12:
            front.append(r)
    return front

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--space", default=str(HERE / "design_space.json"))
    ap.add_argument("--lam", type=float, default=0.15, help="cost weight in score = risk + lam*cost")
    ap.add_argument("--max-residual", action="append", default=[], metavar="THREAT=VAL")
    ap.add_argument("--exclude", action="append", default=[], metavar="AXIS=OPTION", help="drop designs using this option")
    ap.add_argument("--trials", type=int, default=150)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=str(HERE))
    a = ap.parse_args()
    space = load(a.space)
    caps = {k: float(v) for k, v in (s.split("=") for s in a.max_residual)}
    for k in caps:
        if k not in space["threats"]:
            sys.exit(f"unknown threat {k}")

    total = 1
    for opts in space["axes"].values():
        total *= len(opts)
    designs = list(enumerate_designs(space))
    rows = []
    ex = [tuple(e.split("=")) for e in a.exclude]
    for c in designs:
        if any(c.get(ax) == op for ax, op in ex):
            continue
        res = residuals(c, space)
        if any(res[t] > v for t, v in caps.items()):
            continue
        rk, cs = risk(res, space), cost(c, space)
        rows.append({"design": c, "risk": rk, "cost": cs, "score": rk + a.lam * cs, "residual": res})
    if not rows:
        sys.exit("no design satisfies the --max-residual caps")
    rows.sort(key=lambda r: r["score"])
    front = pareto(rows)

    # robustness: pessimistic perturbation of every mitigation estimate
    rng, wins = random.Random(a.seed), {}
    for _ in range(a.trials):
        noise = {}
        def scale(ax_, t, _n=noise):
            return _n.setdefault((ax_, t), rng.uniform(0.7, 1.0))
        best = min(rows, key=lambda r: risk(residuals(r["design"], space, scale), space)
                   + a.lam * r["cost"])
        k = json.dumps(best["design"], sort_keys=True)
        wins[k] = wins.get(k, 0) + 1
    robust = sorted(wins.items(), key=lambda kv: -kv[1])[:3]

    out = pathlib.Path(a.out)
    json.dump({"combinations_total": total, "valid": len(designs), "feasible": len(rows),
               "lam": a.lam, "caps": caps, "best": rows[0], "pareto": front,
               "robust_winners": [{"design": json.loads(k), "win_rate": v / a.trials} for k, v in robust]},
              open(out / "results.json", "w"), indent=2)

    def fmt(r):
        return ", ".join(f"{k}={v}" for k, v in r["design"].items())
    L = [f"# Search report\n",
         f"Enumerated {total} combinations; {len(designs)} pass hard constraints; {len(rows)} feasible under caps {caps or 'none'}.",
         f"Score = weighted residual risk + {a.lam} x cost. Estimates are assumptions in design_space.json.\n",
         "## Best by score", f"`{fmt(rows[0])}`",
         f"risk {rows[0]['risk']:.4f}, cost {rows[0]['cost']:.3f}\n",
         "| threat | residual |", "|---|---|"]
    L += [f"| {t} | {v:.3f} |" for t, v in rows[0]["residual"].items()]
    step = max(1, len(front) // 12)
    shown = front[::step] + ([front[-1]] if front[-1] is not front[::step][-1] else [])
    L += ["", f"## Pareto front ({len(front)} designs, cheapest to safest; {len(shown)} shown, all in results.json)"]
    for r in shown:
        L.append(f"- risk {r['risk']:.3f} / cost {r['cost']:.2f}: {fmt(r)}")
    L += ["", f"## Robustness ({a.trials} trials, each estimate shrunk by 0-30%)"]
    for k, v in robust:
        L.append(f"- {v / a.trials:.0%} of trials: `{', '.join(f'{x}={y}' for x, y in json.loads(k).items())}`")
    L += ["", "## What this does not cover",
          "Side channels beyond the listed threats, bugs in the TEE or in your code, model-level attacks "
          "(backdoors, training-data leakage), and anything absent from design_space.json."]
    (out / "REPORT.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))

if __name__ == "__main__":
    main()
