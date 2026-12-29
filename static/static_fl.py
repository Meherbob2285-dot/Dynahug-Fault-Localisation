#!/usr/bin/env python3
"""
static_fl.py - static analysis of the MalHug injected set + fault localisation on the opcode traces (run on the VM)
==================================================================================================================
Reads *.trace.txt opcode listings straight out of .tar.gz files (nothing is ever unpickled or executed).

  python3 static_fl.py \
      --injected ~/static-text-classification.tar.gz \
      --benign   /home/dischad/static-traces-3k.tar.gz \
      --malhug-csv malhug_result_info.csv \
      --out-dir ~/static_out

Outputs (in --out-dir):
  static_payload_groups.csv   one row per distinct exec() payload: files, APIs found inside the string, behaviour
  static_model_names.csv      model folder -> payload group (join key for the dynamic logs)
  static_api_coverage.txt     which of the 11 MalHug APIs can be tested by this injected set (opcode / payload string)
  static_fl_report.txt        fault localisation (decision tree vs rarest-first), both of Ezekiel's settings
  static_fl_per_file.csv      per-file ranks
  parsed_cache.pkl            parsed traces (re-use with the same arguments; delete to re-parse)

Parts 1 and 2 need only the standard library. Part 3 needs numpy, scipy and scikit-learn
(pip install --user numpy scipy scikit-learn); use --no-fl to skip it.
"""
import argparse
import collections
import csv
import hashlib
import os
import pickle
import re
import sys
import tarfile
import time

ANCHOR_CALLS = {"exec", "eval", "compile", "getattr", "system", "popen", "open", "_run_code", "Lambda"}
STR_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}
PUSHED = re.compile(r"^\s+Pushed\s+(.*)$")
FROM = re.compile(r"from\s+([\w.]+)\s+import\s+([\w.]+)")
REDUCE_CALL = re.compile(r"^\s+_var\d+\s*=\s*([\w.]+)\((.*)$")
HEX = re.compile(r"[0-9a-fA-F]{6,}")
DIGITS = re.compile(r"\d+")


def norm_str(v):
    v = v.strip()
    if len(v) >= 2 and v[0] in "'\"" and v[-1] == v[0]:
        v = v[1:-1]
    v = HEX.sub("#", v)
    v = DIGITS.sub("#", v)
    return v[:80]


def parse_trace(text):
    """-> dict(sigs {sig: first_index}, chain [sigs in order], payload str or None, n)."""
    sigs, order = {}, 0
    cur, arg_seen = None, False
    last_str, last_global_anchor = None, None
    chain, payload = [], None

    def add(s):
        nonlocal order
        if s not in sigs:
            sigs[s] = order
        order += 1

    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw[0] not in " \t":
            cur, arg_seen = raw.strip(), False
            continue
        r = REDUCE_CALL.match(raw)
        if r:
            nm = r.group(1)
            s = "CALL:" + nm
            add(s)
            if nm.split(".")[-1] in ANCHOR_CALLS:
                for c in (last_global_anchor, last_str, s):
                    if c and c not in chain:
                        chain.append(c)
                if payload is None:
                    payload = r.group(2)[:400]
            continue
        if arg_seen:
            continue
        if cur in ("GLOBAL", "STACK_GLOBAL"):
            m = FROM.search(raw)
            p = PUSHED.match(raw)
            tok = None
            if m:
                tok = m.group(1) + "." + m.group(2)
            elif p and cur == "GLOBAL":
                tok = p.group(1).strip()
            if tok:
                s = "GLOBAL:" + tok
                add(s)
                if tok.split(".")[-1] in ANCHOR_CALLS:
                    last_global_anchor = s
            arg_seen = True
        elif cur in STR_OPS:
            p = PUSHED.match(raw)
            if p:
                last_str = "STR:" + norm_str(p.group(1))
                add(last_str)
            arg_seen = True
    return {"sigs": sigs, "chain": chain, "payload": payload, "n": max(order, 1)}


def iter_traces(path):
    with tarfile.open(os.path.expanduser(path), "r:*") as tf:
        for m in tf:
            if m.isfile() and m.name.endswith(".trace.txt") and not os.path.basename(m.name).startswith("._"):
                f = tf.extractfile(m)
                if f is not None:
                    yield m.name, f.read().decode("utf-8", errors="replace")


def parse_set(path, label):
    out, t0 = [], time.time()
    for i, (name, text) in enumerate(iter_traces(path), 1):
        d = parse_trace(text)
        d["name"] = name
        out.append(d)
        if i % 250 == 0:
            print("  %s: %d files (%ds)" % (label, i, time.time() - t0), file=sys.stderr)
    if not out:
        sys.exit("ERROR: no *.trace.txt files found in %s" % path)
    print("%s: %d traces" % (label, len(out)), file=sys.stderr)
    return out


def model_of(name):
    parts = name.split("/")
    return parts[-2] if len(parts) >= 2 else parts[-1]


# ---------------------------------------------------------------- payload groups and API coverage
API_PATTERNS = {
    "exec": r"(?<![\w.])exec\(",
    "eval": r"(?<![\w.'])eval\((?!\))",
    "compile": r"(?<![\w.])compile\(",
    "getattr": r"(?<![\w.])getattr\(",
    "os.system": r"\bos\.system\b",
    "posix.system": r"\bposix\.system\b",
    "nt.system": r"\bnt\.system\b",
    "os.popen": r"\b(?:os|posix)\.popen\b",
    "runpy._run_code": r"\brunpy\._run_code\b",
    "webbrowser.open": r"\bwebbrowser\.open\b",
    "Keras.Lambda": r"\bLambda\b",
}
OPCODE_NAMES = {"exec": {"exec"}, "eval": {"eval", "compile"}, "compile": {"compile"}, "getattr": {"getattr"},
                "os.system": {"system"}, "posix.system": {"system"}, "nt.system": {"system"},
                "os.popen": {"popen"}, "runpy._run_code": {"_run_code"}, "webbrowser.open": {"open"},
                "Keras.Lambda": {"Lambda"}}
BEHAVIOUR = [("reverse shell", r"pty|dup2|socket\.socket|RHOST"), ("network fetch / exfil", r"urllib|requests|http|pastebin|pipedream"),
             ("browser launch", r"webbrowser"), ("shell command", r"system\(|popen|subprocess"),
             ("file write", r"open\(|\.write\("), ("print only", r"print\(")]


def unesc(p):
    """The trace shows strings as repr(): a newline is the two characters backslash-n. Turn those into spaces."""
    return re.sub(r"\\[ntr]", " ", p or "")


def behaviour(p):
    p = unesc(p)
    tags = [n for n, rx in BEHAVIOUR if re.search(rx, p or "")]
    return "; ".join(tags[:3]) if tags else "other"


def group_key(payload):
    return hashlib.md5((payload or "(none)")[:120].encode()).hexdigest()[:8]


def part_payloads(inj, out_dir):
    groups = collections.defaultdict(list)
    for d in inj:
        d["group"] = group_key(d["payload"])
        groups[d["group"]].append(d)
    rows = []
    for g, ds in sorted(groups.items(), key=lambda x: -len(x[1])):
        p = unesc(ds[0]["payload"])
        apis = [a for a, rx in API_PATTERNS.items() if re.search(rx, p)]
        rows.append([g, len(ds), "; ".join(apis), behaviour(p), p[:160].replace("\n", "\\n"),
                     "; ".join(model_of(x["name"]) for x in ds[:3])])
    with open(os.path.join(out_dir, "static_payload_groups.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["group_id", "files", "apis_inside_payload_string", "behaviour", "payload_preview", "example_models"])
        w.writerows(rows)
    with open(os.path.join(out_dir, "static_model_names.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model_folder", "group_id", "behaviour", "payload_preview"])
        for d in inj:
            w.writerow([model_of(d["name"]), d["group"], behaviour(d["payload"]), (d["payload"] or "")[:80].replace("\n", "\\n")])
    print("payload groups: %d (files %d); see static_payload_groups.csv" % (len(groups), len(inj)), file=sys.stderr)
    return groups


def part_coverage(inj, malhug_csv, out_dir):
    seen_op, seen_str = collections.Counter(), collections.Counter()
    for d in inj:
        glob = {s.split(":", 1)[1].split(".")[-1] for s in d["sigs"] if s.startswith("GLOBAL:")}
        p = unesc(d["payload"])
        for a in API_PATTERNS:
            if OPCODE_NAMES[a] & glob and a in ("exec", "eval", "compile", "getattr", "Keras.Lambda", "runpy._run_code"):
                seen_op[a] += 1
            if a != "exec" and re.search(API_PATTERNS[a], p):
                seen_str[a] += 1
    rows = []
    if malhug_csv and os.path.exists(os.path.expanduser(malhug_csv)):
        with open(os.path.expanduser(malhug_csv), newline="", encoding="utf-8", errors="replace") as fh:
            for r in csv.DictReader(fh):
                apis = [a.strip() for a in (r.get("libraries_and_apis") or "").split(",") if a.strip()]
                if apis:
                    rows.append((r.get("model_id/dataset_id", "").strip(), apis))
    testable = {a for a in API_PATTERNS if seen_op[a] or seen_str[a]}
    per_api = collections.Counter(a for _, apis in rows for a in set(apis))
    L = ["MalHug APIs vs this injected set (%d files)" % len(inj),
         "  %-18s %12s %12s %14s" % ("API", "MalHug models", "as opcode", "in payload str")]
    for a in sorted(API_PATTERNS, key=lambda x: -per_api[x]):
        L.append("  %-18s %12d %12d %14d" % (a, per_api[a], seen_op[a] + (len(inj) if a == "exec" and seen_op[a] else 0) * 0, seen_str[a]))
    if rows:
        any_t = sum(1 for _, apis in rows if any(a in testable for a in apis))
        all_t = sum(1 for _, apis in rows if all(a in testable for a in apis))
        L += ["", "MalHug rows with an API: %d" % len(rows),
              "  rows whose APIs include at least one testable here : %d" % any_t,
              "  rows whose APIs are ALL testable here              : %d" % all_t,
              "  testable APIs: " + ", ".join(sorted(testable)),
              "  NOT testable : " + ", ".join(sorted(set(API_PATTERNS) - testable))]
    open(os.path.join(out_dir, "static_api_coverage.txt"), "w").write("\n".join(L) + "\n")
    print("\n".join(L), file=sys.stderr)


# ---------------------------------------------------------------- fault localisation
KW = ["import", "http", "os.", "posix", "system", "socket", "open(", "exec", "eval", "print", "webbrowser",
      "subprocess", "write", "urllib", "pty"]


def feats(sig, first_idx, n, df, nb, with_api):
    kind = sig.split(":", 1)[0]
    body = sig.split(":", 1)[1]
    d = df.get(sig, 0) / nb
    f = [kind == "GLOBAL", kind == "CALL", kind == "STR", d, d == 0.0, len(body) ** 0.5, "\\n" in body or "\n" in body,
         body.count("(") + body.count(")"), first_idx / n]
    low = body.lower()
    f += [k in low for k in KW]
    if with_api:
        f.append(body.split(".")[-1] in ANCHOR_CALLS or any(a in body for a in ("exec(", "eval(", "system(")))
    return f


def chain_eval(rank, keys, chain):
    idx = {k: j for j, k in enumerate(keys)}
    cj = [idx[c] for c in chain if c in idx]
    if not cj:
        return None
    first = idx[chain[0]] if chain[0] in idx else cj[0]
    o = {"size": len(cj), "first_rank": rank[first], "any_rank": min(rank[j] for j in cj),
         "rprec": sum(1 for j in cj if rank[j] <= len(cj)) / len(cj)}
    for k in (1, 3, 5, 10):
        h = sum(1 for j in cj if rank[j] <= k)
        o["rec%d" % k] = h / len(cj)
        o["nrec%d" % k] = h / min(k, len(cj))
    return o


def agg(res):
    if not res:
        return ["  (none)"]
    P = lambda f: 100.0 * np.mean([f(r) for r in res])
    KS = (1, 3, 5, 10)
    L = ["  [with PBU - one correct starting point is enough]",
         "    first malicious call in top-k : " + "  ".join("top%d=%.1f%%" % (k, P(lambda r, k=k: r["first_rank"] <= k)) for k in KS)
         + "   meanRank=%.2f" % np.mean([r["first_rank"] for r in res]),
         "    ANY malicious call in top-k   : " + "  ".join("top%d=%.1f%%" % (k, P(lambda r, k=k: r["any_rank"] <= k)) for k in KS)
         + "   meanRank=%.2f" % np.mean([r["any_rank"] for r in res]),
         "  [without PBU - how much of the whole chain is found]",
         "    mean share of chain in top-k  : " + "  ".join("top%d=%.1f%%" % (k, P(lambda r, k=k: r["rec%d" % k])) for k in KS),
         "    whole chain in top-k          : " + "  ".join("top%d=%.1f%%" % (k, P(lambda r, k=k: r["rec%d" % k] >= .999)) for k in KS),
         "    R-precision (size-normalised) : %.1f%%" % P(lambda r: r["rprec"]),
         "    share of best possible in top-3: %.1f%%" % P(lambda r: r["nrec3"])]
    return L


def sbfl_scores(ef, ep, F, P):
    """Tarantula, Ochiai and D* (ef/ep = failing/passing runs containing the token; F/P = number of failing/passing runs)."""
    ef = np.asarray(ef, dtype=float); ep = np.asarray(ep, dtype=float)
    nf = F - ef
    ta, tb = ef / max(F, 1), ep / max(P, 1)
    with np.errstate(divide="ignore", invalid="ignore"):
        tar = np.where(ta + tb > 0, ta / (ta + tb), 0.0)
        och = np.where(ef + ep > 0, ef / np.sqrt(max(F, 1) * (ef + ep)), 0.0)
        dst = np.where(ep + nf > 0, ef ** 2 / (ep + nf), ef ** 2 * 1e6)
    return {"Tarantula": tar, "Ochiai": och, "DStar2": dst}


SBFL_NAMES = ("SBFL single failing run", "SBFL pooled failing runs", "SBFL same-payload failing runs")


def part_fl(inj, ben, out_dir, a):
    global np
    try:
        import numpy as np
        from scipy.stats import rankdata
        from sklearn.metrics import roc_auc_score
        from sklearn.model_selection import GroupKFold
        from sklearn.tree import DecisionTreeClassifier, export_text
    except ImportError as e:
        sys.exit("part 3 needs numpy/scipy/scikit-learn (%s). pip install --user numpy scipy scikit-learn, or use --no-fl" % e)
    rng = np.random.RandomState(0)
    ntr = int(len(ben) * 0.7)
    btrain, btest = ben[:ntr], ben[ntr:]
    df = collections.Counter(s for d in btrain for s in d["sigs"])
    nb = max(len(btrain), 1)
    lab = [d for d in inj if d["chain"]]
    groups = np.array([d["group"] for d in lab])
    print("FL: %d injected traces with a chain, %d groups, benign train %d / test %d"
          % (len(lab), len(set(groups)), len(btrain), len(btest)), file=sys.stderr)

    def matrix(d, with_api):
        keys = list(d["sigs"])
        X = np.array([feats(s, d["sigs"][s], d["n"], df, nb, with_api) for s in keys], dtype=np.float32)
        if a.no_position:
            X[:, 8] = 0.0          # hide where in the file the token sits (injected code is often at the very start)
        return X, keys

    def train_xy(ds, with_api):
        Xs, ys = [], []
        for d in ds:
            X, keys = matrix(d, with_api)
            y = np.array([1 if k in d["chain"] else 0 for k in keys])
            neg = np.where(y == 0)[0]
            if len(neg) > a.neg_cap:
                neg = rng.choice(neg, a.neg_cap, replace=False)
            sel = np.concatenate([np.where(y == 1)[0], neg])
            Xs.append(X[sel]); ys.append(y[sel])
        return np.vstack(Xs), np.concatenate(ys)

    def clf_new():
        return DecisionTreeClassifier(max_depth=a.depth, min_samples_leaf=a.min_leaf, class_weight="balanced", random_state=0)

    report = ["STATIC FAULT LOCALISATION - decision tree on opcode-trace tokens",
              "injected traces: %d (payload groups: %d)   benign traces: %d train / %d test"
              % (len(lab), len(set(groups)), len(btrain), len(btest)),
              "candidates per trace: median %d, max %d" % (np.median([len(d["sigs"]) for d in lab]), max(len(d["sigs"]) for d in lab)),
              "chain = GLOBAL <api> + the payload string + the REDUCE call   (sizes: %s)"
              % dict(collections.Counter(len(d["chain"]) for d in lab)),
              "Candidate tokens: every distinct GLOBAL import, REDUCE call and pushed string (digits/hex collapsed).",
              "5-fold CV by payload group: test payloads are UNSEEN.", ""]
    rows = []
    summary = []
    sbfl_res = collections.defaultdict(list)
    gcount, gsize = collections.defaultdict(collections.Counter), collections.Counter()
    for d in lab:
        gsize[d["group"]] += 1
        gcount[d["group"]].update(d["sigs"].keys())
    for name, with_api in (("tree (no API-name feature)", False), ("tree (+ known-dangerous-API feature)", True)):
        res_t, res_b, auc_s, auc_l = [], [], [], []
        for fold, (tr, te) in enumerate(GroupKFold(n_splits=min(a.folds, len(set(groups)))).split(np.zeros(len(lab)), groups=groups), 1):
            fcount = collections.Counter(sg for i in tr for sg in lab[i]["sigs"])
            Xtr, ytr = train_xy([lab[i] for i in tr], with_api)
            clf = clf_new().fit(Xtr, ytr)
            for i in te:
                d = lab[i]
                X, keys = matrix(d, with_api)
                sc = clf.predict_proba(X)[:, 1] + 1e-4 * (1 - X[:, 3]) - 1e-8 * X[:, 8]
                base = (1.0 - X[:, 3]) - 1e-8 * X[:, 8]
                rt = rankdata(-sc, method="average")
                rb = rankdata(-(1.0 - X[:, 3]), method="average")        # rarest-first, ties share the average rank
                ct, cb = chain_eval(rt, keys, d["chain"]), chain_eval(rb, keys, d["chain"])
                if with_api is False:
                    ep_v = np.array([df.get(k, 0) for k in keys], dtype=float)
                    rk = lambda v: rankdata(-np.asarray(v, dtype=float), method="average")
                    for vi, (ef_v, F_v) in enumerate(((np.ones(len(keys)), 1),
                                                      (np.array([fcount.get(k, 0) + 1 for k in keys], dtype=float), len(tr) + 1),
                                                      (np.array([gcount[d["group"]].get(k, 0) for k in keys], dtype=float), gsize[d["group"]]))):
                        for fm, v in sbfl_scores(ef_v, ep_v, F_v, nb).items():
                            ce = chain_eval(rk(v), keys, d["chain"])
                            if ce:
                                sbfl_res["%s | %s" % (SBFL_NAMES[vi], fm)].append(ce)
                if ct: res_t.append(ct)
                if cb: res_b.append(cb)
                if with_api is False:
                    rows.append([os.path.basename(os.path.dirname(d["name"])), d["group"], len(keys), ct["size"] if ct else 0,
                                 "%.1f" % ct["first_rank"] if ct else "", "%.1f" % cb["first_rank"] if cb else ""])
                auc_s.append(float(sc.max())); auc_l.append(1)
            for d in btest[:300]:
                X, keys = matrix(d, with_api)
                if len(keys):
                    auc_s.append(float((clf.predict_proba(X)[:, 1] + 1e-4 * (1 - X[:, 3])).max())); auc_l.append(0)
        report += ["[%s]" % name, "  decision tree:"] + agg(res_t) + ["  rarest-first baseline (ties share the average rank):"] + agg(res_b)
        report.append("  detection AUC (injected vs held-out benign traces): %.3f" % roc_auc_score(auc_l, auc_s))
        report.append("")
        summary.append((name, res_t))
        if with_api is False:
            summary.append(("rarest-first baseline", res_b))
    report += ["SBFL (passing runs = benign train traces)"]
    for nm, res in sorted(sbfl_res.items()):
        report.append("[%s]" % nm)
        report += agg(res)
    report += ["SUMMARY", "  %-40s %7s %7s | %7s %7s | %8s | %6s" % ("approach", "1st@1", "1st@3", "any@1", "any@3", "share@3", "Rprec")]
    for nm, res in summary:
        P = lambda f: 100.0 * np.mean([f(r) for r in res])
        report.append("  %-40s %6.1f%% %6.1f%% | %6.1f%% %6.1f%% | %7.1f%% | %5.1f%%" % (
            nm, P(lambda r: r["first_rank"] <= 1), P(lambda r: r["first_rank"] <= 3), P(lambda r: r["any_rank"] <= 1),
            P(lambda r: r["any_rank"] <= 3), P(lambda r: r["rec3"]), P(lambda r: r["rprec"])))
    for nm, res in sorted(sbfl_res.items()):
        if nm.startswith(SBFL_NAMES[0]) and not nm.endswith("Ochiai"):
            continue
        P = lambda f: 100.0 * np.mean([f(r) for r in res])
        report.append("  %-40s %6.1f%% %6.1f%% | %6.1f%% %6.1f%% | %7.1f%% | %5.1f%%" % (
            nm.replace(" | Ochiai", " (Ochiai)") if nm.startswith(SBFL_NAMES[0]) else nm,
            P(lambda r: r["first_rank"] <= 1), P(lambda r: r["first_rank"] <= 3), P(lambda r: r["any_rank"] <= 1),
            P(lambda r: r["any_rank"] <= 3), P(lambda r: r["rec3"]), P(lambda r: r["rprec"])))
    Xa, ya = train_xy(lab, False)
    final = clf_new().fit(Xa, ya)
    names = ["is_global", "is_call", "is_str", "df_benign", "never_in_benign", "sqrt_len", "has_newline", "n_parens", "rel_pos"] + ["kw_" + k for k in KW]
    report += ["", "Final tree rules (no API-name feature, trained on all payload groups):", export_text(final, feature_names=names, max_depth=a.depth)]
    open(os.path.join(out_dir, "static_fl_report.txt"), "w").write("\n".join(report) + "\n")
    with open(os.path.join(out_dir, "static_fl_per_file.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model_folder", "group_id", "n_candidates", "chain_size", "first_rank_tree", "first_rank_rarest_first"])
        w.writerows(rows)
    print("\n".join(report))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--injected", required=True)
    ap.add_argument("--benign", help="benign static traces tar.gz (e.g. /home/dischad/static-traces-3k.tar.gz)")
    ap.add_argument("--malhug-csv")
    ap.add_argument("--out-dir", default="static_out")
    ap.add_argument("--no-fl", action="store_true")
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--depth", type=int, default=5)
    ap.add_argument("--min-leaf", type=int, default=5)
    ap.add_argument("--neg-cap", type=int, default=400, help="max negatives per trace used for training")
    ap.add_argument("--reparse", action="store_true")
    ap.add_argument("--no-position", action="store_true",
                    help="hide the token's position in the file from the tree (tie-breaks also ignore position)")
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    cache = os.path.join(a.out_dir, "parsed_cache.pkl")
    if os.path.exists(cache) and not a.reparse:
        inj, ben = pickle.load(open(cache, "rb"))
        print("using cached parse", cache, file=sys.stderr)
    else:
        inj = parse_set(a.injected, "injected")
        ben = parse_set(a.benign, "benign") if a.benign else []
        pickle.dump((inj, ben), open(cache, "wb"))
    part_payloads(inj, a.out_dir)
    part_coverage(inj, a.malhug_csv, a.out_dir)
    if a.no_fl:
        return
    if not ben:
        sys.exit("part 3 needs --benign")
    part_fl(inj, ben, a.out_dir, a)


if __name__ == "__main__":
    main()
