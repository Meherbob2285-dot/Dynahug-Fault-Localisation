#!/usr/bin/env python3
"""
fl_tree.py - decision-tree fault localisation for strace logs.

GOAL: given a log with tens of thousands of syscalls, rank the "behaviours"
(distinct suspicious syscall signatures) so the malicious one comes first.

DESIGN (avoids circular labels)
  * Unit of learning = one distinct suspicious syscall signature inside one log
    (execve, connect, DNS sendmmsg, file-writing openat, write to stdout/stderr,
    unlink/rename/mkdir/chmod/kill/ptrace). Same normalisation as verify_dynamic_gt.py.
  * Label = "this signature is the ground-truth smoking gun" (from the GT sheet).
    Negatives = every other candidate signature in the SAME log, so run-harness
    differences between injected and clean runs cannot be learned as "malicious".
  * Features describe the behaviour, never the model name: how rare the signature
    is in the CLEAN training logs (the SBFL-style spectrum), syscall type,
    "sh -c", argv length, connect port / private IP, keywords, position in the log...
  * Evaluation = GroupKFold over payload groups, so the held-out payloads are
    UNSEEN. Also reports a "rarest-first" baseline and log-level detection AUC
    against the clean test_set.

COMMANDS
  python3 fl_tree.py run  --gt GT.xlsx --injected DIR --clean-train DIR --clean-test DIR --out-dir fl_out
  python3 fl_tree.py rank --model fl_out/model.pkl --log SOME_logs.log --top 15

Needs: pip3 install scikit-learn numpy
Read-only: only text strace logs are opened; nothing is executed.
"""
import argparse, collections, csv, math, os, pickle, re, sys, time
from multiprocessing import Pool

import numpy as np
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score
from scipy.stats import rankdata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_dynamic_gt import LINE_RE, STR_RE, FD_RE, make_key, compare, load_gt  # noqa

GENERIC_GT = {"mkiani/gpt2-runpy", "omershelef/mytest-omer"}
CAND_CALLS = {"execve", "execveat", "connect", "bind", "sendto", "sendmmsg", "unlink",
              "unlinkat", "rename", "renameat", "mkdir", "mkdirat", "chmod", "fchmodat",
              "symlink", "ptrace", "kill", "openat", "open", "write", "pwrite64"}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
NAME_GROUPS = ["execve", "connect", "openat", "sendmmsg", "write", "other"]
KEYWORDS = ["http", "curl", "wget", "nc ", "bash", "/bin/sh", "python", "passwd", "/etc/",
            "/tmp/", "/root/", ".ssh", ".aws", "whoami", "echo", "touch", "rm ", "chmod",
            "base64", "eval", "exec"]


# --------------------------------------------------------------- signatures
def cand_sig(name, args):
    """Normalised signature of a candidate syscall line, or None."""
    if name in ("openat", "open"):
        if not any(f in args for f in WRITE_FLAGS):
            return None
    elif name in ("write", "pwrite64"):
        fm = FD_RE.match(args)
        if not fm or fm.group(1) not in ("1", "2"):
            return None
        strings = STR_RE.findall(args)
        if not strings:
            return None
        return ("write fd%s ¦ %s" % (fm.group(1), strings[0][:60]))[:160]
    elif name not in CAND_CALLS:
        return None
    extras, anchor = make_key(name, args)
    if name in ("connect", "bind", "sendto") and not extras and not anchor:
        return None
    if name in ("execve", "execveat"):
        parts = anchor.split("\x00")
        parts[0] = os.path.basename(parts[0])      # /usr/bin/sh, /bin/sh, /usr/local/bin/sh -> sh
        anchor = "\x00".join(parts)
    txt = extras + " | " + anchor.replace("\x00", " ¦ ")
    txt = re.sub(r"[0-9a-f]{6,}", "#", txt)
    txt = re.sub(r"/tmp/[A-Za-z0-9_]{8}\b", "/tmp/<r8>", txt)
    txt = re.sub(r"(--repo_name ¦ )[^¦]*", r"\1<repo>", txt)
    txt = re.sub(r"(--pkl_file ¦ )[^¦]*", r"\1<pkl>", txt)
    return (name + " " + txt)[:200]


def head_of(sig):
    return sig.split("¦")[0][:90]


# --------------------------------------------------------------- scanning
_GT_INDEX = {}
_GT_NAMES = set()
_WANT_CHAIN = False
CLONE_RE = re.compile(r"(?:\b(?:clone3?|fork|vfork)\(|<\.\.\. (?:clone3?|fork|vfork) resumed>)")
RET_RE = re.compile(r"=\s*(\d+)\s*$")
PID_RE = re.compile(r"^(?:\[pid\s+)?(\d+)")


def _init_worker(entries, want_chain=False):
    global _GT_INDEX, _GT_NAMES, _WANT_CHAIN
    _WANT_CHAIN = want_chain
    _GT_INDEX = collections.defaultdict(list)
    _GT_NAMES = set()
    for gi, e in enumerate(entries):
        if e["model"] in GENERIC_GT:
            continue
        _GT_NAMES.add(e["syscall"])
        _GT_INDEX[(e["syscall"], e["extras"], e["anchor"][:8])].append((gi, e))


def prog_of(sig):
    try:
        return sig.split("|", 1)[1].strip().split(" ¦")[0].strip()
    except IndexError:
        return ""


def build_chain(gt_pid, gt_ln, gt_sg, gt_is_exec, events, parent, execs):
    """Malicious call chain = candidate syscalls of the process subtree the payload spawned.
    Climb from the GT process to the first child of the python harness, then take that
    subtree. For an in-process payload (write/connect from python itself) take the GT call
    plus processes it spawned afterwards."""
    def prog_at(pid, ln):
        p = ""
        for l, pr in execs.get(pid, ()):
            if l <= ln:
                p = pr
        return p
    kids = collections.defaultdict(list)
    for c, (p, ln) in parent.items():
        kids[p].append((c, ln))
    root = gt_pid
    if gt_is_exec:
        while root in parent:
            p, cln = parent[root]
            if prog_at(p, cln).startswith("python"):
                break
            root = p
        start = parent[root][1] if root in parent else gt_ln
    else:
        start = gt_ln
    members, stack = {root}, [root]
    while stack:
        p = stack.pop()
        for c, ln in kids.get(p, ()):
            if ln >= start and c not in members:
                members.add(c); stack.append(c)
    first = {}
    for ln, pid, sg in events:
        ok = (ln >= start and pid in members and (pid != root or gt_is_exec)) or (ln == gt_ln and pid == gt_pid)
        if ok and (sg not in first or ln < first[sg]):
            first[sg] = ln
    first.setdefault(gt_sg, gt_ln)
    return {"first": first, "size_raw": len(first), "root": root}


def scan_log(path):
    sigs, gt_sigs, gt_models, n = {}, set(), set(), 0
    events, parent, execs, gt_hit = [], {}, collections.defaultdict(list), None
    want = _WANT_CHAIN
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln, line in enumerate(f, 1):
            n = ln
            if want and ("clone" in line or "fork" in line) and CLONE_RE.search(line):
                pm, rm = PID_RE.match(line), RET_RE.search(line)
                if pm and rm:
                    parent[rm.group(1)] = (pm.group(1), ln)
            m = LINE_RE.match(line)
            if not m:
                continue
            name, args = m.group(3), m.group(4)
            sg = None
            if name in CAND_CALLS:
                sg = cand_sig(name, args)
                if sg:
                    d = sigs.get(sg)
                    if d is None:
                        sigs[sg] = [ln, 1]
                    else:
                        d[1] += 1
                    if want:
                        pid = m.group(1) or m.group(2) or "0"
                        if len(events) < 60000:
                            events.append((ln, pid, sg))
                        if name in ("execve", "execveat"):
                            execs[pid].append((ln, prog_of(sg)))
            if name in _GT_NAMES:
                extras, anchor = make_key(name, args)
                for gi, e in _GT_INDEX.get((name, extras, anchor[:8]), ()):
                    if compare(anchor, e["anchor"]):
                        gt_models.add(e["model"])
                        if sg:
                            gt_sigs.add(sg)
                            if gt_hit is None:
                                gt_hit = (m.group(1) or m.group(2) or "0", ln, sg, name in ("execve", "execveat"))
    chain = None
    if want and gt_hit:
        chain = build_chain(gt_hit[0], gt_hit[1], gt_hit[2], gt_hit[3], events, parent, execs)
    return path, n, sigs, gt_sigs, gt_models, chain


def list_logs(root):
    out = []
    for dp, _, fs in os.walk(root):
        for f in fs:
            low = f.lower()
            if low.startswith("._") or low.endswith("_count.log") or not low.endswith(".log"):
                continue
            out.append(os.path.join(dp, f))
    return sorted(out)


def scan_set(root, entries, workers, label, want_chain=False):
    paths = list_logs(root)
    print("%s: %d logs under %s" % (label, len(paths), root), file=sys.stderr)
    if not paths:
        sys.exit("ERROR: no *_logs.log files found under %s  (check the folder name for typos)" % root)
    res = []
    t0 = time.time()
    with Pool(workers, initializer=_init_worker, initargs=(entries, want_chain)) as p:
        for i, r in enumerate(p.imap_unordered(scan_log, paths, chunksize=4), 1):
            res.append(r)
            if i % 250 == 0:
                print("  %s: %d/%d  (%.0fs)" % (label, i, len(paths), time.time() - t0), file=sys.stderr)
    res.sort(key=lambda r: r[0])
    return res


# --------------------------------------------------------------- features
FEATURES = (["is_" + g for g in NAME_GROUPS] +
            ["df_inj", "df_full", "df_head", "never_in_clean", "rel_pos", "log_count",
             "sh_c", "n_fields", "sig_len", "port", "port_443", "port_53", "ipv6", "private_ip",
             "fd_is_2", "write_len"] + ["kw_" + k.strip() for k in KEYWORDS])
PORT_RE = re.compile(r"^connect (?:unix:[^ ]*|\[?[0-9a-fA-F:.]+\]?):(\d+) \|")
IP_RE = re.compile(r"^connect ([0-9.]+):\d+ \|")


def features(sig, info, n_lines, tables, dinj=0.0):
    df_full, df_head, N = tables
    name = sig.split(" ", 1)[0]
    grp = name if name in NAME_GROUPS else ("write" if name == "pwrite64" else
                                            "openat" if name == "open" else "other")
    row = [1.0 if grp == g else 0.0 for g in NAME_GROUPS]
    f = df_full.get(sig, 0) / N
    h = df_head.get(head_of(sig), 0) / N
    low = sig.lower()
    port, ipv6, priv = 0, 0.0, 0.0
    if name == "connect":
        pm = PORT_RE.match(sig)
        port = int(pm.group(1)) if pm else 0
        ipv6 = 1.0 if ":" in sig.split(" ", 2)[1].rsplit(":", 1)[0] else 0.0
        im = IP_RE.match(sig)
        if im:
            ip = im.group(1)
            a = ip.split(".")
            priv = 1.0 if (ip.startswith(("10.", "127.", "192.168.")) or
                           (a[0] == "172" and 16 <= int(a[1]) <= 31)) else 0.0
    row += [dinj, f, h, 1.0 if f == 0 else 0.0, info[0] / max(n_lines, 1), math.log1p(info[1]),
            1.0 if (" ¦ -c ¦" in sig or "¦ sh ¦ -c" in sig) else 0.0,
            sig.count("¦") + 1, len(sig), port, 1.0 if port == 443 else 0.0,
            1.0 if port == 53 else 0.0, ipv6, priv,
            1.0 if sig.startswith("write fd2") else 0.0,
            len(sig) if name in ("write", "pwrite64") else 0]
    row += [1.0 if k in low else 0.0 for k in KEYWORDS]
    return row


def clean_tables(clean_train):
    df_full, df_head = collections.Counter(), collections.Counter()
    for rec in clean_train:
        sigs = rec[2]
        for s in sigs:
            df_full[s] += 1
        for h in {head_of(s) for s in sigs}:
            df_head[h] += 1
    return df_full, df_head, max(len(clean_train), 1)


def inj_tables(logs, group_of, skip=None):
    """Spectrum of the injected runs: in how many injected logs does each signature occur?
    skip: {log path: set of signatures to leave out}. Used for the 'non-chain' spectrum: a call that is part of the
    malicious chain in another log (e.g. a browser launch) is not harness noise there, so it is not counted."""
    allc, byg, size = collections.Counter(), collections.defaultdict(collections.Counter), collections.Counter()
    for r in logs:
        g = group_of[r[0]]
        size[g] += 1
        for sg in r[2]:
            if skip and sg in skip.get(r[0], ()):
                continue
            allc[sg] += 1
            byg[g][sg] += 1
    return allc, byg, size, len(logs)


def dinj_of(sig, inj, group):
    """Fraction of OTHER-payload injected logs containing sig (group=None: all logs)."""
    allc, byg, size, N = inj
    if group is None:
        return allc.get(sig, 0) / max(N, 1)
    n = N - size.get(group, 0)
    return (allc.get(sig, 0) - byg[group].get(sig, 0)) / max(n, 1)


def build_matrix(log_rec, tables, inj=None, group=None):
    """-> (X, sig_list) for every candidate in one log."""
    n, sigs = log_rec[1], log_rec[2]
    keys = list(sigs)
    X = [features(s, sigs[s], n, tables, dinj_of(s, inj, group) if inj else 0.0) for s in keys]
    return np.array(X, dtype=float).reshape(len(keys), len(FEATURES)), keys


# --------------------------------------------------------------- metrics
def avg_rank(scores, idx):
    s = scores[idx]
    higher = int((scores > s).sum())
    equal = int((scores == s).sum()) - 1
    return 1 + higher + equal / 2.0


def summarize(ranks, ncands):
    r = np.array(ranks, dtype=float)
    if not len(r):
        return {}
    return {"logs": len(r), "top1": float((r <= 1.0).mean()), "top3": float((r <= 3.0).mean()),
            "top5": float((r <= 5.0).mean()), "top10": float((r <= 10.0).mean()),
            "mean_rank": float(r.mean()), "median_rank": float(np.median(r)),
            "MRR": float((1.0 / r).mean()),
            "exam_pct": float(100.0 * (r / np.array(ncands, dtype=float)).mean())}


def fmt(d):
    return ("logs=%(logs)d  top1=%(top1).1f%%  top3=%(top3).1f%%  top5=%(top5).1f%%  top10=%(top10).1f%%  "
            "meanRank=%(mean_rank).1f  medianRank=%(median_rank).1f  MRR=%(MRR).3f  "
            "avg%%candidatesInspected=%(exam_pct).1f%%") % {
        **d, "top1": 100 * d["top1"], "top3": 100 * d["top3"], "top5": 100 * d["top5"], "top10": 100 * d["top10"]}


# --------------------------------------------------------------- main run
def tb(proba, m):
    """tie-break equal tree scores: rarer in clean logs, rarer in other injected logs, earlier in the log"""
    return (proba + 1e-4 * (1.0 - m[:, FEATURES.index("df_full")]) + 1e-6 * (1.0 - m[:, FEATURES.index("df_inj")])
            - 1e-8 * m[:, FEATURES.index("rel_pos")])


KS = (1, 3, 5, 10)


def chain_eval(sc, keys, chain_first, is_rank=False):
    """Both of Ezekiel's settings for one log. chain_first: {sig: first line number in the chain}.
    sc = scores (higher = more suspicious), or ready-made ranks (1 = most suspicious, ties averaged) when is_rank=True."""
    if is_rank:
        rank = np.asarray(sc, dtype=float)
    else:
        order = np.argsort(-sc, kind="stable")
        rank = np.empty(len(keys), dtype=int)
        rank[order] = np.arange(1, len(keys) + 1)
    idx = {k: j for j, k in enumerate(keys)}
    cj = [idx[k] for k in chain_first if k in idx]
    if not cj:
        return None
    first_sig = min((k for k in chain_first if k in idx), key=lambda k: chain_first[k])
    out = {"size": len(cj), "first_rank": int(rank[idx[first_sig]]), "any_rank": int(min(rank[j] for j in cj))}
    for k in KS:
        hits = sum(1 for j in cj if rank[j] <= k)
        out["rec%d" % k] = hits / len(cj)
        out["nrec%d" % k] = hits / min(k, len(cj))          # share of the best possible (ceiling = 1)
        out["prec%d" % k] = hits / k
    out["rprec"] = sum(1 for j in cj if rank[j] <= len(cj)) / len(cj)   # R-precision: chain calls within top-|chain|
    return out


def agg_chain(res):
    if not res:
        return ["  (no chain labels)"]
    L = []
    def pct(f):
        return 100.0 * np.mean([f(r) for r in res])
    L.append("  [with PBU assumption - one correct starting point is enough]")
    L.append("    first malicious call in top-k : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["first_rank"] <= k)) for k in KS)
             + "   meanRank=%.2f" % np.mean([r["first_rank"] for r in res]))
    L.append("    ANY malicious call in top-k   : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["any_rank"] <= k)) for k in KS)
             + "   meanRank=%.2f" % np.mean([r["any_rank"] for r in res]))
    L.append("  [without PBU assumption - how much of the whole chain is found in the top-k]")
    L.append("    mean share of chain found     : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["rec%d" % k])) for k in KS))
    L.append("    whole chain found in top-k    : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["rec%d" % k] >= 0.999)) for k in KS))
    L.append("    size-normalised (1.0 = best any ranker could do for that chain size):")
    L.append("      R-precision (chain calls within top-|chain|) : %.1f%%" % pct(lambda r: r["rprec"]))
    L.append("      share of best possible in top-k              : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["nrec%d" % k])) for k in KS))
    L.append("      precision@k (malicious calls among top-k)    : " + "  ".join("top%d=%.1f%%" % (k, pct(lambda r, k=k: r["prec%d" % k])) for k in KS))
    L.append("    by chain size (logs | share of chain in top-3 | top-5 | R-precision | best-possible share in top-3):")
    for lo, hi, nm in ((1, 1, "1 call"), (2, 3, "2-3 calls"), (4, 6, "4-6 calls"), (7, 999, "7+ calls")):
        sub = [r for r in res if lo <= r["size"] <= hi]
        if sub:
            L.append("      %-10s %4d logs | %.1f%% | %.1f%% | %.1f%% | %.1f%%" % (
                nm, len(sub), 100 * np.mean([r["rec3"] for r in sub]), 100 * np.mean([r["rec5"] for r in sub]),
                100 * np.mean([r["rprec"] for r in sub]), 100 * np.mean([r["nrec3"] for r in sub])))
    return L



# ------------------------------------------------------------------ SBFL (spectrum-based fault localisation)
def sbfl_scores(ef, ep, F, P):
    """Classic SBFL formulas. ef/ep: number of failing/passing runs that contain the event (arrays).
    F/P: number of failing/passing runs. Higher = more suspicious."""
    ef = np.asarray(ef, dtype=float); ep = np.asarray(ep, dtype=float)
    nf = F - ef
    tar_a = ef / max(F, 1)
    tar_b = ep / max(P, 1)
    with np.errstate(divide="ignore", invalid="ignore"):
        tarantula = np.where(tar_a + tar_b > 0, tar_a / (tar_a + tar_b), 0.0)
        ochiai = np.where(ef + ep > 0, ef / np.sqrt(max(F, 1) * (ef + ep)), 0.0)
        dstar = np.where(ep + nf > 0, ef ** 2 / (ep + nf), ef ** 2 * 1e6)      # D* with *=2; denominator 0 -> very large
    return {"Tarantula": tarantula, "Ochiai": ochiai, "DStar2": dstar}


SBFL_VARIANTS = (
    ("SBFL single failing run", "one failing run (the log itself) vs the clean-train logs; Tarantula, Ochiai and D* rank identically"),
    ("SBFL pooled failing runs", "failing runs = every injected log of the training payloads + this log (failures have different causes)"),
    ("SBFL same-payload failing runs", "failing runs = all injected logs of the same payload (oracle failure clustering)"),
)


def write_examples(path, examples):
    """examples.md: one worked/failed card per payload group, for the decision tree and each SBFL variant."""
    methods = ["Decision tree"] + [v[0] for v in SBFL_VARIANTS]
    by_group = collections.OrderedDict()
    for e in examples:
        by_group.setdefault(e["group"], e)                     # first log of each payload
    def verdict(e, m):
        rk = e["ranks"][m]
        idx = {k: j for j, k in enumerate(e["keys"])}
        cj = [idx[c] for c in e["chain"] if c in idx]
        if not cj:
            return "n/a", 0, 0
        first = min(e["chain"], key=lambda k: e["chain"][k])
        fr = rk[idx[first]] if first in idx else rk[cj[0]]
        any_r = min(rk[j] for j in cj)
        ok = fr <= 1
        return ("WORKED" if ok else ("PARTLY (a chain call is in the top 3)" if any_r <= 3 else "FAILED")), fr, any_r
    L = ["# Fault-localisation examples: when it worked and when it did not", "",
         "One representative log per payload group. A method WORKED when the first malicious call is ranked first; PARTLY when only a later chain call reaches the top 3; FAILED otherwise.",
         "Marks: `*` = call in the malicious chain, `>` = the labelled ground-truth line.", ""]
    summ = {m: collections.defaultdict(list) for m in methods}
    for g, e in by_group.items():
        for m in methods:
            summ[m][verdict(e, m)[0]].append(g[:50])
    L += ["## Summary by payload group", "", "| Method | Worked | Partly | Failed |", "|---|---|---|---|"]
    for m in methods:
        L.append("| %s | %d | %d | %d |" % (m, len(summ[m]["WORKED"]), sum(len(v) for k, v in summ[m].items() if k.startswith("PARTLY")), len(summ[m]["FAILED"])))
    L.append("")
    for g, e in by_group.items():
        L += ["## " + g[:110].replace("\n", " "), "", "log: `%s`   candidates: %d   chain size: %d" % (e["log"], len(e["keys"]), len(e["chain"])), ""]
        order = sorted(e["chain"], key=lambda k: e["chain"][k])
        L.append("chain (in order): " + " -> ".join("`%s`" % c[:60] for c in order))
        L.append("")
        for m in methods:
            v, fr, any_r = verdict(e, m)
            rk = e["ranks"][m]
            top = sorted(range(len(e["keys"])), key=lambda j: rk[j])[:5]
            L.append("**%s: %s** (first call rank %.1f, best chain call rank %.1f)" % (m, v, fr, any_r))
            for j in top:
                k = e["keys"][j]
                mark = ("*" if k in e["chain"] else " ") + (">" if k in e["gt"] else " ")
                L.append("  %4.1f %s `%s`" % (rk[j], mark, k[:100]))
            L.append("")
    open(path, "w").write("\n".join(L) + "\n")

def cmd_run(a):
    os.makedirs(a.out_dir, exist_ok=True)
    cache = os.path.join(a.out_dir, "scan_cache.pkl")
    entries, _ = load_gt(a.gt)
    if os.path.exists(cache) and not a.rescan:
        print("using cached scan", cache, file=sys.stderr)
        inj, ctr, cte = pickle.load(open(cache, "rb"))
        if inj and len(inj[0]) < 6:
            sys.exit("cached scan predates chain support: re-run with --rescan")
    else:
        inj = scan_set(a.injected, entries, a.workers, "injected", want_chain=True)
        ctr = scan_set(a.clean_train, entries, a.workers, "clean-train")
        cte = scan_set(a.clean_test, entries, a.workers, "clean-test")
        pickle.dump((inj, ctr, cte), open(cache, "wb"))
    tables = clean_tables(ctr)
    df_full, _, Nclean = tables
    print("clean-train logs: %d, distinct signatures: %d" % (Nclean, len(df_full)), file=sys.stderr)

    lab = [r for r in inj if r[3]]
    group_of = {r[0]: "||".join(sorted(r[3])) for r in lab}
    groups = np.array([group_of[r[0]] for r in lab])
    # malicious call chain per log: process subtree of the payload, minus behaviour that is normal in clean runs
    chain_of = {}
    for r in lab:
        ch = r[5] if len(r) > 5 else None
        first = {}
        if ch:
            for sg, ln in ch["first"].items():
                if sg in r[3] or df_full.get(sg, 0) / Nclean <= a.chain_max_clean:
                    first[sg] = ln
        for sg in r[3]:
            first.setdefault(sg, r[2][sg][0])
        chain_of[r[0]] = first
    sizes = [len(v) for v in chain_of.values()]
    print("injected logs: %d; with a labelled GT line: %d; payload groups: %d; chain size median %d max %d"
          % (len(inj), len(lab), len(set(groups)), np.median(sizes), max(sizes)), file=sys.stderr)
    if len(set(groups)) < 3:
        sys.exit("need at least 3 payload groups with a labelled GT line")
    nfold = min(a.folds, len(set(groups)))
    all_cols = list(range(len(FEATURES)))
    no_inj_cols = [i for i, f in enumerate(FEATURES) if f != "df_inj"]

    def make_clf():
        return DecisionTreeClassifier(max_depth=a.depth, min_samples_leaf=a.min_leaf,
                                      class_weight="balanced", random_state=0)

    def pos_set(r):
        return set(chain_of[r[0]]) if a.label == "chain" else set(r[3])

    def train_xy(recs, inj_tab):
        X, y = [], []
        for r in recs:
            m, keys = build_matrix(r, tables, inj_tab, group_of[r[0]])
            X.append(m)
            ps = pos_set(r)
            y.extend(1 if k in ps else 0 for k in keys)
        return np.vstack(X), np.array(y)

    gcount, gsize = collections.defaultdict(collections.Counter), collections.Counter()
    for r in lab:
        gsize[group_of[r[0]]] += 1
        for sg in r[2]:
            gcount[group_of[r[0]]][sg] += 1
    fcounter, fsize = {}, {}
    rt_all = lambda v: rankdata(-np.asarray(v, dtype=float), method="average")
    sbfl_res = collections.defaultdict(list)       # "variant | formula" -> list of chain_eval dicts
    examples = []                                  # one record per held-out log (collected in the plain config)
    results = {}
    configs = [("clean-spectrum only", no_inj_cols, None),
               ("clean + injected spectrum (plain)", all_cols, None),
               ("clean + injected spectrum (non-chain)", all_cols, {r[0]: set(chain_of[r[0]]) for r in lab})]
    for name, cols, skip in configs:
        tr_rank, bs_rank, ncs, rows = [], [], [], []
        tied_hit, tied_size, chain_tree, chain_base = [], [], [], []
        per_group = collections.defaultdict(list)
        auc_s, auc_l = [], []
        for fold, (tr, te) in enumerate(GroupKFold(n_splits=nfold).split(np.zeros(len(lab)), groups=groups), 1):
            train = [lab[i] for i in tr]
            fcounter[fold] = collections.Counter(sg for r in train for sg in r[2])
            fsize[fold] = len(train)
            itab = inj_tables(train, group_of, skip)
            Xtr, ytr = train_xy(train, itab)
            clf = make_clf().fit(Xtr[:, cols], ytr)
            for i in te:
                r = lab[i]
                m, keys = build_matrix(r, tables, itab, None)       # held-out payload: unseen group
                pr = clf.predict_proba(m[:, cols])[:, 1]
                sc = tb(pr, m)
                top_set = pr >= pr.max() - 1e-12
                base = (1.0 - m[:, FEATURES.index("df_full")]) - 1e-8 * m[:, FEATURES.index("rel_pos")]
                pos = [j for j, k in enumerate(keys) if k in r[3]]
                a_t = min(avg_rank(sc, j) for j in pos)
                a_b = min(avg_rank(base, j) for j in pos)
                tr_rank.append(a_t); bs_rank.append(a_b); ncs.append(len(keys))
                tied_hit.append(1.0 if any(top_set[j] for j in pos) else 0.0); tied_size.append(int(top_set.sum()))
                per_group[group_of[r[0]]].append(a_t)
                ce_t = chain_eval(sc, keys, chain_of[r[0]])
                ce_b = chain_eval(base, keys, chain_of[r[0]])
                if ce_t: chain_tree.append(ce_t)
                if ce_b: chain_base.append(ce_b)
                if name == configs[1][0]:
                    ep_v = np.array([df_full.get(k, 0) for k in keys], dtype=float)
                    ranks_all = {"Decision tree": rt_all(sc)}
                    sc_a = sbfl_scores(np.ones(len(keys)), ep_v, 1, Nclean)               # (a) single failing run
                    for fm, v in sc_a.items():
                        ce = chain_eval(rt_all(v), keys, chain_of[r[0]], is_rank=True)
                        if ce: sbfl_res["%s | %s" % (SBFL_VARIANTS[0][0], fm)].append(ce)
                    ranks_all[SBFL_VARIANTS[0][0]] = rt_all(sc_a["Ochiai"])
                    fc = fcounter[fold]                                                    # (b) pooled failing runs
                    ef_b = np.array([fc.get(k, 0) + 1 for k in keys], dtype=float)
                    sc_b = sbfl_scores(ef_b, ep_v, fsize[fold] + 1, Nclean)
                    for fm, v in sc_b.items():
                        ce = chain_eval(rt_all(v), keys, chain_of[r[0]], is_rank=True)
                        if ce: sbfl_res["%s | %s" % (SBFL_VARIANTS[1][0], fm)].append(ce)
                    ranks_all[SBFL_VARIANTS[1][0]] = rt_all(sc_b["Ochiai"])
                    g = group_of[r[0]]                                                     # (c) same-payload failing runs
                    ef_c = np.array([gcount[g].get(k, 0) for k in keys], dtype=float)
                    sc_c = sbfl_scores(ef_c, ep_v, gsize[g], Nclean)
                    for fm, v in sc_c.items():
                        ce = chain_eval(rt_all(v), keys, chain_of[r[0]], is_rank=True)
                        if ce: sbfl_res["%s | %s" % (SBFL_VARIANTS[2][0], fm)].append(ce)
                    ranks_all[SBFL_VARIANTS[2][0]] = rt_all(sc_c["Ochiai"])
                    examples.append(dict(log=os.path.basename(r[0]), group=g, keys=keys, chain=chain_of[r[0]],
                                         gt=sorted(r[3]), ranks=ranks_all))
                top = int(np.argmax(sc))
                rows.append([os.path.basename(r[0]), fold, group_of[r[0]][:80], len(keys), "%.1f" % a_t, "%.1f" % a_b,
                             ce_t["size"] if ce_t else 0, ce_t["first_rank"] if ce_t else "", ce_t["any_rank"] if ce_t else "",
                             "%.2f" % ce_t["rec3"] if ce_t else "", "%.2f" % ce_t["rec5"] if ce_t else "",
                             keys[top][:100], "%.3f" % sc[top]])
                auc_s.append(float(sc.max())); auc_l.append(1)
            for r in cte:
                m, keys = build_matrix(r, tables, itab, None)
                if len(keys):
                    auc_s.append(float(tb(clf.predict_proba(m[:, cols])[:, 1], m).max())); auc_l.append(0)
        results[name] = dict(tree=summarize(tr_rank, ncs), base=summarize(bs_rank, ncs),
                             auc=roc_auc_score(auc_l, auc_s), rows=rows, per_group=per_group, ncs=ncs,
                             tied_hit=float(np.mean(tied_hit)), tied_size=float(np.mean(tied_size)),
                             chain_tree=chain_tree, chain_base=chain_base)

    best = results["clean + injected spectrum (plain)"]
    with open(os.path.join(a.out_dir, "per_log_localisation.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log", "fold", "payload_group", "n_candidates", "gt_rank_tree", "gt_rank_rarest_first",
                    "chain_size", "first_call_rank", "best_chain_call_rank", "chain_share_in_top3",
                    "chain_share_in_top5", "tree_top_signature", "tree_top_score"])
        w.writerows(best["rows"])
    with open(os.path.join(a.out_dir, "per_payload_group.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["payload_group", "logs", "mean_gt_rank_tree", "top1_pct", "top3_pct"])
        for g, rs in sorted(best["per_group"].items(), key=lambda x: -len(x[1])):
            r = np.array(rs)
            w.writerow([g[:120], len(rs), "%.2f" % r.mean(), "%.0f" % (100 * (r <= 1).mean()), "%.0f" % (100 * (r <= 3).mean())])
    with open(os.path.join(a.out_dir, "chains.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log", "payload_group", "chain_size", "chain_calls_in_order"])
        for r in lab:
            ch = sorted(chain_of[r[0]].items(), key=lambda x: x[1])
            w.writerow([os.path.basename(r[0]), group_of[r[0]][:60], len(ch), " >> ".join(s[:70] for s, _ in ch)])

    itab_all = inj_tables(lab, group_of, None)
    Xall, yall = train_xy(lab, itab_all)
    final = make_clf().fit(Xall, yall)
    write_examples(os.path.join(a.out_dir, "examples.md"), examples)
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from sklearn.tree import plot_tree
        fig = plt.figure(figsize=(26, 11))
        plot_tree(final, feature_names=FEATURES, class_names=["normal", "malicious"], filled=True, rounded=True,
                  fontsize=8, proportion=False, impurity=False, max_depth=a.depth)
        fig.savefig(os.path.join(a.out_dir, "decision_tree.png"), dpi=130, bbox_inches="tight")
        plt.close(fig)
    except Exception as e:
        print("(tree picture skipped: %s)" % e, file=sys.stderr)
    pickle.dump({"model": final, "features": FEATURES, "tables": tables, "inj": itab_all},
                open(os.path.join(a.out_dir, "model.pkl"), "wb"))
    imp = sorted(zip(FEATURES, final.feature_importances_), key=lambda x: -x[1])
    csz = collections.Counter(min(len(v), 7) for v in chain_of.values())
    rep = ["FAULT LOCALISATION - DECISION TREE",
           "injected logs: %d (labelled with a GT line: %d, payload groups: %d)" % (len(inj), len(lab), len(set(groups))),
           "clean train logs: %d   clean test logs: %d" % (len(ctr), len(cte)),
           "training label: %s   candidates per injected log: median %d, max %d" % (a.label, np.median(best["ncs"]), max(best["ncs"])),
           "malicious chain size (calls per log): " + ", ".join("%s%s: %d logs" % (k, "+" if k == 7 else "", v) for k, v in sorted(csz.items())),
           "",
           "Held-out-payload cross-validation (%d folds; test-fold payloads are UNSEEN)." % nfold]
    for name, res in results.items():
        rep.append("[%s]" % name)
        rep.append("  decision tree : " + fmt(res["tree"]))
        rep.append("  rarest-first  : " + fmt(res["base"]))
        rep.append("  GT line inside the tree's top-scoring group: %.1f%% (that group averages %.1f lines)"
                   % (100 * res["tied_hit"], res["tied_size"]))
        rep.append("  detection AUC (injected vs clean test_set): %.3f" % res["auc"])
        rep.append("  MALICIOUS CALL CHAIN - decision tree:")
        rep += agg_chain(res["chain_tree"])
        rep.append("  MALICIOUS CALL CHAIN - rarest-first baseline:")
        rep += agg_chain(res["chain_base"])
    rep += ["", "SBFL DETAIL (clean-train logs = passing runs)"]
    for nm, res in sorted(sbfl_res.items()):
        rep.append("[%s]" % nm)
        rep += agg_chain(res)
    rep += ["", "SUMMARY - all approaches (held-out payloads)",
            "  %-40s %7s %7s | %7s %7s | %8s %8s | %9s %9s | %8s" % ("approach", "1st@1", "1st@3", "any@1", "any@3", "share@3", "share@5",
                                                                  "whole@3", "whole@5", "7+ sh@3") + "  | %8s %8s %8s" % ("Rprec", "nrec@3", "prec@3")]
    def srow(nm, res):
        if not res:
            return
        p = lambda f: 100 * np.mean([f(x) for x in res])
        big = [x["rec3"] for x in res if x["size"] >= 7]
        rep.append("  %-40s %6.1f%% %6.1f%% | %6.1f%% %6.1f%% | %7.1f%% %7.1f%% | %8.1f%% %8.1f%% | %7.1f%%" % (
            nm, p(lambda x: x["first_rank"] <= 1), p(lambda x: x["first_rank"] <= 3),
            p(lambda x: x["any_rank"] <= 1), p(lambda x: x["any_rank"] <= 3),
            p(lambda x: x["rec3"]), p(lambda x: x["rec5"]),
            p(lambda x: x["rec3"] >= .999), p(lambda x: x["rec5"] >= .999), 100 * np.mean(big) if big else float("nan"))
            + "  | %7.1f%% %7.1f%% %7.1f%%" % (p(lambda x: x["rprec"]), p(lambda x: x["nrec3"]), p(lambda x: x["prec3"])))
    for name, res in results.items():
        srow("tree: " + name, res["chain_tree"])
    srow("rarest-first baseline", best["chain_base"])
    for nm, res in sorted(sbfl_res.items()):
        if not nm.startswith(SBFL_VARIANTS[0][0]) or nm.endswith("Ochiai"):      # single-run formulas are identical: show once
            srow(nm.replace(" | Ochiai", " (Ochiai)") if nm.startswith(SBFL_VARIANTS[0][0]) else nm, res)
    rep += ["", "SBFL variants: " + "; ".join("%s = %s" % v for v in SBFL_VARIANTS),
            "Held-out payload groups: SBFL has no training, so the test payload is simply never used to tune anything.", ""]
    rep += ["", "Top feature importances (final tree, trained on all payload groups):"]
    rep += ["  %.3f  %s" % (v, k) for k, v in imp[:12] if v > 0]
    rep += ["", "Final tree rules:", export_text(final, feature_names=FEATURES, max_depth=a.depth)]
    txt = "\n".join(rep)
    open(os.path.join(a.out_dir, "report.txt"), "w").write(txt + "\n")
    print(txt)


def cmd_rank(a):
    blob = pickle.load(open(a.model, "rb"))
    _init_worker([], False)
    rec = scan_log(a.log)
    m, keys = build_matrix(rec, blob["tables"], blob.get("inj"), None)
    sc = blob["model"].predict_proba(m)[:, 1]
    order = np.argsort(-sc)
    print("%d candidate behaviours in %s (%d lines). Top %d:" % (len(keys), os.path.basename(a.log), rec[1], a.top))
    for j in order[:a.top]:
        print("  score %.3f | first at line %d | seen %dx | %s" % (sc[j], rec[2][keys[j]][0], rec[2][keys[j]][1], keys[j][:130]))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--gt", required=True)
    r.add_argument("--injected", required=True)
    r.add_argument("--clean-train", required=True)
    r.add_argument("--clean-test", required=True)
    r.add_argument("--out-dir", default="fl_out")
    r.add_argument("--workers", type=int, default=max(os.cpu_count() or 2, 2))
    r.add_argument("--folds", type=int, default=5)
    r.add_argument("--depth", type=int, default=6)
    r.add_argument("--min-leaf", type=int, default=10)
    r.add_argument("--label", choices=["chain", "gt"], default="chain",
                   help="train on the whole malicious chain (default) or only the single GT line")
    r.add_argument("--chain-max-clean", type=float, default=0.05,
                   help="chain calls seen in more than this share of clean logs are treated as normal behaviour")
    r.add_argument("--rescan", action="store_true", help="ignore the cached scan")
    k = sub.add_parser("rank")
    k.add_argument("--model", required=True)
    k.add_argument("--log", required=True)
    k.add_argument("--top", type=int, default=15)
    a = ap.parse_args()
    {"run": cmd_run, "rank": cmd_rank}[a.cmd](a)


if __name__ == "__main__":
    main()
