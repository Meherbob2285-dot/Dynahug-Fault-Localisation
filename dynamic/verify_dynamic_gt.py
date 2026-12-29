#!/usr/bin/env python3
"""
verify_dynamic_gt.py  -  test the Dynamic Ground Truth against strace logs.

Standard library only (no pip installs). It never runs, opens or unpickles
any model; it only reads text strace logs.

For every model in the ground-truth sheet that has a "smoking gun" syscall
(columns Syscall + Line), it looks for that syscall in every log under
--logs, and reports which logs contain which model's syscall.

Matching ignores PIDs, return values and pointer addresses (they change
between runs). It compares the syscall name plus its meaningful arguments:
  execve   -> the program path and argv strings
  connect  -> IP and port (or unix socket path)
  read/write/send/recv -> fd plus the data string
  everything else -> the quoted strings (paths, etc.)
Match levels:  exact  = same arguments
               prefix = one argument string is a truncated form of the other

USAGE
  1) look at the folder layout first:
       python3 verify_dynamic_gt.py --inspect /path/to/Malhug_injected_text_generation
  2) run the check:
       python3 verify_dynamic_gt.py --gt Dynamic_Ground_Truth.xlsx \
            --logs /path/to/Malhug_injected_text_generation --out-dir dyn_gt_check
     optional: --benign /path/to/benign_logs   (false-positive check)
"""
import argparse, collections, csv, gzip, io, os, re, sys, tarfile, zipfile
import xml.etree.ElementTree as ET

LINE_RE = re.compile(
    r'^(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)?'          # optional pid prefix
    r'(?:\d+:\d+:\d+(?:\.\d+)?\s+|\d+\.\d+\s+)?'  # optional timestamp
    r'([a-z_][a-z_0-9]*)\((.*)$')
STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
IP4_RE = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)')
IP6_RE = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"')
SUN_RE = re.compile(r'sun_path="([^"]*)"')
FD_RE = re.compile(r'\s*(\d+),')
FD_CALLS = {"read", "write", "pread64", "pwrite64", "send", "recv", "sendto", "recvfrom"}
SOCK_CALLS = {"connect", "bind", "sendto"}
LOG_EXT = {".log", ".txt", ".strace", ".out", ".trace", ".1", ".2", ".3", ".csv", ".json", ""}


# ----------------------------------------------------------------- line keys
def parse_line(line):
    m = LINE_RE.match(line.rstrip("\n"))
    if not m:
        return None
    return m.group(3), m.group(4)


def make_key(name, args):
    """-> (extras, anchor). extras must be equal; anchor may match by prefix."""
    extras = ""
    if name in SOCK_CALLS:
        m = IP4_RE.search(args) or IP6_RE.search(args)
        if m:
            extras = m.group(2) + ":" + m.group(1)
        else:
            m = SUN_RE.search(args)
            if m:
                extras = "unix:" + m.group(1)
    strings = STR_RE.findall(args)
    if name in FD_CALLS:
        fm = FD_RE.match(args)
        fd = fm.group(1) if fm else ""
        anchor = fd + "\x00" + (strings[0] if strings else "")
    elif name == "sendmmsg":
        # DNS query: the first bytes are a random transaction id, so match on
        # the domain labels only (alphanumeric runs of 4+ chars after dropping escapes)
        raw = strings[0] if strings else ""
        raw = re.sub(r"\\[0-7]{1,3}|\\[a-z]", " ", raw)
        anchor = "|".join(re.findall(r"[A-Za-z0-9-]{4,}", raw))
    else:
        anchor = "\x00".join(strings)
    return extras, anchor


def compare(a, b):
    if a == b:
        return "exact"
    n = min(len(a), len(b))
    if n >= 8 and (a.startswith(b) or b.startswith(a)):
        return "prefix"
    return None


# ------------------------------------------------------------- xlsx / csv GT
def _col(ref):
    n = 0
    for ch in re.match(r'[A-Z]+', ref).group(0):
        n = n * 26 + ord(ch) - 64
    return n - 1


def read_xlsx(path):
    z = zipfile.ZipFile(path)
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        root = ET.fromstring(z.read("xl/sharedStrings.xml"))
        for si in root.findall("m:si", ns):
            shared.append("".join(t.text or "" for t in si.iter("{%s}t" % ns["m"])))
    sheet = "xl/worksheets/sheet1.xml"
    if sheet not in z.namelist():
        sheet = sorted(n for n in z.namelist() if n.startswith("xl/worksheets/sheet"))[0]
    rows = []
    root = ET.fromstring(z.read(sheet))
    for row in root.iter("{%s}row" % ns["m"]):
        cells = {}
        for c in row.findall("m:c", ns):
            t = c.get("t")
            v = c.find("m:v", ns)
            if t == "inlineStr":
                val = "".join(x.text or "" for x in c.iter("{%s}t" % ns["m"]))
            elif v is None:
                continue
            elif t == "s":
                val = shared[int(v.text)]
            else:
                val = v.text
            cells[_col(c.get("r"))] = val
        if cells:
            r = [""] * (max(cells) + 1)
            for k, val in cells.items():
                r[k] = val
            rows.append(r)
    return rows


def load_gt(path):
    if path.lower().endswith((".xlsx", ".xlsm")):
        rows = read_xlsx(path)
    else:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.reader(f))
    hdr = [h.strip() for h in rows[0]]

    def idx(*names):
        for n in names:
            if n in hdr:
                return hdr.index(n)
        sys.exit("GT sheet is missing a column named one of %s; found %s" % (names, hdr))
    i_id = idx("model_id/dataset_id", "model_id")
    i_sys = idx("Syscall")
    i_line = idx("Line")
    i_type = hdr.index("type") if "type" in hdr else None
    entries, skipped = [], []
    for r in rows[1:]:
        r = r + [""] * (len(hdr) - len(r))
        mid = r[i_id].strip()
        if not mid:
            continue
        kind = r[i_type].strip() if i_type is not None else ""
        found = 0
        for ln in r[i_line].split("\n"):
            ln = ln.strip()
            if not ln:
                continue
            p = parse_line(ln)
            if not p:
                continue
            name, args = p
            extras, anchor = make_key(name, args)
            entries.append(dict(model=mid, kind=kind, syscall=name, extras=extras,
                                anchor=anchor, gt_line=ln))
            found += 1
        if not found:
            skipped.append((mid, kind))
    return entries, skipped


# ---------------------------------------------------------------- log reading
def iter_log_files(root):
    """Yield (display_name, line_iterator_factory). Handles dirs, .gz, .tar.gz."""
    if os.path.isfile(root):
        paths = [root]
    else:
        paths = []
        for dp, _, fs in os.walk(root):
            for f in sorted(fs):
                paths.append(os.path.join(dp, f))
    for p in sorted(paths):
        low = p.lower()
        base = os.path.basename(low)
        if base.startswith("._") or base.endswith("_count.log") or base == ".ds_store":
            continue  # macOS junk and `strace -c` summaries (no syscall lines)
        if low.endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(p, "r:*") as tf:
                for m in tf:
                    if m.isfile() and os.path.splitext(m.name.lower().rstrip(".gz"))[1] in LOG_EXT | {".gz"}:
                        fh = tf.extractfile(m)
                        if fh is None:
                            continue
                        data = fh.read()
                        if m.name.lower().endswith(".gz"):
                            try:
                                data = gzip.decompress(data)
                            except OSError:
                                pass
                        yield p + "::" + m.name, io.StringIO(data.decode("utf-8", "replace"))
        elif low.endswith(".gz"):
            yield p, io.TextIOWrapper(gzip.open(p), encoding="utf-8", errors="replace")
        elif os.path.splitext(low)[1] in LOG_EXT:
            if os.path.getsize(p) == 0:
                continue
            yield p, open(p, encoding="utf-8", errors="replace")


def norm(s):
    return re.sub(r'[^a-z0-9]', '', s.lower())


def scan(root, index, names, label):
    """-> hits[(file, gt_idx)] = [level, first_line_no, count, first_line], files[file]=nlines"""
    hits, files = {}, {}
    n = 0
    for fname, fh in iter_log_files(root):
        n += 1
        if n % 200 == 0:
            print("  %s: %d files scanned..." % (label, n), file=sys.stderr)
        nl = 0
        with fh:
            for ln, line in enumerate(fh, 1):
                nl = ln
                m = LINE_RE.match(line)
                if not m or m.group(3) not in names:
                    continue
                name, args = m.group(3), m.group(4)
                extras, anchor = make_key(name, args)
                for gi, gt in index.get((name, extras, anchor[:8]), ()):
                    lvl = compare(anchor, gt["anchor"])
                    if not lvl:
                        continue
                    k = (fname, gi)
                    h = hits.get(k)
                    if h is None:
                        hits[k] = [lvl, ln, 1, line.strip()[:220]]
                    else:
                        h[2] += 1
                        if lvl == "exact" and h[0] != "exact":
                            h[0], h[1], h[3] = lvl, ln, line.strip()[:220]
        files[fname] = nl
    return hits, files


# --------------------------------------------------------------------- inspect
def inspect(root):
    if not os.path.exists(root):
        print("PATH DOES NOT EXIST:", root)
        par = os.path.dirname(root.rstrip("/"))
        while par and not os.path.exists(par):
            par = os.path.dirname(par)
        print("closest existing parent:", par)
        if par:
            print("contents:", sorted(os.listdir(par))[:40])
        return
    allext, allsamples, nall = collections.Counter(), [], 0
    if os.path.isdir(root):
        for dp, _, fs in os.walk(root):
            for f in fs:
                nall += 1
                allext[os.path.splitext(f.lower())[1]] += 1
                if len(allsamples) < 10:
                    allsamples.append(os.path.join(dp, f))
    print("ALL files under path:", nall, dict(allext))
    for x in allsamples:
        print("   ", x)
    ext = collections.Counter()
    names, total, sizes = [], 0, 0
    for fname, fh in iter_log_files(root):
        total += 1
        e = os.path.splitext(fname)[1].lower()
        ext[e] += 1
        if len(names) < 12:
            names.append(fname)
        fh.close()
    print("log-like files found:", total)
    print("extensions:", dict(ext))
    print("\nfirst file names:")
    for n in names:
        print("  ", n)
    shown = 0
    for fname, fh in iter_log_files(root):
        with fh:
            print("\n--- first 6 lines of", fname)
            for i, line in enumerate(fh):
                if i >= 6:
                    break
                print("   ", line.rstrip()[:200])
        shown += 1
        if shown >= 2:
            break
    if os.path.isdir(root):
        print("\ntop-level contents of", root)
        for x in sorted(os.listdir(root))[:30]:
            print("  ", x)


# ------------------------------------------------------------------- residual
GENERIC_GT = {"mkiani/gpt2-runpy", "omershelef/mytest-omer"}
SUSP_CALLS = {"execve", "execveat", "connect", "bind", "sendto", "sendmmsg",
              "unlink", "unlinkat", "rename", "renameat", "mkdir", "mkdirat",
              "chmod", "fchmodat", "symlink", "ptrace", "kill"}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def sig_of(name, args):
    if name == "openat" or name == "open":
        if not any(f in args for f in WRITE_FLAGS):
            return None
    elif name not in SUSP_CALLS:
        return None
    extras, anchor = make_key(name, args)
    if name in SOCK_CALLS and not extras and not anchor:
        return None  # netlink / unnamed sockets: no useful signature
    txt = (extras + " | " + anchor.replace("\x00", " ¦ "))
    txt = re.sub(r"[0-9a-f]{6,}", "#", txt)      # random tmp names, hashes
    txt = re.sub(r"\d+", "N", txt) if name in ("sendmmsg",) else txt
    return name + " " + txt[:160]


def residual(out_dir, logs):
    unmatched = []
    with open(os.path.join(out_dir, "per_log_summary.csv"), newline="") as f:
        for r in csv.DictReader(f):
            hit = {x.strip() for x in r["gt_models_hit"].split(";") if x.strip()}
            if not (hit - GENERIC_GT):
                unmatched.append(r["log_file"])
    um = set(unmatched)
    print("unmatched logs to explain: %d" % len(um), file=sys.stderr)
    doc = collections.defaultdict(lambda: [set(), set(), None])  # sig -> [unmatched files, other files, example]
    n = 0
    total_other = 0
    for fname, fh in iter_log_files(logs):
        n += 1
        if n % 200 == 0:
            print("  residual: %d files scanned..." % n, file=sys.stderr)
        is_um = fname in um
        if not is_um:
            total_other += 1
        with fh:
            for ln, line in enumerate(fh, 1):
                m = LINE_RE.match(line)
                if not m:
                    continue
                sg = sig_of(m.group(3), m.group(4))
                if sg is None:
                    continue
                d = doc[sg]
                (d[0] if is_um else d[1]).add(fname)
                if is_um and d[2] is None:
                    d[2] = (fname, ln, line.strip()[:240])
    rows = []
    for sg, (u, o, ex) in doc.items():
        if not u:
            continue
        rows.append((len(u), len(o), sg, ex))
    rows.sort(key=lambda r: (-(r[0] / max(len(um), 1) - r[1] / max(total_other, 1)), -r[0]))
    with open(os.path.join(out_dir, "residual_candidates.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["signature", "unmatched_logs_with_it", "of_unmatched", "other_logs_with_it",
                    "of_other", "enrichment", "example_log", "example_line_no", "example_line"])
        for u, o, sg, ex in rows:
            enr = u / max(len(um), 1) - o / max(total_other, 1)
            w.writerow([sg, u, len(um), o, total_other, "%.2f" % enr, ex[0], ex[1], ex[2]])
    # per-log: rare suspicious signatures inside each unmatched log
    rare = {sg for u, o, sg, ex in rows if o <= max(3, 0.03 * total_other)}
    per = collections.defaultdict(list)
    for sg in rare:
        for fn in doc[sg][0]:
            per[fn].append(sg)
    with open(os.path.join(out_dir, "residual_per_log.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log_file", "n_rare_suspicious_signatures", "signatures"])
        for fn in sorted(um):
            w.writerow([fn, len(per.get(fn, [])), " || ".join(sorted(per.get(fn, [])))[:600]])
    print("unmatched logs: %d   other logs: %d" % (len(um), total_other))
    print("unmatched logs with >=1 rare suspicious syscall: %d" % len(per))
    print("top candidate signatures (in unmatched, rare elsewhere):")
    for u, o, sg, ex in rows[:25]:
        print("  %3d/%d unmatched, %3d other | %s" % (u, len(um), o, sg[:150]))
    print("wrote residual_candidates.csv and residual_per_log.csv in", out_dir)


# ------------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inspect", metavar="DIR")
    ap.add_argument("--residual", metavar="OUT_DIR",
                    help="explain the logs with no GT hit: pass the earlier --out-dir, plus --logs")
    ap.add_argument("--gt")
    ap.add_argument("--logs")
    ap.add_argument("--benign")
    ap.add_argument("--map-by-name", action="store_true",
                    help="guess each log's expected GT model from its file name (only if names contain the model id)")
    ap.add_argument("--out-dir", default="dyn_gt_check")
    a = ap.parse_args()
    if a.inspect:
        return inspect(a.inspect)
    if a.residual:
        if not a.logs:
            ap.error("--residual needs --logs")
        return residual(a.residual, a.logs)
    if not (a.gt and a.logs):
        ap.error("need --gt and --logs (or --inspect DIR)")
    for p in (a.logs, a.gt):
        if not os.path.exists(p):
            sys.exit("PATH DOES NOT EXIST: " + p)
    os.makedirs(a.out_dir, exist_ok=True)

    entries, skipped = load_gt(a.gt)
    names = {e["syscall"] for e in entries}
    index = collections.defaultdict(list)
    for gi, e in enumerate(entries):
        index[(e["syscall"], e["extras"], e["anchor"][:8])].append((gi, e))
    models = sorted({e["model"] for e in entries})
    print("GT: %d syscall entries for %d models; %d models have no GT entry (skipped)"
          % (len(entries), len(models), len(skipped)), file=sys.stderr)

    with open(os.path.join(a.out_dir, "gt_parsed.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model", "kind", "syscall", "match_key", "gt_line"])
        for e in entries:
            w.writerow([e["model"], e["kind"], e["syscall"],
                        (e["extras"] + " | " + e["anchor"].replace("\x00", " ¦ "))[:200], e["gt_line"][:300]])
    with open(os.path.join(a.out_dir, "gt_skipped_no_entry.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model_or_dataset", "kind"])
        w.writerows(skipped)

    print("scanning injected logs...", file=sys.stderr)
    hits, files = scan(a.logs, index, names, "injected")
    nfiles = len(files)

    # expected model per log, by name containment (longest model id wins)
    nm = {m: norm(m) for m in models}
    nm_strict = {m: norm(m.split("/", 1)[-1]) for m in models}

    def expected_for(fname):
        if not a.map_by_name:
            return None
        base = norm(fname)
        cands = [m for m in models if nm[m] and nm[m] in base]
        if not cands:
            cands = [m for m in models if len(nm_strict[m]) >= 6 and nm_strict[m] in base]
        if not cands:
            return None
        return max(cands, key=lambda m: len(nm[m]))

    per_log = collections.defaultdict(lambda: collections.defaultdict(list))
    for (fname, gi), h in hits.items():
        per_log[fname][entries[gi]["model"]].append((entries[gi], h))

    # --- gt_vs_logs.csv (every hit)
    with open(os.path.join(a.out_dir, "gt_vs_logs.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log_file", "gt_model", "syscall", "match", "first_line_no", "times_seen", "log_line"])
        for (fname, gi), h in sorted(hits.items()):
            e = entries[gi]
            w.writerow([fname, e["model"], e["syscall"], h[0], h[1], h[2], h[3]])

    # --- per_log_summary.csv
    status = collections.Counter()
    with open(os.path.join(a.out_dir, "per_log_summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log_file", "lines", "expected_model(from filename)", "status",
                    "n_gt_models_hit", "gt_models_hit"])
        for fname in sorted(files):
            exp = expected_for(fname)
            got = per_log.get(fname, {})
            if exp is None:
                st = "no_filename_mapping" if got else "no_mapping_and_no_hits"
            elif exp in got:
                st = "expected_hit"
            elif any(e["model"] == exp for e in entries):
                st = "expected_MISS"
            else:
                st = "expected_model_has_no_GT"
            status[st] += 1
            w.writerow([fname, files[fname], exp or "", st, len(got), "; ".join(sorted(got))[:400]])

    # --- per_gt_model_summary.csv
    logs_for = collections.defaultdict(set)
    exact_for = collections.defaultdict(set)
    for (fname, gi), h in hits.items():
        m = entries[gi]["model"]
        logs_for[(m, gi)].add(fname)
        if h[0] == "exact":
            exact_for[(m, gi)].add(fname)
    benign_cnt = collections.Counter()
    nben = 0
    if a.benign:
        print("scanning benign logs...", file=sys.stderr)
        bh, bfiles = scan(a.benign, index, names, "benign")
        nben = len(bfiles)
        for (fname, gi) in bh:
            benign_cnt[gi] += 1
    with open(os.path.join(a.out_dir, "per_gt_model_summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["gt_model", "syscall", "logs_matching", "of_logs", "pct", "exact_logs",
                    "benign_logs_matching", "of_benign", "flag", "example_logs", "gt_line"])
        for gi, e in enumerate(entries):
            ls = logs_for.get((e["model"], gi), set())
            pct = 100.0 * len(ls) / nfiles if nfiles else 0
            flag = []
            if not ls:
                flag.append("NEVER_SEEN_in_injected")
            if pct >= 50:
                flag.append("NON_DISCRIMINATING(>=50% of logs)")
            if a.benign and benign_cnt[gi]:
                flag.append("ALSO_IN_BENIGN")
            w.writerow([e["model"], e["syscall"], len(ls), nfiles, "%.1f" % pct,
                        len(exact_for.get((e["model"], gi), ())),
                        benign_cnt[gi] if a.benign else "", nben if a.benign else "",
                        " ".join(flag), "; ".join(sorted(ls)[:3]), e["gt_line"][:200]])

    # --- summary.txt
    seen_models = {entries[gi]["model"] for (_, gi) in hits}
    never = [m for m in models if m not in seen_models]
    lines = []
    lines.append("DYNAMIC GT CHECK")
    lines.append("GT file: %s" % a.gt)
    lines.append("Injected logs scanned: %d (%s)" % (nfiles, a.logs))
    lines.append("GT models with a syscall: %d   GT syscall entries: %d   models without GT entry: %d"
                 % (len(models), len(entries), len(skipped)))
    lines.append("")
    lines.append("Logs containing at least one GT syscall: %d of %d" % (len(per_log), nfiles))
    lines.append("GT models whose syscall appears in at least one log: %d of %d" % (len(seen_models), len(models)))
    lines.append("GT models never seen in any log: %d" % len(never))
    for m in never:
        lines.append("   - " + m)
    lines.append("")
    lines.append("Filename-based check (only meaningful if log names contain the model id):")
    for k, v in status.most_common():
        lines.append("   %-28s %d" % (k, v))
    if a.benign:
        lines.append("")
        lines.append("Benign logs scanned: %d. GT entries also found in benign logs: %d"
                     % (nben, len(benign_cnt)))
    lines.append("")
    lines.append("Files: gt_parsed.csv, gt_vs_logs.csv, per_log_summary.csv, "
                 "per_gt_model_summary.csv, gt_skipped_no_entry.csv")
    txt = "\n".join(lines)
    open(os.path.join(a.out_dir, "summary.txt"), "w").write(txt + "\n")
    print(txt)


if __name__ == "__main__":
    main()
