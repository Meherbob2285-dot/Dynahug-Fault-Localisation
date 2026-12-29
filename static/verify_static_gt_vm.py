#!/usr/bin/env python3
"""
verify_static_gt_vm.py  -  VM-native static GT check (no dependency on the repo)
===============================================================================
Reads the injected set exactly as it sits in the VM (a directory OR the .tar.gz
itself), detects each file's format on its own, and checks which MalHug APIs
(malhug_result_info.csv) really appear as GLOBAL opcodes in those files.

Supported members (auto-detected by content, not just by name):
  * raw pickle files            (magic byte 0x80)            -> pickletools.genops
  * PyTorch zip checkpoints     (.bin/.pt/.pth, zip magic)   -> every *.pkl inside
  * text opcode traces          (anything else that is text) -> regex extraction
pickletools only READS opcodes; nothing is ever unpickled or executed.

STEP 1 - look at the data first (nothing is assumed):
    python3 verify_static_gt_vm.py --inspect ~/injected_malicious_compressed.tar.gz

STEP 2 - run the check:
    curl -L -o malhug_result_info.csv \
      https://raw.githubusercontent.com/security-pride/MalHug/main/malhug_result_info.csv
    python3 verify_static_gt_vm.py \
      --malhug-csv malhug_result_info.csv \
      --injected ~/injected_malicious_compressed.tar.gz \
      --out-dir ~/gt_check
"""

import argparse
import csv
import io
import os
import pickletools
import re
import sys
import tarfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

MAX_MEMBER_BYTES = 1_500_000_000  # skip single members larger than this

API_TO_TOKENS = {
    "os.system":       ["GLOBAL:os.system", "GLOBAL:posix.system", "GLOBAL:nt.system", "GLOBAL:system"],
    "posix.system":    ["GLOBAL:posix.system", "GLOBAL:os.system", "GLOBAL:system"],
    "nt.system":       ["GLOBAL:nt.system", "GLOBAL:os.system", "GLOBAL:system"],
    "exec":            ["GLOBAL:builtins.exec", "GLOBAL:exec"],
    "eval":            ["GLOBAL:builtins.eval", "GLOBAL:eval",
                        "GLOBAL:builtins.compile", "GLOBAL:compile"],
    "compile":         ["GLOBAL:builtins.compile", "GLOBAL:compile"],
    "runpy._run_code": ["GLOBAL:runpy._run_code", "GLOBAL:_run_code"],
    "webbrowser.open": ["GLOBAL:webbrowser.open", "GLOBAL:open"],
    "os.popen":        ["GLOBAL:os.popen", "GLOBAL:posix.popen", "GLOBAL:popen"],
    "Keras.Lambda":    ["GLOBAL:keras.layers.Lambda",
                        "GLOBAL:tensorflow.python.keras.layers.Lambda"],
    "getattr":         ["GLOBAL:builtins.getattr", "GLOBAL:getattr"],
}


def tokens_for_api(api):
    if api in API_TO_TOKENS:
        return API_TO_TOKENS[api]
    if "." in api:
        return [f"GLOBAL:{api}"]
    return [f"GLOBAL:builtins.{api}", f"GLOBAL:{api}"]


def norm(mod, name):
    if mod == "__builtin__":
        mod = "builtins"
    return f"GLOBAL:{mod}.{name}"


# --------------------------------------------------------------------------- parsers
def globals_from_pickle(data: bytes):
    """Return (set of GLOBAL tokens, n_stack_global_unresolved) from raw pickle bytes."""
    toks, unresolved = set(), 0
    strs, memo = [], {}
    memo_i = 0
    try:
        for op, arg, _pos in pickletools.genops(data):
            n = op.name
            if n in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8",
                     "SHORT_BINSTRING", "BINSTRING", "STRING"):
                strs.append(arg if isinstance(arg, str) else str(arg))
                strs = strs[-6:]
            elif n == "MEMOIZE":
                if strs:
                    memo[memo_i] = strs[-1]
                memo_i += 1
            elif n in ("BINPUT", "LONG_BINPUT", "PUT"):
                if strs:
                    memo[arg] = strs[-1]
            elif n in ("BINGET", "LONG_BINGET", "GET"):
                if arg in memo:
                    strs.append(memo[arg])
                    strs = strs[-6:]
            elif n == "GLOBAL":
                parts = str(arg).split(" ", 1)
                if len(parts) == 2:
                    toks.add(norm(parts[0], parts[1]))
            elif n == "STACK_GLOBAL":
                if len(strs) >= 2:
                    toks.add(norm(strs[-2], strs[-1]))
                else:
                    unresolved += 1
            elif n == "REDUCE":
                toks.add("OP:REDUCE")
    except Exception:
        pass  # truncated / corrupted pickles still yield what was read so far
    return toks, unresolved


_TXT_FROM = re.compile(r"from\s+([\w.]+)\s+import\s+([\w.]+)")
_TXT_PUSHED = re.compile(r"^\s*Pushed\s+'?([\w.]+)'?\s*$")        # "GLOBAL" then "Pushed exec" (trace format of this set)
_TXT_REDUCE = re.compile(r"^\s*_var\d+\s*=\s*([\w.]+)\(")           # "_var0 = exec('...')" : the callable that REDUCE runs
_REDUCE_ANCHORS = {"exec", "eval", "compile", "getattr", "system", "popen", "open", "_run_code", "Lambda"}
_TXT_GLOBAL = re.compile(r"GLOBAL[ \t]+'?([\w.]+)[ \t]+([\w.]+)'?")


def globals_from_text(data: bytes):
    """Structural parse of '<OPCODE>' lines followed by indented argument lines:
         GLOBAL
                 from os import system
    Only the first argument line after GLOBAL / STACK_GLOBAL is used, so code
    inside pushed string payloads can never create a false token."""
    toks, unresolved = set(), 0
    cur, first_arg = None, False
    for raw in data.decode("utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        if raw[0] in " \t":
            if cur in ("GLOBAL", "STACK_GLOBAL") and not first_arg:
                m = _TXT_FROM.search(raw)
                p = _TXT_PUSHED.match(raw)
                if m:
                    toks.add(norm(m.group(1), m.group(2)))
                elif p and cur == "GLOBAL":
                    toks.add("GLOBAL:" + p.group(1))
                elif cur == "STACK_GLOBAL":
                    unresolved += 1
                first_arg = True
            r = _TXT_REDUCE.match(raw)
            if r:
                nm = r.group(1)
                if nm.split(".")[-1] in _REDUCE_ANCHORS:
                    toks.add("GLOBAL:" + nm)
        else:
            cur, first_arg = raw.strip(), False
            if cur == "STACK_GLOBAL":
                pass
    return toks, unresolved


def classify(name: str, head: bytes):
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:1] == b"\x80":
        return "pickle"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def analyse_blob(name: str, data: bytes):
    kind = classify(name, data[:8])
    if kind == "pickle":
        t, u = globals_from_pickle(data)
        return kind, t, u
    if kind == "zip":
        toks, unres = set(), 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for zi in zf.infolist():
                    if zi.filename.endswith(".pkl"):
                        t, u = globals_from_pickle(zf.read(zi))
                        toks |= t
                        unres += u
        except Exception:
            pass
        return kind, toks, unres
    if kind == "text":
        if not name.endswith(".trace.txt"):
            return "other-text", set(), 0
        t, u = globals_from_text(data)
        return kind, t, u
    return kind, set(), 0


# --------------------------------------------------------------------------- readers
def iter_members(path: Path):
    """Yield (member_name, bytes_or_None, size). Works on a dir or a tar(.gz)."""
    p = path.expanduser()
    if p.is_dir():
        for f in sorted(p.rglob("*")):
            if f.is_file():
                size = f.stat().st_size
                if size > MAX_MEMBER_BYTES:
                    yield str(f.relative_to(p)), None, size
                else:
                    yield str(f.relative_to(p)), f.read_bytes(), size
    elif tarfile.is_tarfile(p):
        with tarfile.open(p, "r:*") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                if m.size > MAX_MEMBER_BYTES:
                    yield m.name, None, m.size
                else:
                    yield m.name, tf.extractfile(m).read(), m.size
    else:
        data = p.read_bytes()
        yield p.name, data, len(data)


# --------------------------------------------------------------------------- inspect
def do_inspect(path: Path):
    kinds, exts, shown = Counter(), Counter(), 0
    total = 0
    for name, data, size in iter_members(path):
        total += 1
        ext = "".join(Path(name).suffixes[-2:]) or "(none)"
        exts[ext] += 1
        if data is None:
            kinds["too-big-skipped"] += 1
            continue
        k, toks, unres = analyse_blob(name, data)
        kinds[k] += 1
        if shown < 6:
            shown += 1
            print(f"\n--- sample {shown}: {name}  ({size:,} bytes, detected: {k})")
            if k == "text":
                print(data[:600].decode("utf-8", errors="replace"))
            else:
                print(f"  GLOBAL tokens found: {sorted(t for t in toks if t.startswith('GLOBAL'))[:12]}")
    print(f"\n=== members: {total:,}")
    print("=== by detected kind:", dict(kinds))
    print("=== by extension   :", dict(exts.most_common(12)))


# --------------------------------------------------------------------------- main check
def load_malhug(csv_path: Path):
    rows = []
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as fh:
        for r in csv.DictReader(fh):
            apis = [a.strip() for a in (r.get("libraries_and_apis") or "").split(",") if a.strip()]
            if apis:
                rows.append({"model_id": (r.get("model_id/dataset_id") or "").strip(),
                             "type": (r.get("type") or "").strip(), "apis": apis})
    return rows


_SET_KEYS = ("inject", "malhug", "benign", "clean", "cluster")


def set_of(name: str) -> str:
    """Group key: the first path component that looks like a set/cluster folder name."""
    parts = name.split("/")[:-1]
    for comp in parts:
        low = comp.lower()
        if any(k in low for k in _SET_KEYS):
            return comp
    return parts[-2] if len(parts) >= 2 else "(unknown)"


BASELINE_PREFIXES = ("GLOBAL:torch", "GLOBAL:collections.", "GLOBAL:numpy", "GLOBAL:_codecs")


def is_baseline(tok: str) -> bool:
    return tok.startswith(BASELINE_PREFIXES)


def write_csv(path, rows):
    if not rows:
        path.write_text("")
        return
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inspect", metavar="PATH", help="print what is inside a dir/tar.gz and exit")
    ap.add_argument("--malhug-csv")
    ap.add_argument("--injected")
    ap.add_argument("--out-dir", default="gt_check")
    args = ap.parse_args()

    if args.inspect:
        return do_inspect(Path(args.inspect))
    if not (args.malhug_csv and args.injected):
        ap.error("need --malhug-csv and --injected (or use --inspect)")

    out = Path(args.out_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)

    per_file, kinds, unresolved, skipped = {}, {}, {}, []
    n = 0
    for name, data, size in iter_members(Path(args.injected)):
        if data is None:
            skipped.append(name)
            continue
        k, toks, unres = analyse_blob(name, data)
        if k in ("binary", "other-text"):
            continue
        per_file[name], kinds[name], unresolved[name] = toks, k, unres
        n += 1
        if n % 500 == 0:
            print(f"  parsed {n:,} files ...")
    if not per_file:
        sys.exit("No parsable files found. Run --inspect on the same path and check the output.")
    print(f"Parsed {len(per_file):,} files; kinds: {dict(Counter(kinds.values()))}")

    models = load_malhug(Path(args.malhug_csv))
    api_models = defaultdict(list)
    for m in models:
        for a in m["apis"]:
            api_models[a].append(m["model_id"])

    anchor = set()
    api_rows = []
    for api, mids in sorted(api_models.items(), key=lambda kv: -len(kv[1])):
        toks = tokens_for_api(api)
        anchor.update(toks)
        hit = [f for f, t in per_file.items() if t & set(toks)]
        api_rows.append({
            "malhug_api": api, "n_malhug_models": len(mids),
            "expected_tokens": " | ".join(toks),
            "n_injected_files_hit": len(hit),
            "pct_hit": f"{100 * len(hit) / len(per_file):.1f}",
            "per_token": "; ".join(f"{t}={sum(1 for f in per_file if t in per_file[f])}" for t in toks),
            "examples": " ; ".join(hit[:3]),
        })
    write_csv(out / "api_coverage.csv", api_rows)

    model_rows = []
    for m in models:
        sets = [set(tokens_for_api(a)) for a in m["apis"]]
        model_rows.append({
            "model_id": m["model_id"], "apis": ",".join(m["apis"]),
            "n_injected_any": sum(1 for t in per_file.values() if any(t & s for s in sets)),
            "n_injected_all": sum(1 for t in per_file.values() if all(t & s for s in sets)),
        })
    write_csv(out / "models_vs_injected.csv", model_rows)

    file_rows, unmatched = [], []
    for f, t in per_file.items():
        hits = sorted(t & anchor)
        others = sorted(x for x in t if x.startswith("GLOBAL:") and x not in anchor)
        nonbase = sorted(x for x in t if x.startswith("GLOBAL:") and not is_baseline(x))
        file_rows.append({"file": f, "set": set_of(f), "kind": kinds[f],
                          "n_nonbaseline_globals": len(nonbase),
                          "nonbaseline_globals": " | ".join(nonbase[:20]),
                          "anchor_hits": " | ".join(hits),
                          "n_unresolved_stack_global": unresolved[f],
                          "other_globals": " | ".join(others[:15])})
        if not hits:
            unmatched.append(f)
    write_csv(out / "injected_file_report.csv", file_rows)
    (out / "unmatched_files.txt").write_text("\n".join(unmatched) + ("\n" if unmatched else ""))

    sets_seen = sorted({set_of(f) for f in per_file})
    tok_files = defaultdict(lambda: Counter())
    for f, t in per_file.items():
        for x in t:
            if x.startswith("GLOBAL:") and not is_baseline(x):
                tok_files[x][set_of(f)] += 1
    wrows = [{"token": x, "n_files": sum(c.values()),
              **{f"files_in_{k}": c.get(k, 0) for k in sets_seen}}
             for x, c in sorted(tok_files.items(), key=lambda kv: -sum(kv[1].values()))]
    write_csv(out / "nonbaseline_global_tokens.csv", wrows)
    per_set = []
    for k in sets_seen:
        fs = [f for f in per_file if set_of(f) == k]
        none_ = sum(1 for f in fs if not any(x.startswith("GLOBAL:") and not is_baseline(x)
                                              for x in per_file[f]))
        per_set.append(f"  {k:<32} files={len(fs):>5}  with-no-non-baseline-GLOBAL={none_}")

    wrapper = Counter(x for t in per_file.values() for x in t
                      if x.startswith("GLOBAL:") and x not in anchor)
    lines = [
        f"Injected files parsed               : {len(per_file):,}  {dict(Counter(kinds.values()))}",
        f"Skipped (too large)                 : {len(skipped)}",
        f"MalHug rows with APIs / distinct    : {len(models):,} / {len(api_models)}",
        f"Files with >=1 MalHug anchor token  : {len(per_file) - len(unmatched):,}",
        f"Files with NO anchor token          : {len(unmatched):,}",
        f"Files with unresolved STACK_GLOBAL  : {sum(1 for u in unresolved.values() if u):,}",
        "", "Per injected set (non-baseline = anything beyond torch/collections/numpy/_codecs):",
        *per_set,
        f"Distinct non-baseline GLOBAL tokens : {len(wrows):,}  (full list: nonbaseline_global_tokens.csv)",
        "", "MalHug APIs never seen in the injected set:",
    ]
    lines += [f"  - {r['malhug_api']} ({r['n_malhug_models']} MalHug models)"
              for r in api_rows if r["n_injected_files_hit"] == 0] or ["  (none)"]
    lines += ["", "Top non-anchor GLOBAL tokens in injected files (wrapper candidates):"]
    lines += [f"  {c:>6}  {t}" for t, c in wrapper.most_common(40) if not is_baseline(t)][:25]
    text = "\n".join(lines)
    (out / "summary.txt").write_text(text + "\n")
    print("\n" + text + f"\n\nReports written to {out}/")


if __name__ == "__main__":
    main()
