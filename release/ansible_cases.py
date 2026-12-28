#!/usr/bin/env python3
"""The ledger of Ansible cases (v1.25.0, docs/design/v1.25.0/ansible-convert.md).

release/ansible-cases.json lists operating goals taken from official Ansible
sources: where each one is written (repository, commit, path, lines, licence),
the goal in our own words, what `sinter convert ansible` makes of it, whether
Sinter can reach the goal, and the cause when something is missing. Four things
are kept apart and never added up (see levels()): every task has output, every
task has the same meaning, the recipe alone reaches the goal, and that was seen
on a real Linux host. A case may name a recipe written by hand (hand) and what
was seen of it on a real Linux host; that is counted apart from the four. No
text of those sources is in this repository. Causes are shared by cases, so that the
weight of one gap is visible.

    ansible_cases.py --check      the ledger is well formed and the overview
                                  docs/design/v1.25.0/ansible-cases.md is current
    ansible_cases.py --write      write the overview again
    ansible_cases.py --measure --sources DIR --sinter BIN --tmp DIR [--record before|now] [--only ID ...]
                     [--plugin-root DIR]
        convert every case again. DIR holds one checkout per source, at the
        pinned commit. The lines are read as text, put into a play in a
        temporary directory below --tmp and given to `sinter convert ansible`;
        every recipe is then checked with `sinter validate`. Nothing of the
        sources is executed and no host is contacted. --record stores the
        counts in the ledger. --plugin-root: a root where firewalld 0.3.0 is
        installed; the cases marked with source.plugin need it, for they are
        converted with --firewalld-plugin.

Exit codes: 0 good; 1 a finding; 2 usage error or unreadable input.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
LEDGER = os.path.join(HERE, "ansible-cases.json")
OVERVIEW = os.path.join(REPO, "docs", "design", "v1.25.0", "ansible-cases.md")
FIXTURES = os.path.join(REPO, "tests", "fixtures", "ansible")
SCHEMA = "sinter-ansible-cases/2"

CLASSES = {
    "A": "missing in Sinter",
    "B": "Sinter has it, the converter does not",
    "C": "possible by combining Sinter features",
    "D": "Sinter has a simpler or safer way",
    "E": "specific to Ansible, need to be considered",
    "F": "deliberately not supported",
    "G": "cannot be judged",
}
PURPOSE = ("reached", "not reached", "not judged")
LINUX = ("not run", "passed", "failed")
REACH = ("yes", "partly", "no", "unknown")
LEVELS = ("high", "medium", "low")
CAUSE_STATUS = ("open", "proposed", "done", "refused")
CASE_STATUS = ("converted", "open", "proposed", "refused")
SHAPES = ("tasks", "fragment", "play")
CAUSE_KEYS = {"title", "class", "missing", "alternative", "value", "frequency", "safety", "priority", "status"}
CASE_KEYS = {"id", "area", "source", "goal", "ansible", "sinter", "class", "causes", "status",
             "regression", "linux", "result", "purpose", "note", "stricter"}
OPTIONAL_KEYS = {"hand"}
HAND_KEYS = {"recipe", "linux"}
SOURCE_KEYS = {"repo", "path", "lines", "shape", "role", "vars", "handlers", "stubs", "local", "licence", "plugin"}
RANGE = re.compile(r"\A\d+-(\d+|end)(,\d+-\d+)*\Z")
MAX_TEXT = 400


class InputError(Exception):
    """Unreadable input (exit 2)."""


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise InputError(f"{path}: {e}")


# ---- form ---------------------------------------------------------------------
def outcome(counts):
    """full, part or none, from [converted, partial, unconverted]."""
    c, p, u = counts
    if p == u == 0 and c > 0:
        return "full"
    return "part" if c + p > 0 else "none"


def levels(case):
    """What is known of the converted recipe; each level needs more than the one before.

    syntax   every task and handler gave output, some perhaps with a named difference
    meaning  every task and handler was converted with the same meaning
    purpose  the recipe alone reaches the goal of the case (judged from what the engine does)
    linux    that was seen on a real Linux host
    complete meaning and purpose: only this counts as completely converted
    """
    c, p, u = case["result"]["now"]
    d = {"syntax": u == 0 and c + p > 0, "meaning": outcome([c, p, u]) == "full",
         "purpose": case["purpose"] == "reached", "linux": case["linux"] == "passed"}
    d["complete"] = d["meaning"] and d["purpose"]
    return d


def check(led, fixtures=FIXTURES):
    """Every finding as a text; empty when the ledger is well formed."""
    out = []
    if led.get("schema") != SCHEMA:
        return [f"schema is not {SCHEMA}"]
    sources, causes, cases = led.get("sources", {}), led.get("causes", {}), led.get("cases", [])
    for k, s in sources.items():
        if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", s.get("url", "")):
            out.append(f"source {k}: url")
        if not re.fullmatch(r"[0-9a-f]{40}", s.get("commit", "")):
            out.append(f"source {k}: commit is not a full commit id")
        if not s.get("licence"):
            out.append(f"source {k}: licence")
    for k, c in causes.items():
        if set(c) != CAUSE_KEYS:
            out.append(f"cause {k}: keys {sorted(set(c) ^ CAUSE_KEYS)}")
            continue
        if c["class"] not in CLASSES:
            out.append(f"cause {k}: class {c['class']}")
        if c["status"] not in CAUSE_STATUS:
            out.append(f"cause {k}: status {c['status']}")
        if any(c[f] not in LEVELS for f in ("value", "frequency", "safety")):
            out.append(f"cause {k}: value, frequency and safety are one of {', '.join(LEVELS)}")
        if c["priority"] not in (1, 2, 3, 4):
            out.append(f"cause {k}: priority is 1 (first) to 4 (none planned)")
    seen, used = set(), set()
    for n, c in enumerate(cases):
        i = c.get("id", f"#{n + 1}")
        if set(c) - OPTIONAL_KEYS != CASE_KEYS:
            out.append(f"{i}: keys {sorted(set(c) ^ CASE_KEYS)}")
            continue
        if i in seen or not re.fullmatch(r"[a-z0-9-]+", i):
            out.append(f"{i}: the id is not a unique lower-case name")
        seen.add(i)
        s = c["source"]
        if not set(s) <= SOURCE_KEYS or s.get("repo") not in sources or s.get("shape") not in SHAPES:
            out.append(f"{i}: source")
        elif not RANGE.match(s.get("lines", "")) or s.get("path", "").startswith(("/", ".")):
            out.append(f"{i}: source path or lines")
        for f in ("goal", "ansible", "note", "stricter"):
            if c[f] is None and f in ("note", "stricter"):
                continue
            if not c[f] or "\n" in c[f] or len(c[f]) > MAX_TEXT:
                out.append(f"{i}: {f} is one line of at most {MAX_TEXT} characters, in our own words")
        if c["sinter"] not in REACH or c["status"] not in CASE_STATUS or c["linux"] not in LINUX \
                or c["purpose"] not in PURPOSE:
            out.append(f"{i}: sinter, status, linux or purpose")
        for k in c["causes"]:
            used.add(k)
            if k not in causes:
                out.append(f"{i}: unknown cause {k}")
        known = [causes[k] for k in c["causes"] if k in causes]
        for w in ("before", "now"):
            r = c["result"].get(w)
            if not (isinstance(r, list) and len(r) == 3 and all(isinstance(x, int) and x >= 0 for x in r) and sum(r)):
                out.append(f"{i}: result.{w} is [converted, partial, unconverted]")
                break
        else:
            b, now = c["result"]["before"], c["result"]["now"]
            # Output alone is not the goal: a converted task can still miss it.
            lv = levels(c)
            done = lv["complete"]
            if lv["purpose"] and not lv["syntax"]:
                out.append(f"{i}: the purpose cannot be reached by a recipe without every task: {now}")
            if lv["purpose"] and c["sinter"] != "yes":
                out.append(f"{i}: the recipe is said to reach the goal, but Sinter not")
            if (lv["linux"] and not lv["purpose"]) or (c["linux"] == "failed" and lv["purpose"]):
                out.append(f"{i}: linux {c['linux']}, but purpose {c['purpose']}")
            if lv["syntax"] and not lv["purpose"] and not c["note"]:
                out.append(f"{i}: every task has output and the purpose is not reached: the note says why")
            if sum(b) == sum(now) and (now[0] < b[0] or now[2] > b[2]) and not c["stricter"]:
                out.append(f"{i}: the converter got worse: {b} -> {now}")
            if done != (c["status"] == "converted"):
                out.append(f"{i}: status {c['status']} does not fit the result {now}")
            if done and c["class"] is not None:
                out.append(f"{i}: converted and reached, so class is null")
            if not done and c["class"] not in {k["class"] for k in known}:
                out.append(f"{i}: class {c['class']} is the class of none of its causes")
        h = c.get("hand")
        if h is not None:
            # recipe: a file of this repository, or null when only the evidence of the run is kept.
            if not isinstance(h, dict) or set(h) != HAND_KEYS or h["linux"] not in LINUX:
                out.append(f"{i}: hand has recipe and linux")
            else:
                if h["recipe"] is not None and not os.path.isfile(os.path.join(REPO, h["recipe"])):
                    out.append(f"{i}: hand recipe {h['recipe']} does not exist")
                if h["linux"] == "passed" and c["sinter"] != "yes":
                    out.append(f"{i}: a recipe by hand reached the goal on Linux, but Sinter is said not to")
                if h["linux"] == "failed" and c["sinter"] == "yes":
                    out.append(f"{i}: the recipe by hand failed on Linux, but Sinter is said to reach the goal")
        if c["class"] == "A" and c["sinter"] == "yes":
            out.append(f"{i}: class A, but Sinter is said to reach the goal")
        if c["class"] in ("B", "C", "D") and c["sinter"] in ("no", "unknown"):
            out.append(f"{i}: class {c['class']}, but Sinter is said not to reach the goal")
        if c["regression"] is not None and not os.path.isfile(os.path.join(fixtures, c["regression"])):
            out.append(f"{i}: regression fixture {c['regression']} does not exist")
    for k in sorted(set(causes) - used):
        out.append(f"cause {k}: no case names it")
    return out


# ---- figures and overview -----------------------------------------------------
def figures(led):
    cases = led["cases"]
    f = {"cases": len(cases)}
    for w in ("before", "now"):
        o = [outcome(c["result"][w]) for c in cases]
        f[w] = {k: o.count(k) for k in ("full", "part", "none")}
        f[w]["tasks"] = [sum(c["result"][w][i] for c in cases) for i in range(3)]
    lv = [levels(c) for c in cases]
    f["levels"] = {k: sum(x[k] for x in lv) for k in ("syntax", "meaning", "purpose", "linux", "complete")}
    f["reach"] = {k: sum(c["sinter"] == k for c in cases) for k in REACH}
    f["class"] = {k: sum(c["class"] == k for c in cases) for k in CLASSES}
    f["linux"] = {k: sum(c["linux"] == k for c in cases) for k in LINUX}
    f["hand"] = [c["id"] for c in cases if (c.get("hand") or {}).get("linux") == "passed"]
    f["seen"] = sum(levels(c)["linux"] or c["id"] in f["hand"] for c in cases)
    f["regression"] = sum(c["regression"] is not None for c in cases)
    f["weight"] = {k: [c["id"] for c in cases if k in c["causes"]] for k in led["causes"]}
    return f


def cell(s):
    return str(s).replace("|", "\\|")


def link(led, c):
    s = c["source"]
    src = led["sources"][s["repo"]]
    a, b = s["lines"].split(",")[0].split("-")
    anchor = f"#L{a}" + ("" if b == "end" else f"-L{b}")
    plain = "?plain=1" if s["path"].endswith(".rst") else ""
    return f"[{s['repo']}]({src['url']}/blob/{src['commit']}/{s['path']}{plain}{anchor})"


def overview(led):
    f = figures(led)
    n = f["cases"]
    L = [
        "# Ansible cases: overview",
        "",
        "Generated from `release/ansible-cases.json` by `release/ansible_cases.py --write`; do not edit.",
        "What the figures mean and what is not verified: [ansible-convert.md](ansible-convert.md).",
        "",
        "## Figures",
        "",
        f"| {n} cases | before v1.25.0 work | now |",
        "|---|---|---|",
    ]
    for k, t in (("full", "every task converted with the same meaning"), ("part", "partly converted"),
                 ("none", "not converted")):
        L.append(f"| {t} | {f['before'][k]} | {f['now'][k]} |")
    for i, t in enumerate(("converted", "partial", "unconverted")):
        L.append(f"| tasks and handlers {t} | {f['before']['tasks'][i]} | {f['now']['tasks'][i]} |")
    r, v = f["reach"], f["levels"]
    L += [
        "",
        "Four questions, kept apart; each needs more than the one before:",
        "",
        "| Level | Cases |",
        "|---|---|",
        f"| 1. syntax: every task gave output, perhaps with a named difference | {v['syntax']} |",
        f"| 2. meaning: every task has the same meaning | {v['meaning']} |",
        f"| 3. purpose: the recipe alone reaches the goal (also with a named difference) | {v['purpose']} |",
        f"| 4. confirmed on a real Linux host | {v['linux']} (run there without reaching it: {f['linux']['failed']}) |",
        f"| completely converted: 2 and 3 together | {v['complete']} |",
        "",
        f"The operating goal can be reached with Sinter today: yes {r['yes']}, partly {r['partly']}, no {r['no']}, "
        f"not judged {r['unknown']} (judged per goal, not from the output of the converter).",
        f"Seen on a real Linux host with a recipe written by hand: {len(f['hand'])}; "
        f"with a recipe by hand or the converted one: {f['seen']}.",
        f"Cases with a regression fixture of our own: {f['regression']}.",
        "",
        "| Class | Meaning | Cases |",
        "|---|---|---|",
        f"| – | completely converted | {sum(c['class'] is None for c in led['cases'])} |",
    ]
    L += [f"| {k} | {t} | {f['class'][k]} |" for k, t in CLASSES.items()]
    L += [
        "",
        "## Causes by weight",
        "",
        "A case can have several causes; its class is the class of the cause that matters most for its goal.",
        "",
        "| Cause | Class | Cases | Value / frequency / safety | Priority | Status | Missing or needed | With Sinter today |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for k in sorted(led["causes"], key=lambda k: (-len(f["weight"][k]), led["causes"][k]["priority"], k)):
        c = led["causes"][k]
        L.append("| " + " | ".join(cell(x) for x in (
            f"`{k}`: {c['title']}", c["class"], len(f["weight"][k]),
            f"{c['value']} / {c['frequency']} / {c['safety']}", c["priority"], c["status"],
            c["missing"], c["alternative"])) + " |")
    L += [
        "",
        "## Cases",
        "",
        "Result: converted / partial / unconverted tasks and handlers, now. Recipe: whether it alone reaches the goal.",
        "By hand: whether Sinter can reach it at all.",
        "",
        "| Case | Goal | Source | Result | Recipe | Real Linux | By hand | Class | Causes | Test |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for c in led["cases"]:
        L.append("| " + " | ".join(cell(x) for x in (
            f"`{c['id']}`", c["goal"], link(led, c), "/".join(map(str, c["result"]["now"])),
            c["purpose"], c["linux"], c["sinter"],
            c["class"] or "–", ", ".join(f"`{k}`" for k in c["causes"]) or "–",
            "yes" if c["regression"] else "no")) + " |")
    byhand = [c for c in led["cases"] if c.get("hand")]
    if byhand:
        L += ["", "## Recipes by hand", "",
              "| Case | Recipe | Real Linux |", "|---|---|---|"]
        for c in byhand:
            r = c["hand"]["recipe"]
            where = f"[`{os.path.basename(r)}`](../../../{r})" if r else "in the evidence of the run only"
            L.append(f"| `{c['id']}` | {where} | {c['hand']['linux']} |")
    for f, t in (("note", "Every task has output, the goal is not reached, or something is to be known"),
                 ("stricter", "Counted lower than before, on purpose")):
        if any(c[f] for c in led["cases"]):
            L += ["", f"## {t}", ""] + [f"- `{c['id']}`: {c[f]}" for c in led["cases"] if c[f]]
    return "\n".join(L) + "\n"


# ---- measure ------------------------------------------------------------------
def pick(path, lines):
    """The named lines of a text file, without their common indentation."""
    with open(path, encoding="utf-8") as f:
        text = f.read().splitlines()
    out = []
    for part in lines.split(","):
        a, b = part.split("-")
        out += text[int(a) - 1:None if b == "end" else int(b)]
    return textwrap.dedent("\n".join(out)) + "\n"


def body(path):
    """A YAML file of the sources without its document start."""
    return "".join(x for x in pick(path, "1-end").splitlines(True) if x.rstrip() != "---")


def playbook(case, root):
    """The text of the playbook that stands for one case."""
    s = case["source"]
    text = pick(os.path.join(root, s["path"]), s["lines"])
    if s["shape"] == "play":
        return text
    head = "- hosts: all\n  become: true\n"
    if s.get("vars"):
        head += "  vars:\n" + "".join(textwrap.indent(body(os.path.join(root, v)), "    ") for v in s["vars"])
    if s["shape"] == "fragment":
        return head + textwrap.indent(text, "  ")
    out = head + "  tasks:\n" + textwrap.indent(text, "    ")
    handlers = None
    if s.get("handlers"):
        path, lines = s["handlers"].split(":")
        handlers = pick(os.path.join(root, path), lines)
    elif s.get("role") and os.path.isfile(os.path.join(root, s["role"], "handlers", "main.yml")):
        handlers = body(os.path.join(root, s["role"], "handlers", "main.yml"))
    if handlers:
        out += "  handlers:\n" + textwrap.indent(handlers, "    ")
    return out


def measure(case, root, sinter, tmp, plugin_root=None):
    """[converted, partial, unconverted] and the report of one case."""
    d = tempfile.mkdtemp(prefix=case["id"] + "-", dir=tmp)
    try:
        book, recipe, report = (os.path.join(d, x) for x in ("playbook.yml", "recipe.yaml", "report.json"))
        with open(book, "w", encoding="utf-8") as f:
            text = playbook(case, root)
            # A path of the example's control host: looked up beside the playbook.
            for prefix in case["source"].get("local", []):
                text = text.replace("src: " + prefix, "src: ")
            f.write(text)
        for sub in ("files", "templates"):
            src = os.path.join(root, case["source"].get("role", "-"), sub)
            if os.path.isdir(src):
                shutil.copytree(src, os.path.join(d, sub))
        # A file the example names and its source does not have.
        for stub in case["source"].get("stubs", []):
            p = os.path.join(d, stub)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write("# stand-in for a file the example names\n")

        def run(*args):
            return subprocess.run([sinter, *args], cwd=d, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=60)
        plugin = []
        if case["source"].get("plugin"):
            if not plugin_root:
                raise InputError(f"{case['id']}: needs --plugin-root")
            plugin = ["--plugin-root", plugin_root]
        r = run("convert", "ansible", book, "--output", recipe, "--report", report,
                *(["--firewalld-plugin"] if plugin else []), *plugin)
        if r.returncode not in (0, 4):
            raise InputError(f"{case['id']}: convert exit {r.returncode}: {r.stderr.strip()[-300:]}")
        v = run("validate", recipe, *plugin)
        if v.returncode != 0:
            raise InputError(f"{case['id']}: the recipe does not validate: {v.stderr.strip()[-300:]}")
        rep = load(report)
        c = rep["summary"]
        return [c["converted"], c["partial"], c["unconverted"]], rep
    finally:
        shutil.rmtree(d)


def checkout_commit(path):
    r = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    return r.stdout.strip()


def run_measure(led, a):
    for k, s in led["sources"].items():
        if checkout_commit(os.path.join(a.sources, k)) != s["commit"]:
            raise InputError(f"{k}: the checkout is not at commit {s['commit']}")
    bad = 0

    def one(c):
        try:
            return measure(c, os.path.join(a.sources, c["source"]["repo"]), a.sinter, a.tmp, a.plugin_root)
        except (InputError, OSError, subprocess.TimeoutExpired) as e:
            return None, f"{c['id']}: {e}"
    cases = [c for c in led["cases"] if not a.only or c["id"] in a.only]
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(one, cases))
    for c, (got, rep) in zip(cases, results):
        if got is None:
            print(f"FAIL {rep}")
            bad += 1
            continue
        why = sorted({r["code"] + (": " + r["detail"] if r.get("detail") else "")
                      for i in rep["items"] for r in i["reasons"]})
        print(f"{c['id']}\t{'/'.join(map(str, got))}\t{outcome(got)}\t{'; '.join(why)}")
        if a.record:
            c["result"][a.record] = got
        elif got != c["result"]["now"]:
            print(f"DIFFERS {c['id']}: the ledger says {c['result']['now']}")
            bad += 1
    if a.record and not bad:
        write_ledger(led)
    return 1 if bad else 0


def write_ledger(led):
    with open(LEDGER, "w", encoding="utf-8") as f:
        f.write(json.dumps(led, indent=1, ensure_ascii=False) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description="The ledger of Ansible cases.")
    g = p.add_mutually_exclusive_group(required=True)
    for o in ("--check", "--write", "--measure"):
        g.add_argument(o, action="store_true")
    for o in ("--sources", "--sinter", "--tmp", "--plugin-root"):
        p.add_argument(o)
    p.add_argument("--record", choices=("before", "now"))
    p.add_argument("--only", nargs="+")
    a = p.parse_args(argv)
    try:
        led = load(LEDGER)
        if a.measure:
            if not (a.sources and a.sinter and a.tmp):
                raise InputError("--measure needs --sources, --sinter and --tmp")
            return run_measure(led, a)
        found = check(led)
        for x in found:
            print(f"FAIL {x}")
        if found:
            return 1
        text = overview(led)
        if a.write:
            with open(OVERVIEW, "w", encoding="utf-8") as f:
                f.write(text)
        else:
            try:
                with open(OVERVIEW, encoding="utf-8") as f:
                    current = f.read()
            except OSError as e:
                raise InputError(f"{OVERVIEW}: {e}")
            if current != text:
                print("FAIL the overview is not current: run release/ansible_cases.py --write")
                return 1
        f = figures(led)
        v = f["levels"]
        print(f"ansible cases: {f['cases']}; every task has output {v['syntax']}, same meaning {v['meaning']}, "
              f"goal reached by the recipe {v['purpose']}, seen on real Linux {v['linux']}; "
              f"completely converted {v['complete']}")
        return 0
    except InputError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
