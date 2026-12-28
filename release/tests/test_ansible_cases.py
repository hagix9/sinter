"""release/ansible_cases.py (v1.25.0): the ledger of Ansible cases is well
formed, its overview is current, and the check finds what must not happen.

Run: python3 -m unittest discover -s release/tests
"""
import copy
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import ansible_cases as ac  # noqa: E402


def ledger():
    cause = {"title": "t", "missing": "m", "alternative": "a", "value": "high", "frequency": "high",
             "safety": "high", "priority": 1, "status": "open"}
    case = {"id": "one", "area": "files", "goal": "a goal", "ansible": "a module", "linux": "not run",
            "source": {"repo": "r", "path": "a/b.yml", "lines": "2-3", "shape": "tasks"},
            "sinter": "yes", "class": None, "causes": [], "status": "converted", "regression": None,
            "purpose": "reached", "note": None, "stricter": None,
            "result": {"before": [0, 0, 1], "now": [1, 0, 0]}}
    gap = {**copy.deepcopy(case), "id": "two", "class": "B", "causes": ["b"], "status": "open",
           "purpose": "not reached",
           "result": {"before": [1, 0, 1], "now": [1, 0, 1]}}
    return {"schema": ac.SCHEMA,
            "sources": {"r": {"url": "https://github.com/o/r", "commit": "0" * 40, "licence": "L"}},
            "causes": {"b": {**cause, "class": "B"}},
            "cases": [case, gap]}


class Ledger(unittest.TestCase):
    def test_the_repository_ledger_is_good_and_its_overview_is_current(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(ac.main(["--check"]), 0, out.getvalue())
        led = ac.load(ac.LEDGER)
        self.assertGreaterEqual(len(led["cases"]), 100)
        self.assertGreaterEqual(len({c["area"] for c in led["cases"]}), 9)

    def test_a_good_ledger_and_its_figures(self):
        led = ledger()
        self.assertEqual(ac.check(led), [])
        f = ac.figures(led)
        self.assertEqual(f["before"], {"full": 0, "part": 1, "none": 1, "tasks": [1, 0, 2]})
        self.assertEqual(f["now"], {"full": 1, "part": 1, "none": 0, "tasks": [2, 0, 1]})
        self.assertEqual(f["weight"], {"b": ["two"]})
        self.assertEqual(f["levels"], {"syntax": 1, "meaning": 1, "purpose": 1, "linux": 0, "complete": 1})
        self.assertIn("/blob/" + "0" * 40 + "/a/b.yml#L2-L3", ac.overview(led))

    def test_findings(self):
        def case(n, **kw):
            return lambda led: led["cases"][n].update(kw)
        for change, want in [
            (case(1, id="one"), "unique"),
            (case(0, goal="two\nlines"), "own words"),
            (case(0, goal="x" * 500), "own words"),
            (case(1, causes=["nope"]), "unknown cause"),
            (case(1, **{"class": "A"}), "class A"),
            (case(1, sinter="no"), "said not to reach"),
            (case(1, status="converted"), "does not fit"),
            (case(1, result={"before": [1, 0, 1], "now": [0, 0, 2]}), "got worse"),
            (case(1, result={"before": [1, 0, 1], "now": [0, 0, 0]}), "result.now"),
            # Output without the goal is not a success.
            (case(0, sinter="partly"), "but Sinter not"),
            (case(0, purpose="not reached"), "does not fit"),
            (case(0, purpose="not reached", status="open"), "the note says why"),
            (case(0, purpose="perhaps"), "purpose"),
            (case(1, purpose="reached"), "without every task"),
            (case(1, linux="passed"), "linux passed, but"),
            (case(0, linux="failed"), "linux failed, but"),
            (case(0, regression="none.yml"), "does not exist"),
            (case(0, linux="yes"), "linux"),
            (lambda led: led["cases"][0]["source"].update(path="/abs"), "source path"),
            (lambda led: led["cases"][0].pop("goal"), "keys"),
            (lambda led: led["sources"]["r"].update(commit="main"), "full commit"),
            (lambda led: led["causes"]["b"].update({"class": "Z"}), "class Z"),
            (lambda led: led["causes"].update(c=dict(led["causes"]["b"])), "no case names it"),
        ]:
            led = ledger()
            change(led)
            found = ac.check(led)
            self.assertTrue(any(want in x for x in found), (want, found))


class ByHand(unittest.TestCase):
    def test_a_recipe_by_hand_is_counted_apart_from_the_levels(self):
        led = ledger()
        led["cases"][1]["hand"] = {"recipe": None, "linux": "passed"}
        self.assertEqual(ac.check(led), [])
        f = ac.figures(led)
        self.assertEqual((f["hand"], f["seen"], f["levels"]["linux"]), (["two"], 1, 0))
        self.assertIn("written by hand: 1;", ac.overview(led))

    def test_findings(self):
        for hand, sinter, want in [
            ({"recipe": "no/such.yaml", "linux": "not run"}, "yes", "does not exist"),
            ({"recipe": None}, "yes", "recipe and linux"),
            ({"recipe": None, "linux": "perhaps"}, "yes", "recipe and linux"),
            ({"recipe": None, "linux": "passed"}, "partly", "said not to"),
            ({"recipe": None, "linux": "failed"}, "yes", "said to reach"),
        ]:
            led = ledger()
            led["cases"][1].update(hand=hand, sinter=sinter)
            self.assertTrue(any(want in x for x in ac.check(led)), (want, ac.check(led)))


class Levels(unittest.TestCase):
    def test_every_level_needs_more_than_the_one_before(self):
        c = ledger()["cases"][0]

        def lv(now, purpose, linux="not run"):
            x = ac.levels({**c, "result": {"now": now}, "purpose": purpose, "linux": linux})
            return "".join(k[0] for k in ("syntax", "meaning", "purpose", "linux", "complete") if x[k])
        self.assertEqual(lv([1, 0, 0], "reached", "passed"), "smplc")
        self.assertEqual(lv([1, 0, 0], "not reached", "failed"), "sm")
        # A removal that the plan refuses is not a complete conversion (IA-02).
        self.assertEqual(lv([0, 1, 0], "not reached"), "s")
        self.assertEqual(lv([0, 1, 0], "reached"), "sp")
        self.assertEqual(lv([1, 0, 1], "not reached"), "")

    def test_a_stricter_count_needs_its_reason(self):
        led = ledger()
        led["cases"][1].update(result={"before": [1, 0, 1], "now": [0, 1, 1]})
        self.assertTrue(any("got worse" in x for x in ac.check(led)))
        led["cases"][1]["stricter"] = "the count before was wrong"
        self.assertEqual(ac.check(led), [])


class Playbook(unittest.TestCase):
    def test_the_named_lines_become_a_play(self):
        with tempfile.TemporaryDirectory() as root:
            for path, text in [
                ("role/tasks/main.yml", "---\n  - name: a\n    dnf: name=x\n\n  - name: b\n"),
                ("role/handlers/main.yml", "---\n- name: h\n"),
                ("vars.yml", "---\nport: 80\n"),
            ]:
                p = os.path.join(root, path)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
            src = {"path": "role/tasks/main.yml", "lines": "2-3", "shape": "tasks", "role": "role", "vars": ["vars.yml"]}
            self.assertEqual(
                ac.playbook({"source": src}, root),
                "- hosts: all\n  become: true\n  vars:\n    port: 80\n  tasks:\n    - name: a\n      dnf: name=x\n"
                "  handlers:\n    - name: h\n")
            src = {"path": "role/tasks/main.yml", "lines": "5-end", "shape": "play"}
            self.assertEqual(ac.playbook({"source": src}, root), "- name: b\n")


if __name__ == "__main__":
    unittest.main()
