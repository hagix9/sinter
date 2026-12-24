"""The v1.23.0 sections of the acceptance kit (acceptance-target.sh, v123-kb-running): their structure.

These tests read the script; they run nothing on a host. What the checks decide is shown by running the section
itself on a Linux host with the product and with a product that is broken on purpose (the record of the phase).

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(os.path.dirname(HERE), "acceptance-harness")
BLOCKS = {
    "v123-audit-running": ["v123-audit-running-state", "v123-audit-detail-levels", "v123-audit-loaded-config"],
    "v123-backup-history": ["v123-backup-history"],
}


def rd(name):
    with open(os.path.join(HARNESS, name), encoding="utf-8") as f:
        return f.read()


class V123Sections(unittest.TestCase):
    def setUp(self):
        t = rd("acceptance-target.sh")
        self.body = re.search(r"^# BEGIN v123-kb-running\n(.*?)^# END v123-kb-running\n", t, re.S | re.M).group(1)
        self.assertLess(t.index("# END v122-kb-lib"), t.index("# BEGIN v123-kb-running"))
        self.assertLess(t.index("# END v123-kb-running"), t.index("# BEGIN v122-kb-end"))

    def test_each_check_is_in_its_gated_block_and_runs_on_every_target(self):
        ids = rd("expected-check-ids.txt").split()
        prof = json.loads(rd("compat-profiles.json"))
        listed = {e["check"] for e in json.loads(rd("applicability.json"))["entries"]}
        for block, checks in BLOCKS.items():
            text = re.search(r"^if acc_run %s; then\n(.*?)^fi # acc_run %s\n" % (block, block), self.body, re.S | re.M).group(1)
            self.assertEqual(sorted(set(re.findall(r"check ([a-z0-9-]+) (?:ok|FAIL)", text))), sorted(checks))
            self.assertEqual(prof["blocks"][block], checks)
            for c in checks:
                self.assertIn(c, ids)
                self.assertNotIn(c, listed)   # never NOT_APPLICABLE
                for p in prof["profiles"].values():
                    self.assertIn(c, p["run_checks"])

    def test_a_check_counts_its_own_steps(self):
        # a step that did not run must fail the check: the number asked for is the number of steps
        parts = re.split(r"^kbb ", self.body, flags=re.M)[1:]
        self.assertEqual(len(parts), 4)
        for part in parts:
            steps = len(re.findall(r"(?:^|[;\s])kbe [a-z]", part))
            want = re.search(r"if kbok (\d+); then", part)
            self.assertEqual(steps, int(want.group(1)), part[:60])
            self.assertIn("kbwhy %s" % want.group(1), part)

    def test_what_is_created_is_restored(self):
        for fn, path in (("kr_restore", "sinter-acc-web.service"), ("kh_restore", "v123bk")):
            self.assertIn("kb_arm %s" % fn, self.body)
            self.assertIn("kb_undo %s" % fn, self.body)
            self.assertIn(path, re.search(r"^%s\(\) \{.*?\}$" % fn, self.body, re.S | re.M).group(0))


if __name__ == "__main__":
    unittest.main()
