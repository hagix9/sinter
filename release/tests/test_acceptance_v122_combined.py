"""Both groups of v1.22.0 sections in one acceptance-target.sh: v122-kb-*
(test_acceptance_v122_groups.py) and v122-kita-common with its five sections
(test_acceptance_v122_kita.py). Each file tests its own sections alone; here:
no shared name, the order, and that the restore of whichever section is running
is the one the EXIT/TERM trap runs, with the text of both present.
"""
import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(os.path.dirname(HERE), "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
KB = ["v122-kb-" + n for n in ("lib", "ansible", "accounts", "sysctl", "service", "selinux", "nm", "crypto", "end")]
K2 = ["v122-kita-common", "v122-weak-deps-checks", "v122-package-trust-checks", "v122-pkg-lock-checks",
      "v122-side-effect-checks", "v122-target-dep-checks"]
EXPORTED = {"LC_ALL", "XDG_STATE_HOME", "DEBIAN_FRONTEND"}   # environment of one command, not a variable of the script


def full():
    with open(TARGET, encoding="utf-8") as f:
        return f.read()


def section(name):
    return re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), full(), re.S | re.M).group(1)


def between(text, first, last):
    i = text.index(first)
    return text[i:text.index(last, i) + len(last)]


class Combined(unittest.TestCase):
    def test_order(self):
        t = full(); at = [t.index("# BEGIN %s\n" % n) for n in ["v122-multiarch-checks"] + KB + K2]
        self.assertEqual(at, sorted(at))
        # nothing between the end of one group and the start of the other
        self.assertEqual(between(t, "# END v122-kb-end\n", "# BEGIN v122-kita-common\n").strip().splitlines(), ["# END v122-kb-end", "", "# BEGIN v122-kita-common"])

    def test_no_shared_function_or_variable_name(self):
        def names(secs):
            t = "\n".join(section(s) for s in secs)
            f = set(re.findall(r"(?m)^\s*([A-Za-z_]\w*)\(\)", t)); v = set(re.findall(r"(?m)(?:^|[;({\s])([A-Z][A-Z0-9_]*)=", t)) - EXPORTED
            return f, v
        (f1, v1), (f2, v2) = names(KB), names(K2)
        self.assertGreater(min(len(f1), len(f2), len(v1), len(v2)), 15)
        self.assertEqual(f1 & f2, set()); self.assertEqual(v1 & v2, set())

    def run_traps(self, where):
        """The real trap code of both groups with recording stand-ins for the restores; TERM, or a plain exit, at one place."""
        lib, com = section("v122-kb-lib"), section("v122-kita-common")
        kb = between(lib, 'KB_ARMED=""\n', "\nkb_traps\n")
        k2 = between(com, 'K2SET=""', "k2_disarm() {") + com.split("k2_disarm() {", 1)[1].split("\n", 1)[0] + "\n"
        stop = {p: ("kill -TERM $$; sleep 1; echo NOT-STOPPED" if w == "term" else "exit 7") if p == where[0] else ":"
                for p, w in [(p, where[1]) for p in ("kb", "gap", "k2", "after")]}
        with tempfile.TemporaryDirectory() as d:
            s = "\n".join(['S="%s"; K2="$S/k2"; mkdir "$K2" "$S/v122kb"' % d,
                           "sudo() { \"$@\"; }", "one() { echo restore-one; }", "two() { echo restore-two; }", kb,
                           "kb_arm one; kb_arm two", stop["kb"], section("v122-kb-end"), stop["gap"],
                           k2, "k2_release() { echo k2-release; }", "k2_putall() { echo k2-files; }", "k2_idle() { :; }",
                           "k2_back() { echo k2-set; }", "k2_snap() { :; }", "k2_extra() { echo k2-extra; }", "k2_arm x", stop["k2"],
                           "k2_disarm", stop["after"], "echo END"])
            p = subprocess.run(["bash", "-c", s], capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout.split(), p.stderr

    def test_the_trap_restores_the_running_section(self):
        one, two = ["restore-two", "restore-one"], ["k2-release", "k2-files", "k2-set", "k2-extra"]
        for how, rc in (("term", 143), ("exit", 7)):
            with self.subTest(how=how):
                self.assertEqual(self.run_traps(("kb", how))[1], one); self.assertEqual(self.run_traps(("kb", how))[0], rc)
                r = self.run_traps(("k2", how)); self.assertEqual(r[1][:6], one + two, r); self.assertEqual(r[0], rc)
        self.assertEqual(self.run_traps(("gap", "exit"))[1], one)
        self.assertEqual(self.run_traps(("after", "exit"))[1], one + two)
        self.assertEqual(self.run_traps(("none", "exit"))[:2], (0, one + two + ["END"]))


if __name__ == "__main__":
    unittest.main()
