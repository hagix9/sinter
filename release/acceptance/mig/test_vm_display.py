"""Display and fixture helpers of the MIG guest steps (Owner #70 §9 B/H).

#67 lost exit codes, refusal reasons and written/refused lines because the
steps cut their displays (`head -N`, `LINES_MAX`). These tests pin the fix:
the helpers print the whole output, the steps in scope no longer cut a
display, and the A7 bit flip changes exactly one bit of a copy.

Run: python3 -m unittest test_vm_display (bash required; no root, no VM).
The guest steps use unquoted $W paths (W=/root/snmige in the guest); the A7
test quotes $W when it runs those lines, so a TMPDIR with spaces works.
"""
import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VM = os.path.join(HERE, "vm")
LIB = os.path.join(VM, "lib.sh")

# Steps of the batches re-measured in #70 (default, r1, bs, a4, relabel).
IN_SCOPE = [
    "lib.sh", "vm-r3-02-collect.sh", "vm-06-inspect.sh", "vm-07-rr.sh",
    "vm-08-apply.sh", "vm-10-conflict.sh", "vm-r3-03b-hostkey-unmapped.sh",
    "vm-r1-cases.sh", "vm-a4-accounts.sh", "vm-a4h-hashes.sh", "vm-bs-e2e.sh", "vm-relabel.sh",
]


def bash(script, env=None):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e, timeout=60)


def lib_prefix(tmp):
    # lib.sh sets W=/root/snmige; its two reads of $W/col.pub fail harmlessly
    # on a workstation (stderr dropped). Only the helpers are used.
    return f'source "{LIB}" 2>/dev/null; W="{tmp}"; '


class ShowOut(unittest.TestCase):
    def test_prints_every_line_without_a_cut(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "out.txt")
            with open(f, "w") as fh:
                for i in range(300):
                    fh.write(f"line {i}\r\n\n")
            r = bash(lib_prefix(t) + f'show_out "{f}"')
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(len(lines), 300)
            self.assertEqual(lines[0], "   | line 0")
            self.assertEqual(lines[-1], "   | line 299")
            self.assertNotIn("\r", r.stdout)

    def test_strips_colour_codes(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "out.txt")
            with open(f, "w") as fh:
                fh.write("\x1b[31msinter:\x1b[0m refused\n")
            r = bash(lib_prefix(t) + f'show_out "{f}"')
            self.assertEqual(r.stdout, "   | sinter: refused\n")

    def test_lines_max_zero_shows_the_count_only(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "out.txt")
            with open(f, "w") as fh:
                fh.write("a\n\nb\nc\n")
            r = bash(lib_prefix(t) + f'LINES_MAX=0 show_out "{f}"')
            self.assertIn("full output not shown: 3 lines", r.stdout)
            self.assertNotIn("| a", r.stdout)

    def test_any_other_lines_max_no_longer_cuts(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "out.txt")
            with open(f, "w") as fh:
                fh.write("".join(f"l{i}\n" for i in range(20)))
            r = bash(lib_prefix(t) + f'LINES_MAX=4 show_out "{f}"')
            self.assertEqual(len(r.stdout.splitlines()), 20)


class Helpers(unittest.TestCase):
    def test_art_counts_the_written_path(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "a.age")
            r = bash(lib_prefix(t) + f'art x "{p}"; : > "{p}"; art y "{p}"')
            self.assertEqual(r.stdout.splitlines(), ["   OBS x written: 0", "   OBS y written: 1"])

    def test_sshd_accepts_counts_only_accepted_lines(self):
        with tempfile.TemporaryDirectory() as t:
            stub = os.path.join(t, "journalctl")
            with open(stub, "w") as fh:
                fh.write("#!/bin/sh\nprintf 'Accepted publickey for root\\nFailed x\\nAccepted publickey for u\\nServer listening\\n'\n")
            os.chmod(stub, 0o755)
            r = bash(lib_prefix(t) + 'sleep() { :; }; sshd_accepts 0', env={"PATH": t + ":" + os.environ["PATH"]})
            self.assertEqual(r.stdout.strip(), "2")

    def test_nocol_and_col_use_show_out(self):
        src = open(LIB).read()
        for fn in ("col", "nocol"):
            body = re.search(r"^%s\(\) \{\n(.*?)^\}" % fn, src, re.S | re.M).group(1)
            self.assertIn("show_out $W/out-$name.txt", body)
            self.assertNotIn("head -", body)


class NoDisplayCut(unittest.TestCase):
    # A display cut is `head -<n>` or `tail -<n>` on a pipeline that prints
    # (data extraction `head -1` feeding a variable and byte reads `head -c`
    # are not displays).
    CUT = re.compile(r"\|\s*(head|tail)\s+-(\d+|\$\{LINES_MAX)")

    def test_steps_in_scope_never_cut_a_display(self):
        bad = []
        for name in IN_SCOPE:
            for n, line in enumerate(open(os.path.join(VM, name)), 1):
                for m in self.CUT.finditer(line):
                    if m.group(2) == "1" and ("=$(" in line or "sed -n" in line):
                        continue  # head -1 into a variable: data, not display
                    bad.append(f"{name}:{n}: {line.strip()[:100]}")
        self.assertEqual(bad, [])

    def test_no_lines_max_other_than_zero(self):
        bad = []
        for name in IN_SCOPE:
            for n, line in enumerate(open(os.path.join(VM, name)), 1):
                for m in re.finditer(r"LINES_MAX=(\d+)", line):
                    if m.group(1) != "0":
                        bad.append(f"{name}:{n}")
        self.assertEqual(bad, [])

    def test_bash_syntax_of_every_step(self):
        for name in sorted(os.listdir(VM)):
            if name.endswith(".sh"):
                r = subprocess.run(["bash", "-n", os.path.join(VM, name)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")


class A7BitFlip(unittest.TestCase):
    def flip_lines(self):
        src = open(os.path.join(VM, "vm-06-inspect.sh")).read()
        lines = [l for l in src.splitlines() if l.startswith(("OFF=", "B=$(dd", 'printf "$(printf'))]
        self.assertEqual(len(lines), 3)
        # quoting $W changes nothing for the guest's space-free W
        return "\n".join(lines).replace("$W/", '"$W"/')

    def test_flips_exactly_one_bit_of_the_copy_and_keeps_the_size(self):
        with tempfile.TemporaryDirectory() as t:
            r3 = os.path.join(t, "r3")
            os.mkdir(r3)
            data = os.urandom(4097)
            for name in ("tree.age", "mut.age"):
                with open(os.path.join(r3, name), "wb") as fh:
                    fh.write(data)
            # stat -c is GNU; the guest is Linux. Provide a portable stand-in.
            shim = 'stat() { if [ "$1" = -c ] && [ "$2" = %s ]; then wc -c < "$3" | tr -d " "; else command stat "$@"; fi; }\n'
            r = bash(shim + f'W="{t}"\n' + self.flip_lines())
            self.assertEqual(r.returncode, 0, r.stderr)
            orig = open(os.path.join(r3, "tree.age"), "rb").read()
            mut = open(os.path.join(r3, "mut.age"), "rb").read()
            self.assertEqual(orig, data)
            self.assertEqual(len(mut), len(data))
            diff = [(i, a ^ b) for i, (a, b) in enumerate(zip(orig, mut)) if a != b]
            self.assertEqual(len(diff), 1)
            self.assertEqual(diff[0][0], len(data) // 2)
            self.assertEqual(bin(diff[0][1]).count("1"), 1)

    def test_every_byte_value_flips(self):
        # NUL, newline and high bytes go through the printf round trip intact.
        with tempfile.TemporaryDirectory() as t:
            r3 = os.path.join(t, "r3")
            os.mkdir(r3)
            shim = 'stat() { if [ "$1" = -c ] && [ "$2" = %s ]; then wc -c < "$3" | tr -d " "; else command stat "$@"; fi; }\n'
            for v in (0, 1, 10, 37, 92, 127, 128, 255):
                data = bytes([65, 65, v, 65, 65])  # middle offset 2
                with open(os.path.join(r3, "mut.age"), "wb") as fh:
                    fh.write(data)
                r = bash(shim + f'W="{t}"\n' + self.flip_lines())
                self.assertEqual(r.returncode, 0, r.stderr)
                mut = open(os.path.join(r3, "mut.age"), "rb").read()
                self.assertEqual(mut, bytes([65, 65, v ^ 1, 65, 65]), v)


class FixtureScope(unittest.TestCase):
    def test_a4_accounts_stays_plan_only(self):
        src = open(os.path.join(VM, "vm-a4-accounts.sh")).read()
        self.assertNotIn("$S apply", src)

    def test_a4h_apply_targets_only_the_synthetic_accounts(self):
        src = open(os.path.join(VM, "vm-a4h-hashes.sh")).read()
        applies = [l for l in src.splitlines() if "$S apply" in l]
        # the original pair plus the two Owner #71 $5$ applies, all on the
        # same synthetic-account recipe (guard below runs before the first)
        self.assertEqual(len(applies), 4)
        for l in applies:
            self.assertIn("$A4/rr/restore.yaml", l)
        self.assertIn("restore-recipe $A4/h.age", src)
        self.assertIn('HU="${P}ea ${P}ep ${P}ey ${P}e5"', src)
        # the guard that refuses a recipe naming any other account runs before the first apply
        self.assertLess(src.index("ABORT: the recipe names an account outside the fixtures"), src.index("run a4-h-apply"))

    def test_a4h_runs_only_after_a4_accounts_finished(self):
        drv = open(os.path.join(HERE, "run-mig-e2e.sh")).read()
        self.assertIn("""if grep -q '^A4_DONE' "$ev/a4-accounts.txt" 2>/dev/null; then step a4h-hashes""", drv)

    def test_a4_alias_is_removed_without_home_removal(self):
        src = open(os.path.join(VM, "vm-a4-accounts.sh")).read()
        self.assertNotIn("userdel -r $AL4", src)
        self.assertIn("useradd -o", src)
        # c70-11-a4: the busy-uid force applies only to an alias without home or mail spool
        f = src.index("userdel -f $AL4")
        self.assertIn('[ ! -e "$h" ] && [ ! -e /var/spool/mail/$AL4 ]', src[src.index("del_alias() {"):f])
        cmds = re.findall(r"^\s*userdel (?:-f )?\$AL4;", src, re.M)
        self.assertEqual(len(cmds), 2, cmds)  # only inside del_alias
        self.assertNotIn("kill", src[src.index("del_alias() {"):src.index("cleanup() {")])
        # c70-11-a4-r2: the spool goes only when absent before, regular and empty
        self.assertIn('[ -e "$MAIL_SPOOL/$AL4" ] && { echo "ABORT', src)
        body = src[src.index("del_alias() {"):src.index("cleanup() {")]
        self.assertIn('[ -f "$sp" ] && [ ! -L "$sp" ] && [ ! -s "$sp" ]', body)

    def test_r1_03p_runs_while_the_custom_hostkey_is_configured(self):
        src = open(os.path.join(VM, "vm-r1-cases.sh")).read()
        i = src.index("R1-03P positive control")
        w = src.index("> $DROPIN", src.index("== R1-03 custom HostKey"))
        self.assertLess(w, i)
        self.assertNotIn("rm -f $DROPIN", src[w:i])  # the drop-in is still in place
        self.assertIn("rm -f $DROPIN", src[i:])
        self.assertIn("--allow-private-keys --allow-host-keys --include-secret $R1/hk/test_host_ed25519_key", src)
        self.assertIn("insp r1-03p $R1/r1-03p.age", src)

    def test_s13a_bundle_recipes_name_their_hosts(self):
        src = open(os.path.join(VM, "vm-bs-e2e.sh")).read()
        self.assertIn('print "  hosts: [bs-unreach]"', src)
        self.assertIn("$S apply ur-bundle.yaml bs-unreach --inventory unreach.yaml", src)
        self.assertLess(src.index("> $W/r/ur-bundle.yaml"), src.index("run s13a-bundle-unreach"))
        # the recipes stay next to secrets/ (relative secret reference; c70-12-bs-r6)
        self.assertNotIn("$W/r/ur/", src)

    def test_bs_absent_apply_runs_only_after_a_plan_refusal(self):
        src = open(os.path.join(VM, "vm-bs-e2e.sh")).read()
        i = src.index("run s13c-absent-plan")
        j = src.index("run s13c-absent-apply")
        self.assertIn("if grep -q backup_covers_secret $W/out-s13c-absent-plan.txt; then", src[i:j])

    def test_bs_cleanup_removes_the_config_fixture(self):
        src = open(os.path.join(VM, "vm-bs-cleanup.sh")).read()
        self.assertIn("/etc/snmigbs-conf", src)


if __name__ == "__main__":
    unittest.main()
