"""release/check_draft.sh: only a draft with exactly the staged assets passes.

`gh` and `git` are stand-ins on PATH; nothing reaches the network.
"""
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "check_draft.sh"
V, RC, TAG = "9.9.9", "a" * 40, "v9.9.9"

GH = """#!/bin/sh
case "$*" in
  "$FAIL_ON"*) exit 1 ;;
  "release view v9.9.9 --json isDraft"*) echo "$DRAFT v9.9.9" ;;
  "release view v9.9.9 --json assets"*) ls "$REMOTE_DIR" ;;
  "release view v9.9.9 --json body"*) printf '%s\\r\\n' "$BODY" ;;
  "release download v9.9.9 -D "*) cp "$REMOTE_DIR"/* "$5/"; rm -f "$5/$LOST" ;;
  *) exit 9 ;;
esac
"""
GIT = """#!/bin/sh
[ "$1" = ls-remote ] || exit 9
[ "$FAIL_ON" != git ] || exit 128
printf '%s' "$REFS"
"""


class CheckDraft(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.stage, self.remote, bindir = (self.root / n for n in ("stage", "remote", "bin"))
        for d in (self.stage, self.remote, bindir):
            d.mkdir()
        for name, text in (("gh", GH), ("git", GIT)):
            (bindir / name).write_text(text)
            (bindir / name).chmod(0o755)
        sha = lambda b: hashlib.sha256(b).hexdigest()
        tar, ev = b"artifact", b"evidence"
        manifest = json.dumps({"candidate": {"version": V, "source_commit": RC, "artifact": {"sha256": sha(tar)}}}).encode()
        n = f"sinter-v{V}"
        self.files = {
            f"{n}-linux-x86_64.tar.gz": tar, f"{n}-linux-x86_64.cdx.json": b"{}",
            "SHA256SUMS": f"{sha(tar)}  {n}-linux-x86_64.tar.gz\n".encode(),
            f"{n}-acceptance-manifest.json": manifest, f"{n}-acceptance-evidence.tar.gz": ev,
            f"{n}-acceptance-SHA256SUMS": f"{sha(manifest)}  {n}-acceptance-manifest.json\n{sha(ev)}  {n}-acceptance-evidence.tar.gz\n".encode(),
        }
        for name, data in self.files.items():
            (self.stage / name).write_bytes(data)
            (self.remote / name).write_bytes(data)
        (self.stage / "RELEASE_NOTES.md").write_text("notes\n")
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "REMOTE_DIR": str(self.remote),
                    "DRAFT": "true", "BODY": "notes", "REFS": "", "FAIL_ON": "-", "LOST": "-"}

    def run_check(self, state="absent", rc=RC, **env):
        r = subprocess.run(["bash", str(SCRIPT), str(self.stage), V, rc, state, "origin"],
                           env={**self.env, **env}, capture_output=True, text=True)
        self.assertEqual(r.returncode == 0, r.stdout.endswith("DRAFT-CHECK OK\n"), r.stdout + r.stderr)
        return r

    def refused(self, why, **kw):
        r = self.run_check(**kw)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(why, r.stderr)

    def test_an_exact_draft_passes(self):
        self.assertEqual(self.run_check().returncode, 0)
        peeled = f"{'b' * 40}\trefs/tags/{TAG}\n{RC}\trefs/tags/{TAG}^{{}}\n"
        self.assertEqual(self.run_check(state="present", REFS=peeled).returncode, 0)

    def test_missing_extra_and_different_assets_are_refused(self):
        (self.remote / "extra.txt").write_text("x")
        self.refused("exactly the expected assets")
        (self.remote / "extra.txt").unlink()
        for name in self.files:
            with self.subTest(name):
                (self.remote / name).unlink()
                self.refused("exactly the expected assets")
                (self.remote / name).write_bytes(self.files[name] + b"x")
                self.refused(f"different: {name}")
                (self.remote / name).write_bytes(self.files[name])
                self.refused("the download does not hold exactly", LOST=name)

    def test_every_failed_command_stops_the_check(self):
        for on, why in (("git", "remote tags"), ("release view v9.9.9 --json isDraft", "draft could not be read"),
                        ("release view v9.9.9 --json assets", "could not be listed"),
                        ("release view v9.9.9 --json body", "notes could not be read"),
                        ("release download", "download failed")):
            with self.subTest(on):
                self.refused(why, FAIL_ON=on)

    def test_state_notes_tag_and_candidate_must_match(self):
        self.refused("not a draft", DRAFT="false")
        self.refused("body differs", BODY="other")
        self.refused("already on the remote", REFS=f"{RC}\trefs/tags/{TAG}\n")
        self.refused("not an annotated tag of RC_COMMIT", state="present")
        self.refused("not an annotated tag of RC_COMMIT", state="present", REFS=f"{RC}\trefs/tags/{TAG}\n")
        self.refused("does not name this candidate", rc="c" * 40)
        self.refused("absent or present", state="maybe")
        (self.stage / "SHA256SUMS").unlink()
        self.refused("not staged: SHA256SUMS")


if __name__ == "__main__":
    unittest.main()
