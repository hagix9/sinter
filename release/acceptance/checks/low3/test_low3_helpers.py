#!/usr/bin/env python3
"""Tests of guest/low3_helpers.py and guest/pty_approve.py (pure parts).

    python3 -m unittest discover -s release/acceptance/checks/low3
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "guest"))
import low3_helpers as lh  # noqa: E402
import pty_approve  # noqa: E402

D64 = "ab" * 32
D64B = "0123456789abcdef" * 4


class Redaction(unittest.TestCase):
    def test_every_64_hex_run_is_redacted_and_an_approval_id_is_kept(self):
        t = "content digest: %s\napproved: %s\nvariables: 1 bound, keyed digest %s\n" % (D64, "c" * 32, D64B)
        r = lh.redact(t)
        self.assertNotIn(D64, r)
        self.assertNotIn(D64B, r)
        self.assertIn("approved: " + "c" * 32, r)
        self.assertEqual(r.count("<hex64>"), 2)
        self.assertEqual(lh.count_hex64(t), 2)

    def test_upper_and_mixed_case_runs_are_redacted_too(self):
        # Owner #70 §7 (C68 M01 re-check): a digest is a digest in any case
        up, mixed = D64B.upper(), "".join(c.upper() if i % 2 else c for i, c in enumerate(D64B))
        t = "a %s b %s c\n" % (up, mixed)
        r = lh.redact(t)
        self.assertNotIn(up, r)
        self.assertNotIn(mixed, r)
        self.assertEqual(r.count("<hex64>"), 2)
        self.assertEqual(lh.count_hex64(t), 2)
        self.assertEqual(lh.hex64_paths({"reason": up}), [("$.reason", "string", 64, "whole")])
        self.assertEqual(lh.field({"k": up}, "k"), "<not shown>")

    def test_free_form_reason_is_redacted_and_bounded(self):
        reason = "failed: %s at %s %s" % (D64.upper(), D64B, "y" * 600)
        line = lh.short_line(reason)
        self.assertNotIn(D64.upper(), line)
        self.assertNotIn(D64B, line)
        self.assertLessEqual(len(line), lh.LINE_MAX + 3)

    def test_head_is_bounded_and_redacted(self):
        lines = lh.head("x" * 1000 + "\n" + D64 + "\nthird\n", 2)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].endswith("...") and len(lines[0]) == lh.LINE_MAX + 3)
        self.assertEqual(lines[1], "<hex64>")

    def test_needles_are_counted_not_returned(self):
        self.assertEqual(lh.count_needles(b"a CAN b CAN", [b"CAN", b""]), 2)


class M02FieldRecord(unittest.TestCase):
    """Owner #68 M-02 / #69 C68-AUDIT-M01: where a 64-hex run sits, without
    its value, and nothing of a key or id that is not known to be public."""
    DOC = {"run": {"approval_digest": D64, "request_id": "c" * 32, "state": "succeeded",
                   "reason": "digest %s inside" % D64B, "hosts": [{"name": "lo", "state": "done"}]},
           "result": {"resources": [{"id": "chrony_conf", "change": "none"}]}}

    def assert_clean(self, rec):
        r = repr(rec)
        for v in (D64, D64B, "c" * 32, "f" * 300):
            self.assertNotIn(v, r)

    def test_normal_field_and_hex_value(self):
        p = lh.hex64_paths(self.DOC)
        self.assertEqual(p, [("$.run.approval_digest", "string", 64, "whole"),
                             ("$.run.reason", "string", len("digest %s inside" % D64B), "embedded")])
        self.assert_clean(p)
        self.assertEqual(lh.hex64_paths({"state": "ok", "id": "x"}), [])

    def test_hex_in_a_key_is_reported_without_the_key(self):
        d = {"run": {D64: "x", "hosts": [{D64B + "_extra": 1}]}}
        p = lh.hex64_paths(d)
        self.assertEqual(p, [("$.run.<key>", "key", 64, "key"), ("$.run.hosts[0].<key>", "key", 70, "key")])
        self.assert_clean(p)
        self.assert_clean(lh.forbidden_keys(d))

    def test_resource_id_with_hex_and_odd_ids(self):
        d = {"resources": [{"id": "res-" + D64, "change": "changed"}, {"id": "r" * 65, "change": "none"},
                           {"id": "ok_id", "change": "x y"}, {"id": "a" + "0123456789abcdef", "state": True}]}
        self.assertEqual(lh.change_lines(d), ["id=<id> change=changed", "id=<id> change=none",
                                              "id=ok_id change=<id>", "id=<id> state=true"])
        self.assert_clean(lh.change_lines(d))

    def test_nested_arrays_and_unknown_or_long_keys(self):
        # "f" * 300 is itself a hex run: the long key is reported as a key holding one
        d = {"result": [{"hosts": [{"f" * 300: {"approval_digest": D64}}]}], "weird key!": [D64B]}
        p = lh.hex64_paths(d)
        self.assertEqual(p, [("$.result[0].hosts[0].<key>", "key", 300, "key"),
                             ("$.result[0].hosts[0].<key>.approval_digest", "string", 64, "whole"),
                             ("$.<key>[0]", "string", 64, "whole")])
        self.assert_clean(p)

    def test_long_plain_key_is_a_placeholder(self):
        d = {"k" * 300: {"approval_digest": D64}}
        self.assertEqual(lh.hex64_paths(d), [("$.<key>.approval_digest", "string", 64, "whole")])
        self.assertNotIn("k" * 300, repr(lh.forbidden_keys(d)) + repr(lh.change_lines(d)))

    def test_forbidden_key_names_counted_by_path(self):
        self.assertEqual(lh.forbidden_keys(self.DOC), [])
        d = {"run": {"owner": "x", "hosts": [{"boot_id": "y"}]}, "result": {"content": "z"},
             "x_" + D64 + "_token": "v"}
        f = lh.forbidden_keys(d)
        self.assertEqual(f, ["$.result.<key:content>", "$.run.hosts[0].<key:boot_id>", "$.run.<key:owner>",
                             "$.<key:token>"])
        self.assert_clean(f)


class UnitMarks(unittest.TestCase):
    """Owner #69 C68-AUDIT-M02: chronyd restart observation fails closed."""
    OK = "MainPID=812\nNRestarts=0\nActiveEnterTimestampMonotonic=5123456\n"

    def test_normal(self):
        self.assertEqual(lh.unit_marks_parse(0, self.OK),
                         {"MainPID": 812, "NRestarts": 0, "ActiveEnterTimestampMonotonic": 5123456})

    def test_no_restart_and_restart(self):
        m0 = lh.unit_marks_parse(0, self.OK)
        self.assertEqual(lh.unit_marks_compare(m0, lh.unit_marks_parse(0, self.OK)), "no")
        for changed in (self.OK.replace("812", "901"), self.OK.replace("NRestarts=0", "NRestarts=1"),
                        self.OK.replace("5123456", "6123456")):
            self.assertEqual(lh.unit_marks_compare(m0, lh.unit_marks_parse(0, changed)), "yes")

    def test_failures_are_unknown_never_no(self):
        bad = [(1, self.OK), (0, ""), (0, "MainPID=812\nNRestarts=0\n"),
               (0, self.OK.replace("812", "x")), (0, self.OK.replace("NRestarts=0", "NRestarts=-1")),
               (0, self.OK + "MainPID=813\n"), (0, self.OK.replace("812", "0")),
               (0, self.OK.replace("5123456", "0")), (None, self.OK)]
        m0 = lh.unit_marks_parse(0, self.OK)
        for rc, text in bad:
            m = lh.unit_marks_parse(rc, text)
            self.assertIsNone(m, (rc, text))
            self.assertEqual(lh.unit_marks_compare(m0, m), "UNKNOWN")
            self.assertEqual(lh.unit_marks_compare(m, m0), "UNKNOWN")
        self.assertEqual(lh.unit_marks_compare(None, None), "UNKNOWN")


class Observations(unittest.TestCase):
    def test_report_lines_name_ids_states_and_redact_reasons(self):
        doc = {"status": "apply_failed", "handlers_pending": ["h"],
               "resources": [{"id": "a", "execution": "succeeded", "change": "changed", "disposition": "normal",
                              "unknown": False, "reason": None},
                             {"id": "b", "execution": "failed", "change": "none", "disposition": "normal",
                              "unknown": False, "reason": "approved_plan_mismatch: b: no_change_approved: x " + D64}],
               "handlers": [{"id": "h", "state": "Skipped", "reason": None}]}
        lines = lh.report_lines(doc)
        self.assertEqual(lines[0], "status=apply_failed handlers_pending=h")
        self.assertIn("resource id=a execution=succeeded change=changed", lines[1])
        self.assertIn("reason=approved_plan_mismatch: b: no_change_approved: x <hex64>", lines[2])
        self.assertEqual(lines[3], "handler id=h state=Skipped")
        self.assertNotIn(D64, "\n".join(lines))

    def test_ledger_lines_keep_ids_and_categories_only(self):
        text = "\n".join([
            json.dumps({"event": "used", "approval_id": "x", "prev": D64}),
            json.dumps({"event": "mismatch", "approval_id": "x", "prev": D64B,
                        "approved_plan_mismatch": {"code": "approved_plan_mismatch", "resource": "b",
                                                   "category": "no_change_approved", "changed": ["a"],
                                                   "unchanged": ["u"], "not_run": ["b", "c"], "handlers_pending": ["h"]}}),
            json.dumps({"event": "applied", "approval_id": "other"}),
            "not json"])
        lines = lh.ledger_lines(text, "x")
        self.assertEqual(lines[0], "event=used")
        self.assertEqual(lines[1], "event=mismatch mismatch[code=approved_plan_mismatch resource=b category=no_change_approved "
                                   "changed=a unchanged=u not_run=b,c handlers_pending=h]")
        self.assertEqual(lines[2], "unparsable ledger line")
        self.assertNotIn(D64, "\n".join(lines))

    def test_record_lines_show_schema_strings_and_counts(self):
        rec = {"schema": "sinter-approval/2", "plan_schema": "sinter-approved-plan/1", "plan": [{}, {}],
               "handlers_pending": [], "content_digest": D64, "mac": D64B}
        self.assertEqual(lh.record_lines(rec), ["schema=sinter-approval/2", "record.plan_schema=sinter-approved-plan/1",
                                                "record.plan_entries=2", "record.handlers_pending=none"])
        old = {"schema": "sinter-approval/1", "content_digest": D64}
        self.assertEqual(lh.record_lines(old), ["schema=sinter-approval/1", "record.plan_schema=None"])
        req = {"schema": "sinter-approval-request/2", "content": {"plan_schema": "sinter-approved-plan/1", "plan": [{}]}}
        self.assertIn("content.plan_schema=sinter-approved-plan/1", lh.record_lines(req))

    def test_field_never_shows_a_digest_or_long_value(self):
        doc = {"schema": "sinter-operate-request/3", "approval": {"schema": "sinter-approval/4", "nonce": "a" * 32},
               "d": D64, "long": "x" * 200}
        self.assertEqual(lh.field(doc, "schema"), "sinter-operate-request/3")
        self.assertEqual(lh.field(doc, "approval.schema"), "sinter-approval/4")
        self.assertEqual(lh.field(doc, "d"), "<not shown>")
        self.assertEqual(lh.field(doc, "long"), "<not shown>")
        self.assertEqual(lh.field(doc, "missing.key"), "<absent>")


class Synthetic(unittest.TestCase):
    def plain_snapshot(self):
        body = {"schema": "sinter-approval/4", "request_id": "1" * 32, "nonce": "2" * 32,
                "recipe_set": [{"name": "p.yaml", "normalized_sha256": "3" * 64}], "expires_at": 9}
        req = {"schema": "sinter-operate-request/3", "request_id": "1" * 32, "recipe": {"name": "p.yaml", "text": "t", "sha256": "3" * 64}}
        return lh.canonical({"schema": "sinter-approval-snapshot/1", "approval": body, "request": req}).encode()

    def test_rewrite_snapshot_changes_the_body_schema_and_keeps_body_and_request_consistent(self):
        d, snap, msg = lh.rewrite_snapshot(self.plain_snapshot(), "sinter-approval/3", "f.yaml", "version: 1\n", "a" * 32, "b" * 32)
        v = json.loads(snap)
        self.assertEqual(v["approval"]["schema"], "sinter-approval/3")
        self.assertEqual(v["request"]["schema"], "sinter-operate-request/3")
        self.assertEqual(v["approval"]["request_id"], v["request"]["request_id"])
        self.assertEqual(v["approval"]["recipe_set"][0]["normalized_sha256"], v["request"]["recipe"]["sha256"])
        self.assertEqual(lh.canonical(v["approval"]).encode(), msg)
        self.assertEqual(d, lh.sha256_hex(msg))
        self.assertEqual(lh.canonical(v).encode(), snap)

    def test_rewrite_refuses_non_canonical_input(self):
        with self.assertRaises(ValueError):
            lh.rewrite_snapshot(b'{"schema": "x"}', "s", "n", "t", "a", "b")
        with self.assertRaises(ValueError):
            lh.rewrite_request(b'{"schema": "x"}', "s", "a")

    def test_rewrite_request(self):
        plain = lh.canonical({"schema": "sinter-operate-request/3", "request_id": "1" * 32}).encode()
        r = json.loads(lh.rewrite_request(plain, "sinter-operate-request/2", "9" * 32))
        self.assertEqual(r, {"schema": "sinter-operate-request/2", "request_id": "9" * 32})


class PtyAnswer(unittest.TestCase):
    def test_answers_the_shown_prefix_or_a_wrong_one(self):
        buf = ("content digest: %s\ntype the first 16 hex digits of the content digest to approve: " % D64).encode()
        self.assertEqual(pty_approve.answer_for(buf, False), D64[:16].encode() + b"\n")
        self.assertEqual(pty_approve.answer_for(buf, True), b"g" * 16 + b"\n")
        self.assertEqual(pty_approve.answer_for(b"to approve: ", False), b"g" * 16 + b"\n")


if __name__ == "__main__":
    unittest.main()
