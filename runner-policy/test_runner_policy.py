"""Tests for runner_policy.py. Run: python3 -m unittest runner-policy/test_runner_policy.py"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner_policy as rp  # noqa: E402
import yaml  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

W = ".github/workflows/w.yml"
TODAY = date(2026, 12, 28)


def job_entry(file=W, job="j", **over):
    entry = {"repo": "o/r", "file": file, "job": job, "owner": "Jeremy", "reason": "why",
             "approved": "Jeremy 2026-12-22"}
    return dict(entry, **over)


def exception(file=W, job="j", **over):
    entry = {"rule": "R9", "file": file, "job": job, "evidence": "needs macOS", "approved_by": "Jeremy",
             "decision": "2026-12-28: allow j", "date": "2026-12-28", "expires": "2027-03-28"}
    return dict(entry, **over)


POLICY = {
    "pr_ephemeral_groups": ["dobeu-pr-ephemeral"],
    "trusted_groups": ["dobeu-trusted"],
    "persistent_labels": ["rr-gha"],
    "persistent_groups": ["default"],
    "host_name_patterns": ["^buildbox-"],
    "hosted_label_patterns": ["^ubuntu-", "^windows-", "^macos-"],
    "allowed_external_workflows": [],
    "approved_runner_labels": ["rr-gha"],
    "baseline": [],
    "repo": "o/r",
    "hosted_mode": "metered",
    "hosted_mode_decision": "2026-12-22: metered",
    "hosted_jobs": [job_entry()],
    "hosted_exceptions": [],
}



def write_tree(tmp, policy, workflow, base=None):
    """Write `policy` as the two policy files, plus one workflow; return main()'s arguments.

    `policy` and `base` are one dict each, as in POLICY. `policy` may also be a
    (org text, repository text) pair, to write malformed files."""
    def dump(name, value):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value if isinstance(value, str) else json.dumps(value))
        return path

    def split(doc):
        org = {k: v for k, v in doc.items() if k in rp.ORG_KEYS}
        return org, {k: v for k, v in doc.items() if k not in rp.ORG_KEYS}

    os.makedirs(os.path.join(tmp, ".github", "workflows"))
    org, repo = policy if isinstance(policy, tuple) else split(policy)
    dump(os.path.join(".github", "runner-policy.json"), repo)
    dump(os.path.join(".github", "workflows", "w.yml"), workflow)
    args = ["x", tmp, "--org-policy", dump("org.json", org)]
    if base is not None:
        base_org, base_repo = split(base)
        args += ["--compare-base", dump("base.json", base_repo), "--compare-base-org", dump("base-org.json", base_org)]
    return args


def run_tree(policy, workflow, base=None, extra=()):
    """main()'s exit code and output for write_tree()'s files."""
    tmp = tempfile.mkdtemp()
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = rp.main(write_tree(tmp, policy, workflow, base) + list(extra), today=TODAY)
        return code, out.getvalue()
    finally:
        shutil.rmtree(tmp)


EPHEMERAL = "{group: dobeu-pr-ephemeral, labels: [self-hosted]}"
TRUSTED = "{group: dobeu-trusted, labels: [self-hosted]}"
RRGHA = "[self-hosted, Linux, rr-gha]"
MAIN_PUSH = "{push: {branches: [main]}}"


def found(files, policy=POLICY):
    """Findings as sorted (rule, file, job) for {name: yaml text}."""
    docs = {rp.WORKFLOW_DIR + name: rp.load_yaml(text) for name, text in files.items()}
    return sorted((f["rule"], f["file"][len(rp.WORKFLOW_DIR):], f["job"]) for f in rp.analyze(docs, policy))


def rules(text, policy=POLICY):
    """Findings as sorted (rule, job) for a single workflow."""
    return sorted((r, j) for r, _, j in found({"w.yml": text}, policy))


def wf(on, runs_on, perms="permissions:\n  contents: read\n", extra="", job_extra=""):
    return (
        "on: %s\n%sjobs:\n  j:\n    runs-on: %s\n%s    steps:\n      - run: echo hi\n%s"
        % (on, perms, runs_on, job_extra, extra)
    )


def step_env(value):
    return "        env:\n          T: %s\n" % value


class RuleTests(unittest.TestCase):
    def test_hosted_job_is_clean(self):
        self.assertEqual(rules(wf("pull_request", "ubuntu-latest", perms="")), [])

    def test_hosted_label_any_case_is_hosted(self):
        self.assertEqual(rules(wf("pull_request", "Ubuntu-Latest")), [])

    def test_r1_unapproved_group(self):
        self.assertIn(("R1", "j"), rules(wf(MAIN_PUSH, "{group: mystery, labels: [self-hosted]}")))

    def test_r1_approved_group_is_clean(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL)), [])

    def test_r2_persistent_label_on_pr(self):
        self.assertEqual(rules(wf("pull_request", RRGHA)), [("R2", "j")])

    def test_r2_persistent_label_any_case(self):
        self.assertIn(("R2", "j"), rules(wf("pull_request", "[self-hosted, RR-GHA]")))

    def test_r2_default_group_on_comment(self):
        result = rules(wf("issue_comment", "{group: Default, labels: [self-hosted]}"))
        self.assertIn(("R1", "j"), result)
        self.assertIn(("R2", "j"), result)

    def test_r2_label_only_self_hosted_on_pr(self):
        self.assertEqual(rules(wf("pull_request", "self-hosted")), [("R2", "j")])

    def test_r2_labels_as_string_in_mapping(self):
        self.assertEqual(rules(wf("pull_request", "{labels: rr-gha}")), [("R2", "j")])

    def test_r2_not_raised_on_trusted_events(self):
        on = "{schedule: [{cron: '0 0 * * *'}], workflow_dispatch: , push: {branches: [main]}}"
        self.assertEqual(rules(wf(on, RRGHA)), [])

    def test_untrusted_events_fail_closed(self):
        for event in ("workflow_run", "pull_request_target", "merge_group", "commit_comment",
                      "discussion", "discussion_comment", "issues", "release",
                      "repository_dispatch", "some_future_event"):
            with self.subTest(event=event):
                self.assertIn(("R2", "j"), rules(wf("{%s: }" % event, RRGHA)))

    def test_on_as_list(self):
        self.assertEqual(rules(wf("[schedule, pull_request]", RRGHA)), [("R2", "j")])

    def test_r3_write_permission(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, "permissions:\n  statuses: write\n")),
                         [("R3", "j")])

    def test_r3_write_all(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, "permissions: write-all\n")), [("R3", "j")])

    def test_r3_read_all_is_clean(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, "permissions: read-all\n")), [])

    def test_r3_missing_permissions_counts_as_credentials(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, perms="")), [("R3", "j")])

    def test_r3_unreadable_permissions_count_as_write(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, "permissions:\n")), [("R3", "j")])

    def test_r3_id_token(self):
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, "permissions:\n  id-token: write\n")),
                         [("R3", "j")])

    def test_r3_secret_but_not_github_token(self):
        for ok in ("${{ secrets.GITHUB_TOKEN }}", "${{ Secrets.github_token }}",
                   "${{ secrets['GITHUB_TOKEN'] }}", "${{ github.token }}", "${{ format('secrets') }}"):
            with self.subTest(ok=ok):
                self.assertEqual(rules(wf("pull_request", EPHEMERAL, extra=step_env(ok))), [])
        for bad in ("${{ secrets.API_KEY }}", "${{ SECRETS.API_KEY }}", "${{ secrets['API_KEY'] }}",
                    "${{ secrets[matrix.name] }}", "${{ toJSON(secrets) }}", "${{ toJson( secrets ) }}",
                    "${{ secrets.GITHUB_TOKEN_EXTRA }}", "x ${{ 'a}}b' }} ${{ secrets.K }}"):
            with self.subTest(bad=bad):
                self.assertEqual(rules(wf("pull_request", EPHEMERAL, extra=step_env(bad))), [("R3", "j")])

    def test_expression_regex_bodies(self):
        cases = {
            "${{ secrets.API_KEY }}": [" secrets.API_KEY "],
            "x ${{ 'a}}b' }} ${{ secrets.K }}": [" 'a}}b' ", " secrets.K "],
            "${{ 'a''b' }}": [" 'a''b' "],
            "${{ 'a' 'b' }}": [" 'a' 'b' "],
            "${{ '' }}": [" '' "],
            "${{ 'unterminated }}": [" 'unterminated "],
            "no expression at all": [],
        }
        for text, bodies in cases.items():
            with self.subTest(text=text):
                self.assertEqual(rp.EXPRESSION.findall(text), bodies)

    def test_expression_regex_is_linear_on_quote_runs(self):
        # Regression test for CodeQL py/redos: these inputs made the old
        # pattern backtrack exponentially. They must simply find nothing.
        for text in ("${{ " + "'" * 300, "${{ " + "'a''" * 150, "${{{{" + "'" * 300):
            with self.subTest(text=text[:12]):
                self.assertEqual(rp.EXPRESSION.findall(text), [])

    def test_r3_workflow_level_env_secret(self):
        text = ("on: pull_request\npermissions: {}\nenv:\n  K: ${{ secrets.API_KEY }}\n"
                "jobs:\n  j:\n    runs-on: " + EPHEMERAL + "\n    steps:\n      - run: echo\n")
        self.assertEqual(rules(text), [("R3", "j")])

    def test_r3_job_level_env_secret(self):
        job_env = "    env:\n      K: ${{ secrets.API_KEY }}\n"
        self.assertEqual(rules(wf("pull_request", EPHEMERAL, job_extra=job_env)), [("R3", "j")])

    def test_r3_job_permissions_override_top_level(self):
        text = (
            "on: pull_request\npermissions:\n  statuses: write\njobs:\n  j:\n"
            "    runs-on: " + EPHEMERAL + "\n"
            "    permissions:\n      contents: read\n    steps:\n      - run: echo\n"
        )
        self.assertEqual(rules(text), [])

    def test_r4_host_name(self):
        self.assertIn(("R4", "j"), rules(wf(MAIN_PUSH, "[self-hosted, buildbox-1]")))

    def test_r4_host_name_any_case(self):
        self.assertIn(("R4", "j"), rules(wf(MAIN_PUSH, "[self-hosted, BUILDBOX-12]")))

    def test_r4_host_name_in_labels_with_group(self):
        self.assertIn(("R4", "j"), rules(wf(MAIN_PUSH, "{group: dobeu-trusted, labels: buildbox-1}")))

    def test_r5_expression_runs_on(self):
        self.assertEqual(rules(wf(MAIN_PUSH, "${{ matrix.os }}")), [("R5", "j")])

    def test_r5_expression_inside_list(self):
        self.assertIn(("R5", "j"), rules(wf(MAIN_PUSH, "[self-hosted, '${{ inputs.runner }}']")))

    def test_r6_trusted_group_on_pr(self):
        self.assertIn(("R6", "j"), rules(wf("pull_request", TRUSTED)))

    def test_r6_trusted_group_allowed_events(self):
        on = "{push: {branches: [main]}, schedule: [{cron: '0 0 * * *'}], workflow_dispatch: }"
        self.assertEqual(rules(wf(on, TRUSTED)), [])

    def test_r6_push_without_main_filter(self):
        self.assertIn(("R6", "j"), rules(wf("push", TRUSTED)))

    def test_r6_tag_push_on_trusted(self):
        self.assertIn(("R6", "j"), rules(wf("{push: {branches: [main], tags: ['v*']}}", TRUSTED)))

    def test_r6_label_only_needs_main_only_push(self):
        self.assertIn(("R6", "j"), rules(wf("{push: {tags: ['v*']}}", "[self-hosted, linux]")))
        self.assertIn(("R6", "j"), rules(wf("{push: {branches: [main, dev]}}", "[self-hosted, linux]")))
        self.assertEqual(rules(wf(MAIN_PUSH, "[self-hosted, linux]")), [])


CALLEE = ("on:\n  workflow_call:\njobs:\n  inner:\n    runs-on: %s\n"
          "    steps:\n      - run: echo ${{ secrets.API_KEY }}\n")


def caller(on, call, perms="permissions:\n  contents: read\n"):
    return "on: %s\n%sjobs:\n  call:\n    uses: ./.github/workflows/callee.yml\n%s" % (on, perms, call)


# A callee that names no secret itself, so only what the caller passes counts.
PLAIN_CALLEE = "on: workflow_call\njobs:\n  inner:\n    runs-on: %s\n    steps:\n      - run: echo\n"


class ReusableWorkflowTests(unittest.TestCase):
    def test_local_call_without_secrets_from_pr_is_clean(self):
        files = {"caller.yml": caller("pull_request", ""), "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [])

    def test_local_call_with_secrets_inherit_from_pr(self):
        files = {"caller.yml": caller("pull_request", "    secrets: inherit\n"),
                 "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])

    def test_local_call_with_secrets_map_from_pr(self):
        files = {"caller.yml": caller("pull_request", "    secrets:\n      K: ${{ secrets.API_KEY }}\n"),
                 "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])
        files["caller.yml"] = caller("pull_request", "    secrets:\n      K: ${{ secrets.GITHUB_TOKEN }}\n")
        self.assertEqual(found(files), [])

    def test_local_call_with_secret_input_from_pr(self):
        files = {"caller.yml": caller("pull_request", "    with:\n      k: ${{ secrets.API_KEY }}\n"),
                 "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])

    def test_callee_naming_a_secret_from_pr(self):
        files = {"caller.yml": caller("pull_request", ""), "callee.yml": CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])

    def test_local_call_from_pr_lands_on_persistent_runner(self):
        files = {"caller.yml": caller("pull_request", ""), "callee.yml": CALLEE % RRGHA}
        self.assertIn(("R2", "callee.yml", "inner"), found(files))

    def test_local_call_inherits_caller_write_permission(self):
        files = {"caller.yml": caller("pull_request", "", perms="permissions:\n  contents: write\n"),
                 "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])
        files["caller.yml"] = caller("pull_request", "")
        self.assertEqual(found(files), [])

    def test_local_call_from_trusted_events_only_is_clean(self):
        files = {"caller.yml": caller("{schedule: [{cron: '0 0 * * *'}]}", "    secrets: inherit\n"),
                 "callee.yml": CALLEE % RRGHA}
        self.assertEqual(found(files), [])

    def test_orphan_workflow_call_is_untrusted(self):
        self.assertIn(("R2", "callee.yml", "inner"), found({"callee.yml": CALLEE % RRGHA}))

    def test_orphan_workflow_call_with_trusted_trigger_is_untrusted(self):
        text = ("on:\n  schedule:\n    - cron: '0 0 * * *'\n  workflow_call:\n"
                "jobs:\n  inner:\n    runs-on: " + RRGHA + "\n    steps:\n      - run: echo\n")
        self.assertIn(("R2", "callee.yml", "inner"), found({"callee.yml": text}))

    def test_call_cycle_is_untrusted(self):
        a = ("on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/b.yml\n"
             "  k:\n    runs-on: " + RRGHA + "\n    steps:\n      - run: echo\n")
        b = "on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/a.yml\n"
        self.assertIn(("R2", "a.yml", "k"), found({"a.yml": a, "b.yml": b}))

    def test_external_reusable_workflow_from_pr(self):
        text = "on: pull_request\njobs:\n  ext:\n    uses: octo/tools/.github/workflows/x.yml@v1\n"
        self.assertEqual(rules(text), [("R7", "ext")])
        allowed = dict(POLICY, allowed_external_workflows=["octo/tools/.github/workflows/x.yml@v1"])
        self.assertEqual(rules(text, allowed), [])
        trusted = "on: workflow_dispatch\njobs:\n  ext:\n    uses: octo/tools/.github/workflows/x.yml@v1\n"
        self.assertEqual(rules(trusted), [])

    def test_yaml_extension_is_read(self):
        tmp = tempfile.mkdtemp()
        try:
            write_tree(tmp, POLICY, "")
            os.rename(os.path.join(tmp, W), os.path.join(tmp, ".github", "workflows", "x.yaml"))
            with open(os.path.join(tmp, ".github", "workflows", "x.yaml"), "w", encoding="utf-8") as fh:
                fh.write(wf("pull_request", RRGHA))
            findings = rp.collect_findings(tmp, rp.load_policy(tmp, os.path.join(tmp, "org.json")))
            self.assertEqual([(f["rule"], f["file"]) for f in findings], [("R2", ".github/workflows/x.yaml")])
        finally:
            shutil.rmtree(tmp)

    def test_secret_forwarded_as_input_through_nested_calls(self):
        # A passes a secret to B as an input; B forwards it to C as an input.
        files = {"a.yml": chain_call("b.yml", "${{ secrets.API_KEY }}"),
                 "b.yml": chain_call("c.yml", "${{ inputs.key }}", on="workflow_call"),
                 "c.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "c.yml", "inner")])

    def test_nested_calls_without_secrets_stay_clean(self):
        files = {"a.yml": chain_call("b.yml", "plain"),
                 "b.yml": chain_call("c.yml", "${{ inputs.key }}", on="workflow_call"),
                 "c.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [])


def chain_call(callee, key, on="workflow_dispatch"):
    """A read-only workflow whose one job calls a local reusable workflow with input `key`."""
    return ("on: %s\npermissions:\n  contents: read\njobs:\n  call:\n"
            "    uses: ./.github/workflows/%s\n    with:\n      key: %s\n" % (on, callee, key))


class EphemeralCredentialTests(unittest.TestCase):
    """R3 applies to the ephemeral group on every event, not only untrusted ones."""

    def test_main_push_write_permission_in_ephemeral_group(self):
        self.assertEqual(rules(wf(MAIN_PUSH, EPHEMERAL, "permissions:\n  contents: write\n")),
                         [("R3", "j")])

    def test_schedule_secret_in_ephemeral_group(self):
        on = "{schedule: [{cron: '0 0 * * *'}]}"
        self.assertEqual(rules(wf(on, EPHEMERAL, extra=step_env("${{ secrets.API_KEY }}"))),
                         [("R3", "j")])

    def test_dispatch_without_permissions_block_in_ephemeral_group(self):
        self.assertEqual(rules(wf("workflow_dispatch", EPHEMERAL, perms="")), [("R3", "j")])

    def test_trusted_caller_passing_secrets_to_ephemeral_callee(self):
        files = {"caller.yml": caller(MAIN_PUSH, "    secrets: inherit\n"),
                 "callee.yml": PLAIN_CALLEE % EPHEMERAL}
        self.assertEqual(found(files), [("R3", "callee.yml", "inner")])

    def test_read_only_ephemeral_job_on_main_push_is_clean(self):
        self.assertEqual(rules(wf(MAIN_PUSH, EPHEMERAL)), [])

    def test_trusted_group_may_hold_credentials_on_trusted_events(self):
        self.assertEqual(rules(wf(MAIN_PUSH, TRUSTED, "permissions:\n  contents: write\n")), [])


class ApprovedLabelTests(unittest.TestCase):
    def test_unapproved_label_on_trusted_event(self):
        self.assertEqual(rules(wf(MAIN_PUSH, "[self-hosted, Linux, gpu-box]")), [("R8", "j")])

    def test_unapproved_label_with_approved_group(self):
        self.assertEqual(rules(wf(MAIN_PUSH, "{group: dobeu-trusted, labels: [self-hosted, gpu]}")),
                         [("R8", "j")])

    def test_hosted_label_mixed_into_self_hosted_list(self):
        self.assertEqual(rules(wf(MAIN_PUSH, "[ubuntu-latest, rr-gha]")), [("R8", "j")])

    def test_unapproved_group(self):
        self.assertEqual(rules(wf(MAIN_PUSH, "{group: mystery, labels: [self-hosted]}")), [("R1", "j")])

    def test_approved_labels_any_case_pass(self):
        for runs_on in ("[self-hosted, Linux, X64, rr-gha]", "[SELF-HOSTED, linux, ARM64, RR-GHA]",
                        "[self-hosted, macOS, arm]", "{group: dobeu-trusted, labels: [self-hosted, Linux]}"):
            with self.subTest(runs_on=runs_on):
                self.assertEqual(rules(wf(MAIN_PUSH, runs_on)), [])

    def test_approved_label_list_is_policy_data(self):
        policy = dict(POLICY, approved_runner_labels=["rr-gha", "gpu"])
        self.assertEqual(rules(wf(MAIN_PUSH, "[self-hosted, GPU]"), policy), [])


class YamlTests(unittest.TestCase):
    """Workflows are read with YAML 1.2 booleans, as GitHub reads them."""

    def test_only_true_and_false_are_booleans(self):
        doc = rp.load_yaml("a: on\nb: yes\nc: off\nd: no\ne: y\nf: n\ng: true\nh: False\ni: TRUE\n")
        self.assertEqual(doc, {"a": "on", "b": "yes", "c": "off", "d": "no", "e": "y", "f": "n",
                               "g": True, "h": False, "i": True})

    def test_on_triggers_still_parse(self):
        doc = rp.load_yaml("on:\n  push:\n    branches: [main]\n  pull_request:\njobs: {}\n")
        self.assertEqual(sorted(rp.workflow_on("w.yml", doc)), ["pull_request", "push"])
        self.assertEqual(sorted(rp.workflow_on("w.yml", rp.load_yaml("on: [push, schedule]\n"))),
                         ["push", "schedule"])
        self.assertEqual(rules(wf("{push: {branches: [main]}, pull_request: }", RRGHA)), [("R2", "j")])

    def test_yes_and_on_job_ids_do_not_collide(self):
        # PyYAML 1.1 reads both as True, so the hosted job would replace the rr-gha one.
        text = ("on: pull_request\npermissions: {}\njobs:\n"
                "  yes:\n    runs-on: " + RRGHA + "\n    steps:\n      - run: echo\n"
                "  on:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n")
        self.assertEqual(list(yaml.safe_load(text)["jobs"]), [True])
        self.assertEqual(rules(text), [("R2", "yes")])

    def test_on_and_true_job_ids_do_not_collide(self):
        text = ("on: pull_request\npermissions: {}\njobs:\n"
                "  on:\n    runs-on: " + RRGHA + "\n    steps:\n      - run: echo\n"
                "  true:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n")
        self.assertEqual(rules(text), [("R2", "on")])

    def test_env_key_collision_cannot_hide_a_secret(self):
        text = ("on: pull_request\npermissions: {}\nenv:\n  yes: ${{ secrets.API_KEY }}\n  on: plain\n"
                "jobs:\n  j:\n    runs-on: " + EPHEMERAL + "\n    steps:\n      - run: echo\n")
        self.assertEqual(yaml.safe_load(text)["env"], {True: "plain"})  # the 1.1 reading hides it
        self.assertEqual(rules(text), [("R3", "j")])

    def test_duplicate_keys_are_rejected(self):
        for text in ("jobs:\n  j: 1\n  j: 2\n", "env:\n  true: a\n  True: b\n", "a:\n  b: {c: 1, c: 2}\n"):
            with self.subTest(text=text):
                with self.assertRaises(yaml.YAMLError) as cm:
                    rp.load_yaml(text)
                self.assertIn("duplicate key", str(cm.exception))

    def test_merge_keys_are_rejected(self):
        base = "a: &a {x: 1}\nb: &b {y: 2}\n"
        for text in (base + "use:\n  <<: *b\n  x: 3\n",
                     base + "use: {<<: *b}\n",
                     base + "use:\n  <<: [*a, *b]\n",
                     base + "jobs:\n  j:\n    <<: *a\n    runs-on: ubuntu-latest\n",
                     base + "<<: *a\n"):
            with self.subTest(text=text):
                with self.assertRaises(yaml.YAMLError) as cm:
                    rp.load_yaml(text)
                self.assertIn("merge key", str(cm.exception))

    def test_quoted_merge_key_is_a_string(self):
        for text in ('"<<": x\n', "'<<': x\n"):
            with self.subTest(text=text):
                self.assertEqual(rp.load_yaml(text), {"<<": "x"})

    def test_explicit_tags_are_rejected(self):
        for text in ("a: !!bool yes\n",
                     "a: !!timestamp 2026-12-21\n",
                     "a: !!null x\n",
                     "a: !!str x\n",
                     "a: !!map {b: c}\n",
                     "a: ! x\n",
                     "a: !custom x\n",
                     "a: !<tag:yaml.org,2002:str> x\n",
                     "%TAG !e! tag:example.com,2000:\n---\na: !e!x y\n",
                     "--- !!map\na: x\n",
                     "jobs:\n  !!str j:\n    runs-on: ubuntu-latest\n",
                     "runs-on: !!str ubuntu-latest\n",
                     "runs-on: !!seq [ubuntu-latest]\n"):
            with self.subTest(text=text):
                with self.assertRaises(yaml.YAMLError) as cm:
                    rp.load_yaml(text)
                self.assertIn("explicit tag", str(cm.exception))

    def test_exclamation_marks_that_are_not_tags(self):
        doc = rp.load_yaml('if: ${{ !cancelled() }}\nq: "!!bool yes"\nrun: |\n  !x\n  !!str y\n')
        self.assertEqual(doc, {"if": "${{ !cancelled() }}", "q": "!!bool yes", "run": "!x\n!!str y\n"})

    def test_anchors_and_aliases_still_work(self):
        self.assertEqual(rp.load_yaml("x: &a v\ny: *a\n"), {"x": "v", "y": "v"})
        # The anchoring job is hosted, so only the alias can carry R2.
        text = ("on: pull_request\npermissions:\n  contents: read\n"
                "env:\n  RUNNER: &r [self-hosted, Linux, rr-gha]\n"
                "jobs:\n  hosted:\n    runs-on: ubuntu-latest\n"
                "  aliasing:\n    runs-on: *r\n")
        self.assertEqual(rules(text), [("R2", "aliasing")])

    def test_timestamps_are_strings(self):
        for source in ("2026-12-21", "2026-12-21T10:00:00Z", "2026-02-30", "="):
            with self.subTest(source=source):
                self.assertEqual(rp.load_yaml("a: %s\n" % source), {"a": source})
        self.assertEqual(list(rp.load_yaml("2026-01-01 00:00:00: a\n2026-01-01T00:00:00: b\n")),
                         ["2026-01-01 00:00:00", "2026-01-01T00:00:00"])
        with self.assertRaises(yaml.YAMLError) as cm:
            rp.load_yaml("2026-01-01: a\n2026-01-01: b\n")
        self.assertIn("duplicate key", str(cm.exception))
        self.assertEqual(rp.load_yaml("a: ~\nb: null\nc: 1\nd: true\n"),
                         {"a": None, "b": None, "c": 1, "d": True})


class RatchetTests(unittest.TestCase):
    F = [{"rule": "R2", "file": "a.yml", "job": "x"}]

    def test_baseline_match_passes(self):
        based, new, stale = rp.evaluate(self.F, [{"rule": "R2", "file": "a.yml", "job": "x"}])
        self.assertEqual((len(based), len(new), len(stale)), (1, 0, 0))

    def test_new_finding_fails(self):
        based, new, stale = rp.evaluate(self.F, [])
        self.assertEqual((len(based), len(new), len(stale)), (0, 1, 0))

    def test_stale_entry_fails(self):
        based, new, stale = rp.evaluate([], [{"rule": "R2", "file": "a.yml", "job": "x"}])
        self.assertEqual((len(based), len(new), len(stale)), (0, 0, 1))


class CompareBaseTests(unittest.TestCase):
    def test_same_policy_is_not_wider(self):
        self.assertEqual(rp.widenings(POLICY, POLICY), [])

    def test_added_baseline_entry_is_wider(self):
        policy = dict(POLICY, baseline=[{"rule": "R2", "file": "a.yml", "job": "x"}])
        self.assertEqual(len(rp.widenings(policy, POLICY)), 1)
        self.assertEqual(rp.widenings(POLICY, policy), [])  # shrinking is fine

    def test_loosened_lists_are_wider(self):
        for name, value in (("pr_ephemeral_groups", ["dobeu-pr-ephemeral", "x"]),
                            ("trusted_groups", ["dobeu-trusted", "default"]),
                            ("hosted_label_patterns", [".*"]),
                            ("allowed_external_workflows", ["o/r/.github/workflows/x.yml@v1"]),
                            ("approved_runner_labels", ["rr-gha", "gpu"]),
                            ("persistent_labels", []),
                            ("persistent_groups", []),
                            ("host_name_patterns", ["^nothing-"])):
            with self.subTest(name=name):
                self.assertTrue(rp.widenings(dict(POLICY, **{name: value}), POLICY))

    def test_main_fails_on_wider_org_policy(self):
        hosted = wf("pull_request", "ubuntu-latest")
        self.assertEqual(run_tree(POLICY, hosted, POLICY)[0], 0)
        code, out = run_tree(dict(POLICY, trusted_groups=["dobeu-trusted", "default"]), hosted, POLICY)
        self.assertEqual(code, 1)
        self.assertIn("WIDER  trusted_groups gained 'default'", out)

    def test_main_fails_on_a_gained_baseline_entry(self):
        entry = {"rule": "R2", "file": W, "job": "j"}
        policy = dict(POLICY, hosted_jobs=[], baseline=[entry])
        code, out = run_tree(policy, wf("pull_request", RRGHA), dict(policy, baseline=[]))
        self.assertEqual(code, 1)
        self.assertIn("WIDER  baseline gained R2 %s:j" % W, out)
        self.assertEqual(run_tree(policy, wf("pull_request", RRGHA), policy)[0], 0)


class SplitPolicyTests(unittest.TestCase):
    """The shared org policy and the repository's own policy are separate files."""

    HOSTED = wf("pull_request", "ubuntu-latest")

    def split(self):
        org = {k: POLICY[k] for k in rp.ORG_KEYS}
        return org, {k: POLICY[k] for k in rp.REPO_KEYS}

    def test_a_repository_cannot_set_an_org_key(self):
        org, repo = self.split()
        for name in rp.ORG_KEYS:
            with self.subTest(name=name):
                code, out = run_tree((json.dumps(org), json.dumps(dict(repo, **{name: POLICY[name]}))), self.HOSTED)
                self.assertEqual(code, 2)
                self.assertIn("runner-policy.json: %s not allowed here" % name, out)

    def test_the_org_policy_cannot_hold_a_repository_key(self):
        org, repo = self.split()
        for name in rp.REPO_KEYS:
            with self.subTest(name=name):
                code, out = run_tree((json.dumps(dict(org, **{name: POLICY[name]})), json.dumps(repo)), self.HOSTED)
                self.assertEqual(code, 2)
                self.assertIn("org.json: %s not allowed here" % name, out)

    def test_unknown_keys_fail_and_doc_is_allowed(self):
        org, repo = self.split()
        self.assertEqual(run_tree((json.dumps(org), json.dumps(dict(repo, hosted_job=[]))), self.HOSTED)[0], 2)
        self.assertEqual(run_tree((json.dumps(dict(org, _doc="x")), json.dumps(dict(repo, _doc="x"))),
                                  self.HOSTED)[0], 0)

    def test_policies_that_are_not_objects_exit_2(self):
        org, repo = self.split()
        for texts in (("[]", json.dumps(repo)), (json.dumps(org), "[]")):
            code, out = run_tree(texts, self.HOSTED)
            self.assertEqual(code, 2)
            self.assertNotIn("Traceback", out)

    def compare_repo_only(self, policy, base):
        """Like a caller repository: only its own base policy is compared."""
        tmp = tempfile.mkdtemp()
        try:
            args = write_tree(tmp, policy, self.HOSTED)
            path = os.path.join(tmp, "old.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(base, fh)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return rp.main(args + ["--compare-base", path], today=TODAY), out.getvalue()
        finally:
            shutil.rmtree(tmp)

    def test_a_base_from_before_the_split_still_compares(self):
        # That base holds org keys too; the shared lists have replaced them.
        old = dict(POLICY, approved_runner_labels=[], hosted_mode="enforce")
        self.assertEqual(self.compare_repo_only(POLICY, old)[0], 0)

    def test_enforce_reaches_a_repository_through_the_org_policy(self):
        code, out = self.compare_repo_only(dict(POLICY, hosted_mode="enforce"), dict(POLICY, hosted_jobs=[]))
        self.assertEqual(code, 1)
        self.assertIn("without an exception", out)
        self.assertEqual(self.compare_repo_only(dict(POLICY, hosted_mode="enforce"), POLICY)[0], 0)


class GuardCallTests(unittest.TestCase):
    """R7 accepts the running guard, pinned by full commit SHA, and nothing else."""

    PATH = "o/.github/.github/workflows/guard.yml"
    PIN = PATH + "@" + "a" * 40

    def call(self, uses, guard=PIN):
        text = "on: pull_request\njobs:\n  runner-policy:\n    uses: %s\n" % uses
        return run_tree(dict(POLICY, hosted_jobs=[]), text, extra=["--guard-uses", guard])

    def test_the_running_pin_passes(self):
        self.assertEqual(self.call(self.PIN)[0], 0)

    def test_a_branch_tag_or_other_commit_fails(self):
        for ref in ("main", "v1", "a" * 7, "b" * 40):
            with self.subTest(ref=ref):
                code, out = self.call(self.PATH + "@" + ref)
                self.assertEqual(code, 1)
                self.assertIn("must be pinned to its full commit SHA", out)

    def test_another_workflow_or_owner_fails(self):
        for uses in ("fork/.github/.github/workflows/guard.yml@" + "a" * 40,
                     "o/.github/.github/workflows/other.yml@" + "a" * 40):
            with self.subTest(uses=uses):
                code, out = self.call(uses)
                self.assertEqual(code, 1)
                self.assertIn("NEW    R7", out)

    def test_an_unpinned_guard_value_is_an_input_error(self):
        for guard in ("", "@", self.PATH + "@main", self.PATH + "@", self.PIN + "\n"):
            with self.subTest(guard=guard):
                self.assertEqual(self.call(self.PIN, guard)[0], 2)


def r9(files, today=TODAY, **over):
    """R9 problems as sorted (kind, file, job) for {name: yaml text}."""
    docs = {rp.WORKFLOW_DIR + name: rp.load_yaml(text) for name, text in files.items()}
    policy = rp.validate_policy(dict(POLICY, **over))
    return sorted((kind, rel[len(rp.WORKFLOW_DIR):], job)
                  for kind, rel, job, _ in rp.check_hosted(docs, policy, today))


NEW = [("NEW", "w.yml", "j")]


class HostedRegisterTests(unittest.TestCase):
    """R9: every hosted job is on the register, and the register holds nothing else."""

    def test_unregistered_hosted_job_fails_in_every_runs_on_form(self):
        for label in ("ubuntu-latest", "ubuntu-24.04", "windows-2025", "macos-26", "Ubuntu-Latest"):
            for form in ("%s", "[%s]", "{labels: %s}", "{labels: [%s]}", "'%s'", ">\n      %s"):
                with self.subTest(label=label, form=form):
                    self.assertEqual(r9({"w.yml": wf("push", form % label)}, hosted_jobs=[]), NEW)
                    self.assertEqual(r9({"w.yml": wf("push", form % label)}), [])

    def test_unregistered_on_trusted_events_too(self):
        for on in ("schedule", "workflow_dispatch", MAIN_PUSH, "workflow_call"):
            with self.subTest(on=on):
                self.assertEqual(r9({"w.yml": wf(on, "ubuntu-latest")}, hosted_jobs=[]), NEW)

    def test_flow_style_and_aliased_jobs_are_read(self):
        flow = "on: push\njobs: {j: {runs-on: ubuntu-latest, steps: []}}\n"
        alias = "on: push\nenv: {OS: &os ubuntu-latest}\njobs:\n  j:\n    runs-on: *os\n    steps: []\n"
        for text in (flow, alias):
            with self.subTest(text=text):
                self.assertEqual(r9({"w.yml": text}, hosted_jobs=[]), NEW)

    def test_job_id_and_file_must_match_not_the_display_name(self):
        named = wf("push", "ubuntu-latest", job_extra="    name: approved\n")
        self.assertEqual(r9({"w.yml": named}, hosted_jobs=[job_entry(job="approved")]),
                         NEW + [("STALE", "w.yml", "approved")])
        self.assertEqual(r9({"w.yml": named}, hosted_jobs=[job_entry(file=".github/workflows/other.yml")]),
                         NEW + [("STALE", "other.yml", "j")])

    def test_self_hosted_jobs_are_not_hosted(self):
        for runs_on in (EPHEMERAL, TRUSTED, RRGHA, "[self-hosted, Linux]"):
            with self.subTest(runs_on=runs_on):
                self.assertEqual(r9({"w.yml": wf("schedule", runs_on)}, hosted_jobs=[]), [])

    def test_register_entry_for_a_self_hosted_or_missing_job_is_stale(self):
        self.assertEqual(r9({"w.yml": wf("schedule", RRGHA)}), [("STALE", "w.yml", "j")])
        self.assertEqual(r9({}), [("STALE", "w.yml", "j")])

    def test_unreadable_runs_on_still_fails_and_cannot_be_registered(self):
        matrix = "    strategy: {matrix: {os: [ubuntu-latest]}}\n"
        for runs_on, extra in (("${{ matrix.os }}", matrix), ("${{ vars.RUNNER }}", ""), ("[]", ""),
                               ("ubuntu-${{ matrix.v }}", ""), ("", "")):
            for on in ("pull_request", "schedule"):
                with self.subTest(runs_on=runs_on, on=on):
                    text = wf(on, runs_on, job_extra=extra)
                    self.assertIn(("R5", "j"), rules(text))
                    self.assertEqual(r9({"w.yml": text}), [("STALE", "w.yml", "j")])

    def test_hosted_label_beside_other_labels_or_a_group_still_fails(self):
        for runs_on in ("[ubuntu-latest, gpu]", "{group: big, labels: ubuntu-latest}"):
            with self.subTest(runs_on=runs_on):
                self.assertTrue(rules(wf("schedule", runs_on)))

    def test_exception_expired_or_stale_fails(self):
        text = {"w.yml": wf("push", "ubuntu-latest")}
        for mode in ("metered", "enforce"):
            with self.subTest(mode=mode):
                over = {"hosted_mode": mode, "hosted_exceptions": [exception()]}
                self.assertEqual(r9(text, date(2027, 3, 28), **over), [])
                self.assertEqual(r9(text, date(2027, 3, 29), **over), [("EXPIRED", "w.yml", "j")])
                stale = {"hosted_mode": mode, "hosted_exceptions": [exception(job="gone")]}
                self.assertEqual(r9(text, **stale), [("STALE", "w.yml", "gone")])


class HostedModeTests(unittest.TestCase):
    """--compare-base and exit codes for metered and enforce."""

    BASE = dict(POLICY, hosted_jobs=[])
    HOSTED = wf("pull_request", "ubuntu-latest")

    def run_main(self, policy, base=None, workflow=HOSTED):
        return run_tree(policy, workflow, base)

    def test_unregistered_job_exits_1_and_names_the_fix(self):
        for mode in ("metered", "enforce"):
            with self.subTest(mode=mode):
                code, out = self.run_main(dict(self.BASE, hosted_mode=mode))
                self.assertEqual(code, 1)
                self.assertIn("R9 %s:j" % W, out)
                self.assertIn("hosted_jobs entry", out)
                self.assertIn("approved group", out)
                self.assertEqual(rp.EXCEPTION_RUNBOOK in out, mode == "enforce")

    def test_metered_allows_a_gained_entry_with_its_job(self):
        self.assertEqual(self.run_main(POLICY, self.BASE)[0], 0)

    def test_metered_rejects_a_gained_entry_without_its_job(self):
        policy = dict(POLICY, hosted_jobs=[job_entry(), job_entry(job="ghost")])
        code, out = self.run_main(policy, self.BASE)
        self.assertEqual(code, 1)
        self.assertIn("STALE  R9 %s:ghost" % W, out)

    def test_enforce_needs_an_exception_for_a_gained_entry(self):
        enforce = dict(POLICY, hosted_mode="enforce")
        base = dict(self.BASE, hosted_mode="enforce")
        code, out = self.run_main(enforce, base)
        self.assertEqual(code, 1)
        self.assertIn("without an exception", out)
        self.assertEqual(self.run_main(dict(enforce, hosted_exceptions=[exception()]), base)[0], 0)
        expired = exception(date="2026-09-01", expires="2026-12-27")
        self.assertEqual(self.run_main(dict(enforce, hosted_exceptions=[expired]), base)[0], 1)

    def test_enforce_needs_an_exception_even_in_the_pr_that_flips_the_mode(self):
        self.assertEqual(self.run_main(dict(POLICY, hosted_mode="enforce"), self.BASE)[0], 1)

    def test_enforce_keeps_registered_jobs_running(self):
        enforce = dict(POLICY, hosted_mode="enforce")
        self.assertEqual(self.run_main(enforce, enforce)[0], 0)
        self.assertEqual(self.run_main(enforce, POLICY)[0], 0)  # metered -> enforce

    def test_back_to_metered_needs_a_new_decision(self):
        enforce = dict(POLICY, hosted_mode="enforce")
        code, out = self.run_main(POLICY, enforce)
        self.assertEqual(code, 1)
        self.assertIn("without a new hosted_mode_decision", out)
        flipped = dict(POLICY, hosted_mode_decision="2027-01-02: back to metered")
        self.assertEqual(self.run_main(flipped, enforce)[0], 0)

    def test_base_without_hosted_keys_counts_as_an_empty_register(self):
        old = {k: v for k, v in POLICY.items() if not k.startswith("hosted_") or k == "hosted_label_patterns"}
        self.assertEqual(self.run_main(POLICY, old)[0], 0)
        self.assertEqual(self.run_main(dict(POLICY, hosted_mode="enforce"), old)[0], 1)

    def test_r9_cannot_be_baselined(self):
        policy = dict(self.BASE, baseline=[{"rule": "R9", "file": W, "job": "j"}])
        code, out = self.run_main(policy)
        self.assertEqual(code, 1)
        self.assertIn("NEW    R9", out)

    def test_malformed_hosted_keys_exit_2(self):
        def without(name):
            return {k: v for k, v in POLICY.items() if k != name}

        cases = {"no %s" % n: without(n) for n in ("repo", "hosted_mode", "hosted_mode_decision",
                                                   "hosted_jobs", "hosted_exceptions")}
        cases.update({"empty job %s" % f: dict(POLICY, hosted_jobs=[job_entry(**{f: " "})])
                      for f in ("repo", "owner", "reason", "approved")})
        cases.update({"empty exception %s" % f: dict(POLICY, hosted_exceptions=[exception(**{f: ""})])
                      for f in rp.HOSTED_EXCEPTION_FIELDS})
        cases.update({
            "unknown mode": dict(POLICY, hosted_mode="off"),
            "unknown field": dict(POLICY, hosted_jobs=[job_entry(note="x")]),
            "listed twice": dict(POLICY, hosted_jobs=[job_entry(), job_entry()]),
            "other repo": dict(POLICY, hosted_jobs=[job_entry(repo="o/other")]),
            "entry not an object": dict(POLICY, hosted_jobs=["j"]),
            "other rule": dict(POLICY, hosted_exceptions=[exception(rule="R2")]),
            "other approver": dict(POLICY, hosted_exceptions=[exception(approved_by="an agent")]),
            "bad date": dict(POLICY, hosted_exceptions=[exception(expires="20270328")]),
            "impossible date": dict(POLICY, hosted_exceptions=[exception(expires="2027-02-30")]),
            "expires before date": dict(POLICY, hosted_exceptions=[exception(expires="2026-12-28")]),
        })
        for name, policy in cases.items():
            with self.subTest(case=name):
                code, out = self.run_main(policy)
                self.assertEqual(code, 2)
                self.assertIn("cannot read inputs", out)
                self.assertNotIn("Traceback", out)

    def test_malformed_base_register_exits_2(self):
        self.assertEqual(self.run_main(POLICY, dict(POLICY, hosted_jobs=["j"]))[0], 2)


class InputErrorTests(unittest.TestCase):
    def run_main(self, policy, workflow_text):
        return run_tree(policy, workflow_text)

    def test_malformed_inputs_exit_2(self):
        good_policy = POLICY
        org_text = json.dumps({k: POLICY[k] for k in rp.ORG_KEYS})
        repo_text = json.dumps({k: POLICY[k] for k in rp.REPO_KEYS})
        good_wf = wf("pull_request", "ubuntu-latest")
        cases = {
            "bad org json": (("{", repo_text), good_wf),
            "bad repository json": ((org_text, "{"), good_wf),
            "policy list wrong type": (dict(POLICY, trusted_groups="x"), good_wf),
            "bad regex": (dict(POLICY, host_name_patterns=["("]), good_wf),
            "bad baseline": (dict(POLICY, baseline=[{"rule": "R2"}]), good_wf),
            "bad yaml": (good_policy, "on: [\n"),
            "empty workflow": (good_policy, ""),
            "no on": (good_policy, "jobs: {}\n"),
            "jobs not a mapping": (good_policy, "on: push\njobs: [a]\n"),
            "job without runs-on or uses": (good_policy, "on: push\njobs:\n  j:\n    steps: []\n"),
            "labels wrong type": (good_policy, "on: push\njobs:\n  j:\n    runs-on: {labels: 3}\n"),
            "approved labels missing": ({k: v for k, v in POLICY.items()
                                         if k != "approved_runner_labels"}, good_wf),
            "regex repetition overflow": (dict(POLICY, host_name_patterns=["a{99999999999}"]), good_wf),
            "hosted regex overflow": (dict(POLICY, hosted_label_patterns=["a{4294967296}"]), good_wf),
            "duplicate org key": ((org_text[:-1] + ', "trusted_groups": ["default"]}', repo_text), good_wf),
            "duplicate repository key": ((org_text, repo_text[:-1] + ', "baseline": []}'), good_wf),
            "duplicate job id": (good_policy, "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
                                              "  j:\n    runs-on: ubuntu-latest\n"),
            "duplicate env key": (good_policy, "on: push\nenv:\n  K: ${{ secrets.A }}\n  K: x\n"
                                               "jobs:\n  j:\n    runs-on: ubuntu-latest\n"),
            "true and True collide": (good_policy, "on: push\njobs:\n  true:\n    runs-on: ubuntu-latest\n"
                                                   "  True:\n    runs-on: ubuntu-latest\n"),
            "duplicate on": (good_policy, "on: pull_request\non: schedule\n"
                                          "jobs:\n  j:\n    runs-on: ubuntu-latest\n"),
            "merge key": (good_policy, "on: push\njobs:\n  j:\n    <<: {runs-on: ubuntu-latest}\n"),
            "explicit tag": (good_policy, "on: push\njobs:\n  j:\n    runs-on: !!str ubuntu-latest\n"),
            "merge value": (good_policy, "on: push\nenv: { OP: << }\n"
                                         "jobs:\n  j:\n    runs-on: ubuntu-latest\n"),
        }
        for name, (policy_text, workflow_text) in cases.items():
            with self.subTest(case=name):
                code, err = self.run_main(policy_text, workflow_text)
                self.assertEqual(code, 2)
                self.assertIn("cannot read inputs", err)
                self.assertNotIn("Traceback", err)

    def test_errors_are_one_line_naming_the_cause(self):
        dup = "on: push\njobs:\n  j: {runs-on: ubuntu-latest}\n  j: {runs-on: ubuntu-latest}\n"
        code, err = self.run_main(POLICY, dup)
        self.assertEqual(code, 2)
        self.assertIn(".github/workflows/w.yml: invalid YAML", err)
        self.assertIn("found duplicate key 'j'", err)
        self.assertEqual(err.count("\n"), 1)
        for text, cause in (("on: push\njobs:\n  j:\n    <<: {runs-on: ubuntu-latest}\n", "merge key"),
                            ("on: push\njobs:\n  j:\n    runs-on: !!str ubuntu-latest\n", "explicit tag")):
            with self.subTest(cause=cause):
                code, err = self.run_main(POLICY, text)
                self.assertEqual(code, 2)
                self.assertIn(".github/workflows/w.yml: invalid YAML", err)
                self.assertIn(cause, err)
                self.assertEqual(err.count("\n"), 1)
        code, err = self.run_main(dict(POLICY, host_name_patterns=["a{99999999999}"]),
                                  wf("pull_request", "ubuntu-latest"))
        self.assertEqual(code, 2)
        self.assertIn("bad pattern", err)
        self.assertEqual(err.count("\n"), 1)

    def test_bad_pattern_in_base_policy_exits_2(self):
        tmp = tempfile.mkdtemp()
        try:
            base = os.path.join(tmp, "base.json")
            with open(base, "w", encoding="utf-8") as fh:
                json.dump({"hosted_label_patterns": ["a{4294967296}"]}, fh)
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(rp.main(["x", REPO, "--compare-base-org", base]), 2)
            self.assertNotIn("Traceback", err.getvalue())
        finally:
            shutil.rmtree(tmp)

    def test_clean_input_exits_0(self):
        self.assertEqual(self.run_main(POLICY, wf("pull_request", "ubuntu-latest"))[0], 0)


class TreeTests(unittest.TestCase):
    """This repository's own files."""

    def test_repo_tree_is_clean(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(rp.main(["x", REPO]), 0, out.getvalue())

    def test_register_lists_exactly_the_hosted_jobs(self):
        policy = rp.load_policy(REPO)
        docs = rp.load_workflows(REPO)
        self.assertEqual(sorted(map(rp.place, policy["hosted_jobs"])), sorted(rp.hosted_places(docs, policy)))

    def test_pr_job_on_persistent_runner_fails_under_the_org_policy(self):
        with open(rp.DEFAULT_ORG_POLICY, encoding="utf-8") as fh:
            org = {k: v for k, v in json.load(fh).items() if k in rp.ORG_KEYS}
        policy = dict(POLICY, hosted_jobs=[], **org)
        code, out = run_tree(policy, wf("pull_request", RRGHA, "permissions:\n  statuses: write\n"))
        self.assertEqual(code, 1)
        self.assertIn("NEW    R2", out)
        self.assertIn("NEW    R3", out)


if __name__ == "__main__":
    unittest.main()
