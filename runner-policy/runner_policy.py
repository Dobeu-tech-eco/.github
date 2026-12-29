#!/usr/bin/env python3
"""Static runner-policy guard for GitHub Actions workflows.

Usage: python3 runner_policy.py [repo_root] [--org-policy PATH]
           [--guard-uses USES] [--compare-base PATH] [--compare-base-org PATH]

The policy is two files. The org policy (org-policy.json, next to this script)
holds the lists and hosted_mode that every repository shares. The repository
policy (<repo_root>/.github/runner-policy.json) holds only that repository's
baseline, hosted-job register and exceptions; an org key there is an input
error, so a repository cannot loosen what judges it. Reads every workflow under
<repo_root>/.github/workflows. Rules (see the org policy for the data):

  R1  a runs-on group must be an approved group.
  R2  a self-hosted job reachable from an untrusted event must run in a
      pr_ephemeral group, never a persistent label or the default group.
  R3  a self-hosted job that is untrusted-reachable, or that runs in a
      pr_ephemeral group on any event, must not hold credentials: secrets
      other than GITHUB_TOKEN, any write permission or id-token, or no
      permissions block at all. The ephemeral group runs PR code, so it never
      holds credentials, not even for a trusted push or schedule.
  R4  runs-on must not name a host.
  R5  a self-hosted runs-on must be literal (no expressions or matrices).
  R6  a trusted-group job may only run on trusted events, and no self-hosted
      job outside the pr_ephemeral groups may run on a push that is not
      filtered to main.
  R7  an untrusted-reachable job must not call an external reusable workflow
      unless the exact `uses` value is in allowed_external_workflows, or is the
      running copy of this guard pinned by full commit SHA (--guard-uses).
  R8  on any event, every label of a self-hosted job other than `self-hosted`
      and the OS/architecture labels (Linux, Windows, macOS, X64, X86, ARM,
      ARM64) must be in approved_runner_labels (any case). The approved groups
      are pr_ephemeral_groups plus trusted_groups (R1).
  R9  a hosted job (runs-on is only hosted labels) must be registered in
      hosted_jobs by workflow file and job id. A register entry matching no
      hosted job is stale and fails. R9 has no baseline: the register is it.

hosted_mode says what a new hosted job needs. `metered`: a register entry.
`enforce` (org Actions spend at or over the switch point): a register entry and
a matching hosted_exceptions entry; jobs already on the base branch's register
keep running. An exception that has expired, or that matches no hosted job,
fails in both modes. Someone reads the spend and flips the mode; this check
cannot see billing.

Trusted events are schedule, workflow_dispatch, and push filtered to main with
no tag filter. Every other event is untrusted, so new event types fail closed.
release and repository_dispatch are left out on purpose: a tag or a dispatch
payload can point a job at unreviewed code.

Local reusable workflows are judged with their callers' events, passed secrets
and permissions. A workflow_call workflow with no local caller is treated as
untrusted-reachable.

Ratchet: a finding matching a baseline entry (rule, file, job) passes; a new
finding fails; a baseline entry matching no finding (stale) fails.
--compare-base (the base branch's repository policy) also fails on a new
baseline entry and, in `enforce`, on a hosted_jobs entry gained without an
exception. Org keys in that file are ignored: it may predate the shared lists.
--compare-base-org (the base branch's org policy, used where that file lives)
fails when a list is looser, and when hosted_mode goes from `enforce` to
`metered` without a new hosted_mode_decision. A list the base lacks counts as
empty, so adding approved labels or groups is loosening.

The guard reads a deliberately strict YAML subset of workflows:

  - YAML 1.2 booleans: only true and false are booleans, so `on`, `yes`, `no`,
    `off`, `y` and `n` stay strings and cannot collide as keys.
  - No timestamps (nor the `=` value type): dates and `=` stay strings.
  - No merge keys (`<<`); a quoted "<<" is an ordinary string key.
  - No explicit tags (`!!str`, `!custom`, `!` and the like).

Anchors and aliases are allowed. A duplicate mapping key anywhere in a
workflow, or in the policy JSON, is malformed input (exit 2), since the later
value would hide the earlier one; so is a merge key or an explicit tag.

Limits. This reads workflow files only. It cannot see runner-group settings,
which runners carry a label, or what a job does at run time. A job is judged by
the labels it asks for: a label-only self-hosted job (no group) is never
treated as ephemeral, so it fails R2 on untrusted events; on trusted events R8
limits it to approved labels, but it may land on any runner carrying them,
persistent ones included. A workflow_call workflow that has a local
caller is judged only by its local callers; callers in other repositories are
not seen. A trusted-event call to a workflow in another repository is not
followed, so R9 does not see the runners it uses; that includes this guard's own
hosted job in every repository that calls it. The guard also cannot tell that a
pull request moved its own pin to an older or unmerged version, or called another copy;
reviewing the caller workflow is what stops that. Whether a register reason or an
approval is real is for the reviewer: this checks only that the fields are
filled in. A callee's own write permissions are flagged even where the caller
would cap them (over-reports, never under-reports). The baseline key is
(rule, file, job), so a baselined job can gain a second problem of the same
rule without a new finding; keep baselined jobs few and shrink them.
Host-name, persistent, hosted and approved label checks ignore case, as GitHub
does; approved groups must match exactly (fails closed).

Needs only the standard library and PyYAML (CI installs a pinned copy).
Exit status: 0 clean, 1 violations, 2 usage or input error.
"""
import argparse
import json
import os
import re
import sys
from collections import namedtuple
from datetime import date, datetime, timezone

import yaml

TRUSTED_EVENTS = {"schedule", "workflow_dispatch"}  # plus push filtered to main
TRUSTED_BRANCHES = {"main"}
WORKFLOW_DIR = ".github/workflows/"

# Policy lists where an added entry loosens the guard, and where a removed one does.
ALLOW_LISTS = ("pr_ephemeral_groups", "trusted_groups", "hosted_label_patterns",
               "allowed_external_workflows", "approved_runner_labels")
DENY_LISTS = ("persistent_labels", "persistent_groups", "host_name_patterns")

# Which file each policy key lives in. "_doc" is allowed in both.
ORG_KEYS = ALLOW_LISTS + DENY_LISTS + ("hosted_mode", "hosted_mode_decision")
REPO_KEYS = ("repo", "baseline", "hosted_jobs", "hosted_exceptions")
DEFAULT_ORG_POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "org-policy.json")

# --guard-uses: owner/repo/.github/workflows/file.yml@<full commit SHA>
GUARD_USES = re.compile(r"[\w.-]+/[\w.-]+/\.github/workflows/[\w.-]+\.ya?ml@[0-9a-f]{40}")

# R9: what a hosted job's register entry and an enforce-mode exception must say.
HOSTED_MODES = ("metered", "enforce")
HOSTED_JOB_FIELDS = ("repo", "file", "job", "owner", "reason", "approved")
HOSTED_EXCEPTION_FIELDS = ("rule", "file", "job", "evidence", "approved_by", "decision", "date", "expires")
EXCEPTION_APPROVER = "Jeremy"
EXCEPTION_RUNBOOK = "https://github.com/Dobeu-tech-eco/.github/tree/main/runner-policy#exceptions"
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

# Labels every self-hosted runner gets: the marker plus OS and architecture.
BUILTIN_LABELS = {"self-hosted", "linux", "windows", "macos", "x64", "x86", "arm", "arm64"}

# How a job can be reached: the triggering events, the subset that is untrusted,
# whether an unfiltered or tag push is among them, and what a caller hands down.
Context = namedtuple("Context", "events untrusted loose_push passed_secrets caller_writes")

# A ${{ }} expression; quoted strings may themselves contain "}}".
# The three alternatives are mutually exclusive, so each character of the
# body is consumed in exactly one way and matching stays linear: a quote
# either opens a quoted string (an atomic group, so a string once scanned is
# never re-sliced), or is a lone quote that cannot open a string (the
# lookahead fails exactly where a string starts), and any other character is
# consumed singly and never starts the closing "}}". The previous pattern
# let a run of quotes be partitioned between the string and character
# alternatives in exponentially many ways (CodeQL py/redos). Atomic groups
# need Python 3.11+; CI pins 3.12.
EXPRESSION = re.compile(
    r"\$\{\{((?:(?>'(?:[^']|'')*')|'(?!(?:[^']|'')*')|(?!\}\})[^'])*)\}\}",
    re.DOTALL)

BOOL_TAG = "tag:yaml.org,2002:bool"
# YAML 1.1 resolvers that YAML 1.2 does not have; BOOL_TAG is re-added narrower.
DROPPED_TAGS = (BOOL_TAG, "tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:value")
MERGE_TAG = "tag:yaml.org,2002:merge"


class WorkflowLoader(yaml.SafeLoader):
    """Strict SafeLoader: YAML 1.2 booleans, no timestamps, merge keys, explicit
    tags or duplicate mapping keys.

    PyYAML follows YAML 1.1, where on/off/yes/no are booleans, so `on:` and
    `yes:` both become the key True and the later silently replaces the
    earlier. GitHub reads YAML 1.2, where only true and false are booleans.
    """

    def compose_node(self, parent, index):
        event = self.peek_event()
        # Aliases carry no tag; an untagged node has tag None.
        if getattr(event, "tag", None) is not None:
            raise yaml.composer.ComposerError(
                None, None,
                "found explicit tag %r; the runner-policy guard does not accept YAML tags"
                % (event.tag,), event.start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            seen = set()
            for key_node, _ in node.value:
                if key_node.tag == MERGE_TAG:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark,
                        "found merge key '<<'; the runner-policy guard does not accept YAML "
                        "merge keys (GitHub Actions does not support them)", key_node.start_mark)
                k = self.construct_object(key_node, deep=True)
                try:
                    duplicate = k in seen
                except TypeError:  # unhashable: the base class reports it
                    continue
                if duplicate:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark,
                        "found duplicate key %r" % (k,), key_node.start_mark)
                seen.add(k)
        return super().construct_mapping(node, deep)


WorkflowLoader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in resolvers if tag not in DROPPED_TAGS]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
WorkflowLoader.add_implicit_resolver(
    BOOL_TAG, re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))


def load_yaml(stream):
    """Parse one workflow document (see WorkflowLoader)."""
    return yaml.load(stream, Loader=WorkflowLoader)


def no_duplicate_keys(pairs):
    """json object_pairs_hook: a repeated key would hide the earlier value."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key %r in policy JSON" % k)
        out[k] = v
    return out


def filled(value):
    return isinstance(value, str) and bool(value.strip())


def validate_records(name, entries, fields):
    """Raise ValueError unless entries are complete, with one per (file, job)."""
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError("policy key %r must be a list of objects" % name)
    seen = set()
    for number, entry in enumerate(entries, start=1):
        where = "%s entry %d (%s:%s)" % (name, number, entry.get("file"), entry.get("job"))
        missing = [f for f in fields if not filled(entry.get(f))]
        if missing:
            raise ValueError("%s: missing or empty %s" % (where, ", ".join(missing)))
        unknown = sorted(set(entry) - set(fields))
        if unknown:
            raise ValueError("%s: unknown field %s" % (where, ", ".join(unknown)))
        if place(entry) in seen:
            raise ValueError("%s: listed twice" % where)
        seen.add(place(entry))


def parse_date(text, where):
    if not ISO_DATE.fullmatch(text):
        raise ValueError("%s must be a YYYY-MM-DD date, not %r" % (where, text))
    return date.fromisoformat(text)


def validate_hosted(policy):
    """Raise ValueError unless the R9 keys are complete."""
    for name in ("repo", "hosted_mode_decision"):
        if not filled(policy.get(name)):
            raise ValueError("policy key %r must be a non-empty string" % name)
    if policy.get("hosted_mode") not in HOSTED_MODES:
        raise ValueError("policy key 'hosted_mode' must be one of: %s" % ", ".join(HOSTED_MODES))
    validate_records("hosted_jobs", policy.get("hosted_jobs"), HOSTED_JOB_FIELDS)
    for entry in policy["hosted_jobs"]:
        if entry["repo"] != policy["repo"]:
            raise ValueError("hosted_jobs entry %s:%s is for %s, not %s"
                             % (entry["file"], entry["job"], entry["repo"], policy["repo"]))
    validate_records("hosted_exceptions", policy.get("hosted_exceptions"), HOSTED_EXCEPTION_FIELDS)
    for entry in policy["hosted_exceptions"]:
        where = "hosted_exceptions entry %s:%s" % place(entry)
        if entry["rule"] != "R9":
            raise ValueError("%s: rule must be R9" % where)
        if entry["approved_by"] != EXCEPTION_APPROVER:
            raise ValueError("%s: approved_by must be %s" % (where, EXCEPTION_APPROVER))
        if parse_date(entry["expires"], where + " expires") <= parse_date(entry["date"], where + " date"):
            raise ValueError("%s: expires must be after date" % where)


def validate_base_hosted(policy):
    """The base branch may predate R9; check only what the comparison reads."""
    jobs = policy.get("hosted_jobs", [])
    if not isinstance(jobs, list) or not all(
        isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("file", "job")) for e in jobs
    ):
        raise ValueError("hosted_jobs must be a list of objects with file and job")


def validate_policy(policy, partial=False):
    """Raise ValueError unless the policy has the expected shape."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")
    for name in ALLOW_LISTS + DENY_LISTS:
        if partial and name not in policy:
            continue
        value = policy.get(name)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("policy key %r must be a list of strings" % name)
    for name in ("host_name_patterns", "hosted_label_patterns"):
        for pattern in policy.get(name, []):
            try:
                re.compile(pattern, re.IGNORECASE)
            except (re.error, OverflowError, RecursionError, ValueError, MemoryError) as exc:
                raise ValueError("bad pattern %r in %s: %s" % (pattern, name, exc))
    baseline = policy.get("baseline", [])
    if not isinstance(baseline, list) or not all(
        isinstance(b, dict) and all(isinstance(b.get(k), str) for k in ("rule", "file", "job"))
        for b in baseline
    ):
        raise ValueError("baseline must be a list of objects with rule, file and job")
    if partial:
        validate_base_hosted(policy)
    else:
        validate_hosted(policy)
    return policy


def read_json(path):
    """One policy file as a dict."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh, object_pairs_hook=no_duplicate_keys)
    if not isinstance(doc, dict):
        raise ValueError("%s must be a JSON object" % os.path.basename(path))
    return doc


def pick(doc, keys):
    return {k: v for k, v in doc.items() if k in keys}


def read_part(path, keys, hint):
    """A policy file that may hold only `keys`."""
    doc = read_json(path)
    extra = sorted(set(doc) - set(keys) - {"_doc"})
    if extra:
        raise ValueError("%s: %s not allowed here; %s" % (os.path.basename(path), ", ".join(extra), hint))
    return pick(doc, keys)


def load_policy(root, org_path=DEFAULT_ORG_POLICY):
    """The org policy and the repository's policy as one validated dict."""
    org = read_part(org_path, ORG_KEYS, "the org policy holds only the shared lists and hosted_mode")
    repo = read_part(os.path.join(root, ".github", "runner-policy.json"), REPO_KEYS,
                     "the shared org policy sets the lists and hosted_mode")
    return validate_policy({**org, **repo})


def load_base(policy, repo_path, org_path):
    """The base branch's policy, or None. A part that is not given counts as unchanged."""
    if not repo_path and not org_path:
        return None
    base = {}
    for path, keys in ((repo_path, REPO_KEYS), (org_path, ORG_KEYS)):
        base.update(pick(read_json(path) if path else policy, keys))
    return validate_policy(base, partial=True)


def workflow_on(rel, doc):
    """Return the `on` key as {event: config}."""
    on = doc.get("on")
    if isinstance(on, str):
        on = [on]
    if isinstance(on, list) and all(isinstance(e, str) for e in on):
        on = dict.fromkeys(on)
    if not isinstance(on, dict) or not on or not all(isinstance(e, str) for e in on):
        raise ValueError("%s: missing or malformed `on`" % rel)
    return on


def check_shape(rel, doc):
    """Raise ValueError unless the document looks like a workflow."""
    if not isinstance(doc, dict):
        raise ValueError("%s: not a mapping" % rel)
    workflow_on(rel, doc)
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not all(isinstance(j, dict) for j in jobs.values()):
        raise ValueError("%s: `jobs` must map job ids to mappings" % rel)


def main_only_push(config):
    """True if a push trigger is filtered to trusted branches and cannot fire on tags."""
    if not isinstance(config, dict):
        return False
    if {"tags", "tags-ignore", "branches-ignore"} & set(config):
        return False
    branches = config.get("branches")
    if isinstance(branches, str):
        branches = [branches]
    return (isinstance(branches, list) and bool(branches)
            and all(b in TRUSTED_BRANCHES for b in branches))


def direct_context(on):
    """Context for the events that trigger a workflow itself, or None if only callable."""
    events = frozenset(on) - {"workflow_call"}
    if not events:
        return None
    loose_push = "push" in events and not main_only_push(on["push"])
    untrusted = events - TRUSTED_EVENTS - {"push"}
    if loose_push:
        untrusted |= {"push"}
    return Context(events, untrusted, loose_push, False, True)


# No local caller: whoever calls it is unknown, so assume the worst.
ORPHAN = Context(frozenset({"workflow_call"}), frozenset({"workflow_call"}), False, False, True)


def grants_write(permissions):
    """True unless the block is clearly read-only. A missing block counts as write."""
    if isinstance(permissions, str):
        return permissions != "read-all"
    if isinstance(permissions, dict):
        return any(str(v) not in ("read", "none") for v in permissions.values())
    return True


def effective_writes(job, doc, ctx):
    if "permissions" in job:
        return grants_write(job["permissions"])
    if "permissions" in doc:
        return grants_write(doc["permissions"])
    return ctx.caller_writes


def strings(node):
    """Yield every string in a parsed YAML value."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key_, value in node.items():
            yield from strings(key_)
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)


def expression_uses_secret(expr):
    expr = re.sub(r"(?i)\bsecrets\s*(\.\s*GITHUB_TOKEN(?![\w-])|\[\s*'GITHUB_TOKEN'\s*\])",
                  "github.token", expr)
    expr = re.sub(r"'(?:[^']|'')*'", "''", expr)
    # Any remaining use of the context: .NAME, [..], .* or the whole object.
    return re.search(r"(?i)(?<![.\w-])secrets(?![\w-])", expr) is not None


def references_secrets(*nodes):
    """True if any expression reads a secret other than GITHUB_TOKEN."""
    for node in nodes:
        for text in strings(node):
            if any(expression_uses_secret(e) for e in EXPRESSION.findall(text)):
                return True
    return False


def passes_secrets(job):
    """True if a reusable-workflow call hands the callee anything beyond GITHUB_TOKEN."""
    secrets = job.get("secrets")
    if secrets is not None:
        if not isinstance(secrets, dict):  # `inherit`
            return True
        token = re.compile(r"(?i)\s*\$\{\{\s*(secrets\.GITHUB_TOKEN|github\.token)\s*\}\}\s*")
        if not all(token.fullmatch(str(v)) for v in secrets.values()):
            return True
    return references_secrets(job.get("with"))


def local_callee(job, docs):
    """Return the path of the local reusable workflow a job calls, or None."""
    uses = job.get("uses")
    if isinstance(uses, str) and uses.startswith("./") and uses[2:] in docs:
        return uses[2:]
    return None


def reach(docs):
    """Return {path: set of Contexts}, following local reusable workflow calls."""
    contexts = {rel: set() for rel in docs}

    def add(rel, ctx):
        if ctx in contexts[rel]:
            return
        contexts[rel].add(ctx)
        doc = docs[rel]
        for job in doc["jobs"].values():
            callee = local_callee(job, docs)
            if callee:
                # Fail closed: once a workflow has received secrets, any call it
                # makes may forward them (for example as `inputs.key`), so the
                # taint carries down the whole call chain.
                add(callee, ctx._replace(passed_secrets=ctx.passed_secrets or passes_secrets(job),
                                         caller_writes=effective_writes(job, doc, ctx)))

    called = {local_callee(job, docs) for doc in docs.values() for job in doc["jobs"].values()}
    for rel, doc in docs.items():
        on = workflow_on(rel, doc)
        ctx = direct_context(on)
        if ctx:
            add(rel, ctx)
        if "workflow_call" in on and rel not in called:
            add(rel, ORPHAN)
    for rel in docs:  # only reachable through a call cycle
        if not contexts[rel]:
            add(rel, ORPHAN)
    return contexts


def parse_runs_on(value):
    """Return (labels, group) with every entry as a string."""
    if isinstance(value, str):
        return [value], None
    if isinstance(value, list):
        return [str(v) for v in value], None
    if isinstance(value, dict):
        labels = value.get("labels", [])
        if isinstance(labels, str):
            labels = [labels]
        elif not isinstance(labels, list):
            raise ValueError("runs-on labels must be a string or a list")
        group = value.get("group")
        return [str(v) for v in labels], (None if group is None else str(group))
    return [], None


def is_expression(text):
    return "${{" in text


def is_hosted_label(label, policy):
    return any(re.search(p, label, re.IGNORECASE) for p in policy["hosted_label_patterns"])


def is_hosted_runs_on(labels, group, policy):
    """True only when runs-on is fixed labels and every one is a hosted label."""
    return (group is None and bool(labels)
            and all(not is_expression(l) and is_hosted_label(l, policy) for l in labels))


def check_call(job, docs, ctx, policy):
    """Findings for a job that calls a reusable workflow, as (rule, message) pairs."""
    uses = job.get("uses")
    if local_callee(job, docs) or not ctx.untrusted:
        return []
    guard = policy.get("guard_uses")
    if uses in policy["allowed_external_workflows"] or (guard and uses == guard):
        return []
    if guard and isinstance(uses, str) and uses.split("@")[0] == guard.split("@")[0]:
        return [("R7", "call to this guard must be pinned to its full commit SHA (%s)" % uses)]
    return [("R7", "untrusted-reachable job calls a reusable workflow this guard cannot read (%s)" % uses)]


def check_runner(job, doc, ctx, policy):
    """Findings for a job with runs-on, as (rule, message) pairs."""
    labels, group = parse_runs_on(job["runs-on"])
    parts = labels + ([group] if group is not None else [])
    nonliteral = not parts or any(is_expression(p) for p in parts)
    if is_hosted_runs_on(labels, group, policy):
        return []  # R9 covers hosted jobs, see check_hosted
    # From here the job is self-hosted (or cannot be proven hosted).
    found = []
    ephemeral = group in policy["pr_ephemeral_groups"]
    approved = set(policy["pr_ephemeral_groups"]) | set(policy["trusted_groups"])
    if nonliteral:
        found.append(("R5", "self-hosted runs-on must be a literal group or label, not an expression or matrix"))
    for part in parts:
        if any(re.search(p, part, re.IGNORECASE) for p in policy["host_name_patterns"]):
            found.append(("R4", "runs-on names a host (%s); use a group or capability label" % part))
    if group is not None and not is_expression(group) and group not in approved:
        found.append(("R1", "runs-on group %r is not an approved group" % group))
    approved_labels = BUILTIN_LABELS | {l.lower() for l in policy["approved_runner_labels"]}
    unapproved = [l for l in labels if not is_expression(l) and l.lower() not in approved_labels]
    if unapproved:
        found.append(("R8", "self-hosted label %s not in approved_runner_labels" % ", ".join(unapproved)))
    holds_credentials = (ctx.passed_secrets or effective_writes(job, doc, ctx)
                         or references_secrets(job, doc.get("env"), doc.get("defaults")))
    if ctx.untrusted:
        persistent_labels = {p.lower() for p in policy["persistent_labels"]}
        persistent = [l for l in labels if l.lower() in persistent_labels]
        if group is not None and group.lower() in {g.lower() for g in policy["persistent_groups"]}:
            persistent.append("group:" + group)
        if persistent or not ephemeral:
            detail = ("persistent runner (%s)" % ", ".join(persistent) if persistent
                      else "a runner outside the pr_ephemeral groups")
            found.append(("R2", "job reachable from %s runs on %s" % (", ".join(sorted(ctx.untrusted)), detail)))
        if holds_credentials:
            found.append(("R3", "untrusted-reachable self-hosted job holds credentials "
                                "(secrets, write or id-token permission, or no permissions block)"))
    elif ephemeral and holds_credentials:
        found.append(("R3", "job in pr_ephemeral group %s holds credentials (secrets, write or "
                            "id-token permission, or no permissions block); that group runs PR code"
                            % group))
    if group in policy["trusted_groups"] and ctx.untrusted:
        found.append(("R6", "trusted group job is triggered by %s; only push to main, schedule and "
                            "workflow_dispatch are allowed" % ", ".join(sorted(ctx.untrusted))))
    elif ctx.loose_push and not ephemeral:
        found.append(("R6", "self-hosted job runs on a push not filtered to main (other branches or tags)"))
    return found


def analyze(docs, policy):
    """Return findings for {path: parsed workflow}, one per (rule, file, job)."""
    for rel, doc in docs.items():
        check_shape(rel, doc)
    contexts = reach(docs)
    findings = {}
    for rel in sorted(docs):
        doc = docs[rel]
        for job_id, job in doc["jobs"].items():
            for ctx in sorted(contexts[rel], key=repr):
                if "runs-on" in job:
                    found = check_runner(job, doc, ctx, policy)
                elif "uses" in job:
                    found = check_call(job, docs, ctx, policy)
                else:
                    raise ValueError("%s: job %s has neither runs-on nor uses" % (rel, job_id))
                for rule, message in found:
                    findings.setdefault(
                        (rule, rel, str(job_id)),
                        {"rule": rule, "file": rel, "job": str(job_id), "message": message},
                    )
    return list(findings.values())


def hosted_places(docs, policy):
    """The (file, job) of every hosted job, in file order."""
    return [(rel, str(job_id))
            for rel in sorted(docs)
            for job_id, job in docs[rel]["jobs"].items()
            if "runs-on" in job and is_hosted_runs_on(*parse_runs_on(job["runs-on"]), policy)]


def check_hosted(docs, policy, today):
    """R9 problems as (kind, file, job, message) for {path: parsed workflow}."""
    hosted = hosted_places(docs, policy)
    registered = {place(e) for e in policy["hosted_jobs"]}
    fix = "add a hosted_jobs entry to .github/runner-policy.json"
    if policy["hosted_mode"] == "enforce":
        fix += " and an exception (%s)" % EXCEPTION_RUNBOOK
    out = [("NEW", rel, job, "hosted job is not registered; %s, or move it to an approved group" % fix)
           for rel, job in hosted if (rel, job) not in registered]
    out += [("STALE", rel, job, "hosted_jobs entry matches no hosted job; remove it")
            for rel, job in map(place, policy["hosted_jobs"]) if (rel, job) not in hosted]
    for entry in policy["hosted_exceptions"]:
        rel, job = place(entry)
        if (rel, job) not in hosted:
            out.append(("STALE", rel, job, "hosted_exceptions entry matches no hosted job; remove it"))
        elif date.fromisoformat(entry["expires"]) < today:
            out.append(("EXPIRED", rel, job, "exception expired on %s; review it (%s)"
                        % (entry["expires"], EXCEPTION_RUNBOOK)))
    return out


def load_workflows(root):
    """Return {path: parsed workflow} for every workflow file."""
    wf_dir = os.path.join(root, ".github", "workflows")
    docs = {}
    for name in sorted(os.listdir(wf_dir)):
        if not name.endswith((".yml", ".yaml")):
            continue
        rel = WORKFLOW_DIR + name
        with open(os.path.join(wf_dir, name), encoding="utf-8") as fh:
            try:
                docs[rel] = load_yaml(fh)
            except yaml.YAMLError as exc:
                raise ValueError("%s: invalid YAML: %s" % (rel, " ".join(str(exc).split())))
    return docs


def collect_findings(root, policy):
    return analyze(load_workflows(root), policy)


def key(item):
    return (item["rule"], item["file"], item["job"])


def place(item):
    return (item["file"], item["job"])


def evaluate(findings, baseline):
    """Return (baselined, new, stale) using the (rule, file, job) key."""
    base_keys = {key(b) for b in baseline}
    found_keys = {key(f) for f in findings}
    baselined = [f for f in findings if key(f) in base_keys]
    new = [f for f in findings if key(f) not in base_keys]
    stale = [b for b in baseline if key(b) not in found_keys]
    return baselined, new, stale


def hosted_widenings(policy, base):
    """Ways the R9 keys are looser than the base branch's."""
    out = []
    if policy["hosted_mode"] == "enforce":
        known = {place(e) for e in base.get("hosted_jobs", [])}
        excepted = {place(e) for e in policy["hosted_exceptions"]}
        out += ["hosted_jobs gained %s:%s without an exception while hosted_mode is enforce (%s)"
                % (rel, job, EXCEPTION_RUNBOOK)
                for rel, job in map(place, policy["hosted_jobs"]) if (rel, job) not in known | excepted]
    elif (base.get("hosted_mode") == "enforce"
          and policy["hosted_mode_decision"] == base.get("hosted_mode_decision")):
        out.append("hosted_mode went from enforce to metered without a new hosted_mode_decision")
    return out


def widenings(policy, base):
    """Ways `policy` is looser than the base branch's `base` policy."""
    out = []
    base_keys = {key(b) for b in base.get("baseline", [])}
    for entry in policy.get("baseline", []):
        if key(entry) not in base_keys:
            out.append("baseline gained %s %s:%s" % key(entry))
    for name in ALLOW_LISTS:
        for value in sorted(set(policy.get(name, [])) - set(base.get(name, []))):
            out.append("%s gained %r" % (name, value))
    for name in DENY_LISTS:
        for value in sorted(set(base.get(name, [])) - set(policy.get(name, []))):
            out.append("%s lost %r" % (name, value))
    return out + hosted_widenings(policy, base)


def main(argv, today=None):
    parser = argparse.ArgumentParser(prog="runner_policy.py", description="Static runner-policy guard.")
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--org-policy", metavar="PATH", default=DEFAULT_ORG_POLICY,
                        help="the shared org policy (default: org-policy.json next to this script)")
    parser.add_argument("--guard-uses", metavar="USES",
                        help="the pinned `uses` value of the running guard; R7 accepts exactly this call")
    parser.add_argument("--compare-base", metavar="PATH",
                        help="the base branch's runner-policy.json; fail if this one is looser")
    parser.add_argument("--compare-base-org", metavar="PATH",
                        help="the base branch's org-policy.json; fail if this one is looser")
    args = parser.parse_args(argv[1:])
    try:
        policy = load_policy(args.root, args.org_policy)
        base = load_base(policy, args.compare_base, args.compare_base_org)
        if args.guard_uses is not None:
            if not GUARD_USES.fullmatch(args.guard_uses):
                raise ValueError("--guard-uses must be a workflow pinned to a full commit SHA, not %r"
                                 % args.guard_uses)
            policy["guard_uses"] = args.guard_uses
        docs = load_workflows(args.root)
        findings = analyze(docs, policy)
        hosted = check_hosted(docs, policy, today or datetime.now(timezone.utc).date())
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as exc:
        print("runner-policy: cannot read inputs: %s" % exc, file=sys.stderr)
        return 2
    baselined, new, stale = evaluate(findings, policy.get("baseline", []))
    widened = [] if base is None else widenings(policy, base)
    for f in new:
        print("NEW    %s %s:%s  %s" % (f["rule"], f["file"], f["job"], f["message"]))
    for b in stale:
        print("STALE  %s %s:%s  baseline entry matches no finding; remove it" % key(b))
    for kind, rel, job, message in hosted:
        print("%-6s R9 %s:%s  %s" % (kind, rel, job, message))
    for w in widened:
        print("WIDER  %s (compared with the base branch)" % w)
    for f in baselined:
        print("BASED  %s %s:%s" % key(f))
    print("runner-policy: %d findings, %d baselined, %d new, %d stale"
          % (len(findings), len(baselined), len(new), len(stale)))
    kinds = [h[0] for h in hosted]
    print("runner-policy: hosted_mode %s, %d hosted jobs registered, %d unregistered, %d stale, %d expired"
          % (policy["hosted_mode"], len(policy["hosted_jobs"]), kinds.count("NEW"),
             kinds.count("STALE"), kinds.count("EXPIRED")))
    if base is not None:
        print("runner-policy: %d loosened compared with the base branch" % len(widened))
    return 1 if new or stale or widened or hosted else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
