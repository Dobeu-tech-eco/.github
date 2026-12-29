# Runner policy

One shared check on which runners the organization's workflows may use. Each
repository calls it instead of keeping a copy.

| File | What it holds |
|---|---|
| `runner_policy.py` | the check; its rules, R1 to R9, are listed at the top |
| `org-policy.json` | the lists every repository shares, and `hosted_mode` |
| `../.github/workflows/runner-policy-guard.yml` | the workflow other repositories call |
| `../.github/workflows/runner-policy.yml` | runs the check and its tests on this repository |

In short: a GitHub-hosted job is allowed once it is registered, pull request code
never runs on a persistent self-hosted runner, and jobs that run pull request code
on self-hosted runners hold no credentials.

## Add it to a repository

1. Add `.github/workflows/runner-policy.yml`. Replace `<commit>` with the full
   40-character SHA of a commit on this repository's `main`. A branch or tag
   fails.

   ```yaml
   name: Runner policy
   on:
     pull_request:
     push:
       branches: [main]
   permissions:
     contents: read
   concurrency:
     group: runner-policy-${{ github.ref }}
     cancel-in-progress: true
   jobs:
     runner-policy:
       uses: Dobeu-tech-eco/.github/.github/workflows/runner-policy-guard.yml@<commit>
   ```

   Keep the job id `runner-policy`, so the check has the same name everywhere:
   `runner-policy / Runner policy`.

2. Add `.github/runner-policy.json` with that repository's own part. Register
   every job that runs on a GitHub-hosted runner. The job that calls this check
   needs no entry.

   ```json
   {
     "repo": "Dobeu-tech-eco/example",
     "baseline": [],
     "hosted_jobs": [
       {
         "repo": "Dobeu-tech-eco/example",
         "file": ".github/workflows/ci.yml",
         "job": "test",
         "owner": "Jeremy",
         "reason": "Pull request tests; no isolated self-hosted group yet",
         "approved": "Jeremy, 2027-01-04"
       }
     ],
     "hosted_exceptions": []
   }
   ```

3. Run it before pushing, from a clone of this repository at `<commit>`:

   ```bash
   python3 -m pip install pyyaml==6.0.2
   python3 runner-policy/runner_policy.py ../example \
     --guard-uses "Dobeu-tech-eco/.github/.github/workflows/runner-policy-guard.yml@<commit>"
   ```

An existing problem that cannot be fixed yet goes in `baseline` as
`{"rule": "R2", "file": "...", "job": "..."}`. The baseline may only shrink, but
the first one has nothing to be compared with, so read it closely in review.

Every branch is compared with the default branch, stacked pull requests included.

## Change the shared rules

Changes here reach a repository only when its pinned commit is updated.

- Adding an approved group or label, or another allowance, fails the check on the
  pull request that does it. The owner decides whether to merge it anyway.
- A pull request here is checked by its own copy of the script, so review changes
  to `runner_policy.py` and the workflow closely.
- `hosted_mode` is changed by hand, because the check cannot read billing. The
  owner merges that pull request.

## Exceptions

`hosted_mode` is `metered` while the included Actions credits last: a new hosted
job needs only its `hosted_jobs` entry. When it is `enforce`, a new hosted job also
needs a `hosted_exceptions` entry. Jobs that are already registered keep running.

```json
{
  "rule": "R9",
  "file": ".github/workflows/example.yml",
  "job": "build-ios",
  "evidence": "Needs macOS with Xcode; no self-hosted Mac runner is registered",
  "approved_by": "Jeremy",
  "decision": "2027-01-15: allow example.yml build-ios on a hosted Mac",
  "date": "2027-01-15",
  "expires": "2027-04-15"
}
```

The evidence is why self-hosted cannot run the job; speed and convenience do not
count. An exception lasts 90 days unless the owner says otherwise, and the check
fails once it expires.

## What it cannot see

- Runner-group settings, which runners carry a label, or what a job does while it
  runs.
- Whether a reason or an approval is real.
- A pull request that removes the calling workflow, replaces it with a job of the
  same name, points it at another copy, or moves its pin to an older commit or one
  that was never on `main`. Review of `.github/workflows/` is what stops that. A
  required check only stops a merge where no check of that name passed.

## Tests

```bash
python3 -m pip install pyyaml==6.0.2
python3 -m unittest runner-policy/test_runner_policy.py
```
