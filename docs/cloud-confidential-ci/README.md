# Confidential proof on provider instances

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The jobs that prove the confidential rows on provider instances of each class. They run only when an account and a spend ceiling are configured, and skip, saying so, when none is.

## Acceptance

Jobs authenticated by workload identity federation, with no stored cloud key, start a confidential instance per class and provider, run the appraisal, key-release, cluster-join and confidential-node suites, and delete every resource in an always-run step; every resource carries a run label and an expiry and a reaper deletes anything past it; a job runs only when an account and a spend ceiling are configured, refuses to start when the month's recorded spend has reached the ceiling, and with none configured skips and says so, neither failing nor passing; each run publishes which rows it proved on which class and provider, as those rows' cloud acceptance. Acceptances: fake seam (on every pull request, against the fake seams: the always-run delete, the run label and expiry, the reaper, the refusal at the ceiling and the skip with no account configured are each proven); cloud (a run per class and provider proves its rows and leaves no resource behind).
