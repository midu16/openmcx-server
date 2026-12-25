# Continuous integration

OpenMCS tests a change in two places:

- **GitHub Actions** (`.github/workflows/ci.yml`) runs the light checks of every pull request on GitHub-hosted
  runners: they are free for a public repository, run code from forks on GitHub's machines only, and show their result
  in the pull request.
- **Jenkins on the lab machine** runs the heavy tests: the full regression over TCP and TLS, the unit-test tutorials,
  the Android regression, the phones, and the publishing of images. Their logs and captures stay on the lab machine;
  GitHub receives one check per stage with its counts only.

For now the workflow runs for pull requests into `main` and by hand (`workflow_dispatch`), not for pushes to `main`.
To run it again on a pull request's head without a new commit, set the label `retrigger-ci` on the pull request:
`.github/workflows/ci-retrigger.yml` runs the commit's latest CI run again and takes the label off, so that it can be
set again later. Labels do not start CI themselves, so setting another label adds no skipped jobs to the pull request.
That workflow runs from `main` only, like the CI comment. The label `lab` starts the lab stages in Jenkins ([JENKINS](JENKINS.md)); setting
it again after a lab run starts another.

## 1. Stages of a pull request

| Stage | Job | What it checks | Fails the run |
|---|---|---|---|
| 1 | Basic Checks: Sign-off/CLA, Licence, Dependencies, Secret Leaks | commits without `Signed-off-by`; the contributor licence agreement (`tools/ci/cla`, section 4): the pull request's author and every commit's author covered; the licence lines of every source file the pull request adds ([coding style](CODING_STYLE.md); a third-party file with its own `SPDX-License-Identifier` is accepted and named); `tools/check-dependencies.py`; a secret scan of the pull request's commits (gitleaks, pinned; `.gitleaks.toml` leaves out the made-up fixtures in `tests/`) | yes, except the sign-off, which is a warning |
| 2 | Code Style and Lint | `tools/format --check` and `tools/lint` on the changed files, at the pull request and at its base; the Helm chart `helm/openmcx` (`tools/ci/helm`): `helm lint --strict`, `helm template` with the default values and each file of `helm/openmcx/examples`, and kubeconform (strict) on every rendered manifest | formatting: a changed file that is not formatted and was formatted at the base (or is new); lint: reported only, as warnings |; the Helm chart: yes
| 3 | Build and Unit Tests (Ubuntu 24.04) | `tools/build-images --ubuntu 24.04`: every server image, with `go test` and `ctest` inside the build | yes |
| 4 | Build and Unit Tests (Ubuntu 26.04) | the same with `tools/build-images` on Ubuntu 26.04, the default | yes |
| 5 | Build and Unit Tests (CentOS Stream 10) | `tools/ci/build-centos`: every target of `docker/Dockerfile.centos` ([build, Red Hat family](BUILD.md#red-hat-family-centos-stream-10)), with `go test`, `ctest` and each image's `ldd` check | yes; when quay.io has removed the pinned base images, a warning that they need pinning again, and nothing is built (`CI_CENTOS_ENFORCE=1` makes it fail) |
| 6 | Memory Leaks and Safety | `tools/ci/sanitize`: the C++ unit tests built with AddressSanitizer, LeakSanitizer and UndefinedBehaviorSanitizer (leaks, heap and stack errors, undefined behaviour); the Go tests with the race detector | yes |
| 7 | Summary | one table in the run's summary, one row per job (from the run's job list, so each build has its own result) | if a job failed |

The development and lint images are built with `docker buildx bake -f docker/bake.hcl` and a layer cache in GitHub's
cache, so a pull request that does not change `docker/Dockerfile.dev` or `docker/Dockerfile.lint` reuses them. The
server images are always compiled from the pull request, since that is what the build stage tests.

Lint compares instead of counting: the code has a backlog of findings
([coding style, section 7.1](CODING_STYLE.md#71-baseline-mcxserver-main-fe4a34e-2026-09-30)), so a pull request is
measured against its base and only the findings it adds are reported. A finding is its file, check and message,
without the line, so that moving code does not count as new. Lint fails the run once the backlog is cleared
(`CI_LINT_ENFORCE=1`).

Deploying the chart on a cluster (`helm install` on kind with the pull request's images, then a call) is a lab test
for Jenkins: kind needs `net.bridge.bridge-nf-call-iptables=1` and the Android NAT lab needs it off, so the two run one
after the other on the lab machine.

Leaks that only show in a running system (a server that keeps state for every call it has handled) are for the lab
runs in Jenkins: the servers built with the sanitizers through a regression, and the memory of each server sampled
through a long run.

When a run has finished, `.github/workflows/ci-comment.yml` writes its result on the pull request: one comment, updated
by each run, with a table of the jobs, their results and times, and a link to the run. It is a workflow of its own
(`workflow_run`), since a pull request from a fork gets a read-only token in CI; it reads only the run's job list and
runs no code of the pull request. GitHub runs a `workflow_run` workflow from `main` only, so it comments once it is
merged.

## 2. The same checks by hand

Each stage is a script, so a contributor runs the same check before pushing:

```bash
tools/ci/gate origin/main            # licence lines, pinned dependencies, sign-off
tools/ci/cla origin/main             # every commit's author covered by a contributor licence agreement
tools/ci/secret-scan origin/main     # gitleaks on the commits since origin/main
tools/lint-image                     # once: openmcx-lint:0.3
tools/ci/static origin/main          # formatting and lint of what you changed; details in artifacts/ci/static/
tools/build-images                   # the images, with the unit tests
tools/ci/build-centos                # the CentOS Stream 10 images, with the unit tests
tools/ci/helm                        # the Helm chart: lint, rendering, Kubernetes schemas
tools/ci/sanitize                    # unit tests under the sanitizers, Go tests with the race detector
```

## 3. What the run keeps

The code style stage uploads its lists of findings (`static-findings`, kept 14 days), and the memory stage its logs and
sanitizer reports when it fails (`sanitizer-reports`). A build stage that fails uploads the full output of its image
builds (`build-logs-<stage>`): `tools/build-images` and `tools/ci/build-centos` keep it in `artifacts/build-logs/`
and print its last 80 lines in the job's log, where the failing command's own error is. The build stage lists the images and their sizes in the run's
summary. No other file of the run is uploaded: the labs' keys, certificates, captures and card data never leave the
machine that ran them.

## 4. Contributor licence agreement

A pull request is merged only once its author is covered by a signed contributor licence agreement
([contributing, section 2](CONTRIBUTING.md#2-contributor-licence-agreement)). `tools/ci/cla` checks it from
`.github/cla/signers.json`, which lists each covered person by GitHub account (login and numeric id) and by the
SHA-256 of the lower-cased e-mail addresses they author commits with; the addresses themselves are not published.
The pull request's author must be a listed account, and each commit's author a listed e-mail hash, or the commit
linked by GitHub to a listed account. Bots in the `bots` list are covered; `Co-Authored-By` trailers are not checked.
The owners of the code base are listed with `"basis": "owner"`.

When a signed agreement arrives, a maintainer adds the person in a pull request of their own: the GitHub login and id
(`gh api users/LOGIN --jq .id`), the basis (`individual CLA`, or `entity CLA: <organisation>`), and the hashes of the
addresses they commit with:

```bash
printf '%s' 'name@example.org' | tr 'A-Z' 'a-z' | sha256sum
```
