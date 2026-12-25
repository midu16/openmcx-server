# Continuous integration

OpenMCS tests a change in two places:

- **GitHub Actions** (`.github/workflows/ci.yml`) runs the light checks of every pull request on GitHub-hosted
  runners: they are free for a public repository, run code from forks on GitHub's machines only, and show their result
  in the pull request.
- **Jenkins on the lab machine** runs the heavy tests: the full regression over TCP and TLS, the unit-test tutorials,
  the Android regression, the phones, and the publishing of images. Their logs and captures stay on the lab machine;
  GitHub receives one check per stage with its counts only.

For now the workflow runs for pull requests into `main` and by hand (`workflow_dispatch`), not for pushes to `main`.

## 1. Stages of a pull request

| Stage | Job | What it checks | Fails the run |
|---|---|---|---|
| 1 | Basic Checks: Sign-off/CLA, Licence, Dependencies, Secret Leaks | commits without `Signed-off-by`; the contributor licence agreement (`tools/ci/cla`, section 4): the pull request's author and every commit's author covered; the licence lines of every source file the pull request adds ([coding style](CODING_STYLE.md)); `tools/check-dependencies.py`; a secret scan of the pull request's commits (gitleaks, pinned; `.gitleaks.toml` leaves out the made-up fixtures in `tests/`) | yes, except the sign-off, which is a warning |
| 2 | Code Style and Lint | `tools/format --check` and `tools/lint` on the changed files, at the pull request and at its base | formatting: a changed file that is not formatted and was formatted at the base (or is new); lint: reported only, as warnings |
| 3 | Build and Unit Tests (Ubuntu 24.04) | `tools/build-images --ubuntu 24.04`: every server image, with `go test` and `ctest` inside the build | yes |
| 4 | Build and Unit Tests (Ubuntu 26.04) | the same with `tools/build-images` on Ubuntu 26.04, the default | yes |
| 5 | Memory Leaks and Safety | `tools/ci/sanitize`: the C++ unit tests built with AddressSanitizer, LeakSanitizer and UndefinedBehaviorSanitizer (leaks, heap and stack errors, undefined behaviour); the Go tests with the race detector | yes |
| 6 | Summary | one table of the stages in the run's summary | if a stage failed |

The development and lint images are built with `docker buildx bake -f docker/bake.hcl` and a layer cache in GitHub's
cache, so a pull request that does not change `docker/Dockerfile.dev` or `docker/Dockerfile.lint` reuses them. The
server images are always compiled from the pull request, since that is what the build stage tests.

Lint compares instead of counting: the code has a backlog of findings
([coding style, section 7.1](CODING_STYLE.md#71-baseline-mcxserver-main-fe4a34e-2026-09-30)), so a pull request is
measured against its base and only the findings it adds are reported. A finding is its file, check and message,
without the line, so that moving code does not count as new. Lint fails the run once the backlog is cleared
(`CI_LINT_ENFORCE=1`).

Leaks that only show in a running system (a server that keeps state for every call it has handled) are for the lab
runs in Jenkins: the servers built with the sanitizers through a regression, and the memory of each server sampled
through a long run.

## 2. The same checks by hand

Each stage is a script, so a contributor runs the same check before pushing:

```bash
tools/ci/gate origin/main            # licence lines, pinned dependencies, sign-off
tools/ci/cla origin/main             # every commit's author covered by a contributor licence agreement
tools/ci/secret-scan origin/main     # gitleaks on the commits since origin/main
tools/lint-image                     # once: openmcx-lint:0.3
tools/ci/static origin/main          # formatting and lint of what you changed; details in artifacts/ci/static/
tools/build-images                   # the images, with the unit tests
tools/ci/sanitize                    # unit tests under the sanitizers, Go tests with the race detector
```

## 3. What the run keeps

The code style stage uploads its lists of findings (`static-findings`, kept 14 days), and the memory stage its logs and
sanitizer reports when it fails (`sanitizer-reports`). The build stage lists the images and their sizes in the run's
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
