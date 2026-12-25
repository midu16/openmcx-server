# Lab runs on Jenkins

The checks of a pull request that fit on GitHub's free runners run there (`.github/workflows/ci.yml`): basic checks,
code style and lint, the build and unit tests, memory leaks and safety. The ones that need the lab (the images
started together, the Android emulators, hours of regression) run on Jenkins, on the lab machine itself:

| Stage | What runs | Time |
|---|---|---|
| 8 · Lab Images | server, client and setup images of the pull request | about 10 min |
| 9 · Server Regression (TCP and TLS) | `tools/regress.py --all --transport both --jobs 4` | about 3 h |
| 10 · Tutorials | the unit-test tutorials, on the images of the run | about 30 min |
| 11 · Android Regression | the Android client's regression (`android/tools/regress.py --all --jobs 4`) | about 30 min |

A failed regression stage does not stop the next ones. Whatever the outcome, the labs and the images of the run are
removed at the end (`tools/lab-clean`).

## What is where

| File | What |
|---|---|
| `tools/jenkins/compose.yaml`, `Dockerfile`, `plugins.txt` | the controller: Jenkins LTS, pinned, with its plugins |
| `tools/jenkins/casc.yaml` | its whole configuration (Configuration as Code), read at every start |
| `tools/jenkins/jenkins` | starts the controller and runs the lab agent |
| `tools/jenkins/Jenkinsfile.lab` | the stages of a lab run |
| `tools/jenkins/lab-run` | each stage as a command, which also runs by hand |
| `tools/jenkins/github-checks` | reports the stages to the pull request through the lab's GitHub App |

The controller runs in Docker and listens on `127.0.0.1:8080` only. Nothing reaches it from outside: Jenkins polls
GitHub, never the other way round. It runs no build itself. The builds run on one agent, `lab`, which is a Java process
running as you on the host, because the labs need the host's Docker, emulators and network setup. The agent runs one
build at a time and takes the same `flock` locks (`LAB_LOCKS`) as runs by hand, so a lab run and a run by hand never
share the lab.

Reports and traces stay on the lab machine, in `$LAB_RUNS/<job>/<build>`, and are removed after 30 days. Jenkins
keeps only the summaries (`summaries/` of each build).

## Setting it up

Once per machine:

```sh
sudo apt install openjdk-21-jre-headless          # the agent's Java
tools/jenkins/jenkins up                          # controller on http://127.0.0.1:8080
tools/jenkins/jenkins service                     # agent, as a systemd user service
sudo loginctl enable-linger "$(id -un)"           # optional: keep the agent running when you are logged out
tools/jenkins/jenkins status                      # lab agent: online
```

The user is `admin`. Its password is made at the first `up` and kept in `~/.openmcx-secrets/jenkins-admin-password`
(mode 600). It is never printed.

Machine settings go in `~/.config/openmcs-jenkins.env`, as `KEY=value` lines. `tools/jenkins/jenkins` lists them;
for example:

```sh
LAB_AGENT_DIR=/srv/openmcs/jenkins-agent
LAB_LOCKS=/srv/openmcs/locks
LAB_BIN=/srv/openmcs/bin
LAB_ADMIN_IMAGE=openmcx/openmcx-admin:develop
```

To check that the agent is connected and can use Docker, run the `lab-smoke` job (a few seconds).

To run the lab stages on any server branch, start the `lab-manual` job with parameters. `SERVER_REF` is the branch;
`LAB_SELECT`, `LAB_TUTORIALS` and `RUN_ANDROID` make a short run. The stages use the `tools/jenkins` of the job's own
branch, so the branch under test need not have them.

## Pull requests

A lab run takes hours, so a pull request is not run at every push: it runs when it carries the label **`lab`**. Every
5 minutes, `tools/jenkins/jenkins poll` (a systemd user timer, `jenkins-lab-poll`) looks for open pull requests
against main with that label whose head commit has no lab checks yet. It marks stages 8 to 11 *queued* on the pull
request and starts `lab-manual` on that commit (`PR_NUMBER`, `SERVER_SHA`). Each stage then shows as running, then
passed or failed. The repository is public, and so are its checks. A check's title says what ran and how it went
(`10 · Tutorials: 01 passed, 07 failed`, `9 · Server Regression (TCP and TLS): smoke: TCP 8/8, TLS 6/6`). Its summary
has the counts and, for what failed, the name and reason (for example `07-chat-group-calls: FAILED: a normal call
while not affiliated: 403 with warning 120`). Its details show the end of the stage's console output, the same as in
Jenkins, with every path removed. The lab's own logs and packet traces are never posted. Stages that never ran are closed as skipped.
Only the label as an owner set it counts: the last one to set it must be an admin of the repository
(`LAB_TRIGGER_ROLE`, default `admin`); otherwise the pull request is not run. While the label stays, each new push
gets a new run. To run the same commit again, an owner removes the label and sets it again. The *Re-run* button of a
check does nothing: GitHub would have to call the lab machine.

A pull request from a fork is never run by the timer: after the label was set, its author could push code that would
run on the lab machine. Run it by hand with `lab-manual` once its change has been read.

The checks link to no Jenkins page, which only the lab machine reaches: a summary names the Jenkins build, whose logs
and traces a maintainer can read on the lab machine. These checks are never required for merging.

The checks are posted by the lab's GitHub App (repository permissions: checks and commit statuses read and write;
contents, pull requests and metadata read-only; no webhook), installed on the repository. Its private key stays on
the lab machine and only `github-checks` reads it; Jenkins never sees it. In `~/.config/openmcs-jenkins.env`:

```sh
GITHUB_APP_ID=<the app's App ID>
GITHUB_APP_KEY=/home/<you>/.openmcx-secrets/jenkins-github-app.pem    # mode 600
```

Then run `tools/jenkins/jenkins service` again, which also installs the timer.

## Changing it

Change `casc.yaml` and apply it (`tools/jenkins/jenkins reload`; `up` also applies it). A change made in the web
interface is lost at the next start or reload. Apply it between builds: a reload redefines the `lab` node. To add a plugin, add it to `plugins.txt`. To move to a new Jenkins LTS, change the tag and digest
in `Dockerfile`.

## Running a stage by hand

From the top of a server tree, with a client checkout:

```sh
export LAB_CLIENT_TREE=../openmcx-client LAB_TAG=try1
tools/jenkins/lab-run images
LAB_SELECT=smoke tools/jenkins/lab-run server-regress
LAB_TUTORIALS="01 07" tools/jenkins/lab-run tutorials
tools/jenkins/lab-run clean
```

The reports go to `artifacts/lab/<LAB_TAG>/`.
