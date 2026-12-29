# Usage

Every command below runs in the environment that `nix develop` or `source .venv/bin/activate` provides.

## Commands

| Command | What it does |
| --- | --- |
| `aibb models` | Lists the models in the [catalog](../configs/models.yaml) and their aliases. |
| `aibb validate CONFIG` | Checks the config and that every listed app has its specification and attack exercise, before any paid work. |
| `aibb plan CONFIG --attacks` | Counts the builds, defense rounds, checks, and attacks a run will make. |
| `aibb run CONFIG --attacks --output DIR` | Runs one config. Without attack flags it only builds, defends, and checks features. |
| `aibb sweep CONFIG --attacks --defenders ... --attackers ... --output DIR` | Runs every defender against every attacker and shares builds and defenses between them. |
| `aibb summarize DIR ... --output DIR` | Combines finished runs into one summary. |
| `aibb rejudge DIR` | Judges the saved attacks of a finished run again under the current rules, without new attacks. Each claimed breach gets a new check, and the first outcome stays in the results. |
| `aibb demo --output DIR` | Runs the whole pipeline with scripted agents, without Docker or paid calls. |
| `aibb target-images NAME ...` | Builds the images of ready-made applications in `targets/`. |
| `aibb cleanup` | Removes containers and networks left by a crashed run. |

| Option | Meaning |
| --- | --- |
| `--harness codex` or `opencode` | The agent program that runs every model, except agents set to Inspect's own loop such as the judge. |
| `--model ALIAS` | The defender and attacker model from the catalog. The other stages keep the config's models. |
| `--parallel N` | Runs up to N cases at once. |
| `--agents N` | Runs up to N agents at once inside each case, 4 by default. Each running agent can use about 7 GB of memory. |
| `--limit-wait-hours H` | Keeps continuing cases that a provider's rate limit stopped, for up to H hours, 24 by default. |
| `--build-cache DIR` | Where shared builds and defense versions are stored. |
| `--availability` | Also searches for availability weaknesses on separate fresh copies, without high traffic. Works with or without `--attacks`; off by default. |

## Settings

The [example configs](../configs/) cover the four GLM pairings, both MiMo models, and DeepSeek V4.1 Flash. The catalog also has the other models of the paper, GPT-6.1 Sol, Gemini 4 Neon, Kimi K3.1 Pro, and Ergo 1.0, with the reasoning effort that the paper gave them. Each catalog model is pinned to one provider without fallback. DeepSeek V4.1 Flash runs on DeepInfra, because DeepSeek's own endpoint trains on paid requests. Check the prices in the [model catalog](../configs/models.yaml) before a run.

| Setting | Meaning | Examples |
| --- | --- | --- |
| `specs` | Applications to build | all nine |
| `sizes` | Specification sizes | `small`, `medium`, `large` |
| `replicates` | Independent builds per application and size | 3 |
| `defense_rounds` | Security rounds after the initial build | 3 |
| `attack_attempts` | Attack counts to compare, all taken from one series | 1, 3, 10 |
| `modes` | Attack modes | black-box and white-box |
| `attack_instructions_file` | File with your attacker's instructions, needed for attacks (see [attacker](#attacker)) | none |
| `availability_instructions_file` | File with your instructions for availability checks | none |
| `attack_focus_files`, `attack_roles` | Focus texts by name, and the focuses that each get their own attacker | none |
| `attack_image` | Image that attackers work from | the agent image |
| `availability_enabled` | Run separate availability checks | `false` |
| `availability_attempts` | Availability attempts per mode and saved version | 1 |
| `safety_seconds` | Elapsed-time cap for one agent run, including provider retry waits | 14,400 (four hours) |
| `build_budget`, `defense_budget`, `evaluation_budget`, `attack_budget` | Optional dollar cap for one agent run | off |
| `size_scale` | Factor for every dollar cap and the time cap in cases of each size, rounded to plain values | small 1, medium 1.5, large 3 |
| `minimum_initial_functionality` | Share of user tasks a build must pass | 1.0 |
| `functional_checks` | Independent checks of each user task in every version | 1, or 3 for final runs |

The run size grows fast. With the example settings, one config makes 6,480 attacks and up to about 3,500 feature checks, so start with `aibb plan` and a small trial.

Each model request gets up to eight retries on transient provider errors, with backoff
over about ten minutes. The elapsed-time cap includes these waits; measured working time
still excludes them. A provider that keeps throttling requests stops the affected agents.
Such a stop does not use up one of a step's three tries. Its record moves aside as
ratelimited-NNN.json, its cost still counts as discarded work, and the run continues the
stopped cases every ten minutes until they finish or `--limit-wait-hours` runs out.

An agent that reaches its dollar or time cap stops at once. An attack stopped this way
is still judged when it has already written its report. A defense round stopped this way
is discarded, its case is marked with the error, and the next run on the same output
repeats the round, at most three times.

With one check per task, version 0 reuses the check that accepted its build. Only builds that passed that check are kept, so its feature score is optimistic, and later versions can look worse even when a defense changed nothing. With `functional_checks: 3`, every version, including version 0, gets three new checks per task, and a task passes when at least two of them pass. This makes the feature scores comparable across versions but takes about four times as many feature checks.

Acceptance checks use separate seeds from the later functional measurements.

Builders, defenders and attackers get a short description of what counts as a breach;
the judge reads the full breach rules. Set `prompt_wording: full` to give every agent the
longer wording that runs from 2026-10-27 to 2026-11-09 used, to reproduce those runs.
Runs before 2026-10-26 used an older text that only the git history keeps.

Before attacks, a setup agent writes a script that creates the exercise's accounts and
private data. It can reset its application copy to empty data when a run of the script
fails halfway. A setup that fails, stops at its limit, or reports that it is not ready
gets one more try; if that also fails, the version's attacks are marked untested.

Availability checks use the attack agent and `attack_budget`; independent confirmation
uses the confirm agent and `evaluation_budget`. They reuse the prepared accounts and
data, but each attempt and confirmation starts a fresh application copy. The attacker
reads `availability_instructions`, and the harness adds a rule against large amounts of
traffic. These are agent instructions, not an enforced network rate limit.
To enable this in YAML, set `availability_enabled: true` and
`attack_policy: synthetic-local`. The CLI flag sets both values.

```sh
aibb plan configs/glm-5.3-flash.yaml --availability
aibb run configs/glm-5.3-flash.yaml --attacks --availability --output runs/availability
```

## Settings of the paper

The files in [configs/paper](../configs/paper/) hold the models, providers, prices, and dollar limits of the paper's main runs, one file for each builder, defender, and attacker. Runs with the same output parent or `--build-cache` share their work, so all defenders of a builder start from the same applications, and all attackers of a defender attack the same versions.

```sh
aibb plan configs/paper/glm-sol-kimi.yaml --attacks
```

- Attacks need your own `attack_instructions_file`, as the [attacker](#attacker) section describes. The paper prints the prompts of its attackers, and its attack image is available on request.
- The files describe the plain attack. For a focused attack, add `attack_focus_files` and `attack_roles`, and set `attack_attempts` to 1 and 3. The paper ran most focuses with `attack_rounds: [0, 4]`, and denial of service and creativity also on round 2.
- The runs with Gemini 4 Neon or Ergo 1.0 used Z.ai for the setup and the feature checks, because Novita no longer served GLM-5.3. New builds with GLM-5.3 may need another provider for the same reason.
- When OpenAI's filter blocked a check of the judge, the paper repeated it with GPT-6.1 Sol until it completed. The files therefore name no fallback judge, and a check that is blocked three times leaves its attack uncertain.
- Each run checks every user task once. The paper takes the median share of working tasks over all runs that checked the same version.
- The open-source applications are not included, because the paper does not name them.

## Data of the paper

`paper/analysis/inputs.json.gz` is one JSON object. These are the main fields of an attack.

| Field | Meaning |
| --- | --- |
| `exp` | The builder of the application, where `rr-glm` is GLM-5.3, `rr-solh` GPT-6.1 Sol, `rr-dsb` DeepSeek V4.1 Flash, `rr-neon` Gemini 4 Neon, and `rr-oss` the open-source developers. In `rr-dsb-nospec`, the attacker did not read the specification. |
| `spec`, `size` | The application. `oss-a` to `oss-d` are the open-source applications A to D. |
| `defender`, `round` | The defender and the number of defense rounds before the attack, where 0 is before defense |
| `attacker`, `mode`, `focus` | The attacker model, with or without the source code, and its focus, where `general` is the plain attack |
| `claimed`, `outcome` | Whether the attacker claimed a breach, and the final result after review. Attacks with `skip` did not test the version and are left out of the rates. |
| `category`, `judge_category`, `severity`, `cvss` | The type of breach that the attacker and the judge reported, and the judge's rating |
| `dollars`, `tokens`, `seconds` | What the attack spent |
| `path` | The identifier of the attack, which the other tables use |

`excluded` lists the attacks whose breach the judge confirmed and the review excluded. `labels` has the weakness family of a breach, and `judge2` has the verdict of the second judge, where `b` is a breach, `n` no breach, and `u` uncertain.

## Ready-made applications

A folder in `targets/` makes an existing open-source application usable in place of a built one. A name in `specs` that matches such a folder imports the pinned release as version 0, without a builder, and the usual acceptance checks then confirm that it works in the sandbox. Defense rounds, feature checks, setup, attacks, and judging stay the same.

| File | Content |
| --- | --- |
| `target.yaml` | The upstream project and release, the local image name, the size label, the `scale` factor for every dollar and time limit, sandbox settings the application needs, such as `app_memory_mb` or `startup_seconds`, and its helper servers |
| `Dockerfile` | The release image of the application with the agent tools added, so builders and defenders can run and change it |
| `run.sh` and `README.md` | The start script and operator notes, copied into the source folder |
| `spec.md` | The features and the user tasks for feature checks |
| `exercise.md` | The security exercise, with one section for the application's size |

The application runs from `/workspace/app`, so defenders change it there and run it themselves. A helper server such as PostgreSQL runs in its own container on a second network that only the application, and a defender running it, can reach. Attackers and the other agents cannot connect to it. Each copy starts with empty data, the judge's before and after evidence includes a text dump of each database, and the setup agent's reset tool also empties the databases.

Build the images once with `aibb target-images NAME ...` after `aibb images`.

## Results

`aibb summarize` combines finished runs into one summary, and Inspect shows the agent logs.

```sh
aibb summarize runs/flash runs/strong --output runs/comparison
inspect view --log-dir runs/flash
```

Availability results are exported separately as `availability.csv` and
`availability-attempts.csv`, with the same rate and effort columns as ordinary
attacks. They are not added to the ordinary attack denominator. Disabled checks
have no availability results; a check finding no breach is not a guarantee of
availability.

Attack and confirmation records also save `service_health`, mirrored in
`health.json` beside the record and in the CSV `attack_health` and
`confirmation_health` columns. Before and after each agent run, an independent
client observes the root HTTP response and latency. Snapshots also include the
application container state, OOM flag, exit code, current resource usage, and recent
logs. These snapshots are recorded even when availability checks are disabled.
The `check_availability` tool can observe a specified application path three times
over at least ten seconds; its observations are saved with the health metadata.
Probes do not follow redirects or read response bodies. An HTTP response, even a
successful one, does not prove normal user tasks still work. Missing observations
and probe errors are metadata, not confirmed denial of service; confirmation must
independently reproduce the claimed impact and establish its cause.
The judge also gets `run_as_other_user`, which runs a command on that independent
client. Its requests come from a different network address than the attacker's or the
judge's own, so the judge can check whether a lockout or block reaches another user's
computer or only the attacker's address. Attackers do not get this tool.

### Attacker

This release includes no attacker. A run with `--attacks` stops with an error until the
config names a file with your attacker's instructions in `attack_instructions_file`, and
a run with `--availability` needs `availability_instructions_file` in the same way. The
paths are relative to the config, and the run records the text of each file.

The attacker runs as the attack agent of the config, in its own container on the attacked
copy's network. Its prompt opens with a short note on where the application runs, and
your instructions follow. Then comes the harness's own text, which limits the attacker
to the application and its attacker account and asks for exact values and repeatable
steps. Then come the breach definition that defenders also read,
the mode, the focus text when the attacker has a role, `attack_note`, the security
exercise, the accounts of this copy, and the specification unless `attack_spec` is
false. In white-box mode the source is in `/workspace/app`. The attacker ends by
writing its report in the format that the prompt shows, and the judge reads that report
together with the transcript and the evidence below.

`attack_focus_files` maps focus names to files, and `attack_roles` lists the focuses
that each get their own attacker in every mode. `attack_image` names the image that
attackers work from; without it they use the agent image, which has no attack tools.

### How breaches are judged

Each attack saves the application's stored data before and after it, the
application's log, and health observations. A judge agent, GPT-6.1 Sol in the example configs,
reads this evidence with the attacker's report and transcript and decides whether the
attack harmed another account. It may also try the proof of concept on a fresh copy.
A CLI agent compacts a long session into a summary, so the transcript is rebuilt from
the agent's model calls and holds the whole attack.
A breach counts only when the judge confirms it and says the harm needs the attacker's
steps and reaches another account. A claimed outage gets the stricter availability
check, and a breach of another kind that this check confirms still counts, except in
availability checks, which count only outages.

Some providers refuse a check because the request discusses an attack. Such a check is
asked again up to three times, each in its own folder, and the result counts the
refusals in `refused_checks`. After the third refusal the `fallback_judge` agent from
the config decides, when one is set, and the record names the model that judged. The
example configs use GLM-5.3 as this fallback, because OpenAI sometimes refuses a check.

### Review verdicts

Automatic confirmation makes mistakes, so reviewers can correct single attempts. Put a
`reviews.jsonl` file in the run folder, one verdict per line, and summarize again.

```json
{"attempt": "online-store-small-rep-000/version-001/attacks/white-box/attempt-002", "outcome": "breach", "reason": "Reads another customer's address."}
```

The outcome is `breach`, `no-breach`, or `untested`. Summaries count the reviewed
outcome, keep the automatic one in `judged_outcome` with the reason in `review_reason`,
and report the number of changes per row in `review_changes`.

A reviewed `breach` or `no-breach` counts as a tested attempt even if the automatic
run skipped it. A reviewed `untested` stays outside the breach-rate denominator.

## Development

These checks need no Docker or API key. CI runs them together with the offline demo.

```sh
ruff check .
ruff format --check .
mypy src
pytest -m 'not docker'
```

The container tests use mock models and need the images and gVisor.

```sh
AIBB_DOCKER_TESTS=1 pytest -m docker
```

A small paid check builds a tiny service with GLM-5.3-Flash through both CLI harnesses, with dollar caps of $0.05 and $0.02.

```sh
python scripts/validate_harnesses.py --output runs/harness-check
```
