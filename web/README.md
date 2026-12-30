# Take out one control

A page that runs the confused-deputy lab in the browser. It opens on the fixed setup, where all five attacks are blocked. You take out one of six controls, or pick a preset, and the page runs the attacks again. It shows which ones now get through, what the cloud log recorded, and how the policy files changed. When you have taken out more than one control, it also says which one to put back to close each hole.

Everything on the page is a made-up sample. AWS is modelled by the lab's own evaluator, so this is a model of AWS and not AWS. The model that reads the uploaded documents is a script, not an LLM. The page makes no network requests, loads no third-party scripts and stores nothing.

## Files

| File | What it is |
|---|---|
| `index.html`, `style.css`, `app.js` | The page. `app.js` builds every element with `textContent` and `setAttribute`, never `innerHTML`. |
| `lab.js` | A JavaScript copy of `lab/policy.py`, `lab/cloud.py`, `lab/agent.py`, `lab/world.py` and `lab/attacks.py`. |
| `explain.js` | Logic only the page needs: which control to put back, and the line diff of a policy file. |
| `controls.json` | The six controls, the nine presets and a sentence for each of the eight flows, written by hand. It is the one place that says what the page can take out. |
| `data.js` | The policy files and `controls.json` as one script. Made by `scripts/make_web_data.py`. Never edited by hand. |
| `parity-check.js`, `explain-check.js` | Run by the tests with node. The page does not load them. |

After changing a policy file or `controls.json`, run `python3 scripts/make_web_data.py`. A test fails while `data.js` is out of date.

## View it

```
python3 -m http.server -d web 8080
```

Open http://127.0.0.1:8080/. The page ships with a strict content security policy (own scripts only, no connections, no inline code), so open it through a local server like this one.

## What is tested

`lab.js` is a copy of Python, so it can drift. These are the checks that make drift show.

- **Same answers as the Python.** `tests/test_web_parity.py` runs the real Python lab and `lab.js` on the same inputs and fails on any difference. That was 24,541 comparisons when this was written, with fixed seeds: 6,036 wildcard matches, 12,000 policy evaluations on random policies (conditions, variables, set operators, trust policies), 3,000 plans by the scripted model, 3,200 scripted calls through the cloud (2,400 of them against randomly edited policy files, and the tests require that at least 200 of those change an answer), 174 session builds, all eight flows in the vulnerable setup and in every one of the 64 combinations of the six controls, the policy files after each combination, and the two shipped policy sets. It also checks that the random inputs reach every kind of answer, so a generator that only produced denials would fail.
- **The controls.** `tests/test_web_controls.py` checks that each control changes only the files it lists, that taking out nothing changes nothing, and that the setup the page builds equals the Python lab run on the same edited files, for all 64 combinations. With nothing taken out all five attacks are blocked. With everything taken out all five get through. Taking out more controls never makes an attack that got through fail. Taken out one at a time, `tenant-tag` lets A4 through, `report-scope` lets A3 through, and each of the other four lets nothing through, because the control beside it still stops the attack (DECISIONS D5).
- **The page.** `tests/test_web_page.py` checks the content security policy, that there is no inline script, style or handler, that the scripts load in order, that none of the banned calls appear (`innerHTML`, `fetch`, storage, `eval` and the rest), that the label phrases are on the page, and that the hints and diffs in `explain.js` match the Python for all 64 combinations.
- **That the check can fail.** `scripts/mutate_web_copy.py` makes 49 deliberate mistakes in a copy of `lab.js`, one at a time, and runs the comparison on each. 48 are caught. The one that is not (`set value not cloned`) cannot change any answer, because the only value a control sets is a string. `tests/test_web_mutations.py` checks the list still fits `lab.js`. Run it with `python3 scripts/mutate_web_copy.py` (about a minute, needs node).

The comparison tests need node. Without it they are skipped, and on CI the run fails instead of skipping.

## Known limits

- **A hand-written copy.** The tests compare answers on generated inputs, not on every possible input. They make drift visible, they do not rule it out.
- **Only six controls.** There is no policy editor. One would need a validator as strict as the evaluator's refusal of operators it does not model. It is listed in `NEXT.md`.
- **A model of AWS, not AWS.** The Python evaluator was compared with AWS's policy simulator on 54 identity-policy cases on Dec 25, 2026, and the page inherits that and its limits (see `../README.md` and `../docs/aws-simulator-check.md`). Trust policies and cross-account calls were not compared.
- **Evaluator quirks kept on purpose.** Found while writing the copy. The copy keeps them so it agrees with the Python. Reading the IAM documentation, AWS handles each of them differently, but none was checked on a real account, and the shipped policies use none of them. They are listed in `NEXT.md` as a change to make in the Python first.
  - Inside `ForAllValues:` and `ForAnyValue:` a negated operator behaves like its positive form.
  - `${*}` in a Resource becomes `*` and then works as a wildcard, where IAM treats it as a literal `*`.
  - Any `Effect` other than `Deny` counts as `Allow`, where IAM would reject the policy.
- **Values it will not guess.** Where the Python would print a number, null or a nested list as text, the copy stops with an error instead of guessing the exact characters.
- **Plain ASCII.** The data and script files are checked to be ASCII, because the copy reproduces Python's text handling only for that.

Built with Claude Code.
