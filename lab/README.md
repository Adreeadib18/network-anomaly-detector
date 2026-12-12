# Lab traffic generation

Scripts for recording labelled test traffic inside an **isolated** Docker
network (`docker network create --internal`), so nothing can leave the lab.

Two recordings:

- **lab1** (`lab1-notes.md`): first sanity capture, one example per behaviour.
  Hosts: nad-target .100, nad-workstation .10, nad-scanner .20.
- **lab2** (`lab2-plan.md`, results in `lab2-notes.md`): validation capture with near-miss, benign
  look-alike and slow cases, and predictions written before the run.
  Hosts: nad2-target .100, nad2-fileserver .50, nad2-ws .10, nad2-scanner .20,
  nad2-laptop .30, nad2-backup .31, nad2-poller .40.

Lab convention: 172.30.0.0/26 (.0 to .63) is treated as internal and .100 as
external. Every address here is private; "external" is a label we set in
config, not a real internet host.

Files:

- `target.sh`, `http_reply.sh`: services on the target
- `scenario.sh`: one labelled scenario per run, appended to `ground_truth.tsv`
  (lab2 format: `phase source start_epoch end_epoch detail target category`;
  lab1 files have only the first 5 columns)
- `run_lab2.ps1`: runs the lab2 phases in order
- `check_lab.py`: summarises the resulting `conn.log`, reports missed_bytes
  and matches connections to ground-truth phases (helper only)
- `sweep.py`: threshold sweep (milestone 6C). For each rule and window it
  shows each phase's own peak value, the range of thresholds that would
  separate should-alert from should-be-quiet phases, and real detector +
  evaluator runs at the edges of that range. Needs the package installed
  (`pip install -e .`). Results describe one capture: settings chosen from
  them are tuned on it and must be checked on a fresh run.

  ```
  python lab/sweep.py lab-data/lab2/conn.log lab-data/lab2/ground_truth.tsv --out lab-data/lab2/sweep.md
  ```

Raw captures and logs go in `lab-data/`, which is git-ignored.
Tool image: `nicolaka/netshoot` (community image; lab1 used
`sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a`). Zeek: `zeek/zeek:lts` (9.0.1 when recorded).
