# spore

- Learning project; read README.md. Research records, requirements and results
  stay in `~/ai/machina`; code that works moves here. `kvm*/` there is history:
  change the supervisor here.
- For a new capability, write requirements and pass/fail rules first, get the
  user's approval, then build. Never raise or relax a rule after seeing results.
- All networking is written in MFL; no passt, slirp or similar helper.
- A claim that something is blocked needs a control showing the test catches it.
- Each test command has a hard 30 s limit. KVM tests run in a disposable
  environment, not on the user's machine.
- machin bugs and gaps: issue and PR on javimosch/machin, with the user's OK.
- Commit, push or create a remote only when the user asks.
