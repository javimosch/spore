# spore

- Learning project; read README.md first. Make no security or product claim.
- For a new capability, write requirements and pass/fail rules first and get them
  approved, then build. Never relax a rule after seeing results.
- All networking is written in MFL; no passt, slirp or similar helper.
- A claim that something is blocked needs a control showing the test catches it.
- Each test command has a hard 30 s limit. KVM tests run in a disposable
  environment.
- tests/README.md is the test entry point. Never raise a limit or chain the steps
  into one long run.
