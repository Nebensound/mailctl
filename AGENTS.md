# Rules for agents

mailctl is a command-line tool and a Rust library for sorting mailboxes over
IMAP and SMTP. The README describes what it does, how it is built and checked,
and how it is released; `CONTRIBUTING.md` describes how a change gets in.
These rules hold for every change, whoever or whatever writes it.

- **Nothing deletes mail.** There is no delete command, and no change adds
  one. A move removes the original only after its copy is confirmed (see the
  safety model in the README).
- **Every decision is tested.** Decisions live in `service`, `plan`, `cli` and
  the other tested modules, never in the adapters. Production code is covered
  to 100% of regions, lines and functions; `#[coverage(off)]` is only for a
  thin wrapper that needs the real network, a terminal or the macOS
  `security` tool, with a `// Coverage:` comment that gives the reason.
- **A change to the IMAP or SMTP adapters gets a live check** against a real
  account before it is merged (see `CONTRIBUTING.md`).
- **The checks run before every push**, as the README section Development
  lists them; nothing is left for the gate to find.
- **The version comes from the history.** No manifest carries a version, and
  nobody sets one or pushes a tag by hand. Commit messages and pull request
  titles are Conventional Commits; the title of a pull request decides its
  release (see Releasing in the README).
- Everything is English: identifiers, comments, documentation, commit messages,
  issues and pull requests.
