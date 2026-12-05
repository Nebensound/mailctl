# Rules for agents

mailctl is a command-line tool and a Rust library for sorting mailboxes over
IMAP and SMTP. The README describes what it does, how it is built and checked,
and how it is released; `CONTRIBUTING.md` describes how a change gets in.
These rules hold for every change, whoever or whatever writes it.

The organization's
[coding guidelines](https://github.com/Nebensound/coding-guidelines/blob/main/pages/index.md)
hold for this repository. The rules below are what mailctl adds to them.

- **Nothing deletes mail.** There is no delete command, and no change adds
  one. A move removes the original only after its copy is confirmed (see the
  safety model in the README).
- **Every decision is tested.** Decisions live in `service`, `plan`, `cli` and
  the other tested modules, never in the adapters. `#[coverage(off)]` is only
  for a thin wrapper that needs the real network, a terminal or the macOS
  `security` tool, with a `// Coverage:` comment that gives the reason.
- **A change to the IMAP or SMTP adapters gets a live check** against a real
  account before it is merged (see `CONTRIBUTING.md`).
- **The version comes from the history.** No manifest carries a version, and
  nobody sets one or pushes a tag by hand. The title of a pull request decides
  its release (see Releasing in the README).
