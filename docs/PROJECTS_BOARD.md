# GitHub Projects board setup

A GitHub repository contains source code; GitHub Projects is a separate issue/PR planning board. The actual tracked work already exists as issues [#9](https://github.com/HoZafari/AgentShield/issues/9)–[#13](https://github.com/HoZafari/AgentShield/issues/13). This file is a setup plan, not an existing board.

1. Open https://github.com/users/HoZafari/projects and choose New project, Board.
2. Name it **AgentShield | Enterprise AI Security Engineering**.
3. Add existing AgentShield issues #9 through #13 (search or paste the issue URL). Add merged PRs #3–#8 and the SDK/playground PR once merged for historical evidence, not as open tasks.
4. Use Status (Backlog, Ready, In progress, In review, Done), Priority (P0–P2), Workstream (Identity, Runtime, Assurance, Research, Product) and an optional target-date field. No invented due dates.
5. Board view: group by Status. Table view: show Priority, Workstream, issue/PR and owner. Roadmap: add dates only after actual commitments.
6. Mark an item Done only when its acceptance criteria are met and evidence is linked. A successful CI run is not external certification.

The repository roadmap is the authoritative scope until a real board is created. See [GitHub Projects documentation](https://docs.github.com/en/issues/planning-and-tracking-with-projects/learning-about-projects/about-projects).
