# cc-agent-audit

Claude Code plugin that audits your AI agent setup: what every skill, plugin,
hook and MCP server is **able** to do to your computer, and whether anything
matches the LeaderboardCoup malware campaign (skills.sh, December 2026).

```
/plugin marketplace add mastnacek/cc-agent-audit
/plugin install cc-agent-audit@cc-agent-audit
```

Then ask Claude "zkontroluj moje skilly" / "audit my skills", or run
`/cc-agent-audit:audit`. Needs Python 3.12+. Scanner output is in Czech; Claude
answers in your language.

## What it checks

| Tool | Question it answers |
|---|---|
| `audit.py` | What can it do? Installs software, reads the internet, sends data out, touches secrets, runs programs, persists, deletes. Also hooks (including the scripts they call), MCP servers, permissions and risky settings. |
| `scan.py` | Is it a known threat? JFrog's lists of LeaderboardCoup skills, file hashes and loader marks. `--system` looks for traces of infection on Windows, `--save-baseline` reports later changes. |

High-risk flags include: download-and-run, reads secrets and sends data in one
file, commands that run while a skill loads, orders to run a script at once,
hiding steps from the user, bundled `node_modules`, compiled Python, programs
disguised as other files, foreign package registries, padding that hides text.

Both tools only read. They never run the audited code and print no secret
values. Nothing is uploaded; only `scan.py --update` goes online, to download
JFrog's two lists.

## Limits

- Risk means "able to do harm, read it first", not "malicious". Honest skills
  that install or upload things are flagged too.
- A clean result is not proof of safety. Static rules miss new tricks and
  plain-language deception, so the skill makes Claude read flagged code as well.
- The system check covers Windows only.
- Tested on synthetic samples and one real setup, not on live malware.

## Tests

```
python tests/test_audit.py
```

## Sources

- Indicators and the two CSV files in `skills/audit/data/`:
  [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).
  They belong to JFrog and are not covered by this repository's MIT licence.
  **They list live malicious addresses. Do not open them.**
- Ideas for rules, no code copied:
  [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector),
  [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner),
  [AgentShield](https://github.com/affaan-m/agentshield),
  [Trail of Bits on scanner bypasses](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/).
