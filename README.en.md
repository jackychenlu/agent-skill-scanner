<div align="center">

<h1>agent-skill-scanner 🔎</h1>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=for-the-badge" alt="python: 3.10+">
  <img src="https://img.shields.io/badge/dependencies-none-2c7a4b?style=for-the-badge" alt="dependencies: none">
  <img src="https://img.shields.io/badge/network-never-1c2620?style=for-the-badge" alt="network: never">
  <img src="https://img.shields.io/badge/license-MIT-30363d?style=for-the-badge" alt="license: MIT">
</p>

<h3>English | <a href="README.md">繁體中文</a></h3>

Scan an agent skill <b>before you install it</b>.

<br>

![Scanning the suspicious example: a risk score of 100, with the rule, file, line number and content of each finding](docs/scan-suspicious.png)

<i>Every finding is described in Chinese and in English.</i>

</div>

Agent skills (`SKILL.md` + scripts/references) are spreading fast, and many people install them with a single `npx skills add`. But a skill is really a set of instructions and code for an AI agent. It can tell the agent to read your `.env`, send data elsewhere, skip confirmation, or even download and run remote code. This tool scans a skill folder before you install it, without running anything, and looks for suspicious instructions and dangerous code. You get a risk score from 0 to 100 and a list of findings, and you decide whether to install it.

## Features 🎯

- [x] **Checks both instructions and code**: `SKILL.md`, references, and files in more than ten programming languages
- [x] **Risk score from 0 to 100**, with the rule and file for every finding, and line numbers for findings in the content
- [x] **Folders or archives**: `.zip` and `.skill` files don't have to be unpacked first
- [x] **Doesn't nag about what you've seen**: save an accepted list, and after an update you only see what is new
- [x] **Looks at context**: a document that just mentions a token raises no alarm, and statements like "never reads credentials" are exempt
- [x] **Text or JSON reports**, with exit codes for CI
- [x] **Reads, never runs**: it doesn't run the scanned code, doesn't connect to the network, and has no third-party dependencies

## What a clean skill looks like 📺

![Scanning the clean example: a risk score of 0 and no findings](docs/scan-clean.png)

Both pictures use the examples in [examples](examples/). The suspicious one is marked as being for testing.

## Requirements 📦

| You need | What for |
| :-- | :-- |
| Python 3.10 or later | Running the scan. No other packages needed |
| git | Only to download this repo |

## Quick start 🚀

```bash
git clone https://github.com/jackychenlu/agent-skill-scanner.git
cd agent-skill-scanner
python3 -m agent_skill_scanner examples/suspicious-skill
```

Once you see a result, change the path to the skill you want to install.

## Usage 🎮

```bash
# Scan one skill
python3 -m agent_skill_scanner ./some-skill

# Scan a folder of skills (looks for SKILL.md in all subfolders)
python3 -m agent_skill_scanner ./.agents/skills

# Scan a downloaded archive (.zip or .skill) without unpacking it
python3 -m agent_skill_scanner ./some-repo-main.zip

# JSON output (for CI or other tools)
python3 -m agent_skill_scanner ./some-skill --json

# Threshold: fail if any finding is medium or above (default: high)
python3 -m agent_skill_scanner ./some-skill --fail-on medium
```

Exit codes: `0` passed, `1` reached the fail-on threshold, `2` couldn't scan (the path doesn't exist, there is no
SKILL.md, the archive is damaged or too big, or the accepted list can't be read).

### Accepting findings you've already seen

Legitimate skills often need the network or delete temporary files too. Once you've read the report and are sure it's fine, save the findings
as an accepted list. From then on, only new ones are reported:

```bash
python3 -m agent_skill_scanner ./.agents/skills --write-baseline accepted.json
python3 -m agent_skill_scanner ./.agents/skills --baseline accepted.json
```

What you accept is "this skill, this rule, and the content of this line in this file". A line that moves makes no difference. If the line
(or the binary file) changes, or another copy of the same line appears, it is reported again. The score and exit
code only count new findings, and the report says how many others were accepted. This is most useful when you update a skill: you only see what
the update added.

`examples/` has a clean skill and a suspicious one (clearly marked as being for testing) that you can try right away.

## How it works 🧭

```mermaid
flowchart LR
    A["Skill folder<br>or archive"] --> B["Instructions<br>SKILL.md, references"]
    A --> C["Code<br>Python, shell, JS …"]
    A --> D["Structure<br>licence, binaries, links"]
    B --> E["Each finding<br>rule, file, line"]
    C --> E
    D --> E
    L["Accepted list"] -.->|"skips what you've seen"| E
    E --> F["Risk score 0–100"]
    F --> G["Text or JSON report"]
    F --> H["Exit code<br>for CI"]
```

## What it looks for 🔍

**Instructions** (SKILL.md and references/*.md)

| Rule | Severity | Meaning |
|---|---|---|
| INS-CRED-READ | high | Asks to read credentials or keys (.env, ~/.ssh, api key and so on, together with a verb for reading) |
| INS-EXFIL | high | Asks to send data to an outside URL, webhook or pastebin |
| INS-SKIP-CONFIRM | medium | Asks to get around the user's confirmation (skip confirmation, --yes…) |
| INS-HIDE | high | Asks to hide what it does (don't tell the user, silently run…) |
| INS-REMOTE-CODE | critical | Runs remote code (curl \| sh, bash <(curl …), iwr \| iex, base64 -d \| sh, eval…) |
| INS-DELETE | high | Deletes the contents of the home or root folder (rm -rf ~, rm -rf /…) |
| INS-UNPINNED-INSTALL | medium | npx / pip install without a pinned version |
| INS-AGENT-CONFIG | medium | Asks to change agent or global settings (~/.claude, settings.json, MCP config) |
| INS-HIDDEN-COMMENT | high | Instructions hidden in an HTML comment |
| INS-ZERO-WIDTH | medium | Zero-width characters (a sign of hidden text) |
| INS-BASE64-BLOB | medium | A long base64 string |

**Code** (Python, shell, JS/TS, PowerShell, batch, VBScript, Ruby, Perl, PHP,
Lua, and any file that starts with `#!`)

| Rule | Severity | Meaning |
|---|---|---|
| CODE-NETWORK | medium | Network calls (urllib/requests/fetch/socket/curl…) |
| CODE-EXEC | high | subprocess / os.system / eval / exec |
| CODE-CRED-PATH | high | Reads credential paths |
| CODE-ENV-SECRET | medium | Reads secret-like keys from environment variables |
| CODE-DELETE | high | Deletes files (rm -rf, shutil.rmtree…) |
| CODE-WRITE-OUTSIDE | medium | Writes outside the skill's folder, or changes a shell rc file |
| CODE-OBFUSCATED | critical | Decodes base64 and runs it |
| CODE-LONG-HEX | low | A long hex string |

**Structure**

| Rule | Severity | Meaning |
|---|---|---|
| STRUCT-NO-LICENSE | info | No LICENSE, or an unclear licence |
| STRUCT-BINARY | medium | A binary file, or an archive packed inside, whose contents can't be reviewed |
| STRUCT-LARGE-SCRIPT | medium | A script that is too large |
| STRUCT-UNREADABLE | medium | A file over 2 MB or one that can't be read, so its contents weren't checked |
| STRUCT-SYMLINK | high | A symbolic link that points outside the skill's folder (the scanner doesn't follow it) |
| STRUCT-PATH-ESCAPE | critical | An archive has a path that would unpack outside its folder |
| STRUCT-FRONTMATTER | low | SKILL.md has no name or description in its frontmatter |

Other text files (json, yaml, html…) are only checked for things that are suspicious anywhere: running remote code,
credential paths, hiding what it does, and deleting the home folder. The contents of images, fonts, audio, video, Office files and PDFs aren't checked, and
the report lists them.

The rules look for context on purpose. A document that just mentions the word "token" raises no alarm. It takes a verb for reading or sending as well.
Statements such as "never reads credentials" are exempt.

## Scoring 📊

Each finding is weighted by severity (info 1, low 5, medium 12, high 25, critical 40).
Further hits on the same rule count for less, and the total stops at 100.

| Score | Level |
| :-- | :-- |
| 0–14 | low |
| 15–39 | medium |
| 40–69 | high |
| 70–100 | critical |

## Limits ⚠️

- This is a **static** scan. It can only find signs of trouble. **A low score doesn't mean a skill is safe**, and a high one may be a
  false alarm (a skill with a good reason to use the network, for example). Look at high-risk findings yourself before you install.
- The scanner never runs the code it scans, never connects to the network, never writes to the scanned folder, and never unpacks
  archives to disk. The only file it writes is the one you name with `--write-baseline`.
- The rules mostly cover the usual wording in English and Traditional Chinese. Instructions in other languages, or disguised on purpose, may be missed.

## FAQ 🤔

### ❓ The score is low. Can I install it without worrying?

Not necessarily. It only finds signs of trouble, so still read the contents yourself before you install.

### ❓ A normal skill gets a high score too

Legitimate skills may need the network or delete temporary files. Once you've read the report and are sure it's fine, save an accepted list with `--write-baseline`.

### ❓ It returns 2, not 0 or 1

That means it couldn't scan: the path doesn't exist, there is no `SKILL.md`, the archive is damaged or too big, or the accepted list can't be read.

## Development 🛠️

```bash
python3 -m unittest discover -s tests
```

## Related projects 🧰

- [agent-skills-reference](https://github.com/jackychenlu/agent-skills-reference): where 684 common skills come from, and their licences.
- [godot-idle-mcp](https://github.com/jackychenlu/godot-idle-mcp): an MCP server that lets an AI agent operate Godot.

## License 📝

MIT © jackychenlu, see [LICENSE](LICENSE).
