# Changelog

## 0.2.0 — unreleased

- Scan `.zip` and `.skill` files directly, without extracting them. Entries that
  would escape the target directory are reported.
- `--write-baseline` / `--baseline`: accept reviewed findings once and only
  report, score and fail on new ones. A changed line reopens its finding.
- Files that used to be skipped in silence are now checked (extensionless
  scripts, PowerShell, batch, Ruby, Perl, PHP, Lua, JSON/YAML, UTF-16) or
  reported as not checked (over 2 MB, unreadable, unknown binaries).
- Symlinks are no longer followed out of the skill; one that leaves it is a
  finding. A link that gives a file another type (`run.sh -> notes.txt`) is
  checked as that type.
- Fixed misses: `eval("...")`, `rm -fr`, `rm -r -f`, `bash <(curl ...)`,
  `iwr | iex`, `base64 -d | sh`, `Path.unlink()`.
- Fixed false alarms: `regex.exec(...)` and properties named `.env`
  (`process.env`, `this.env`).
- `--fail-on critical`.

## 0.1.0 — 2026-12-17

- Initial release: instruction-layer, code-layer and structure-layer rules,
  0–100 risk score, text/JSON reports, `--fail-on` exit codes, multi-skill
  directory scanning, clean/suspicious examples.
