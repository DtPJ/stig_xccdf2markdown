# STIG XCCDF → Markdown: Goals and Formatting Rules

Reference for anyone (human or AI) working on this project. It records **what we are building**,
**the rules the formatter follows**, and **how we change and verify it**, so the work stays consistent
from one session to the next.

Source of truth for behaviour: `markdown_formatter.py`. Source of truth for expected behaviour:
`tests/test_markdown_formatter.py`. If this document and the tests disagree, the tests win; fix the document.

---

## 1. Goal

Turn DISA STIG XCCDF files into **clean, readable, copy-friendly Markdown**, automatically and
repeatably, for many vendors (Windows, Linux, SQL, network devices, etc.).

A good result means that, for each rule:

- Commands, registry data, configuration text, permission tables and example output are in **fenced code
  blocks** that can be copied without picking apart prose.
- Prose stays prose. Nothing that is a sentence ends up inside a code block, and no code ends up as plain text.
- File paths, registry keys, services and similar technical tokens are **inline code**; menu and policy
  labels are **bold**.
- Each logical listing is **one block**, not many fragments.
- Output is the same every time (deterministic) and safe to re-run (idempotent).

The standing aim is *correct structure first, polish second*: a missing backtick is a cosmetic problem;
a swallowed sentence or a split registry listing is a defect.

## 2. Pipeline and files

```
DISA zip ──► stig_converter.py ──► xccdf_to_markdown.xsl ──► markdown_formatter.py ──► *.md
            (download/unzip)       (raw Markdown)            (this document's rules)
```

| File | Role |
|---|---|
| `stig_converter.py` | Downloads/unzips STIGs, runs the XSLT, then calls `format_markdown()`. `--no-format` (or `STIG_FORMAT_MARKDOWN=false`) skips the formatter. If the formatter raises an error, the unformatted text is written and a warning is printed. |
| `xccdf_to_markdown.xsl` | Produces the raw structure (front matter, headings, section text). Not changed by formatting work. |
| `markdown_formatter.py` | All formatting rules. Word lists to edit are at the top of the file. |
| `tests/test_markdown_formatter.py` | Regression tests (`python -m unittest discover -s tests -v`). |
| `Containerfile` | Must `COPY markdown_formatter.py .` (the image fails without it). |
| `.github/workflows/build-container.yml` | Lower-cases the image name (registry requirement) and builds/tests the image. |

Container runs Python **3.11**: avoid regex global flags in the middle of a pattern (`(?i)` must be at the
start, or use scoped `(?i:...)`).

## 3. Non-negotiable guarantees

These must hold for every input. Tests and the fuzz run check them.

1. **Termination.** Each loop iteration consumes exactly one input line. (An earlier version looped forever
   on a zero-length block and was killed for memory in CI, exit code 137.)
2. **Balanced fences.** Every opening fence has a closing fence; no heading or section boundary falls inside a fence.
3. **Idempotent.** Formatting already-formatted output changes nothing.
4. **Untouched outside content.** Front matter, title, `Version/Release/Description`, Rule ID, STIG-ID,
   Severity, CCI and every other non-content part pass through unchanged.
5. **Source fences preserved.** Code fences already in the input are copied through untouched.
6. **Fast.** About 0.2 s for a 360 KB STIG; lines over 4,000 characters are not inline-formatted.
7. **No crash on odd input.** Failures fall back to unformatted output.

## 4. Scope: what gets formatted

Only text under these level-4 headings of each rule:

- `#### Vulnerability Discussion`
- `#### Fix Text`
- `#### Check Content`

The section ends at the next heading of level 3 or 4, at `---`, or at a `## Group:` heading. Inside a content
section a line such as `# grep ...` (level 1–2 heading syntax) is a **root shell prompt**, not a heading.

## 5. Block rules (fenced code)

### 5.1 Languages used

| Fence | Holds | Typical triggers |
|---|---|---|
| `registry` | Registry listings | `Registry Hive:`, `Registry Path:`, `Value Name:`, `[HKEY_…]`, `Windows Registry Editor Version` |
| `powershell` | PowerShell | `PS C:\>` prompt; `Verb-Noun` cmdlets (`Get-`, `Set-`, … with a capitalised noun); `$var = …`; `([ADSI]…`; `(Get-…`; pipelines |
| `shell` | Shell / Windows command line / product CLI | `$ cmd`, `# cmd`, `C:\> cmd`, `cluster1::> cmd`; known command names at line start (`grep`, `systemctl`, `auditctl`, `net`, `icacls`, …); any lower-case multi-word line carrying `-option` flags (`security login show -role admin`); product command roots in CLI-product STIGs (5.6) |
| `sql` | SQL | Upper-case `SELECT/INSERT/UPDATE/…` with 2+ tokens or a trailing `;`; `GO`; `SQL>` |
| `cisco-ios` | Device CLI: configuration, prompt transcripts, banners, command output | **Network-device STIGs** (see 5.5); outside them only an explicit `…(config…)#` prompt |
| `text` | Everything else that is data, not prose | See 5.2 |

### 5.2 What goes in a `text` block

- Certificate fields (`Subject:`, `Issuer:`, `Thumbprint:`, `NotAfter:` …)
- Permission output and ACL tables: `icacls` lines, SIDs (`S-1-15-…`), `NT AUTHORITY\…`, `Full control`, and
  tables such as `Type - "Allow" for all` / `Principal - Access - Applies to` / `Users - Read - This key`
- A line that is **only** a path (about four tokens or fewer, or six without sentence punctuation)
- `Key: value` listings (known labels such as `Type`, `Value`, `Name`, `Status` count on their own; any other
  label needs a second consecutive `Key: value` line)
- Data-entry bullets (`- Administrators`). **Bullets that are full sentences stay prose.**
- Configuration lines: `key=value` / `key = value` / `KEY="value"`; audit rules and options (`-w /etc/passwd -p wa`,
  `-a always,exit …`); `[section]`; PAM (`auth required …`); `limits.conf` (`* hard maxlogins 10`);
  syslog selectors; grep output (`/etc/x:text`); `Ciphers a,b,c`; `...`; column-aligned table rows
- **Announced output:** after a line ending in `:` that says *output*, *example*, *following lines/keywords/…*,
  *as follows*, *displayed*, everything up to the next blank line is output. An indented line right after the
  announcement is a column header, not prose (`      Verify   Syslog`)
- **Short non-prose lines directly after any line ending in `:`** (14 words or fewer, fewer than two
  stop-words, not a step, not starting with a prose word, not a sentence)
- A config line whose first identifier appears in the sentence immediately above it
  (`Set the option PubkeyAuthentication to yes.` → `PubkeyAuthentication yes`)

### 5.3 Where a block ends

A block ends at the first of these:

1. **A heading or `---`.**
2. **A step marker:** `a.`, `2.`, `(c)`, `iv)`, `Step 2:` … These are always prose and always end a block.
3. **A prose line.** A line that starts with a prose word (`If`, `Verify`, `Note`, `Run`, `Enter`, `Open`, `Check`, …),
   or is a sentence (five or more words with two or more stop-words or ending in `.`/`?`/`!`, or three or more words
   ending in `.`/`:`), or is a long lowercase sentence (7+ words ending in `.` or `:`).
4. **A blank line**, with these exceptions where the block stays open:

| Block | Stays open across a blank line when the next non-blank line is… |
|---|---|
| `registry`, `text` | still part of the listing (blank lines and lone `Or` / `And` lines between alternatives are skipped when looking ahead) |
| `powershell`, `shell`, `sql`, `cisco-ios` | another command of the same kind, or output/data (config line, table row, short non-prose line) |

Once a blank line is kept, the next line is committed to the same block. A blank line is **never** kept in front of a
heading or `---`, and blank lines at the end of a block are trimmed.

Announced-output blocks run to the next blank line and stop earlier only at a strong prose opener
(`If`, `Verify`, `Note`, `Ensure`, `Run`, `Enter`, `Execute`, `Check`, `Review`, `Perform`, `Navigate`, `Open`, `Select`, `Click`).

### 5.4 Cleaning inside blocks

- A command wrapped in quote marks in the source (`"Get-X …"`, including multi-line scripts) is shown **without**
  the surrounding quotes. Nested quotes inside are kept.
- Block content is otherwise copied exactly. No inline formatting is applied inside a block.
- Vendor typos (for example a stray trailing `".`) are left as they are.

### 5.5 Network-device STIGs

Network mode is switched on by the **front matter** (title/tags) mentioning Cisco, Juniper, router, switch,
network device, IOS, NX-OS, Arista, Palo Alto, F5, firewall, and similar. It is verified against the Cisco IOS XR
Router RTR and NDM STIGs (real, unformatted input). In network mode:

- **Prompt lines** are CLI: `R1(config)#cmd`, `RP/0/0/CPU0:R3(config-line)#cmd`, exec prompts such as
  `RP/0/0/CPU0:R4#cmd`, and empty prompt lines. URLs are never mistaken for prompts.
- **Config stanzas without prompts** are CLI: sequence-numbered ACL lines (`10 permit …`, `50 deny …`), `!`, `^C`,
  and any whole line that starts in **lower case** (16 words or fewer, not ending in `.`/`?`/`!`, fewer than two
  stop-words, not a step). Prose in these documents starts with a capital letter.
- **Stanza headers**: a single lower-case word such as `lldp`, `rsvp`, `l2vpn`, `ntp` (known words), or any short
  lower-case line directly followed by an indented line. Indented lines continue the block; `!` lines continue it.
- **Data after an introducing `:` line** (announced output, short non-prose lines) goes in `cisco-ios`, not `text`.
- **Banners:** after `banner login|motd|exec|incoming <delimiter>`, everything up to a line that **ends** with the delimiter
  stays in the block, including sentences, `-The USG …` lines and blank lines. A delimiter that only appears inside
  text (`End with the character '#'.`) does not close it. If the banner is never closed in the source, a device prompt
  or a step marker ends it.
- **`Step N:` lines are prose** between blocks.
- Quoted lower-case phrases inside a sentence (`"traffic attraction attack"`) stay **bold**, not code.

Outside network STIGs none of the lower-case rules apply: lines such as `deny = 3` or `password requisite pam_pwquality.so`
must **not** become `cisco-ios`.

### 5.6 CLI-product STIGs (NetApp ONTAP)

Product CLIs whose commands are lower-case words with no flags (`security login show`, `cluster date show`, `vol size …`)
cannot be told apart from prose by shape alone. When the **front matter** mentions NetApp or ONTAP, a lower-case line
(or quoted string) of two or more words whose first word is in `CLI_ROOTS` is a command, provided it is not prose
(fewer than two stop-words once `<placeholders>` and `-options` are ignored, and it does not end in `.`/`?`/`!`).
Everywhere else these words are left alone (`"system administrators"` stays bold).

Independent of the document type, a lower-case multi-word string carrying `-option` flags is a command, in a sentence
(`` Use `security login show -role admin` to see… ``) or on its own line. A placeholder alone (`install <module name> /bin/true`,
`action_mail_acct = <administrator_account>`) does **not** make a command; those stay config text. In router STIGs
a flagged command is `cisco-ios`, elsewhere `shell`.

To support another CLI product, add its front-matter keyword to `_CLI_DOC_RE` and its first-word commands to `CLI_ROOTS`.

## 6. Inline rules

Inline formatting applies only to prose lines in content sections and never to text already in backticks,
bold, links or URLs.

### 6.1 Inline commands

`Run "cmd".`, `Enter "cmd"`, `Type cmd`, `Execute …` and phrases such as `run the following command: cmd` on one
line become `` Run `cmd`. `` Quoted commands may contain nested quotes. Prose after the command is kept
(`` Run `net accounts` and verify the value. ``).

### 6.2 Quoted text

| Quoted text is… | Becomes |
|---|---|
| a registry path or a share (`"HKLM\…"`, `"ADMIN$"`) | `` `code` `` |
| a command or a file/path | `` `code` `` |
| anything else (`"Enabled"`, `"Settings"`) | `**bold**` |

### 6.3 Navigation chains

`->`, `→`, `>` and `>>` between spaces are normalised to ` >> `. Every piece **between two arrows** is bolded
(it can only be a menu or policy label), plus any known GUI label.
Example: `**Computer Configuration** >> **Administrative Templates** >> **System** >> **Kerberos** >> **Require strict KDC validation**`.

### 6.4 Inline code

- **Paths:** registry (`HKLM\…`, `HKEY_…\…`), `%ENV%\…`, Windows absolute and UNC (folder names may contain spaces,
  e.g. `C:\Program Files\…`), Unix absolute (`/etc`, `/var`, `/usr`, `/run`, …), relative (`.\x`, `../x`, `~/x`,
  `dir/file.ext`, `dir\file.ext`), and bare file names with a known extension or well-known name (`web.config`,
  `audit.rules`, `sshd_config`). Trailing punctuation and closing brackets are **not** part of the path.
- GUIDs, `CCI-nnnnnn` identifiers, and the executables list (`icacls`, `gpedit.msc`, …).
- `KEYWORDS` (`REG_DWORD`, `HKLM`, …) always; `SOFT_KEYWORDS` (`true`, `false`, `Enabled`, `Disabled`, `Not Configured`)
  only after `to`, `is`, `as`, `=` or `:`; `SERVICES` always.

### 6.5 Bold

- Multi-word GUI labels and `TOOLS` (`**PowerShell**`, `**Registry Editor**`) always.
- **Single-word** generic labels (`Security`, `System`, `Network`, …) only on a line that contains a navigation arrow.
- Consecutive single labels merge into one bold span.

### 6.6 Housekeeping

`…` becomes `...`. Runs of three or more blank lines collapse to one.

## 7. Deliberately *not* formatted (false-positive guards)

Keep these protected when changing rules:

- Sentences that happen to start with a path, command word, `Select`, `Type`, `Set`, `Use` (`Select the server from the list.`)
- `DOMAIN\user`, `BUILTIN\Administrators`, `NT AUTHORITY\SYSTEM` inside prose (accounts, not paths)
- `TCP/IP`, `and/or`, `N/A`, `1/2`, version numbers, `example.com`, URLs, e-mail addresses
- Dotted identifiers (`Microsoft.PowerShell.Core`), words inside paths
- `Note:`, `Notes:`, `Warning:`, `Example:` lines; `Satisfies: SRG-…` lines; numbered prose lists (`1) …`)
- Bullets that are sentences (`- For 32-bit architectures, only … are required.`, `-The setting cannot …`)
- Bare URLs on their own line
- A prompt line with prose glued on (`…#prefix-set Step 1: Configure a prefix set …`) and capitalisation typos such as
  `Ipv4 access-list …` are vendor typos and are left alone
- Quoted lower-case phrases such as `"system administrators"` or `"security posture"` outside ONTAP documents
- Config lines that merely contain a `<placeholder>`
- A word in the "prose starters" list is never the start of a command (except where a stronger rule such as an
  upper-case SQL keyword, a `Verb-Noun` cmdlet, or a `Type:`/`Value:` registry label applies)

## 8. Examples

| Input | Output |
|---|---|
| `Run "Get-Process \| Where Name -eq x".` | ``Run `Get-Process \| Where Name -eq x`.`` |
| `b. Enter the following:` / `Get-HotFix -Description "Security Update"` / `c. Record the "InstalledOn" date…` | step line, `powershell` block with the one command, then step `c.` as prose with `**InstalledOn**` |
| `Registry Hive: …` / `Value Name: X` / blank / `Type: REG_DWORD` / blank / `Value: 0x1` | one `registry` block (blank lines kept inside) |
| `$ sudo grep -ir x11forwarding /etc/ssh/sshd_config*` / blank / `X11Forwarding no` | one `shell` block including the output |
| `Example output:` / `...` / `AIDE found differences!!` / `...` | one `text` block |
| `Go to Computer Configuration -> Policies -> System -> Kerberos` | `**Computer Configuration** >> **Policies** >> **System** >> **Kerberos**` |

## 9. Customising

Edit the lists at the top of `markdown_formatter.py` — no logic changes needed:

`KEYWORDS`, `SOFT_KEYWORDS`, `SERVICES`, `GUI_LABELS`, `TOOLS`, `EXECUTABLES`, `FILE_EXTENSIONS`, `FILE_NAMES`, `CLI_ROOTS`, `PROSE_STARTERS`.

Rare or very short extensions (such as `.d` or `.map`) are the likeliest source of false positives; check the
output after adding any.

## 10. Process for adding or changing a rule

1. **Get real input.** Preferably the raw output (`python stig_converter.py --process-only --no-format`) or the
   XCCDF/zip. An already-formatted file only shows what an *older* formatter did; it can be "un-formatted"
   approximately for testing but should be regenerated to confirm.
2. **Audit the output.** Look for: adjacent or split blocks; prose inside blocks; code-like lines left outside
   blocks; unbalanced `**` or backticks; wrong languages; noisy bold/code terms.
3. **Fix the *pattern*, not the single line**, and prefer a narrow guard over a broad rule.
4. **Add a regression test** that uses the exact problem text.
5. **Run the checks:** unit tests; the randomised fuzz run (no hang, no exception, balanced fences);
   timing on a large file; idempotence on each vendor file.
6. **Re-check earlier vendors.** A rule that helps Linux can regress Windows; compare block counts and samples.
7. Update this document if a rule changes.

## 11. Known limitations

- Detection is heuristic. Real STIG wording varies, so expect an occasional miss; each fix should cover a category.
- All data blocks use `text` (no `ini`, `conf` or `json` sub-types).
- A one-item list (`Administrators`) becomes a one-line `text` block.
- Network mode is verified on Cisco IOS XR (RTR, NDM). Other vendors (IOS, NX-OS, Junos, Palo Alto, F5, Arista) are not
  yet verified; expect new patterns.
- Windows 11 and Ubuntu 24.04 were evaluated from already-formatted files that were reverse-engineered to
  approximate raw text; regenerate from the XCCDF to confirm. The Cisco files were real raw input.
- In network STIGs a lower-case line is assumed to be CLI; a lower-case prose fragment would be fenced.
- `CLI_ROOTS` is ONTAP-specific and only active in NetApp/ONTAP documents; other CLI products (Dell, Brocade, VMware, …)
  need their own keyword and root list. The NetApp ONTAP STIG was real raw input (small: 29 rules).
- Vendor typos are not corrected.

## 12. History and lessons (for continuity)

| Issue | Cause | Fix |
|---|---|---|
| CI error "repository name must be lowercase" | GitHub user name `DtPJ` has capitals | Workflow lower-cases the image name |
| Container build failed on import | `Containerfile` did not copy `markdown_formatter.py`; one regex used a mid-pattern `(?i)` (invalid on Python 3.11) | `COPY` added; flags scoped |
| Run killed (exit 137) after ~15 minutes | An indented `# …` line produced a zero-length block and an endless loop | One line consumed per iteration; blocks must be non-empty; fuzz test added |
| Registry listing split at blank lines | Blank line always closed a block | Look-ahead keeps registry/text blocks (and command + output) together |
| `c. Record the …` swallowed into a PowerShell block | Lower-case line assumed to be command output | Step markers always end a block; long lowercase sentences end a block |
| `Type:` pushed out of registry blocks | `Type` is also a prose starter ("Type the following…") | Known labels are checked before the prose list |
| ACL tables, SIDs, `FeatureName :` lists fragmented | No rules for them | ACL/SID/definition rules; blank-line merging |
| Linux config lines unfenced; `deny = 3` tagged Cisco | Windows-centred rules; Cisco rule too broad | Config/data rules; Cisco only for network STIGs |
| Different output on a second run | Look-ahead state survived across source fences | State reset at fences and headings |
| Blank line left at the end of a block | Look-ahead treated a following heading as data | Never keep a blank in front of a heading; trim trailing blanks |
| IOS-XR commands not fenced | Prompt pattern lacked `/` and `:`; no stanza rules | Device-prompt pattern widened; network-mode CLI rules |
| Banner text split from its block | `'#'` in `End with the character '#'.` closed the banner | Delimiter closes only at end of line; prompt/step ends an unclosed banner |
| `Step 2: …` prose pulled into code blocks | Read as a `Key: value` line | `Step N:` is a step marker and an excluded label |
| Quoted prose shown as code in router STIGs | Lower-case CLI rule applied to quoted phrases | Rule applies to whole lines only |
| ONTAP commands in sentences shown bold; command lines unfenced | Commands carry flags/placeholders but no known root | Flag rule (any doc) + `CLI_ROOTS` (ONTAP docs only); `::>` prompt |
| `set -privilege advanced` not recognised | `set` is a prose starter and that test ran first | Flagged-command test runs before the prose-starter test |
| Long command judged prose | `-user-or-group-name` and `<user or group name>` supplied stop-words | Options and placeholders ignored when counting stop-words |
| Linux config lines turned into `shell` | Placeholder alone was enough to count as a command | Generic rule requires `-option` flags |
| Indented column header left out of output block | `Verify   Syslog` looked like prose | Indented line after announced output is data |
