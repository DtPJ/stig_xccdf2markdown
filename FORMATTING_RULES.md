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

The section ends at the next heading of level 3 or 4, at `---`, or at a `## Group:` heading. A level-4 heading that is **not** one of the structural headings
(`Severity`, `STIG-ID`, `Rule ID`, `Legacy ID`, `CCI`, `Weight`, `Version`, `False Positives`, `False Negatives`, `Documentable`, `Mitigations`, `Potential Impacts`,
`Third Party Tools`, `Mitigation Control`, `Responsibility`, `IA Controls`) is a **vendor sub-heading** (`#### Roles Example 1` in MariaDB) and the section stays open across
it; outside a content section such a heading stays off, as before. Both the section end and the sub-heading rule also reset the registry context (6.4). Inside a content
section a line such as `# grep ...` (level 1–2 heading syntax) is a **root shell prompt**, not a heading.
A heading of **level 3** is a vendor sub-heading too when the next non-blank line is not a `#### ` heading (a real rule heading `### title` is always followed by one; in the 12 STIGs checked only two Postgres lines
(`### Change a role to nologin and disconnect the user`) are not). A heading of **level 5 or 6** inside a content section (`##### Example Monitoring Script`) is a vendor sub-heading too: it is copied as it is, closes an open block and the section stays active
(it used to switch formatting off up to the next `####`, so the script below it and the sentence after it were not touched). A level 5–6 line that ends in `###` or more
(`###### Sets the AAD Admin in the SQL Server using PowerShell ######`) is a comment banner of a script, not a heading (5.8).

## 5. Block rules (fenced code)

### 5.1 Languages used

| Fence | Holds | Typical triggers |
|---|---|---|
| `registry` | Registry listings | `Registry Hive:`, `Registry Path:`, `Value Name:`, `[HKEY_…]`, `Windows Registry Editor Version` |
| `powershell` | PowerShell | `PS C:\>` prompt; `Verb-Noun` cmdlets (`Get-`, `Set-`, … with a capitalised noun); `$var = …`; `([ADSI]…`; `(Get-…`; pipelines |
| `shell` | Shell / Windows command line / product CLI | `$ cmd`, `# cmd`, `C:\> cmd`, `cluster1::> cmd`; known command names at line start (`grep`, `systemctl`, `auditctl`, `net`, `icacls`, …); any lower-case multi-word line carrying `-option` flags (`security login show -role admin`); product command roots in CLI-product STIGs (5.6); Solaris administration commands without a prompt (`pfedit`, `svcs`, `svcadm`, `pkg`, `zfs`, `ipadm`, …); an absolute-path program followed by options (`/usr/bin/zenity --text-info …`); compound lines of a multi-line script (`for … do`, `while … do`, `if [ … ]; then`, `set - $x`, `fi`, `done`, `else`, `esac`) |
| `sql` | SQL | Upper-case `SELECT/INSERT/UPDATE/…` with 2+ tokens or a trailing `;` (a bare `SELECT` line also starts a block); `GO`, `RECONFIGURE`, `DBCC`; `sp_…`/`xp_…` procedure calls; `PRINT @@version`; `SQL>` |
| `cisco-ios` | Device CLI: configuration, prompt transcripts, banners, command output | **Network-device STIGs** (see 5.5); outside them only an explicit `…(config…)#` prompt |
| `text` | Everything else that is data, not prose | See 5.2 |

### 5.2 What goes in a `text` block

- Certificate fields (`Subject:`, `Issuer:`, `Thumbprint:`, `NotAfter:` …)
- Permission output and ACL tables: `icacls` lines, SIDs (`S-1-15-…`), `NT AUTHORITY\…`, `Full control`, and
  tables such as `Type - "Allow" for all` / `Principal - Access - Applies to` / `Users - Read - This key`
- A line that is **only** a path (about four tokens or fewer, or six without sentence punctuation)
- `Key: value` listings (known labels such as `Type`, `Value`, `Name`, `Status` count on their own; any other
  label needs a second consecutive `Key: value` line)
- `Policy Name:` / `Policy State:` / `Policy Value[ n]:` lines (plain or as bullets; bullets are data **even when the value is a sentence**).
- Data-entry bullets (`- Administrators`). A bullet is **prose** when it starts with an instruction verb (`- Click "OK".`), when it is a sentence
  (4+ words, capitalised, ends in `.`, with two or more lower-case words after the first: `- Only required services are enabled.`), or ends in `;`.
  A Title Case name ending in a period (`* Allowed Approved System Extensions.`) stays data.
- A bullet is prose too when it starts with `Select` or `Tap` (not `Select … FROM`, which is SQL; `Select` cannot join the global prose starters because `SELECT` starts a SQL statement), when it ends in a quoted label and a
  period (`- Select "Properties".`, BEMS) or when it is only a URL (`- https://www.niap-ccevs.org/Product/`). A link list is never data, neither after a `:` lead-in nor inside a block that announced output, and the
  `Reference:` / `SFR ID:` lines under it stay prose (Apple iOS MDFPP). The quote rule then makes the labels bold (`- Select **Properties**.`).
  A bullet item of three or more words that ends in `:` (`*On-Prem email server used at site:`) introduces what follows and is not data; for the same reason the first line after an announcing lead-in
  (`… as follows:`) does not start a block when it ends in `:` and has three or more words (5.3).
- Cipher-suite identifiers (`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`) in prose are inline code; a line that is only a comma-separated list of them
  is a `text` block. A comma list with no spaces is not rejected for having many commas. **Bullets that are full sentences stay prose**, and so do capitalised list
  items of four or more words that contain a stop-word and no digits or symbols (`Allow traffic within the same zone (intra-zone)`);
  rows containing an arrow (`Detailed Tracking >> Plug and Play Events - Success`) are data.
- Configuration lines: `key=value` / `key = value` / `KEY="value"`; lower-case multi-word `label = value` (`audit condition = auditing`);
  Solaris `/etc/system` `set name=value`; `umask 077`; a commented-out upper-case key (`#LOCK_AFTER_RETRIES`); ipf/pf rules
  (`block in log all`, `pass out quick …`); `server`/`peer` lines of `ntp.conf` (`server [ntpserver]`); audit rules and options (`-w /etc/passwd -p wa`,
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
   ending in `.`/`:`), or is a long lowercase sentence (7+ words ending in `.` or `:`). A prose word **on its own line**
   (`If `) counts too. A sentence ending in `this is a finding` / `is not a finding` always ends a data block, even when it
   starts in lower case (`or a shorter time interval, this is a finding.`).
   Inside a **command** block a lone `or` / `and` line ends the block and stays prose between the two commands (inside a
   `text`/`registry` block it stays, see the table below). Compound script lines (see 5.1) keep a script in one block even
   though `for`, `if` and `set` are prose words.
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

The CLI language depends on the vendor: **IOS-style** documents (Cisco, IOS, NX-OS, Arista, Brocade, Aruba) use `cisco-ios`; other
network documents (Palo Alto, Juniper, F5, …) get `shell` for commands and `text` for data. Network mode is switched on by the **front matter** (title/tags) mentioning Cisco, Juniper, router, switch,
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

`->`, `→`, `>` and `>>` between spaces are normalised to ` >> ` (an arrow followed by a number is a comparison and is left alone).
Every piece **between two arrows** is bolded (it can only be a menu or policy label); so are the capitalised words
(up to four) directly before the first arrow and after the last one (`Navigate to Network >> Zones and select Add` →
`**Network** >> **Zones**`, leading verbs such as `Select`/`Navigate` excluded); plus any known GUI label.
Example: `**Computer Configuration** >> **Administrative Templates** >> **System** >> **Kerberos** >> **Require strict KDC validation**`.

### 6.3c UI element names in click steps

`Select|Click|Choose|Press|Double-click|Right-click the <Title Case Name> button|tab|menu|field|option|checkbox|icon` → the name is **bold**
(`Select the **Add** button.`). Lower-case words (`the button that applies`) are left alone.

### 6.3d Property-list (plist) tags in prose

`<key>…</key>`, `<false/>`, `<integer>6</integer>`, `<dict>`, `<string>` … in a sentence are **inline code** (a bare tag would be swallowed as HTML by a
Markdown renderer). Adjacent tags are one span (`<key>minLength</key> <integer>6</integer>`). A bold (`**<key>x</key>**`) or quoted
(`"<key>x</key>"`) wrapper around the tags is replaced by the code span. Tags in fenced blocks are untouched.

### 6.3b Punctuation inside quote marks

American-style `"ping,"` / `"Automatic."` / `"2,"` put the comma or period inside the quotes. For a quoted span of up to three words the trailing
`,` `;` or `.` is moved **outside** the bold/code span (`**ping**,`, `**Automatic**.`). A `.` stays inside a code span (it may be part of the command or path).

### 6.3a Group-policy paths

After `Policy Path:` a backslash-separated path to the end of the line is **one bold span** (`**Computer Configuration\\Administrative Templates\\Google\\Google Chrome**`).
A trailing `\` or `.` stays outside the span. The text is not re-spelled (`Administrative\\Templates` typos are kept).

### 6.4 Inline code

- **Paths:** registry (`HKLM\…`, `HKEY_…\…`), `%ENV%\…`, Windows absolute and UNC (folder names may contain spaces,
  e.g. `C:\Program Files\…`), Unix absolute (`/etc`, `/var`, `/usr`, `/run`, …), relative (`.\x`, `../x`, `~/x`,
  `dir/file.ext`, `dir\file.ext`), and bare file names with a known extension or well-known name (`web.config`,
  `audit.rules`, `sshd_config`). Trailing punctuation and closing brackets are **not** part of the path.
- Browser pages `chrome://policy`, `edge://…`, `about://…` (trailing punctuation excluded).
- Registry paths in prose (`HKLM\…`) are one code span even when a middle segment holds spaces (`HKEY_LOCAL_MACHINE\Software\Adobe\Acrobat Reader\DC`).
  A registry value name after `the value for` / `If the value for` (`bProtectedMode`, `DisableMaintenance`: needs an upper-case letter after the first) is code
  **only in registry context**: the same line, or an earlier line of the same section (`####` heading to `####` heading), mentions `registry`, an `HKLM`/`HKCU`/`HKU`/`HKCR`/`HKEY_…`
  hive or a `REG_…` type (registry blocks count). Without it (`If the value for xpoweredBy is not set` in a `web.config` check) the name stays plain.
- **Registry names and types written in quotes, or made bold by the old script**, are code in registry context (the same test as above: `registry`, an `HK…` hive or a
  `REG_…` type on the line, or earlier in the section): `value for "SyncDisabled" is` / `value for **SyncDisabled** is` / `value **SendTelemetry** is` /
  `value name **DownloadPath** with …` give `` `SyncDisabled` ``; `"REG_DWORD = 1"` and `**REG_DWORD = 1**` give `` `REG_DWORD = 1` ``; a bare `REG_DWORD = 2` (number or `0x…`, optional `(2)`)
  and the old-script `` `REG_DWORD` = 2 `` are one span too. The name must be followed by `is|are|does|do|has|exists|with`, so a bold GUI label (`value for **Users** in the list`)
  is left alone. A **lower-case** unquoted name (`value for macroruntimescanscope is`, Office) is taken only when the same line has a `REG_…` type, is at least four characters
  and is not a generic word (`the`, `name`, `type`, `data`, `key`, `policy`, …). Without registry context nothing changes.
- A **bracketed path** is code wherever it comes from: `[C:\Program Files\ArcGIS\Server]`, `[\\server\share]`, `[%ARCGIS%\bin]` and the placeholder form
  `[<ARCGIS_HOME>\framework\etc]` become `` [`…`] `` (the brackets stay outside the code span, as for every bracketed path). Bold that the XSLT put around such a
  path (`**[C:\…]**`) is replaced by the code span. Other bold brackets (`**[OK]**`) are untouched.
- `$ORACLE_HOME/network/admin` style environment-variable paths are one code span: `$CATALINA_BASE/logs`, `$CATALINA_BASE/webapps/manager/` (a closing `/` stays inside),
  `$CATALINA_BASE/webapps/<APP_NAME>/WEBINF/web.xml` (a `<PLACEHOLDER>` segment is allowed). A final `.`/`,` is not part of the path. A bare variable needs an
  underscore (`$JAVA_HOME`, `$CATALINA_BASE`); `$5` and `$X` are not code.
- **XML elements and placeholders in prose** are code, because a renderer takes `<Valve>` or `<enter>` for HTML and hides it: `<Context>`, `<Connector/>`,
  `<Host><Context>`, `<Valve className="x" .../>` (one span, quotes inside kept), `<init-param>`, `<enter>`, `<APP_NAME>`. A tag name must start with a letter
  and be followed by whitespace, `/` or `>`, so `<https://x>`, `a<b and c>d` and `5 < 6 > 4` are not touched. Plist tags keep their own rule (6.3d).
- An **attribute / property assignment** with a quoted value and no space around `=` is one code span, not a bold word: `scheme="https"`, `deployXML="false"`,
  `jmxremote.ssl="false"`, `address="<ipAddress>"` (the value is at most 80 characters). `name = "Foo"` (spaces) keeps the quoted-word rule (bold).
- **URLs of any common scheme are protected from the path rules**, not only `http(s)://`: `sftp://test@xx.xx.x.xxx/LOGS/x/Week1.log`, `ldaps://…`, `scp://…`, `ftp(s)://`, `ssh://`,
  `smb://`, `nfs://`, `file://` stay plain (before, the relative-path rule coded `xx.xx.x.xxx/LOGS/x/Week1.log` inside the `sftp://` URL).
- A **URL that holds a placeholder** is one code span: `https://<your xylok host>/oauth2/login` (a final `.`/`,`/`;`/`)` stays outside); plain URLs stay as they are.
- A **bold option or word that holds a tag** is code: `**-k <keyname>**` becomes `` `-k <keyname>` `` (at most three words besides the tags, and only a real bold span: the
  gap between two bold spans, `**debug** <param-value> … **0**`, is never paired). A longer bold phrase with a tag in it is left as it is.
- An **absolute path to a file under any root** is code when it ends in a known file extension: `/ssmc/conf/security_config.properties`, `/opt/x/conf/app.xml` (the roots `/etc`, `/var`,
  `/usr`, … of the older rule are not needed); `/ssmc/bin/tool` and `/ssmc/data` (no extension, unknown root) are left alone.
- A **tag span touching an old-script path span** is one span: `<Oracle Home path>` followed by the old `/bin` span (`` `<Oracle Home path>``/bin` `` would render as a broken double-backtick) becomes
  `` `<Oracle Home path>/bin` ``.
- **Adjacent tag-only spans merge**: `<keynumber> <algorithm>` followed by an old-script `<key>` (`` `<keynumber> <algorithm>` `<key>` ``) becomes one span `<keynumber> <algorithm> <key>`, as a raw run
  would give; spans separated by anything but one space, or holding more than a tag, are left alone.
- A **single-quoted command that holds placeholders** is one code span, quotes included: `'dig @<Primary_IP> <ZONE> SOA'`, `'nslookup -type=SOA <ZONE> <PRIMARY_IP>'` (it starts with a lower-case
  word and has a `<placeholder>` inside; apostrophes and `'any'` without a placeholder are untouched). Without it the XML rule joined `<Primary_IP> <ZONE>` into one span in the middle of the command.
- A **property set to a placeholder** is one code span: `ssmc.webserver.service.network=<interface_name>` (a bare `key=<…>` token with no quotes; as a whole line it is a setting, 5.18).
- A path that starts with a **placeholder** is one code span: `<drive>:\Program Files\Tanium\http\` (also when it arrived as bold, `**<drive>:\…\**`) and
  `<APP NAME>/WEBINF/web.xml`.
- GUIDs, `CCI-nnnnnn` identifiers, and the executables list (`icacls`, `gpedit.msc`, …). Well-known extension-less file names include
  `cron.allow`, `cron.deny`, `at.allow`, `at.deny`.
- `KEYWORDS` (`REG_DWORD`, `HKLM`, …) always; `SOFT_KEYWORDS` (`true`, `false`, `Enabled`, `Disabled`, `Not Configured`)
  only after `to`, `is`, `as`, `=` or `:`; `SERVICES` always.

- **z/OS data set names** (only when the front matter names z/OS, RACF or ACF2): an all-upper-case dotted name in prose is code: `SYS1.PARMLIB`, `SYS1.UADS`, `FTP.DATA`, `BPX.SMF`, `ACF2.MVA.OPR(MVS)`,
  `STGADMIN.IGG.CATALOG.SECURITY.CHANGE`, with a member in parentheses (`SYS1.PARMLIB(BPXPRMxx)`) kept inside the span. Every qualifier has 3 to 8 characters and starts with a letter or `$ # @`, so `V9.R10` and `U.S.`
  stay plain; a name with a lower-case qualifier (`MVS.MCSOPER.userid`), a path, a URL or an e-mail address is not matched; the sentence-ending period stays outside the span (`` `SYS1.UADS`. ``).
  The same words in other documents are untouched. Every dotted upper-case word is taken for a data set name in these documents (`IBM.COM` would be coded).

- **Command-line options in prose**: a long option (`--password`, `--plugin-load-add`) is code, with an attached `=value` in the span (`` `--plugin-load=file_key_management` ``); it must be lower case and not
  glued to a word, `/`, `*`, `$` or `=`. A short flag is code only next to a long option: `-p or --password`, `--password or -p`, `--password (or -p)`. `-enterprise`, `-1`, `-x` on their own and vendor bold
  (`**-p** or **--password**`) are left alone. A client command with options inside parentheses is code: `(mariadb -u root -p)` (`mariadb`, `mysql`, `mysqladmin`, `mysqldump`, `mariabackup`, `psql`, `sqlplus`).

- **Interpreter one-liner in a sentence**: `python -c '…'`, `python3 -c "…"`, `perl -e '…'` and `ruby -e '…'` with a quoted program are one code span (`` `python -c 'import crypt; print crypt.crypt("password", …)'` ``). The rule runs
  before the quote rule, so a `"password"` placeholder inside the program stays literal instead of becoming bold; a later `"password"` in the sentence is bold as before.
- **Options inside quoted text are left alone**: `'password --encrypted [password-hash]'` (a configuration line quoted in a sentence) keeps its `--encrypted`; the quote must open and close on the same line with no letter
  or digit touching the quote marks, so an apostrophe (`the administrator's tool accepts --verbose output`) never hides an option.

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

### 5.7 Multi-line SQL statements

Inside a `sql` block a statement stays in one block while it is open. A line continues the block when it is indented, starts with
a SQL keyword (upper- or lower-case `and`, `inner join`, `where`, … when the line also contains SQL symbols such as `=`, `'`, `(`
or `schema.table`), follows a line that ends in `,`, `(` or a keyword (`AS`, `AND`, `ON`, `FROM`, …), or is any non-prose line
after a line that does not end in `;`/`GO`. Prose starters, sentences, step markers and `… is a finding` sentences always end the block.

A statement that begins with `ALTER TABLE <name>` continues into its clauses: a line starting with upper-case `ADD PERIOD|COLUMN|CONSTRAINT|INDEX|PRIMARY|FOREIGN|UNIQUE` or `DROP COLUMN|CONSTRAINT` is part of the block
(previously the block was closed after the `ALTER TABLE` line and the clause was prose; Oracle 19c, Azure SQL). After a line that ends in `,` a **column definition** (`name type GENERATED|NOT NULL|NULL|DEFAULT|PRIMARY|IDENTITY|CONSTRAINT|UNIQUE …`,
e.g. `SysStartTime datetime2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL`) continues too, although its stop words (`AS`, `NOT`) make it look like a sentence. A bare `ADD the user …` is prose.

### 5.8 Shell scripts, heredocs and AsciiDoc leftovers (macOS)

- **Shell scripts** stay in one block: `x=$(command)` assignments, `for/while … ; do` headers, `if [ … ]; then`, `fi`, `done`,
  `break`, `continue`, `set - $x` and absolute-path commands (`/bin/chmod 644 /etc/pam.d/login`, `/usr/bin/profiles status …`) are shell.
  A plain assignment (`total=0`, `IFS=$'\n'`) that opens a script is `shell` (not `text`) when a loop, `if [`, `done`/`fi` or an absolute-path
  command follows within 12 lines.
- **Script with a shebang**: a line `#!/bin/bash` (or `/bin/sh`, `/usr/bin/env bash`, `zsh`, `ksh`, `dash`, `ash`), not inside another block, opens one `shell` block that runs to the end of the script:
  blank lines are kept, `#` comments, assignments, shell keywords (`if … ; then`, `fi`, `done`, `else`) and recognised commands count as script lines, and a heredoc inside runs to its delimiter, including a
  delimiter with a stray character in front (`%EOF`, `-EOF`, MariaDB). The block ends before a heading, `---`, a finding line, a numbered step, a URL line, or the first line that reads like a sentence
  or starts with a prose word (`Schedule this script in cron to run nonstop.`). If the heredoc delimiter never comes, only the paragraph that holds the `<<` line is kept. Other interpreters
  (`#!/usr/bin/python`) are not handled here.
- **Comment banner**: one or more lines made only of `###` or more, or `###### title ######`, followed by a script line (`$var = …`, `Verb-Noun …`, `az …`, a recognised command) open a block of the same
  kind (to the end of the script, same ending rules); its language is that of the first line that is not a comment (`powershell`, `shell`; `az …` is `shell`). A banner with nothing script-like after it is
  left to the older rules.
- **Heredocs** (`<< EOS`, `<<'EOF'`; not `<<<`): the block runs to the line that is exactly the delimiter, blank lines and prose-looking
  lines (`for (…) {`) included.
- **AsciiDoc leftovers:** `[source,bash]` + `----` … `----` becomes a fenced block (`shell` for bash/sh/zsh, otherwise `text`) with the
  markers dropped. `[IMPORTANT]`/`[NOTE]`/`[WARNING]`/`[CAUTION]`/`[TIP]` and `====` lines are never data. They stay as they are.
- **Apple documents** (`apple`, `ipados`, `macos` in the front matter) are never network-device STIGs, so `iOS` is not read as Cisco IOS.
- A bullet of four or more words ending in `;` (or `; and`, `, or`) is an item of a prose list, not data. A line that is only a
  parenthesised GUI path (`(Settings > Bluetooth)`) is prose.

### 5.9 Lists of short labels (permissions, group names, documentation items)

A *label-like* line is a capitalised line of at most 8 words with no final `.` `:` `;` `,` `?` `!`, not a step marker, heading or list bullet,
and not starting with a UI action verb or connector (`Select`, `Click`, `Open`, `Enter`, `Run`, `Verify`, `If`, `For`, `The`, …).
- After an announcing line ending in `:`, **three** label-like lines in a row start a `text` block, even when the first word is a prose
  starter (`Type (external, forest, or realm)`).
- Without an announcement, **four** label-like lines in a row start a block (`Enterprise Admins (Users node)` … ).
- Inside a `text` block a label-like line under a label-like line continues the block even when it starts with a verb
  (`Change schema master`, `Create all child objects`).
- A whole-line parenthetical sentence of 5+ words ending `.)` (`(The 7th character controls anonymous access.)`) is prose and ends the block.
- `Name 515 = value` legend lines (`PrimaryGroupID 515 = Domain computers`) are key/value data.

### 5.10 Quote-spanning shell assignments and AsciiDoc blocks

- A line `name="text…` whose double quote is not closed on the same line (a DoD banner) runs, blank lines included, to the line that closes
  the quote (within 80 lines) and becomes one `shell` block. A directly following command (`/bin/echo "${bannerText}" > /etc/banner`,
  at most two blank lines later) joins the same block.
- `====` (AsciiDoc example-block delimiter) and `[NOTE]`/`[IMPORTANT]`/`[WARNING]`/`[CAUTION]`/`[TIP]` end any open block, even when indented.
  The text between them stays prose, and a command inside it is fenced on its own.

### 5.11 DoD Notice and Consent Banner

The banner is required **verbatim**, so it is fenced as `text`. It starts at a line beginning (after an optional `"`) with
`You are accessing a U.S. Government (USG) Information System` and runs over the following lines that start with `By using this IS` or `-`,
blank lines between them allowed, up to the last of those (the line carrying the closing `"` is included). The text is not modified.
A **short banner** is the opening sentence on its own line (`You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.`,
quotes allowed; also the whole banner written as one long paragraph on one line, as in Tanium): it is fenced as `text` too when the line is complete (ends in `.`, `:` or a closing quote, so a hard-wrapped half sentence is never cut), is not a
finding sentence, and starts the line. The same sentence quoted inside prose (`The banner must read: "You are accessing …"`) is not fenced.
Other banner wordings (`I've read & consent to terms in IS user agreement.`, the short banner for devices with character limits) are not fenced *as banners*. On its own line a quoted one becomes bold (the quoted-text rule) and an unquoted one stays plain; it is fenced as `text` only when a lead-in that announces output precedes it (`Review the output:`, 5.3).
A banner inside a command (`bannerText="…"`, Cisco `banner login`) stays part of that command's block (5.10).

### 5.12 Bare registry paths

A line that is only a registry path starts (or continues) a `registry` block: `HKEY_…\Software\Adobe\Acrobat Reader\DC\Installer`, or the
`\Software\Policies\…` tail that follows an empty `Registry Path:` line. Segments may hold spaces when the extra words are capitalised
(`Acrobat Reader`); the last segment may not. A sentence that merely begins with a backslash (`\Windows is a folder …`) is not a path.

A hive name alone on a line (`HKEY_LOCAL_MACHINE`, `HKEY_CURRENT_USER`, `HKLM`, `HKCU`, `HKU`, `HKCR`; backticks tolerated) **continues** an open `registry` block. Adobe Acrobat writes the value of `Registry Hive:` on the
line below it (`Registry Hive:` / `HKEY_LOCAL_MACHINE` / `Registry Path:` / `\Software\Policies\…`), and before this rule the hive line closed the block, was coded as prose and the path opened a second block. A prose line
between two registry layouts (`For 64 bit:`) still ends the block, so the 32-bit and the 64-bit layout stay two blocks.

### 5.13 Lower-case SQL, SQL*Plus and Oracle Net (Oracle)

- A line starting with a **lower-case** `select`, `insert into`, `update`, `delete from`, `create`, `alter`, `drop`, `grant`, `revoke`, `truncate`,
  `merge` or `with` starts a `sql` block when the line ends in `;` or a `from`/`where`/`set`/`values`/`and`/`order by`/`group by`/`union`/`minus`/`join`
  line follows within 12 lines (the search stops at the next heading). `select the …` (article, pronoun, preposition after the keyword) is prose.
- **An open statement keeps its block open in a `shell` or `text` block too**: under `sqlplus connect as sysdba` (a `shell` block) or a `Listing 3` label (a `text` block), a line that starts with an upper-case
  `FROM`, `WHERE`, `AND`, `ORDER BY`, `GROUP BY`, `JOIN`, `HAVING`, … continues the block when the line before it starts a statement (`SELECT …`), is itself such a continuation, or ends in `,`
  and has no `;` yet; a line that ends in `.` or is a finding sentence does not. (The old output closed the fence after `SELECT table_name, tablespace_name` and left `FROM dba_tables` / `WHERE …` /
  `ORDER BY …;` as prose, 18 lines in Oracle 19c.)
- **Self-contained statements** need neither `;` nor a `from`/`where` line: `select … from <table>`, `update <t> set <c> =`, `insert into <t> (`/`values`/`select`
  and `delete from <t> [where …]` start a `sql` block when the line does not end in `.`, `,` or `:` and the next line is blank, a heading, the end of the text, a
  SQL continuation, a step marker or starts with a capital letter (a new sentence). A next line that starts lower-case and is not a SQL continuation
  (`that match.`) means the statement is a sentence fragment, so nothing is fenced. `select the rows from the table that match.`, `select a value from the list`
  and `update settings set to the default.` stay prose.
- SQL*Plus commands (`set linesize 130`, `set pagesize …`, `column x format a20`, `spool f.txt`, `connect as sysdba`, `describe t`) are `sql`.
- Inside a `sql` block a statement stays open until `;` or `/`: lower-case `from`/`where`/`and`/`or`/`order by`/`union`/`minus`/`inner join`, `[AND …]` optional
  clauses, `/`, T-SQL `If (` / `While (`, `FOR <KEYWORD>` (`FOR DATABASE_MIRRORING`), an elided `...` line, column lists and `(subquery)` lines all continue it.
  After a trailing `,` or `(` or a keyword the next line continues whatever its punctuation. A lone `or` / `and`, a line ending in `:`
  (`or the following SQL query:`), a parenthetical sentence, a `Reference: https://…` citation and a finding sentence end it.
- A statement typed after a `SQL>` prompt inside a `shell` block stays in that block over `FROM`/`WHERE`/`and …` lines.
- Oracle Net / `tnsnames.ora` lines such as `(DESCRIPTION=`, `(ADDRESS=(PROTOCOL=tcp)…)`, `(SOURCE =` are `text` data.
- cmd.exe `set JAVA_OPTIONS=…` (upper-case variable) is a `shell` command; `chopt` is a command; `FOR <KEYWORD>` endpoints stay in their statement.
- A `Label: value` line whose label contains a verb (`National Security System is defined as: …`) is a sentence, not data.
- A `Label: value` line is also a sentence when its **value** is an instruction or a paragraph: it ends in `.` and starts with a prose word (`Unix: Remove read/write/execute permissions from owner, group, and world.`,
  `Windows: Remove Groups/Users from the executable …`) or has 12 or more words with three or more stop words (`Creating the Key File: To encrypt tables with encryption keys …`, `Description: This value controls …`,
  `ERROR 1064 (42000): An error in SQL syntax is returned. The message …`). It no longer opens a block after a `:` lead-in or joins the block above it after a blank line. Labels in the known list (`Type`, `Value`, …)
  and short values (`Status: enabled.`, `Account lockout duration: 15 minutes.`) stay data.

### 5.14 Docker, curl, one-line loops and Python scripts

- `docker <subcommand> …` (`ps`, `inspect`, `info`, `swarm`, `node`, `run`, `cp`, `rm`, `secret`, `trust`, `login`, …), `dockerd`, `docker-compose`,
  `kubectl <word>` and `curl -…` / `curl https://…` are `shell` commands even without a `#`/`$` prompt. `docker is installed …` (not a subcommand) is prose.
- A one-line loop `for i in $(…); do …; done` (also `while`) is `shell`.
- `Add: curl -sk …` / `Remove: docker …` (a short capitalised label, a colon, then a docker/curl/kubectl command) is split: the label stays prose on its own line
  and the command is fenced.
- A Python script is one `python` block. It starts at an `import x` / `from x import y` line when Python code follows within 14 lines (`def`, `if …:`,
  `print(`, `os.…(`, `x = …`, …). Blank lines and `# comments` stay inside; it ends at a step marker (`2. Run the script …`), a heading or an unindented
  sentence ending in `.` or `:`.
- `nginx -T|-V|-t …`, `python3 -c …` / `python3 script.py`, and `vi $FILE` are `shell` commands without a prompt (`nginx is …`, `python is …` stay prose).
  `install` is a prose starter (`Install the ArcGIS Web Adaptor.`), but `install -m 755 …` with options is still a command.

### 5.15 Network-device CLI: open quotes, FortiOS and banner variants

- A command line that opens a **long double-quoted string** and does not close it (`# set buffer "You are accessing …`) keeps its block open,
  blank lines and indented paragraphs included, up to the line that closes the quote (and a following `#end`/`end`). The quote opens a long string only when
  it follows a space, `=` or `(` and 40+ characters come after it; `awk -F'"' …` or a stray trailing quote in sample output does not count. A heading or `---` always ends it.
- FortiOS configuration without a prompt stays one `shell` block: `config system global`, `set <option> <value>`, `unset`, `append`, `select`, `edit <x>`, `next`, `end`
  (a `set` line continues only under a `config`/`set`/`edit`/`next` line, and `set the …` is prose). `set admin-concurrent disable` (`set` + a hyphenated option)
  after an announcing line is `text` data.
- The DoD banner (5.11) also runs over paragraphs that have no leading `-` (`The USG routinely intercepts …`, `At any time, the USG may inspect …`,
  `Communications using, or data stored on …`, `This IS includes security measures …`, `Notwithstanding the above …`), and starts at
  `By using this IS (which includes any device attached to this IS), you consent to the following conditions:` when the opening paragraph is part of the step line.

### 5.16 XML configuration snippets (Apache Tomcat, Tanium)

A line that is **only markup** is data and goes in a `text` block: `<filter>`, `<filter-name>x</filter-name>`, `<Connector port="8443" />`,
`<Server port="-1" shutdown="SHUTDOWN">`, `</init-param>`, `<!-- note -->`, `<?xml …?>`. The line must start with `<` and end with `>`, and the text
outside the tags may be at most three words that do not end in `.`/`:`/`?`/`!` (`<Valve> elements must be nested.` ends in `.`, so it is prose).
Indented lines continue the block, as for any `text` block; a blank line followed by more markup keeps it open. The fence is `text`, not `xml`, like every
other data block.

A **tag glued to the end of a sentence** (`…fit your needs.<head>`, the XSLT lost the line break) is moved to its own line when the next line is markup, so the snippet starts with it. The
sentence needs at least three words and the tag must have no attributes; otherwise the text is left as it is (a deliberate text change, like splitting a command from its `Add:` label).

An element written over several lines starts its block at the **opening line**: a line that starts with `<Name`, carries an `attr=` and does not end in `>`
(`<Valve className="…"`) or has none at all (`<defaultProxy`, .NET 4.0), when the next line is an `attr=…` line (indented or not). The attribute lines and the closing `/>` follow it into the block.

### 5.17 Juniper Junos configuration

Junos lines are `text` data when they start (lower case) with a configuration verb followed by a **top-level hierarchy keyword**: `set|delete|deactivate|activate|protect|unprotect`
+ `system|security|interfaces|firewall|chassis|protocols|routing-options|policy-options|snmp|forwarding-options|class-of-service|vlans|ethernet-switching-options|switch-options|poe|virtual-chassis|services|groups|apply-groups|applications|access|accounting-options|event-options|multi-chassis|routing-instances|logical-systems|vmhost|smtp`,
`request system|security|chassis|vmhost …`, and the hierarchy header `[edit system login]` (which starts the block that holds the `class <name> {` stanza under it).
A line that ends in `.`, `!`, `?` or `:` is prose (`set system time to UTC.`). Unlike other data lines these are not rejected for having many stop words (5.18), because of
trailing comments such as `<<< Only if log level and severity are required`. A `-or-` line between two alternatives stays inside the block, like a lone `Or` in a `text` block.
Placeholders (`<file name>`) and `<<<` comments are left as written: nothing inside a fence is formatted.

**Relative commands.** When the front matter names Juniper or Junos, the hierarchy is given by the `[edit …]` header above the command, so the word after the verb is not a top-level
keyword (`set syslog host 10.1.58.2 any info`, `set filter RESTRICT_MGMT_ACCESS term ALLOW_SSH then accept`, `delete telnet`). In such a document any lower-case
`set|delete|deactivate|activate|annotate <word> …` line is data, unless the word is a prose word (`the`, `a`, `all`, `up`, `to`, …) or the line ends in `.`/`!`/`?`/`:`
(`set the timeout to the required value.`). Documents of other vendors keep the keyword list only. The `[edit …]` header and its commands share one block.

### 5.18 Anchored data lines (no stop-word test)

An ordinary data line is rejected as prose when it has four or more stop words. A line that starts with an unmistakable anchor skips that test and starts or continues a
`text` block: the Junos lines of 5.17; a **database prompt** `MariaDB> …`, `mysql> …`, `MariaDB [db]> …`, `DB2> …` (it needs no lead-in sentence ending in `:`; an indented continuation such as
`   VALUES (…)` stays in the block); a **timestamped log line** `2019-09-05 14:31:22 root[root] @ localhost [] ERROR 1064: …` (not when it ends in `.`/`!`/`?`);
the modprobe lines `install usb-storage /bin/true` and `blacklist usb-storage` (so a command's output line is no longer split off its shell block); and a
**banner assignment** `BANNER=You are accessing a U.S. Government (USG) Information System …`; a hyphenated **setting with a placeholder value**
(`ldap-server  <ip address of LDAP server>`, `ldap-2fa-cert-field <fieldName>`: lower-case key with at least one hyphen, then only a `<placeholder>`); a **`key=<placeholder>`** line whatever the placeholder says (`ssmc.inbound.hosts.allow=<comma separated list or range of hosts; cidr and range notations are supported>`: the stop words
inside the `<…>` do not make it prose); and an HPE 3PAR **`cli%` prompt** line
that the command rules do not already take (`cli% createsnmpuser <someusername>`: a `cli%` line with options (`-version 3 …`) is still a `shell` command, the others become `text` data, so the
old `shell`/`text` labels of the blocks that were already fenced do not change; a `cli%` line never ends a `text` block, so a run of `cli%` lines whose first line carries prose
(`cli% setauthparam -f ldap-type <type>  where type is MSAD, RHDS or OPEN.`) is one block, labelled by its first line); in a network-device document an HP/H3C **Comware prompt line**
(`<HP> clock datetime …`, `[HP] display local-user`, `[HP-isp-jitc] authentication login radius-scheme <name> local`: a `<name>` or `[name]` prompt, then a word that is not a prose
word such as `is`, `the`, `must`), under the same command-first check, so `<hostname> is the name of the switch.` stays prose. A command and the output that follows it after a blank
line share one block, as for any data block. The word `MariaDB`, `install` or a date in a sentence is not an anchor.

### 5.19 Network-device documents (Aruba AOS, Cisco-style CLI)

Only in a document the formatter takes for a network device (the front matter names the device; fences are `cisco-ios`):

- **Submode `set` lines continue the CLI block**: an all-lower-case `set <word> …` line (at most seven words, no stop word, no final `.`/`:`/`?`/`!`) after a command stays in the
  open block, as in `crypto dynamic-map <name> <priority>` / `version v2` / `set pfs group20` / `set transform-set default-gcm256` (it used to end the block, and the next
  hyphenated `set` line then opened a stray `text` block). `set the timeout to the required value.` still ends it.
- **A numbered step that is only a command** is one code span instead of one span per placeholder: `1. crypto pki csr ec curve_name … common_name <common_name> country <US> …`
  becomes ``1. `crypto pki csr … <email>` `` (number outside, trailing line-break spaces kept). It needs at least two `<placeholders>`, four or more tokens, a lower-case first word and no stop
  word among the whitespace-separated tokens (`state_or_province` is one token, so its `or` does not count). A step with a sentence (`… in the Server Group <server group name> box.`)
  gets the normal rule: only `<server group name>` is code.
- A multi-line device banner (`banner motd #` … text …) stays in the CLI block even when the vendor leaves out the closing `#` (5.10).

### 5.20 Root prompt without a space, and two-column output rows

- **`#cmd` without a space** (IBM AIX, Tomcat): `#sysdumpdev -d  <directory>`, `#aclget <system_log_file>`, `#cut -d : -f 6 /etc/passwd | xargs -n1 ls -ld | more`, `#grep -i -- 'x' /etc/…`
  are root-prompt commands (`shell`). The word after `#` must be lower case and be followed by an option (`-d`), a `<placeholder>`, a path, bold text (`**Primary dump device**`) or a
  pipe; `#this is a comment`, `#1 priority` and `#include stdio` stay as they are (a `# cmd` with the space is the older rule). C preprocessor directives are excluded by name even when an option-like
  argument follows (`#include <stdio.h>`, `#import <Foundation/Foundation.h>`, `#define`, `#undef`, `#ifdef`, `#ifndef`, `#elif`, `#endif`, `#pragma`, `#error`, `#warning`, `#region`, `#endregion`): the `<…>` branch
  used to label them `shell`. In the Tomcat output nine blocks the old script had labelled `text` (`#grep …`, `#auditctl -R <rulesfile>`, `#augenrules --load`) are `shell`; the Tomcat STIG was re-checked
  and all nine are root-prompt commands in numbered steps, so the label is kept and the rule is not restricted further.
- **Two-column output rows**: a line `label<2+ spaces>value` (label up to about five words, value up to three words, no sentence punctuation) directly after another row of that shape continues the open
  block, even if the line on its own reads like a fragment (`type of dump         fw-assisted` after `dump compression     ON`). Without a previous row it is not accepted, so the rule
  only completes a table that the other rules already started.

### 5.21 IBM DB2 shapes

- `$db2 get dbm cfg`, `$db2audit describe`, `$db2set -all` (a `$` prompt with no space, indented or not) are anchored data and keep the `text` label the old output gave them; the
  `$db2inst1@potserver:~/ssl> gsk8capicmd_64 …` form (`user@host:path>` prompt) is anchored data too. Prose such as `$value is not set …` or `Pay $5` is not touched.
- **`Key : value` output** (a space before the colon; `Install Path : /opt/ibm/db2/V10.5`) directly under its command stays in that command's block even though `Install` is a prose starter. A colon
  without the space (`Install Path: the directory …`) is prose as before. The key may end in a period (`flags.       : fpu vme de .... nx pdpe1gb rdtscp...`), and a row that ends in an
  elision (`...` or `…`) still joins its command's block; any other row ending in `.`, `?` or `!` is prose.
- A SQL procedure keeps going through `ELSEIF (…)` (as for `IF (…)` and `WHILE (…)`): `IF … THEN … ELSEIF … THEN … END IF; END @` is one `sql` block.

### 5.22 IBM z/OS (JCL, ACF2, JES2)

All of these are `text` blocks (z/OS statements are neither shell nor SQL) and are anchored: they skip the stop-word test. Command rules come first, so `SET CONTROL(GSO)`, `SET R(OPR)` and
`SHOW CLASMAP` keep their `sql` label and are never pulled into a neighbouring `text` block.

- **JCL**: `//NAME JOB|EXEC|DD|PROC|PEND|SET|OUTPUT|INCLUDE|JCLLIB|IF|ELSE|ENDIF|CNTL|ENDCNTL|XMIT …`, unnamed `//DD …` / `// DD …`, `//*` comments (a lone `//*` too) and continuation lines of the
  form `//DSN=SYS1.PARMLIB(JES2PARM)` / `//PARM='/ -d'`. The line has to start with `//`; prose that merely mentions `//SYSIN` is not touched.
- **ACF2/MVS commands on a line of their own**: `F ACF2,REBUILD(PGM)`, `COMPILE '…' STORE`, `Set RESOURCE(SPL)` / `SET CONTROL(…)` (any case, only with a parenthesised operand), `List like(…)` /
  `LIST LIKE (-)` (with an optional `{comment}`), `LIST PSWD` (`LIST` plus one upper-case word).
- **Keyword lines**: a line made only of upper-case keywords, `KEY(value)` groups (nested parentheses allowed, the value may hold lower case and spaces) and `KEY=VALUE` pairs, with at least one
  group or pair: `VOLMASK(-)`, `$KEY(S3V)`, `DFTLID() INHERIT NODEMASK(-) ENCRYPT VALIN(YES) NOVALOUT`, `FIPSMODE(YES,FAIL(YES))`, `AUDITKEYLIFECKDS (TOKEN(YES),LABEL(YES)).`,
  `JOBCLASS(*) ACCT=NO, /* comment */`. Also allowed: a leading `- `, a Title Case `Label:` prefix (`All Systems: PROCESS(ACF2) …`) and `/* … */` comments. Upper-case function words
  (`AND OR THE IS NOT TO …`), any lower-case word outside parentheses, or a token with `/` make the line prose (`UID(0) is assigned only to …`, `SERVICE(READ) AND/OR …`). A rule header
  (`$KEY(…) TYPE(…)`, `$MEMBER(…)`, `$PREFIX(…)`) therefore opens the block together with the `UID(…)` / `- UID(*) PREVENT` lines below it instead of being left outside.
- **Resource and data set names on their own line**: `STGADMIN.IDC.DCOLLECT`, `localnodeid.JES2.$TRCLOG.taskid.-.JESTRACE`, `localnodeid.+MASTER+.SYSLOG.jobid.-.SYSLOG or` (qualifiers upper case with
  `$ # @ * % + -`, or short lower-case placeholders; at least three capitals somewhere; a trailing ` or` allowed). A name with an inner dot is enough; a name whose only dot is the trailing one
  (`IEAABD.`) needs a neighbouring line of the same kind, because a lone `NONE.` or `OK.` is prose. Such a line also continues an open `text` block.
- **`Parameter Keyword Value` table** (BPXPRMxx): the header starts a block when an upper-case `KEYWORD value` row follows, and the rows stay in it across the blank line. The first prose row
  (`USERIDALIASTABLE will not be specified.`) ends the block. A lead-in such as "as follows:" is an announced-output lead-in and runs the block to the next blank line (5.3); the vendor wording
  ("… to conform to the specifications below:") is not.
- Keyword lines never take SQL clause leftovers: the exclusion list also holds `DEFAULT NULL PRIMARY KEY REFERENCES CHECK CONSTRAINT FROM WHERE SELECT TABLE COLUMN UNIQUE INDEX ELSE WHEN THEN END CASE JOIN GROUP ORDER HAVING UNION VALUES INTO`
  (`DEFAULT SYSUTCDATETIME(),` and `ELSE CAST(x AS nvarchar)` are SQL, not ACF2).
- A sentence that opens with a code span (`` `BPX.SMF` - READ access only when documented. …``) still counts as a sentence (`_looks_like_sentence` looks past leading backticks); without that the second pass fenced it as announced output
  once the data set name had been coded.
- Data set names in prose are inline code (6.4). Not coded: bare two-word TSO commands (`ISRDDN APF`); see section 11.

### 5.23 Nutanix Acropolis (SaltStack and the Nutanix command lines)

- `salt-call`, `ncli`, `acli`, `nuclei`, `allssh` and `hostssh` are strong command names (`_CMD_STRONG`), so a bare line such as `salt-call state.sls security/CVM/shellCVM` or
  `ncli rsyslog-config add-server name=[alias_of_central_host] … relp-enabled=yes|no;` after "… using the following command." is a `shell` block without a `$` prompt (10 and 1 blocks in the
  Acropolis OS STIG). Only the unambiguous names are listed: `salt` alone is an English word and stays out (`The salt used for hashing …` is prose, as is `Use the ncli utility …`).
- `$ ncli cluster get-cvm-security-config` followed by `Enable Aide               : true` keeps the output row inside the block (5.21, `Key : value`); the given Acropolis OS file left the row outside.
- The Acropolis AS STIG (36 fences) is reproduced exactly; neither Acropolis file contains the inline `python -c …` step (it is in the AOS 5.20 OS STIG, 6.4) or the `--password (or -p)` option text (MariaDB, 6.4).

### 5.24 `key -- meaning` legends

A run of **three or more** lines of the form `key -- meaning` starts a `text` block: the key is one character (`r -- SELECT (read)`, `* -- grant option for preceding privilege`), a word of 2–10 letters
(`arwdDxt -- ALL PRIVILEGES`), `word=…` (`rolename=xxxx -- privileges granted to a role`), `=…` or `/…` (`/yyyy -- role that granted this privilege`). Inside an open `text` block a legend line continues it; after a blank
line only the strict keys continue (one character, or containing `=` or `/`), so a prose line such as `Note -- the keys are case sensitive.` after the legend stays prose. One or two such lines on their own are prose, and an
em-dash sentence (`This applies -- as stated -- to all hosts.`) never matches. (Postgres `\dp` privilege key: 16 lines in one block instead of fragments.)

### 5.25 Numbered command steps (Unix) and `ls -l` listings

- **A numbered step that is only a Unix command** is one code span, like the network rule in 5.19: `2. augenrules --load` becomes ``2. `augenrules --load` ``, `1. sudo cp /usr/share/audit/sample-rules/10-base-config.rules … /etc/audit/rules.d/`
  one span instead of a span per path. The step has to start with a strong command name (`_CMD_STRONG`, optionally after `sudo`), carry at least one option, path, `=` value or `<placeholder>`, contain no stop word
  (`2. cat the file /etc/passwd to review it` is prose) and not end in `.`, `:`, `;` or `,`. A step with no option or path (`2. systemctl restart auditd`) and a step that does not start with the command
  (`2. Run augenrules --load as root`) are left to the inline rules; spans an older script put round single paths collapse into the one span. Commands that are also English words (`find`) are not strong names.
- **`ls -l` / `ls -la` output** is data without a command in front of it: a line made of a mode string (`drwx------.`, `-rw-r-----+`, `crw-rw-rw-`; an SELinux dot, `+` or `@` allowed), link count, owner, group, size (or
  `major, minor`), `Mon dd` and a time or year, then the name, and the line `total 4512`. Both are anchored `text` lines, so a listing that follows its command stays in that command's block and one without a command gets its own.
  `total 4512 files were found in the folder.` and `The mode drwxr-xr-x. is required.` are prose.

## 11. Known limitations

- Detection is heuristic. Real STIG wording varies, so expect an occasional miss; each fix should cover a category.
- All data blocks use `text` (no `ini`, `conf` or `json` sub-types).
- A one-item list (`Administrators`) becomes a one-line `text` block.
- Network mode is verified on Cisco IOS XR (RTR, NDM) and, for its GUI-heavy text, Palo Alto ALG. Other vendors (IOS, NX-OS,
  Junos, F5, Arista, and Palo Alto CLI-heavy STIGs) are not yet verified; expect new patterns.
- Vendor quote typos (unbalanced quotes such as `complete the"Alarm Rate","Activate Rate"`) produce odd bold; the source text is not corrected.
- Windows 11 and Ubuntu 24.04 were evaluated from already-formatted files that were reverse-engineered to
  approximate raw text; regenerate from the XCCDF to confirm. The Cisco files were real raw input.
- In network STIGs a lower-case line is assumed to be CLI; a lower-case prose fragment would be fenced.
- `CLI_ROOTS` is ONTAP-specific and only active in NetApp/ONTAP documents; other CLI products (Dell, Brocade, VMware, …)
  need their own keyword and root list. The NetApp ONTAP STIG was real raw input (small: 29 rules).
- Vendor typos are not corrected.
- FortiGate NDM V1R6 and ForeScout CounterACT NDM V1R2 were checked on already-formatted files. In the corrected FortiGate file the newly fenced lines have bold
  turned back into `"…"` and backticks removed (best effort), as for Docker.
- ArcGIS Server 10.3 V2R1 and Red Hat Ansible Automation Controller V2R4 were checked on already-formatted files. ArcGIS paths with a bracket
  placeholder are now code everywhere (6.4): `**[C:\…]**` from the XSLT becomes `` [`C:\…`] ``. A bracketed path that starts with `/…` outside the known Unix roots is not recognised.
- Apache Tomcat 9 V3R5 and Tanium 7.x V2R3 were checked on already-formatted files (fences stripped, blocks re-detected). In Tomcat the old script had turned the quoted
  attribute values of XML into bold (`className=**org.apache…**`, `port=**-1**`): in the *corrected* file the elements it changed have `=**x**` put back to `="x"`
  (best effort); other bold the old script made inside vendor text (`**debug**`, `**0****change the**debug**`) is vendor-garbled and kept. Tanium's two
  one-paragraph DoD banners are fenced by 5.11.
- Juniper EX NDM V2R5: the old output fenced the `[edit …]` stanzas but left the `set …` lines as prose (and old-script backticks/bold in a few of them: `/var`, `**PSK**`).
  In the *corrected* file the newly fenced lines lose the backticks and `**PSK**` goes back to `"PSK"` (best effort; the other 94 original blocks are kept as they were,
  except that a `[edit …]` header now sits inside its block). DBN-6300 NDM, Ivanti MI Core MDM V3R1, Ivanti Policy Secure NAC V1R1, Adobe Acrobat Pro DC V2R1,
  IBM MaaS360 V1R2 and Infoblox 7.x DNS V2R2 needed no rule changes (stripped and re-run, output identical).
- MariaDB Enterprise 10.x V2R6: 124 of the 365 `MariaDB>` lines were unfenced (no `:` lead-in, or under a `#### Roles Example N` sub-heading): 5.18 and the sub-heading rule in 4
  fence them (69 new blocks). In the *corrected* file the newly fenced lines lose old-script backticks, and JSON keys the old script had made bold (`**connect_event**`) get
  their quotes back (`"connect_event"`; 136 lines). Nutanix AOS 5.20 V1R2 needs no corrected file (the only change was the modprobe output line, which now stays in
  its block). RB NetIM OS V1R1 and Xylok 20.x V1R2 differ only in inline code (`<audit_tool_name>`, `-k <keyname>`, `<username>`, a URL with a placeholder, the `BANNER=` block).
  Zebra Android 14 COBO V1R3 is unchanged.
- Microsoft Edge V2R5 (uploaded twice, identical), Intune MDM V1R2 and Defender for Endpoint V1R2 reproduce their originals (Intune and Defender have no registry text; Edge: only the
  registry wording below). Microsoft .NET Framework 4.0 V2R9: XML snippets (`<channels>`, `<serverProviders>`, `<link …>`, `<loadFromRemoteSources …>`) are fenced by 5.16 and
  `<channels>`, `<link>`, `<etwEnable … />` in prose are code; the old-script bold in them (`ref=**http server** port=**443**`) is put back to `ref="http server" port="443"` in the corrected
  file. Two snippets separated by one blank line share a block (5.16). Office 365 ProPlus V3R5, Edge and Tanium: quoted/bold registry value names and types are code (6.4);
  Tanium's corrected file was regenerated for it.
- HPE Aruba Networking AOS NDM V1R2 and VPN V1R2 (144 source fences each): corrected files carry the merged CLI blocks of 5.19 and `<server group name>`-style placeholders as code; the old output
  split one `crypto dynamic-map` configuration into three blocks and left some lines between them as prose. The NDM DoD banner now sits inside its `banner motd #` block instead of a
  separate `text` fence (5.10).
- Jamf Pro 10.x EMM V3R2: the login-page HTML (`<head><style>…</style></head><body>…</body>`) is a `text` block that now begins at `<head>`; `<DatabasePassword>`, `</div>`, `<body>` in prose are
  code. The old script had turned the attributes of `<input type="submit" …/>` into `**<input type=**submit**class=**button**value=**log in**/>**` (spaces and quotes gone); the
  corrected file rebuilds `<input type="submit" class="button" value="log in"/>` for that one line (best effort). Juniper Router NDM V3R2 (168 source fences): 108 relative `set`/`delete`
  lines under `[edit …]` headers are fenced (5.17); in the corrected file `**(system syslog)**` becomes `"(system syslog)"` and `…/configs**password**xxxxxxxx"` becomes
  `"…/configs" password "xxxxxxxx"` (best effort). Juniper EX NDM V2R5 is unchanged by the relative-command mode.
- HPE 3PAR StoreServ 3.3.x V2R2 (198 source fences): ten `cli% …` lines stood alone in prose (no `:` lead-in, no options), and the `ldap-server <ip address of LDAP server>` output lines of
  `showauthparam` were prose with `<…>` now coded; both are blocks in the corrected file (34 changed lines). CA API Gateway ALG V1R3 (GUI only), Jamf Pro, Aruba, Juniper Router,
  Edge, Office, .NET and the other STIGs of this series are listed above.
- HP FlexFabric Switch NDM V1R5 (398 source fences): 80 of 327 Comware prompt lines were unfenced (`<HP> clock datetime …`, `[HP] domain <domain name>`, …) and `<HP>`/`<domain name>` in them were
  coded one by one; they are blocks now, and several command/output pairs that the old output split by a blank line are one block (116 changed lines in the corrected file).
- HPE 3PAR SSMC WS V2R1 (70 source fences): `/ssmc/conf/security_config.properties` was plain text in six steps (the `/ssmc` root is not one of the known roots), and the
  `ssmc.inbound.hosts.allow=<comma separated list …>` lines were prose; paths are code and the two property lines a `text` block (18 changed lines in the corrected file).
- HPE Alletra Storage ArcusOS NDM V1R1 (114 source fences): the only difference is the `setauthparam` run above: the old output left its first line (with the trailing `where type is …`) as
  prose and fenced the other four as `shell`; the corrected file has one `text` block for all five (2 changed lines).
- IBM AIX 7.x V3R4 (1,756 source fences): three differences only. (1) `-OR-` after a command now ends the block (the old output had it inside the fence): `chmod o-w <path>` /
  `-OR-` / prose. (2) The five `#sysdumpdev …`, `#aclget …`, `#cut …` lines (5.20) are `shell` blocks and the `sysdumpdev -l` output rows (6 of them with old-script backticks on paths) are one block with
  the command (the old output left the rows as prose); in the corrected file backticks are removed in newly fenced lines and `**Primary dump device**` is back to `"Primary dump device"`.
  (3) `<value>` in `Set maxpoll to <value>   <=16 by adding the maxpoll <value>.` and `-d <directory>` are code. Apache Tomcat 9 V3R5's corrected file was regenerated for the nine `text` → `shell` labels.
- IBM DB2 10.5 LUW V2R2 (590 source fences): 30 of 238 `DB2>` lines and 11 of 59 `$db2 …` lines were prose (with `<schema>`, `<role name>`, … now coded one by one), the procedure block was cut at
  `ELSEIF`, and `Install Path : …` left its `db2ls` block (5.21); no existing label changes, 98 changed lines in the corrected file (the sample `gsk8capicmd_64` line has `**mydbserver.kdb**` back to `"mydbserver.kdb"`).
- IBM DataPower NDM V1R2 (8 source fences, all banners/`text`): reproduces its original exactly. The only damage is one URL with a backtick inside it
  (`sftp://test@`xx.xx.x.xxx/LOGS/x/Week1.log`.` in a sentence): the formatter itself produced it (non-`http` URLs were not protected from the relative-path rule); the corrected file removes those
  two backticks and nothing else, and the script no longer creates them. The `xi52(config)# copy …` text is an example inside a sentence, so it stays prose.
- Infoblox NIOS 9.x V1R1 (6 source fences, banners): one changed line, `2. Query the Primary Name Server using either dig or nslookup 'dig @<Primary_IP> <ZONE> SOA' or nslookup '…'`,
  where each single-quoted command is now one code span (6.4).
- Ivanti Connect Secure NDM V2R3 (8 source fences, banners): only inline placeholders change (`<certAttr.altname.UPN>`, `userPrincipalName=<USER>`, `cn=<GROUPNAME>`, `<Internal Port>`, 16 changed lines in the corrected file).
- Oracle Database 19c V1R6 (446 source fences): `<DIAGNOSTIC_DEST>/diag`, `<option>`, `$ORACLE_HOME/lib`, `$ORACLE_HOME/network/admin`, `$ORACLE_HOME/ldap/admin/` are code and
  `<Oracle Home path>``/bin` is one span (6.4); 18 `FROM`/`WHERE`/`ORDER BY` lines that sat outside their blocks are inside (5.13), 7 fences that closed after the `SELECT` line are gone (50 changed lines
  in the corrected file). The inline `mkstore -wrl …` examples inside sentences stay prose.
- Docker Enterprise 2.x V2R2 and Dragos Platform 2.x V1R7 were checked on already-formatted files. An already-formatted file cannot show which characters the
  old script replaced: quoted words inside commands became bold or code (`grep -iv **ucp**`, `curl --cacert `ca.pem``). In the *corrected* files the newly
  fenced lines have bold turned back into `"…"` and backticks removed (best effort). Run the real XSLT output through the script for exact text.
- Oracle WebLogic 12c V2R2 and Oracle Database 12c V3R5 were checked on already-formatted files. Source `…` lines inside long SQL are kept as is; a SQL
  statement written entirely in lower case with no `;` and no FROM/WHERE line is recognised only in the self-contained shapes of 5.13 (`select … from t`, `update t set c =`,
  `insert into t …`, `delete from t`); other shapes (`create`/`alter` with no `;`) still need a `;` or a continuation line.
- Omnissa Horizon UAG V1R1 was checked on an already-formatted file (fences stripped, blocks re-detected); the four DoD banners in it are fenced by 5.11.
- Adobe Acrobat Reader DC V2R1 and Citrix Workspace App V1R3 were checked on already-formatted files. Citrix has no code content. In the Adobe
  file the stray opening quote in `"Configure the following registry value:` is source text and is kept.
- Apple macOS 26 V1R4 and visionOS 2 V1R2 were checked on already-formatted files (fences stripped, blocks re-detected). Lines such as
  `**policyAttributeCurrentTime**` (plist key names in bold) are left bold; only whole tags are code.
- Active Directory Domain V3R8 and Forest V3R2 were checked on files that were already formatted: the fences were stripped and the
  blocks re-detected. Block detection matched the earlier script everywhere except the gaps listed in the history table.
  Protocol names (`Kerberos`, `NTLM`) are prose and are not in `SERVICES`; only real service names are code.
- Container Platform SRG V2R3 (prose only, 9,400 lines) was verified: one formula block (`H0 = H(pwd, H(salt))`) and 12 inline changes. Quoted
  executables are bold (`**ping**`) except a few standalone commands (`ipconfig`), which are code; this is existing behaviour.
- Apple macOS 15 V1R5 (≈10,000 lines) and iOS/iPadOS 18 V2R1 were verified on real raw input. A GUI path whose last label is not in
  `GUI_LABELS` (`Settings > Bluetooth`) is only partly bold. `-Option` lines without a space after the dash are kept as data.
- VMware vSphere 8.0 VCSA UI V2R1 and PostgreSQL V2R2 were verified on real raw input (146 and 70 blocks, no unfenced data left).
  A `# comment` line followed by an rsyslog `input(`/`module(`/`template(` stanza, and the `# TYPE DATABASE USER …` pg_hba.conf
  header, start a `text` block, not a `shell` prompt block.
- Google Chrome V2R11 was verified on real raw input (45 policy listings). Policy names such as `RemoteAccessHostFirewallTraversal` are not
  formatted (no reliable shape rule); a wrapped `(ex. https://…)` line after a `Policy Value:` is kept in the block.
- MS SQL Server 2022 Instance V1R2 was verified on real raw input (≈1,100 content lines). A short list of single words after a
  sentence that ends in `.` (`sysadmin` / `dbcreator` role names) stays prose. Indented lines such as `Example: setspn …` stay
  inside the preceding command block.
- Solaris 11 SPARC V3R3 was verified on real raw input (≈300 KB, 0.2 s, idempotent). Not formatted: audit keywords such as `p_dir`
  in prose, `-The …` style bullets (kept as prose by design), and `Use the passwd -l command` style inline commands.
  Some command-like sentences with glued text (`pfedit` lines inside prose) are left alone.

- An interpreter one-liner written inline is code (6.4), but only `python`/`python3`/`perl`/`ruby` with `-c`/`-e` and a quoted program; any other command written inside a sentence stays prose.
  A stray `"` before a backtick from the old script
  (`"`/usr/lib/tmpfiles.d/systemd.conf" file`, RB NetIM) is vendor/old-script damage and is kept.

- **Scripts, banners and options (5.8, 6.4) regression**: the ten given files re-run with their fences stripped against the previous script: eight are byte-identical; MariaDB 10.x changes 8 lines (one script block, three prose lines), MariaDB Server 14 (one script block, six `(mariadb -u root -p)` lines) and Azure SQL 6 fence lines (two scripts). A fuzz of 6,000 windows differed 60 times, each window holding a `#!`, `###`, `#####`, `--option` or `(mariadb -u …)` line.

- **Postgres**: `# %a = application name` comment lines of `postgresql.conf` are `shell` blocks, because every `# …` line is a root prompt (5.2); the highlighter shows them as comments either way. A rule heading of level 3 that is not followed by a `#### ` heading would be taken for a vendor sub-heading (not seen in the 12 STIGs).

- **z/OS ACF2 (5.22) regression**: the fenced z/OS file, re-run with its fences stripped, reproduced itself exactly before the change; after it, no block changed language (block-level old/new comparison), 20 text blocks grew or were added (fence pairs 435 → 460), and every other line of vendor text is unchanged. Broad rules here (keyword lines, resource names) can only be diffed against this one z/OS STIG.

- **z/OS (ACF2)**: resource patterns with a lower-case qualifier (`MVS.MCSOPER.userid`, `localnodeid.JES2.…`) and a resource prefix with its trailing dot inside a sentence (`IEAABD.DMPAUTH. READ access …`, the dot stays outside the span) are not coded; a bare two-word TSO command line
  (`ISRDDN APF`) and `KEYWORD(value) Description sentence` definitions (`SYS(DETAIL) Controls the level of detail recorded.`) are prose too. ACF2 commands in `text` blocks keep the label the
  surrounding block rules give them: the ones that start with an SQL keyword (`SET`, `SHOW`, `INSERT`) are `sql`, the others (`F ACF2,…`, `COMPILE …`, `LIST …`) are `text`.

- **Restoring old-script bold in corrected files** (only inside lines that are newly fenced): backticks are removed; `"**x**"` becomes `"x"`; the `**` markers are then paired one after the other, as Markdown
  does, and each pair becomes `"x"`, except that a pair wedged directly between two letters or digits (`…/configs**password**xxxxxxxx"`) becomes `" x "`, because the old script ate the quoted spaces there.
  Pairing by a regex instead of in sequence took the gap between two adjacent bold spans (`**string 1** **string 2**`, `**connect_event**:**CONNECT**`) for a bold span and added spaces; that
  version was caught when the Juniper EX file was re-run, and the IBM DB2 corrected file (which had `-db "mydbserver.kdb"  -pw  "password"` with double spaces) was regenerated.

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
| `Allow traffic within the same zone` fenced as `cisco-ios` (Palo Alto) | Short capitalised list item after a `:` line looked like data; Palo Alto is not Cisco | Prose-list-item guard; `cisco-ios` only for IOS-style documents |
| `Detailed Tracking >> …` row lost its block after that guard | Guard misread a data row | Rows with an arrow are exempt |
| `Zone Protection` / `Decryption` not bold at the end of a menu path | Only known labels and middle pieces were bolded | First/last capitalised labels next to an arrow are bolded |
| `value is > 5` rewritten as `>> 5` | Any ` > ` was treated as navigation | An arrow followed by a number is left alone |
| Indented column header left out of output block | `Verify   Syslog` looked like prose | Indented line after announced output is data |
| Solaris `svcs …`, `pfedit …` lines left as prose | Commands that normally follow a `# ` prompt had no prompt and were not in the command list | Solaris tools added to the strong-command list; weak words (`profiles`, `roles`, `projects`) need arguments |
| Shell script cut into fragments (`set - $x`, `for t in … \\`) | `for`, `if`, `set` are prose starters and ended the block | Compound script lines continue a command block |
| `or a shorter time interval, this is a finding.` swallowed into an output block | Short lower-case line after announced output | A `… is/not a finding` sentence ends a data block |
| `If ` and `Insert the line` kept inside a command block | A single-word prose starter did not match (needs trailing space); `insert` was not a prose starter | Prose test accepts a lone starter; editing verbs (`insert`, `append`, `replace`, …) added |
| `or` between two commands inside one `shell` block | Short non-prose line directly under a command is treated as output | Lone `or`/`and` ends a command block |
| `pkg list: no packages matching …` became a command | `pkg` added as a command word | Command word followed by a word ending in `:` is output |
| `block in log all`, `set noexec_user_stack=1`, `audit condition = auditing`, `server [ntpserver]`, `#LOCK_AFTER_RETRIES` left as prose | No data rule for these shapes | Narrow data rules (5.2) |
| SQL statements cut into fragments (column lists, `FROM`, `inner join`, `and …`) | `_sql_continues` only accepted indented lines and upper-case keywords | Open-statement rule (5.7) |
| `SELECT` alone on a line, `RECONFIGURE;`, `sp_configure …;`, `Print @@version` not recognised as SQL | Single-token or non-keyword starts | Bare `SELECT`, `RECONFIGURE`, `DBCC`, `sp_`/`xp_` calls and `PRINT @…` start a `sql` block |
| `sl "C:\path"` left as prose | PowerShell alias not recognised | `sl <arg>` is PowerShell |
| `Launch "Registry Editor"` fenced as data after `Option 1:` | `launch` was not a prose starter | `launch`, `browse` added |
| Chrome `Policy Path:` only partly bold (`**Computer Configuration**\\Administrative…`) | Known labels were bolded one by one | Whole path after `Policy Path:` is one bold span |
| `- Policy Value: Must be set to …` left outside the listing | Bullet that is a full sentence stays prose | `Policy Name/State/Value` bullets are always data; labels added to known definition labels |
| `chrome://policy` not code | Only `http(s)` URLs were recognised (and skipped) | `chrome://`, `edge://`, `about://` pages are inline code |
| rsyslog stanza (`# comment` + `input(type="imfile" …)`) and pg_hba.conf header fenced as `shell` | A line starting `# ` is read as a root prompt | A `# ` line followed by an rsyslog stanza, or the `# TYPE DATABASE USER` header, starts a `text` block |
| Single-word output (`on`) left as prose after `SHOW logging_collector;` | The Solaris round made a lone prose-starter word prose (`on`) | Only never-a-value words (`If`, `Note`, `Then`, …) are prose on their own |
| Apple iOS STIG fenced as `cisco-ios` | `iOS` in the front matter looked like Cisco IOS | `apple`/`ipados`/`macos` documents are never network documents |
| macOS scripts cut into fragments; loop lines left unfenced and inline-formatted (`**$file**`, `` `/bin/mv` ``) | Loop keywords are prose starters; assignments were `text`; no heredoc tracking | Rules in 5.8 |
| `/bin/chmod 644 …`, `/usr/bin/profiles …` left as prose or fenced as `text` | Absolute-path commands were only recognised with an option flag | Absolute-path program followed by an argument is shell (prose verbs excluded) |
| `[source,bash]`, `----`, `[IMPORTANT]`, `====` fenced as text | AsciiDoc markup left in the XCCDF text | AsciiDoc source blocks become fences; admonition markers are not data |
| `- Transmits … servers;` and `(Settings > Bluetooth)` fenced as data | Short bullet / short parenthetical after a `:` line | Semicolon bullets and parenthesised GUI paths are prose |
| `**ping,**`, `**2,**`, `**Automatic.**` (punctuation inside the bold span) | Quoted text was bolded exactly as quoted | Trailing `,;.` of a ≤3-word quoted span is moved outside the span (6.3b) |
| AD Forest: `Change schema master` … `Special permissions` left outside the `Schema Admins:` listing | The block closed at the first verb-led entry (`Change`) | Label-list rule (5.9) |
| AD Domain: `Type (external, forest, or realm)` … trust documentation list and `Enterprise Admins (Users node)` lists unfenced | First entry starts with a prose word / no announcing colon | Announced runs of 3 and unannounced runs of 4 label-like lines are data (5.9) |
| `PrimaryGroupID 515 = Domain computers (excludes DCs)` left above its key/value block | Number between name and `=` did not match | Legend-line data rule (5.9) |
| `(The 7th character controls anonymous access.)` inside a data block | Short parenthetical looked like data | Whole-line parenthetical sentence ends the block |
| `dsquery` plain in prose | Not in `EXECUTABLES` | `dsquery`, `dsget`, `dsacls`, `dsmod`, `dsrm`, `dsadd`, `dsmove`, `nltest`, `w32tm` added |
| `Select the Add button.` / `Click the Cancel buttons` not bold while others were | Only some UI names came bold from the XSLT | UI element rule (6.3c) |
| `Kerberos` / `NTLM` coded in prose ("issues with `Kerberos`") | Protocol names were in `SERVICES`, which is always code | Removed from `SERVICES`; protocols are not code |
| Plist tags in prose (`**<key>allowCloudBackup</key> <false/>**`, `a <dict> section`) bold or bare, so a renderer hides the tags | Tags were bolded from the XSLT quotes or left raw | Plist tags are inline code (6.3d) |
| macOS 26: `  ====` and the next paragraph swallowed into the `CURRENT_USER=…` shell block | Indented lines always continue a command block | `====` / `[NOTE]` end any block (5.10) |
| macOS 26: `bannerText="You are accessing …"` banner left unfenced | Quote left open over several paragraphs | Open-quote assignment becomes one `shell` block with its command (5.10) |
| DoD banner text left as prose (macOS 26 V-277039, macOS 15, iOS, visionOS, Solaris) | Required-verbatim text had no rule | Banner is a literal `text` block (5.11) |
| Adobe: `` `HKEY_…\Acrobat` Reader\DC\… `` (path split at the space) | Registry path pattern stopped at the first space | Spaces allowed in a middle segment (5.12 / 6.x) |
| Adobe: `Registry Path:` with the path on the next line closed the block; path-only lines fenced as `text` | A line starting with `\` or a bare `HKEY_…\…` was not registry | Bare registry path lines are registry (5.12) |
| Adobe: `the value for bProtectedMode` plain while `REG_DWORD` was code | No rule for value names in prose | `value for <Name>` → code |
| UAG: `- Click "Add", then click "Save".` fenced as text; a bullet list fenced except its last item | Short sentence bullets (under 6 words) counted as data | Instruction-verb and sentence bullets are prose |
| UAG: `TLS_ECDHE_RSA_…` plain in prose, long cipher list unfenced | No rule for cipher-suite names; many commas rejected the list | Cipher names are code; space-free comma lists are data |
| Oracle DB: lower-case `select … from … where …` queries left as prose or cut after the first line | SQL starts were upper-case only; continuation needed upper-case keywords | Lower-case SQL start and open-statement continuation (5.13) |
| Oracle DB: `set linesize`, `column x format`, `spool` and `/` not SQL | No SQL*Plus support | SQL*Plus commands are `sql` (5.13) |
| Oracle DB: `(DESCRIPTION=`, `(ADDRESS=…` tnsnames entries unfenced | No Oracle Net rule | `(NAME=` lines are data (5.13) |
| Oracle DB: `SQL> SELECT …` then `FROM v$…` cut out of the `shell` block | Prose-starter keyword ended the block | SQL statement after `SQL>` stays open (5.13) |
| Oracle DB: `or the following SQL query:` swallowed into the SQL block; `National Security System is defined as:` swallowed into a data block | `or` counted as SQL continuation; label with a verb counted as a definition | Lines ending in `:` and verb-labels end the block (5.13) |
| WebLogic: `set JAVA_OPTIONS=…` (cmd.exe) left as prose with broken inline code | Upper-case `set VAR=` not a command | Windows `set VAR=…` is `shell` (5.13) |
| SQL Server: `FOR LOGON`, `FOR DATABASE_MIRRORING`, `If (…)` cut out of the trigger / endpoint statement | `FOR` and T-SQL `If` not continuations | `FOR <KEYWORD>`, `If (`/`While (` and `...` continue a statement (5.13) |
| Docker: 22 `docker …` commands fenced as `text`; others (`docker swarm unlock-key`, `docker node ls …`) and `curl …` left as prose | `docker`/`curl` were not recognised without a prompt | `docker`/`kubectl`/`curl` command rule (5.14) |
| Docker: `for i in $(docker ps -qa); do …; done` left as prose | Loop rule needed a line ending in `; do` | One-line loop rule (5.14) |
| Docker: `Add: curl …` / `Remove: curl …` bold-corrupted prose | Label + command on one line | Label stays prose, command is fenced (5.14) |
| Dragos: an 85-line Python script cut into text/shell fragments with bold/backticks inside | No Python support; `for`/`if`/`print` lines are prose starters | `python` block to the next step marker (5.14) |
| Ansible: `nginx -T … | grep …`, `sudo python3 -c '…'`, `vi $NGINXCONF` left as prose with bold/code inside the command; several `nginx` commands fenced as `text` | These commands were not recognised without a prompt | nginx/python/vi command rule (5.14) |
| ArcGIS: `Install the **ArcGIS Web Adaptor**.` fenced as data after a colon line | `install` was not a prose starter | `install` is a prose starter (a command with options is still a command) |
| FortiGate: `# set buffer "You are accessing …` closed after one line; the indented banner paragraphs and `#end` left outside | Open quote not tracked | Open long-quote tracking (5.15) |
| FortiGate: `config system global` / `set …` / `end` cut into shell block + prose + shell block | `set` is a prose starter | FortiOS config lines continue a config block (5.15) |
| FortiGate: CLI banner partly fenced (2 lines); event list cut at 13 lines | Banner paragraphs without `-`; list stopped at a verb-led entry | Banner variants; label-list rule (5.9) |
| FortiGate: `set admin-concurrent disable` left as prose under "Check the output of the following lines:" | `set` prose starter | `set <hyphenated-option> …` is data |
| ForeScout: `By using this IS …` banner inside a step left unfenced | Opening paragraph is part of the step line | Banner may start at `By using this IS …` |
| Solaris/macOS regression caught while adding the open-quote rule (a stray `"` swallowed following prose) | Any odd quote opened a block | Only a long string after a space/`=`/`(` opens it |
| ArcGIS: bracket paths bold in some lines (`**[C:\…]**`) and code in others | Bold came from the XSLT and the path rule skipped bold spans | Bracketed paths (`[C:\…]`, `[<ARCGIS_HOME>\…]`) are code everywhere (6.4) |
| Short DoD banner (one sentence) left as prose or bold | Banner rule needed a following `By using this IS` / `-` line | Complete opening sentence on its own line is fenced as `text` (5.11) |
| `value for xpoweredBy` coded in a non-registry check | `value for <Name>` rule was not registry-specific | Needs registry context in the line or earlier in the section (6.4) |
| Lower-case `select … from t` with no `;`, `where` or blank line left as prose | Start needed a terminator or a FROM/WHERE line | Self-contained statement shapes accepted (5.13); the look-ahead now stops at a heading instead of giving up, so the first pass equals the second |
| Tomcat: `<Valve>`, `<Context>`, `<Host><Context>`, `<Connector/>` plain in prose (hidden as HTML by a renderer); `<Valve className=**…** .../>` bold-corrupted | No rule for XML elements; quoted attribute values were bolded | XML elements and placeholders are inline code (6.4); a quoted value inside a tag stays inside the span |
| Tomcat: `<filter>…</filter>` web.xml snippet and one-line `<Server port=… >`, `<Host …>`, `<Connector … />` left as prose | Only plist tags were known markup | Markup-only lines are `text` data (5.16) |
| Tomcat: `$CATALINA_BASE/logs`, `$CATALINA_HOME/bin` plain | Two regexes shared the name `_ENV_PATH_RE` (`$VAR/path` and `%VAR%\path`); the second shadowed the first, so the `$VAR` rule never ran | Renamed `_ENVVAR_PATH_RE`; `<PLACEHOLDER>` segments, a closing `/` and a bare `$JAVA_HOME` supported (6.4) |
| Tanium: `**<drive>:\Program Files\…\http\**` bold and `regedit <enter>` hiding `<enter>` | Placeholder drive was neither a Windows path nor a known tag | Placeholder-led paths and generic tags are code (6.4) |
| Tanium: whole DoD banner on one line (`"You are accessing … See User Agreement for details."`) unfenced | The banner rule needed following `By using this IS` / `-` lines | A complete one-line banner is fenced as `text` (5.11, short-banner rule) |
| Tomcat: `<Valve className=…` line left in prose above its fenced attribute lines | The old split put only the `key=value` lines in the block; the opening line has no `>` | Opening line of a multi-line element starts the block (5.16) |
| Tomcat: `scheme=**https**`, `deployXML=**false**` (value bold) | A quoted value is bold, and the `x="y"` form was not recognised as an assignment | `ident="value"` is one code span (6.4) |
| Juniper: 262 `set system syslog host <addr> …` lines and 53 `[edit …]` headers left as prose, with `<addr>` now coded by the XML rule | Only FortiOS-style `set a-b value` was a data rule; Junos keywords are single words | Junos configuration lines are `text` data (5.17); a `-or-` between alternatives stays in the block |
| MariaDB: 124 `MariaDB> …` lines unfenced | The prompt was only data after a lead-in ending in `:`, and long statements failed the stop-word test | Database prompts are anchored data (5.18) |
| MariaDB: `MariaDB> …` under `#### Roles Example 1…4`, `Grant Example…` unfenced | Any level-4 heading that was not a content section switched formatting off | Vendor sub-headings inside a content section keep it on (4) |
| MariaDB: timestamped log line left as prose | No rule for log lines | Timestamp anchor (5.18) |
| Nutanix: `install usb-storage /bin/true` split off its shell block and `/bin/true` coded | Output line of the command was not data | Modprobe lines anchored (5.18) |
| Xylok: `BANNER=You are accessing …` left as prose; `https://<your xylok host>/…` hid its placeholder | Long banner has many stop words; URLs were masked before the placeholder rule | Banner assignment anchor (5.18); URL with a placeholder is code (6.4) |
| RB NetIM: `**-k <keyname>**` hid `<keyname>` | A tag inside bold is still taken for HTML | Bold span with a tag is code (6.4), with a real-opener/closer guard (first version paired `**debug** <x> … **0**`) |
| Edge/Office: `If the value for **X** is not set to **REG_DWORD = 1**` bold (and `REG_DWORD` code next to a plain ` = 1` in Office), 3 Edge lines code | Quoted registry names/types fall under the quoted-word rule (bold); only unquoted names with a capital were code | Quoted/bold names and types are code in registry context; `REG_DWORD = n` is one span (6.4) |
| Office: `If the value for macroruntimescanscope is …` plain | The value-name rule needed a capital letter after the first | Lower-case name allowed when the line has a `REG_…` type; generic nouns excluded (first version coded `value name does not exist`) |
| .NET: `<channels> … </channels>` and other XML snippets not fenced, `<etwEnable enabled=**false** />` bold | XML was not data (fixed in 5.16 for Tomcat) | Same rules, no new rule |
| Aruba VPN: `1. crypto pki csr … <common_name> country <US> …` with a code span per placeholder (first version of the XML rule) | A command line in a numbered step is prose to the block rules | A numbered step that is only a CLI command is one code span in network documents (5.19) |
| Aruba VPN: `set pfs group20` between two blocks, then `set transform-set …` in a stray `text` block | `set` is a prose starter; the FortiOS `set a-b c` rule caught only hyphenated keys | Lower-case `set <word> …` continues an open CLI block in network documents (5.19) |
| Juniper Router: `set syslog host …`, `set filter …`, `delete telnet` under `[edit system]` etc. left as prose (108 lines) | Junos rule needed a top-level keyword after `set`; this STIG writes commands relative to the `[edit …]` header | Relative commands are data in a Juniper/Junos document (5.17) |
| Jamf: `…needs.<head>` followed by the HTML snippet; the snippet lost its opening tag | XSLT removed the line break before `<head>` | Glued tag is split onto its own line when markup follows (5.16) |
| 3PAR: `cli% createsnmpuser <someusername>` and the `ldap-server  <ip address …>` settings left as prose, `<…>` coded one by one | `cli%` was a command only with options or after a `:` lead-in; hyphenated settings with a placeholder were not data | Anchored data (5.18) with a command-first check; first version recursed forever (`_data_strict` ↔ `_command_type`) on the real file: now guarded, with a test |
| HP FlexFabric: 80 `<HP> …` / `[HP] …` / `[HP-isp-jitc] …` prompt lines unfenced, `<HP>` coded as an XML tag | Prompts were commands only after a lead-in or with options | Comware prompts are anchored data in network documents, command-first (5.18) |
| 3PAR SSMC: `/ssmc/conf/security_config.properties` plain, `ssmc.…=<…>` property lines and `…network=<interface_name>` handled as prose / loose tag | Paths needed a known root; `key=<…>` lines with long placeholders failed the stop-word test | Absolute file paths under any root, `key=<placeholder>` inline span and line (6.4, 5.18) |
| Alletra: `cli% setauthparam -f ldap-type <type>  where type is …` as prose, the four commands below it in a `shell` block (the first version of the 3PAR `cli%` anchor split them into `text` + `shell`) | The first line has trailing prose, so no command rule takes it; a `cli%` command line then ended the `text` block | A `cli%` line continues a `text` block (5.18) |
| AIX: `#sysdumpdev -d  <directory>` prompt without a space unfenced (and `<directory>` coded), output of `sysdumpdev -l` left as prose with old-script backticks | `#cmd` without a space matched no prompt rule; first version of the output fix fenced 6 of the 8 rows (`type of dump  fw-assisted` read as a sentence) | No-space root prompt (5.20); a two-column row after a two-column row continues the block (5.20) |
| DB2: 30 `DB2>` and 11 `$db2` lines in prose, placeholders coded one by one; SQL procedure cut at `ELSEIF`; `Install Path : /opt/…` outside its command's block | Prompts needed a lead-in; `$db2` without a space is no prompt; `ELSEIF` not a continuation; `Install` is a prose starter | `DB2>` anchor, `$db2` and `user@host:path>` anchors (data, `text`), `ELSEIF`, `Key : value` output (5.21). First version made `$db2` a command and flipped 68 `text` labels to `shell`: changed back to data to keep the labels |
| DataPower: backticks inside `sftp://test@`xx.xx.x.xxx/LOGS/x/Week1.log`` | Only `http(s)://` URLs were protected from the relative-path rule | URLs of any common scheme are protected (6.4) |
| Infoblox NIOS: `'dig @<Primary_IP> <ZONE> SOA'` split into `'dig @`<Primary_IP> <ZONE>` SOA'` | Adjacent placeholders were joined into one span in the middle of a quoted command | A single-quoted command with placeholders is one span (6.4) |
| Ivanti Connect Secure: `<keynumber> <algorithm>` `<key>` as two spans | The old script had coded `<key>` alone and the new rule coded the other two | Adjacent tag-only spans merge (6.4) |
| Corrected files: `"string 1"   "string 2"` and `-pw  "password"` with extra spaces | The restoration paired the gap between two bold spans as if it were one span | Markers are paired in sequence; the `" x "` form only between two word characters (above) |
| Oracle 19c: `FROM dba_tables` / `WHERE …` / `ORDER BY …;` left as prose after a block that closed on the `SELECT` line (18 lines, also in the original) | The shell/text block rules only knew SQL continuation inside `sql` blocks and after a `SQL>` prompt | An open statement continues a shell/text block (5.13) |
| Oracle 19c: `<Oracle Home path>``/bin` (double backtick) | New tag span next to the old-script `/bin` span | Merged into one span (6.4) |
| IBM z/OS ACF2: JCL (`//MSTJCL00 JOB …`, `//* …`, `//DSN=…`) mostly unfenced, a lone `//*` fenced by itself | No JCL rule; `//*` only matched the path-start rule | JCL statements, comments and continuations are anchored `text` (5.22) |
| z/OS ACF2: `$KEY(…) TYPE(…)` / `$MEMBER(…)` / `$PREFIX(…)` left outside the block that starts at the `- UID(*) PREVENT` line below; `VOLMASK(-)`, `CHECKAUTH(YES)`, `DFTLID() INHERIT …` as prose | Only lines with a known shape opened a block; ACF2 keyword lines had none | Keyword-line rule: upper-case `KEY(value)` / `KEY=VALUE` tokens only (5.22) |
| First version of the keyword rule took `SET R(OPR)` and `SET CONTROL(GSO)` and merged the `sql` blocks into the `text` block above them (found by the block-level old/new comparison: 8 labels flipped) | The new rule ran before the command rules | Lines that start with an SQL keyword are excluded; command rules come first (5.22) |
| z/OS ACF2: `F ACF2,REBUILD(PGM)`, `COMPILE '…' STORE`, `Set RESOURCE(SPL)`, `List like(…)`, `LIST PSWD` as prose | Not shell, not SQL, mixed case | Anchored `text` commands (5.22) |
| z/OS ACF2: resource lists (`IEAABD.`, `IEAABD.DMPAUTH.`, `STGADMIN.IGG.ALTER.SMS`) as prose | Trailing-dot names fail the short-label test | Bare resource-name lines, with a neighbour rule for single-qualifier names (5.22) |
| z/OS ACF2: `Parameter Keyword Value` fenced alone in Fix Text and unfenced in Check Content, rows outside | The header was a one-line block; the blank line ended it | Header + rows rule, rows stay across the blank line (5.22) |
| Docs: short-banner note said `I've read & consent …` is never fenced | It is fenced after an announcing lead-in | Note corrected (5.11) |
| Azure SQL / Oracle 19c: `ALTER TABLE x` fenced alone, `ADD PERIOD … ,` / `ADD CONSTRAINT …;` and the column definitions below it left as prose (also in the given files) | The SQL continuation rules knew no `ADD …` clause, and `SysStartTime datetime2 … AS ROW START … NOT NULL` has two stop words | `ADD`/`DROP` clauses and column definitions after a `,` line continue the `sql` block (5.7) |
| First version of the keyword rule fenced `DEFAULT SYSUTCDATETIME(),` in the middle of that leftover SQL (found by re-running the Azure SQL file) and `ELSE CAST(…)` in a fuzz window | Upper-case SQL clause words looked like ACF2 keywords | SQL clause words are on the keyword rule's exclusion list (5.22) |
| z/OS: data set names (`SYS1.PARMLIB`, `SYS1.UADS`, `FTP.DATA`, ~190 occurrences, 42 distinct names) plain in prose | Only paths with known roots were code | Inline rule for z/OS documents (6.4) |
| z/OS: second pass fenced `` `BPX.SMF` - READ access only … `` (a sentence that opens with the new span) as announced output | `_looks_like_sentence` required an upper-case first character, and a backtick is not one | The test looks past leading backticks (5.22); the z/OS, Cisco, FortiGate, Azure SQL and Oracle files are idempotent again |
| Tomcat V3R5: nine `#grep …` / `#auditctl -R <rulesfile>` / `#augenrules --load` blocks labelled `text` in the given file (old script and current script agree on `shell`); no unfenced code-like line left; `#include <stdio.h>` would also have been `shell` | The no-space root-prompt rule had no exclusion for C preprocessor directives | Directive names are excluded (5.20); the nine `shell` labels are confirmed |
| Nutanix Acropolis OS V1R2: ten `salt-call state.sls security/…` lines and one `ncli rsyslog-config add-server …` line after "using the following command." left as prose; `flags.       : fpu vme de .... nx pdpe1gb rdtscp...` outside the `$ sudo grep flags …` block; four `Enable Aide               : true` rows outside their `ncli` blocks (given file, older script) | The Nutanix tools were not on the command list; a key ending in `.` and a row ending in `...` failed the `Key : value` rule | Command names added (5.23); `Key : value` accepts a trailing dot in the key and an elision at the end (5.21) |
| MariaDB (both): the `#!/bin/bash` monitoring script and the sentence after it unfenced | The `##### Example Monitoring Script` heading switched formatting off up to the next `####`; with a colon lead-in the script was split into `text` + `shell` and the unterminated heredoc (`%EOF`) took the closing sentence | Level 5–6 sub-headings keep the section on (4); shebang script blocks (5.8) |
| Azure SQL: PowerShell and Azure CLI scripts under `###### Sets the AAD Admin … ######` unfenced, `--resource-group …` options fenced as fragments | The banner line was read as a level-6 heading (formatting off) | Comment banners and the script after them are one block (5.8) |
| MariaDB: `--password (or -p)`, `-p or --password`, `--plugin-load=…` and `(mariadb -u root -p)` (5 times) plain in prose | Options in prose had no rule | Inline option rules, short flags only beside a long option (6.4) |
| Postgres 16: `### Change a role to nologin …` / `### Disconnecting users …` inside Fix Text switched formatting off, so the `ALTER ROLE`/`SELECT pg_terminate_backend` SQL, the cron lines and `postgresql.conf` stayed plain | A level-3 heading ends a section and the vendor used `###` as a sub-heading | A `###` that is not followed by `#### ` is a vendor sub-heading (4) |
| Postgres 16: the `\dp` privilege key (`r -- SELECT` … `/yyyy -- role that granted this privilege`) fenced in three fragments | `key -- meaning` lines had no rule beyond two special keys | Legend rule (5.24) |
| Postgres 16: `$ ... #!/bin/bash` monitoring script under `##### Example Monitoring Script` unfenced | Level-5 sub-heading (already fixed for MariaDB) | Same fix; the properly closed heredoc (`EOF`) ends the block (5.8) |
| .NET 4.0: `<defaultProxy` left above its fenced attribute lines | The opening-tag rule needed an attribute on the tag line | A bare `<tag` followed by an `attr=…` line starts the block (5.16) |
| AOS 5.20 OS: `python -c 'import crypt; print crypt.crypt(**password**, …)'` inside a numbered step plain, with the vendor placeholder bold-corrupted in it; the first version of the option rule coded `--encrypted` inside the quoted grub line `'password --encrypted [password-hash]'` | No rule for an interpreter one-liner in a sentence; the option rule did not look at quotes | Interpreter one-liner rule before the quote rule; options inside quoted text are skipped (6.4) |
| AOS 5.20 OS (given file, older script): `ncli rsyslog-config …` and `salt-call state.sls …` unfenced, the `flags.` row outside its block, one `salt-call` block labelled `text` | Rules added for Acropolis (5.21, 5.23) | No new rule; the file is the 5.20 counterpart of the Acropolis OS STIG |
| HYCU Protege: `2. augenrules --load` (9 times) with only `--load` coded after the option rule; `sudo augenrules --load`, `cp …` steps plain or one span per path | Numbered command steps only had the network rule | Unix numbered command steps are one span (5.25) |
| HYCU Protege: `ls -la /var/log/audit` listings cut after `total 4512` (the `drwx------.` rows outside the block); other listings fenced by accident | No rule for `ls -l` output; the SELinux dot after the mode string | Anchored listing and `total N` rules (5.25) |
| BEMS 3.x (4 times): the bullet steps from `- Select "Properties".` to `- Set proper permissions for auditors …` fenced as `text`, the first four of the list inside the block and the labels left in quotes | A two-word bullet ending in a period counted as a data entry and its neighbours followed it | `Select`/`Tap` bullets, bullets ending in a quote and a period, and URL bullets are not data (5.2); the labels become bold |
| Apple iOS MDFPP (twice): the `- https://www.niap-ccevs.org/Product/` list fenced together with `Reference: DOD policy …` and `SFR ID: FMT_SMF_EXT.1.1 #47` | URL bullets passed the loose data test after a `:` lead-in, and the block ran through the blank lines | A link list is prose; `_data_loose`, `_list_data`, `_text_start` and `_text_continues` reject URL bullets (5.2) |
| BEMS 3.x: `*On-Prem email server used at site:` fenced alone above a numbered list (its twin `*O-365 …:` plain) | The first non-sentence line after `… as follows:` counted as announced output, and a `*word` line passed as a bullet | A line of three or more words ending in `:` is a lead-in, not output (5.3), and not a data bullet (5.2) |
| Oracle 19c: `Unix: Remove read/write/execute permissions …` / `Windows: Remove Groups/Users …` fenced as a `text` block under "3. Alter the permissions on the executable files:" | `Label: value` lines are data after a colon lead-in, whatever the value says | A value that is an instruction or a paragraph makes the line a sentence (5.2) |
| MariaDB 10.x: the paragraph `Creating the Key File: To encrypt tables with …` swallowed into the `[mariadb]` configuration block above it; MariaDB Server: `ERROR 1064 (42000): An error in SQL syntax is returned. The message …` fenced with its command | The same rule, after a blank line | Same fix; the vendor's paraphrase of the error is prose (5.2) |
| Adobe Acrobat Pro DC (23 Fix Text blocks, 69 fence pairs → 46): `Registry Hive:` fenced alone, the `HKEY_LOCAL_MACHINE` line between two fences as inline code, then `Registry Path: …` / `Value Name:` / `Type:` / `Value:` in a second block. The first pass over this file only compared it with the given file, which had the same defect, and did not read the blocks | In a `registry` block only a label, a value line or a full path continued it; a bare hive name did not | A bare hive line continues the block (5.12) |
