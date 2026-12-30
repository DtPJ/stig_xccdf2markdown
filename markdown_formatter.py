"""Post-processor that turns the raw XSLT output for a STIG into tidy Markdown.

It is a Python port of the ``format-stig`` awk script and works one line at a time:

* Block formatting - commands, SQL, registry data, certificate/permission listings and
  key/value listings are wrapped in fenced code blocks with a language tag.
* Inline formatting - registry paths, executables, GUIDs, file paths, registry value types and
  services become `code`; GUI labels and tool names become **bold**; navigation arrows become ``>>``.

Only the Vulnerability Discussion, Fix Text and Check Content sections of each rule are touched.
Front matter, metadata, the CCI list and every other part of the document pass through unchanged.

Every loop iteration consumes exactly one input line, so the formatter cannot loop forever.
The word lists below are meant to be edited - add your own services, GUI labels, tools, etc.
"""
import re
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# Tunable word lists
# ---------------------------------------------------------------------------

# Always rendered as `code`
KEYWORDS = [
    "InProc", "UseCookies", "REG_DWORD", "REG_SZ", "REG_MULTI_SZ", "REG_EXPAND_SZ", "REG_BINARY",
    "REG_QWORD", "HKEY_LOCAL_MACHINE", "HKLM", "HKEY_CURRENT_USER", "HKCU", "HKEY_USERS",
    "HKEY_USER", "HKEY_CLASSES_ROOT", "%SystemRoot%", "%ProgramFiles%", "%ProgramData%",
    "%USERPROFILE%", "0x23C00", "AllowPopups", "BlockPopups", "NetworkPredictionNever",
]

# Rendered as `code` only after "to", "is", "as", "=" or ":" (they are ordinary words otherwise)
SOFT_KEYWORDS = ["true", "false", "Enabled", "Disabled", "Not Configured"]

# Protocol names (Kerberos, NTLM) are deliberately NOT here: they are prose, not services.
SERVICES = [
    "LanManWorkstation", "LanmanServer", "TermService", "sshd", "crond",
    "rsyslogd", "auditd", "MSSQLSERVER", "SQLServerAgent", "SQLBrowser", "oracle", "tnslsnr",
    "listener", "pmon", "smon", "vmware-vpostgres", "sts", "vsphere-ui", "cap-lighttpd",
    "Kerberos Key Distribution Center",
]

# Rendered as **bold**. Single-word labels are generic ("Security", "System", ...), so they are
# only bolded on lines that contain a navigation arrow (e.g. "Computer Configuration >> Policies").
GUI_LABELS = [
    "Security", "Network Firewall", "Policies", "Event Logs", "Options", "VLANs", "DNS", "Delivery",
    "Profiles", "Keys", "IPsec", "Internet Explorer", "Internet Options", "Advanced",
    "Security Page", "Administrative Templates", "Windows Components", "IIS Manager", "Logging",
    "Configuration Editor", "Objects", "Security Profiles", "Antivirus", "Device", "Setup",
    "Management", "Certificate Management", "Network", "User Identification",
    "SQL Server Configuration Manager", "Database Engine", "System", "Connections", "Sites",
    "Request Filtering", "ISAPI and CGI Restrictions", "Computer Configuration",
    "User Configuration", "BitLocker Drive Encryption", "Operating System Drives",
    "Local Computer Policy", "Windows Settings", "Security Settings", "Local Policies",
    "Account Policies", "Password Policy", "Account Lockout Policy", "User Rights Assignment",
    "Advanced Audit Policy Configuration", "System Audit Policies", "Account Logon", "Properties",
    "Members", "Account", "Delegation", "Builtin", "Management Service", "Indexing Service",
    "SSL Settings", "Handler Mappings", "Bindings", ".NET Compilation", "Application Pools",
    "Advanced Settings", "Process Model", "Recycling", "Rapid Fail Protection", "Device Guard",
    "Windows Defender Firewall with Advanced Security",
    "Microsoft Defender Firewall with Advanced Security", "Windows Defender Firewall Properties",
    "Domain Profile", "Private Profile", "Public Profile", "Microsoft Defender Antivirus",
    "Microsoft Defender Exploit Guard", "Attack Surface Reduction", "Network Inspection System",
    "MAPS", "GNOME", "GDM", "System Tools", "Local Users and Groups", "Disk Management",
    "Shared Folders", "MIME Types", "File Name Extensions", "Cookie Settings", "Machine Key",
    "Directory Browsing", ".NET Authorization Rules",
]

# Rendered as **bold**
TOOLS = [
    "Active Directory Users and Computers", "ADSI Edit", "MMC", "Schema Management Console",
    "Oracle Enterprise Manager", "SQL Server Management Studio",
    "Active Directory Administrative Center", "Server Manager", "Computer Management",
    "Registry Editor", "Explorer", "Windows Registry Editor", "Task Scheduler",
    "Credential Manager", "Windows PowerShell", "PowerShell", "Command Prompt",
]

# Executables / console snap-ins that are always rendered as `code` when seen in prose
EXECUTABLES = [
    "ntdsutil.exe", "gpedit.msc", "gpupdate.exe", "services.msc", "certlm.msc", "wf.msc",
    "caspol.exe", "Mscorlib.dll", "dsa.msc", "domain.msc", "dssite.msc", "regedit", "secpol.msc",
    "lusrmgr.msc", "winver.exe", "compmgmt.msc", "eventvwr.msc", "certmgr.msc", "diskmgmt.msc",
    "icacls", "netsh", "bcdedit", "sqlcmd", "psql", "sqlplus", "auditpol", "setspn", "netdom",
    "repadmin", "dcdiag", "ntdsutil", "dsquery", "dsget", "dsacls", "dsmod", "dsrm", "dsadd", "dsmove",
    "nltest", "w32tm",
]

# File extensions that mark a bare word as a file name (rendered as `code`)
FILE_EXTENSIONS = [
    "conf", "cfg", "ini", "xml", "log", "json", "yaml", "yml", "config", "sh", "ps1", "psm1",
    "bat", "cmd", "reg", "sys", "dll", "exe", "msc", "pol", "rules", "service", "repo", "pem",
    "crt", "cer", "key", "jks", "p12", "pfx", "properties", "txt", "csv", "ora", "sql", "plist",
    "mdb", "mdf", "ldf", "bak", "zip", "gz", "tar", "pl", "py", "vbs", "js", "htm", "html",
    "asp", "aspx", "wsdl", "dat", "db", "lst", "map", "mof", "inf", "adm", "admx", "adml",
    "policy", "defs", "d", "rpm", "deb", "msi", "evtx", "pfs", "gpo",
]
# Well-known files that have no extension
FILE_NAMES = ["sshd_config", "ssh_config", "sudoers", "fstab", "login.defs", "resolv.conf",
              "cron.allow", "cron.deny", "at.allow", "at.deny"]

# First words of product CLI commands that carry no option flags ("security login show").
# Only used when the document is a CLI-product STIG (see _CLI_DOC_RE), never elsewhere.
CLI_ROOTS = [
    "security", "vserver", "cluster", "system", "network", "volume", "vol", "storage", "aggregate",
    "snapmirror", "snapshot", "lun", "event", "job", "set", "request", "statistics", "export-policy",
    "dns", "date", "autosupport", "qtree", "quota", "nfs", "cifs", "iscsi", "fcp", "ems", "license",
    "node", "diag", "unix-user", "unix-group", "name-service", "ntp", "snmp", "version",
]

# Words that begin a prose sentence rather than a command.
PROSE_STARTERS = (
    "a value of|add|check|configure|ensure|example|for|if|in|note|open|review|set|the|this|under|"
    "use|verify|warning|when|run|enter|type|execute|navigate|from|on|to|and|or|but|as|an|any|all|"
    "each|there|these|those|it|they|you|your|do|does|not|only|then|once|after|before|while|where|"
    "which|that|without|at|by|per|please|important|caution|result|results|finding|ask|"
    "obtain|determine|identify|locate|document|confirm|click|choose|expand|double-click|"
    "right-click|press|go|log|sign|start|stop|restart|apply|remove|disable|enable|edit|change|"
    "insert|append|uncomment|replace|modify|search|delete|launch|browse|install"
)

MAX_INLINE_LEN = 4000          # lines longer than this are left untouched (safety valve)

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_FENCE_RE = re.compile(r'^(`{3,}|~{3,})')
_HEADING_RE = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
_BLANK_RUN_RE = re.compile(r'\n{3,}')

_CONTENT_SECTIONS = {"vulnerability discussion", "fix text", "check content"}
# Level-4 headings that end a content section; any other `####` inside one is a vendor sub-heading ("Roles Example 1")
_META_SECTIONS = {"severity", "stig-id", "rule id", "legacy id", "cci", "weight", "version", "false positives",
                  "false negatives", "documentable", "mitigations", "potential impacts", "third party tools",
                  "mitigation control", "responsibility", "ia controls", "responsibilities"}

# A prose word on a line of its own is prose only for words that are never an output value
# (`If`, `Note`, `Then`); `on`, `off`, `all`, `none` alone are command output.
_PROSE_RE = re.compile(r'(?i)^(?:(?:%s):?\s|(?:if|or|and|but|then|else|note|see|also|example):?$)' % PROSE_STARTERS)
# Enumerated steps in the rule text: "a. Open ...", "2. Determine ...", "(c) Record ...", "iv) ..."
_STEP_RE = re.compile(
    r'^(?:(?:\(?[A-Za-z]|\d{1,2}|[ivxIVX]{1,4})[.)]\s+\S|Step\s+\d+\s*[:.)])')

# Command detection ----------------------------------------------------------
_PS_PROMPT_RE = re.compile(r'^PS\s+[A-Za-z]:\\[^>]*>')
_PS_CMDLET_RE = re.compile(
    r'^(?i:get|set|new|remove|invoke|start|stop|enable|disable|import|export|connect|disconnect|'
    r'add|install|uninstall|update|convert|measure|select|where|foreach|out|write|read|join|'
    r'split|format|sort|test|clear|restart|register|unregister|grant|revoke|find|resolve|show|'
    r'wait|compare|copy|move|rename|reset|save|send|suspend|resume|block|unblock|mount|'
    r'dismount|expand|backup|restore|confirm|debug|trace|push|pop|group|tee|unlock|lock|'
    r'search|submit|publish|limit|step|sync)-[A-Z][A-Za-z0-9]{2,}')
_PS_OTHER_RE = re.compile(
    r'^(?:sl\s+\S|\$[A-Za-z_][\w:.]*\s*(?:=|\.|\|)|\[[A-Za-z][\w.]*\]\s*\$|\(\s*\[ADSI\]|'
    r'\(\s*(?:Get|New|Invoke|Import|Select)-[A-Z]|'
    r'(?i:if|foreach|for|while|try|catch|function|param)\s*[({]|\|\s*[A-Za-z])')

_SQL_START_RE = re.compile(
    r'^(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|GRANT|REVOKE|EXEC|EXECUTE|USE|SHOW|'
    r'DESCRIBE|DECLARE|BEGIN|COMMIT|ROLLBACK|TRUNCATE|MERGE|WITH|SET|GO|RECONFIGURE|DBCC)\b')
# Lower-case statements (Oracle STIGs): only with a lower-case first word and a SQL shape after it
_SQL_LOWER_START_RE = re.compile(
    r'^(?:select|insert\s+into|update|delete\s+from|create|alter|drop|grant|revoke|truncate|merge|with)\b'
    r'(?!\s+(?:the|a|an|all|each|this|that|these|those|one|any|your|to|on|from|if|and|or|only|is|are|must|should)(?![\w.$#]))')
# A self-contained lower-case statement (no ";" and no FROM/WHERE line after it): the shape itself must be SQL
_SQL_LOWER_SHAPE_RE = re.compile(
    r'^(?:select\s+.+?\s+from\s+(?!(?:the|a|an|this|that|each|all|any|your|these|those|which|it)\b)[\w.$#"\[]'
    r'|update\s+[\w.$#]+\s+set\s+\S+\s*='
    r'|insert\s+into\s+[\w.$#]+(?:\s*\(|\s+values\b|\s+select\b)'
    r'|delete\s+from\s+[\w.$#]+(?:\s+where\b.*)?$)')
_SQL_FOLLOW_RE = re.compile(r'^(?:from|where|set|values|into|and|order\s+by|group\s+by|union|minus|join|inner\s+join)\b')
_SQLPLUS_RE = re.compile(
    r'^(?:set\s+(?:pagesize|pages|linesize|lines|echo|feedback|heading|head|long|serveroutput|verify|timing|'
    r'trimspool|termout|colsep|numwidth|space|sqlprompt|autotrace|define|wrap)\b|'
    r'(?:column|col)\s+\S+\s+(?:format|for|heading|head)\b|spool\s+\S+|connect\s+(?:as\s+)?\S+|'
    r'describe\s+\w+)')
_PY_IMPORT_RE = re.compile(r'^(?:import\s+\w+(?:\s*,\s*\w+)*|from\s+\w+\s+import\s+[\w., *]+)$')
# an unindented sentence ends a Python script ("Run the script with ...", "Schedule the cron ...")
_PY_PROSE_RE = re.compile(r'^[A-Z][a-z]+\s+[a-z]+\b.*[.:]$')
_PY_CODE_RE = re.compile(
    r'^\s*(?:def\s+\w+\(|class\s+\w+|(?:if|elif|else|for|while|try|except|with)\b.*:\s*$|print\(|[\w.]+\s*=\s*\S|os\.\w+\(|sys\.\w+|exit\(\)|return\b)')
_SQL_PROC_RE = re.compile(r'^(?:sp|xp)_\w+\b')                # sp_configure 'x', 0;
_SQL_CONT_LOWER_RE = re.compile(
    r'(?i)^(?:and|or|not|inner join|left join|right join|full join|cross join|join|on|where|from|'
    r'group by|order by|having|union(?: all)?)\b')
_SQL_SYMBOL_RE = re.compile(r"[=<>(')]|\b\w+\.\w+|\b(?:in|like|is|null)\b")
_OPTION_MAP_RE = re.compile(r'^\s*(?:[-*]\s+)?[A-Za-z][\w.-]*\s+\(\d+\)\s+=\s+\S')           # BlockAllDownloads (3) = Block all downloads
_BULLET_ITEM_RE = re.compile(r'^\s*[-*]\s+\S')                                   # a real bullet (not `Built-in …`, which `_LIST_RE` also counts)
_URL_BULLET_RE = re.compile(r'^\s*[-*]\s+(?:https?|ftp)://\S+\s*$')         # - https://www.niap-ccevs.org/Product/ : a link list is prose
_SQL_COLDEF_RE = re.compile(r'(?i)^[A-Za-z_]\w*\s+[A-Za-z]\w*(?:\(\s*\d+(?:\s*,\s*\d+)?\s*\))?\s+(?:GENERATED|NOT\s+NULL|NULL|DEFAULT|PRIMARY|IDENTITY|CONSTRAINT|UNIQUE)\b')
# `SysStartTime datetime2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL`: a column definition inside an open statement
_SQL_OPEN_END_RE = re.compile(r'(?i)(?:,|\(|\b(?:AS|AND|OR|ON|BY|FROM|JOIN|WHERE|SELECT|SET|NOT|IN|LIKE|CASE|WHEN|THEN|ELSE))\s*$')
_SQL_LOWER_RE = re.compile(
    r'(?i)^(?:select|insert|update|delete|create|alter|drop|grant|revoke|exec|execute|use)\b.*;\s*$')
_SQL_CONT_RE = re.compile(
    r'^(?:FROM|WHERE|JOIN|ON|AND|OR|ORDER|GROUP|HAVING|UNION|VALUES|INTO|AS|LEFT|RIGHT|INNER|'
    r'OUTER|CASE|WHEN|THEN|ELSE|END|LIKE|IN|NOT|NULL|IS|DISTINCT|TOP|BY|SET|GO)\b|^FOR\s+[A-Z_]{4,}\b|'
    r'^[(),;]|^--|^/\*|^ADD\s+(?:PERIOD|COLUMN|CONSTRAINT|INDEX|PRIMARY|FOREIGN|UNIQUE)\b|^DROP\s+(?:COLUMN|CONSTRAINT)\b')

_ABS_CMD_RE = re.compile(
    r'^(?:/[\w./-]+\s+-{1,2}[A-Za-z]|'
    r'/(?:usr/(?:local/)?(?:s?bin|libexec)|s?bin)/[\w.-]+\s+(?!(?:is|are|must|should|will|can|may|has|does|was|and|or|to|in|on|if|that|which|not)\b)\S)')
_DOCKER_CMD_RE = re.compile(
    r'^(?:docker(?:-compose)?\s+(?:ps|inspect|info|swarm|node|exec|run|images?|network|volume|service|stack|container|version|'
    r'login|logout|pull|push|build|history|diff|top|stats|logs|port|cp|rm|rmi|stop|start|restart|kill|pause|unpause|create|'
    r'events|export|import|load|save|tag|commit|attach|wait|plugin|secret|config|context|trust|system|manifest|search|update|rename)\b|'
    r'dockerd\b|curl\s+(?:-|https?://)|kubectl\s+\w+|nginx\s+-[A-Za-z]|(?:sudo\s+)?python3?\s+(?:-[cm]\b|[\w./-]+\.py\b)|'
    r'(?:sudo\s+)?vi\s+[$/~.][\w$/.~{}-]*$)')
_LABEL_CMD_RE = re.compile(r'^([A-Z][A-Za-z ]{1,15}):\s+((?:curl|docker|kubectl)\s\S.*)$')   # Add: curl -sk ...
_ONELINE_LOOP_RE = re.compile(r'^(?:for|while)\b.*;\s*do\b.*\bdone\b')                 # for i in $(...); do ...; done
_LOOP_HEAD_RE = re.compile(r'^(?:for|while|until)\b.*;\s*do\s*$')          # for x in ...; do
_SHELL_PROMPT_RE = re.compile(r'^(?:\$\s+\S|#\s+\S|[A-Za-z]:\\[^>\s]*>\s*\S)')

# Command names that are unambiguous enough to count as a command
_CMD_STRONG = (
    "net|net1|netsh|caspol\\.exe|findstr|tasklist|dcdiag|repadmin|netdom|sqlcmd|bcp|osql|setspn|"
    "grep|egrep|fgrep|zgrep|systemctl|auditctl|auditpol|augenrules|esxcli|dsquery|w32tm|tmsh|"
    "bcdedit|icacls|wmic|psql|sqlplus|gpresult|secedit|wevtutil|certutil|ipconfig|nslookup|rpm|"
    "yum|dnf|apt|apt-get|dpkg|sysctl|getenforce|sestatus|semanage|chage|useradd|usermod|chmod|"
    "chown|lsattr|getfacl|openssl|firewall-cmd|iptables|nft|ufw|netstat|lsmod|modprobe|uname|"
    "lastlog|journalctl|timedatectl|chronyc|ntpq|crontab|authselect|authconfig|fips-mode-setup|"
    "update-crypto-policies|dconf|gsettings|dmesg|lsblk|blkid|mkfs|tune2fs|xfs_info|"
    "faillock|pam_tally2|groupadd|ldd|cscript|wscript|msiexec|dism|sfc|bitsadmin|fsutil|cipher|"
    "takeown|robocopy|xcopy|schtasks|qwinsta|klist|ktpass|nltest|dnscmd|gpupdate|kinit|"
    "ausearch|aureport|rsyslogd|visudo|passwd|ssh-keygen|sshd|chcon|restorecon|setsebool|"
    "getsebool|mokutil|fdisk|parted|vgs|lvs|pvs|ldapsearch|snmpwalk|dig|nmap|tcpdump|cat|ls|"
    "ps|df|rm|cp|mv|mkdir|echo|vim|nano|reg|sc|cmd|dir|"
    # Solaris / illumos
    "pfexec|pfedit|svcs|svcadm|svccfg|svcprop|inetadm|ipadm|dladm|ipf|ipfstat|ipfs|pfctl|logins|"
    "getent|auditconfig|auditreduce|praudit|roleadd|rolemod|roledel|userdel|zonename|zoneadm|"
    "zonecfg|zfs|zpool|coreadm|dumpadm|routeadm|cryptoadm|sxadm|virtinfo|eeprom|userattr|"
    "chopt|pkg|bart|mkpwdict|projadd|newaliases|xauth|xhost|rmformat|umount|chgrp|nawk|"
    # Nutanix (SaltStack and the ncli/acli/nuclei command lines)
    "salt-call|ncli|acli|nuclei|allssh|hostssh")
_CMD_STRONG_RE = re.compile(r'(?i)^(?:sudo\s+)?(?:%s)(?=\s|$)' % _CMD_STRONG)
_STANDALONE = {
    "getenforce", "sestatus", "uname", "lsmod", "ipconfig", "tasklist", "netstat", "dcdiag",
    "repadmin", "gpresult", "klist", "dmesg", "lsblk", "blkid", "fips-mode-setup", "authselect",
    "timedatectl", "chronyc", "journalctl", "getsebool", "gpupdate",
}
_WINDOWS_TOOLS = {
    "net", "netsh", "auditpol", "icacls", "dcdiag", "repadmin", "netdom", "setspn", "sqlcmd",
    "findstr", "tasklist", "wmic", "bcdedit", "gpresult", "secedit", "certutil", "reg", "sc",
    "schtasks", "wevtutil", "fsutil", "cipher", "klist", "nltest", "dism", "sfc",
}
# Everyday English words that are also commands: only a command if they carry flags/paths/pipes
_CMD_WEAK = (
    "find|list|modify|stat|cut|sort|uniq|head|tail|mount|id|who|last|which|whereis|type|file|"
    "service|query|command|date|time|ver|at|awk|sed|ss|su|kill|touch|users|groups|more|less|"
    "uptime|whoami|hostname|env|export|source|exec|test|tr|wc|xargs|tee|diff|ln|"
    "profiles|roles|auths|projects")
_CMD_WEAK_RE = re.compile(r'^(?:sudo\s+)?(?:%s)\s' % _CMD_WEAK)
_CMD_ARGS_RE = re.compile(r'(?:^|\s)(?:-{1,2}[A-Za-z]|/[A-Za-z?]|\||>|<|\./|\S+/\S+|\S*=\S*)')

# Device prompts: R1(config)#cmd, RP/0/0/CPU0:R3(config-line)#cmd, switch>show ...
_CISCO_PROMPT_RE = re.compile(
    r'^(?![A-Za-z][A-Za-z0-9+.-]*://)[A-Za-z0-9._@/:-]+(?:\([a-z0-9._-]+\))?[>#]\s*\S')
_ONTAP_PROMPT_RE = re.compile(r'^[\w.-]+\s?::[*]?>\s*\S')          # cluster1::> cmd, node::*> cmd
# A lower-case command carrying -options: "security login show -role admin"
_CLI_OPT_RE = re.compile(r'(?:^|\s)-{1,2}[a-z][\w-]*(?=\s|$)')
_CLI_DOC_RE = re.compile(r'(?i)\b(?:netapp|ontap)\b')
_CISCO_PROMPT_EMPTY_RE = re.compile(r'^[A-Za-z0-9._@/:-]+(?:\([a-z0-9._-]+\))?[>#]\s*$')
# In a Junos document the hierarchy is given by an `[edit …]` header, so the keyword after `set` is not a top-level one
_JUNOS_REL_RE = re.compile(
    r'^(?:set|delete|deactivate|activate|annotate)\s+'
    r'(?!(?:the|a|an|this|that|these|those|all|any|each|your|its|it|up|to|as|if|on|in|at|by|for|with|and|or|not|one|both|both)\b)'
    r'[a-z][\w-]*(?:\s+\S+)*(?<![.!?:])$')
_GLUED_TAG_RE = re.compile(r'^(\S.*[.!?:])(<[A-Za-z][\w:.-]*>)\s*$')     # needs.<head>
# HP/H3C Comware prompts: `<HP> clock datetime ...` (user view), `[HP] display local-user`, `[HP-isp-jitc] authentication login ...` (system view);
# the word after the prompt must not be a prose word, so `<hostname> is the name ...` stays prose
_COMWARE_PROMPT_RE = re.compile(
    r'^(?:<[A-Za-z][\w.-]*>|\[[A-Za-z][\w.-]*\])\s*(?!(?:is|are|was|the|a|an|and|or|to|of|in|on|must|should|will|can|may|if|for)\b)\S')
# `#sysdumpdev -d <directory>`, `#aclget <file>`, `#cut -d : -f 6 /etc/passwd | xargs ...`: a root prompt written without the space.
# It must be followed by an option, a placeholder, a path, bold text or a pipe, so `#comment text` stays a comment.
_ROOT_NOSPACE_RE = re.compile(r'^#(?!(?:include|import|define|undef|ifdef|ifndef|elif|endif|pragma|error|warning|region|endregion)\b)[a-z][\w.-]*\s+(?:-\S|<[^<>\s][^<>]*>|/\S|\*\*\S|[^|\s]+\s*\|)')
# a two-column row of command output: a label, two or more spaces, a value of at most three words, no sentence punctuation
_ROW2_RE = re.compile(r'^[A-Za-z][\w -]{0,30}?[\w)]\s{2,}[\w/.+()-]+(?:\s[\w/.+()-]+){0,2}$')
_KEY_SPACE_COLON_RE = re.compile(r'^[A-Za-z][\w ]{1,30}\w\.?\s+:\s+\S')     # Install Path : /opt/ibm/db2/V10.5
_CLI_PERCENT_RE = re.compile(r'^cli%\s*\S')        # cli% createsnmpuser <name>  (HPE 3PAR CLI prompt: always a command)
_NET_SET_RE = re.compile(r'^set\s+[a-z][\w-]*(?:\s+\S+){1,6}$')
# `1. crypto pki csr ec curve_name secp384r1 common_name <common_name> country <US> ...`: a numbered step that is only a CLI command
_STEP_CMD_RE = re.compile(r'^(\s*\d+[.)]\s+)([a-z][\w-]*(?:\s+(?:[\w.:/#@=-]+|<[^<>\n]+>)){3,})(\s*)$')
# `2. sudo augenrules --load`: a numbered step that is only a (Unix) command with an option, a path or a placeholder
_STEP_UNIX_CMD_RE = re.compile(
    r'^(\s*\d+[.)]\s+)((?:sudo\s+)?(?:%s)(?:\s+(?:-{1,2}[A-Za-z][\w=.,:/@%%-]*|`[^`\n]+`|<[^<>\n]+>|[\w./~$@%%=:,+{}?-]+))+)(\s*)$' % _CMD_STRONG)
_STEP_ARG_RE = re.compile(r'(?:^|\s)(?:-{1,2}[A-Za-z]|[^\s`]*[/=][^\s`]*|`|<)')                 # an option, a path, an `=` or a placeholder
_CISCO_SEQ_RE = re.compile(r'^\d+\s+(?:permit|deny|remark|evaluate)\b')
_CISCO_SINGLE = frozenset(
    'end exit commit root top abort ntp ssh line router interface logging banner aaa snmp-server '
    'telnet http netconf service control-plane vrf ipv4 ipv6 key keychain tcp lldp rsvp l2vpn mpls '
    'bgp ospf ospfv3 isis pim igmp mld msdp bfd cdp snmp tacacs radius multicast-routing lpts '
    'traffic-eng hostname clock domain'.split())
# The standard DoD Notice and Consent Banner is required verbatim, so it is fenced as literal text.
_DOD_BANNER_START_RE = re.compile(
    r'^(?:["\u201c]?You are accessing a U\.S\. Government \(USG\) Information System|'
    r'By using this IS \(which includes any device attached to this IS\), you consent to the following conditions:?$)')
# a short banner is only the opening sentence (a complete line, so a wrapped sentence is never cut in two)
_DOD_BANNER_SHORT_RE = re.compile(
    r'^[\"\u201c]?You are accessing a U\.S\. Government \(USG\) Information System.*[.:\"\u201d]$')
_DOD_BANNER_BODY_RE = re.compile(
    r'^(?:-|By using this IS|The USG routinely intercepts|At any time, the USG may inspect|'
    r'Communications using, or data stored on, this IS|This IS includes security measures|Notwithstanding the above, using this IS)')          # the paragraph and the "-The USG ..." conditions
_OPEN_QUOTE_RE = re.compile(r'^[A-Za-z_]\w*="')          # bannerText="You are accessing ... (quote left open)
_ADOC_BLOCK_RE = re.compile(r'^(?:\[(?:IMPORTANT|NOTE|WARNING|CAUTION|TIP)\]|={4,})$')
_ADOC_MARK_RE = re.compile(r'^(?:\[(?:IMPORTANT|NOTE|WARNING|CAUTION|TIP)\]|={4,}|-{4,})$')
_UNESC_QUOTE_RE = re.compile(r'(?<!\\)"')


def _opens_long_quote(line: str) -> bool:
    """True for `set buffer "You are accessing ...` : an odd quote that opens a long string (40+ characters follow it,
    after a space, `=` or `(`). `awk -F'"' ...` or a stray trailing quote in sample output does not count."""
    quotes = [m.start() for m in _UNESC_QUOTE_RE.finditer(line)]
    if len(quotes) % 2 == 0:
        return False
    q = quotes[-1]
    return (q == 0 or line[q - 1] in ' \t=(') and len(line) - q - 1 >= 40

_SHEBANG_RE = re.compile(r'^#!\s*/(?:usr/)?(?:local/)?bin/(?:env\s+)?(?:ba|z|k|da|a)?sh\b')        # #!/bin/bash
_HASH_ONLY_RE = re.compile(r'^#{3,}\s*$')                                                      # ######
_HASH_BANNER_RE = re.compile(r'\s#{3,}\s*$')                                                   # ###### Sets the AAD Admin ... ######
_HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)-?\s*['\"]?([A-Za-z_]\w*)['\"]?")
_ADOC_SRC_RE = re.compile(r'^\[source(?:,\s*(\w+))?[^\]]*\]$')          # AsciiDoc leftovers: [source,bash] / ----
_BANNER_RE = re.compile(r'(?i)\bbanner\s+(?:login|motd|exec|incoming)\s+(\S+)')
_CISCO_CMD_RE = re.compile(
    r'^(?:show|configure terminal|conf t|interface|ip|ipv6|no|router|class-map|policy-map|'
    r'access-list|line|snmp-server|aaa|logging|ntp|crypto|service|enable|permit|deny|username|'
    r'banner|hostname|control-plane|vrf|spanning-tree|switchport|vlan|match|set|police|'
    r'transport|exec-timeout|login|password|key chain|tacacs|radius|http|clock|boot|end|exit)\s')

# Config files / command output ---------------------------------------------------
_STOPWORDS = frozenset(
    'the a an is are be to of and or in on for with that this must will should not if as by it can '
    'may have has been being these those which when where'.split())
_JUNOS_TOP = (r'(?:system|security|interfaces|firewall|chassis|protocols|routing-options|policy-options|snmp|forwarding-options|'
             r'class-of-service|vlans|ethernet-switching-options|switch-options|poe|virtual-chassis|services|groups|apply-groups|'
             r'applications|access|accounting-options|event-options|multi-chassis|routing-instances|logical-systems|vmhost|smtp)')
# Lines anchored on a keyword, a prompt or a timestamp: a long statement or a trailing `<<< Only if ... are required`
# comment (many stop words) does not make them prose
_ANCHORED_RES = [re.compile(x) for x in (
    r'^(?:set|delete|deactivate|activate|protect|unprotect)\s+%s\b.*(?<![.!?:])$' % _JUNOS_TOP,   # set system syslog host <addr> any info
    r'^request\s+(?:system|security|chassis|vmhost)\s+\S.*(?<![.!?:])$',                       # request security pki ...
    r'^\[edit(?:\s+[^\]\s]+)*\]$',                                              # [edit system login]
    r'^(?:MariaDB|mysql|MySQL|DB2)(?:\s*\[[^\]]*\])?>\s*\S',                             # MariaDB> GRANT ... (a database prompt)
    r'^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\b.*(?<![.!?])$',                      # 2019-09-05 14:31:22 root[root] @ localhost ERROR ...
    r'^[a-z][a-z0-9]*(?:-[A-Za-z0-9]+)+\s+<[^<>\n]+>\s*$',                         # ldap-server  <ip address of LDAP server>
    r'^[A-Za-z_][\w.-]*\s*=\s*<[^<>\n]+>\s*$',                                      # ssmc.inbound.hosts.allow=<comma separated list ...>
    r'^\$?[A-Za-z][\w.-]*@[\w.-]+:[^\s>]*>\s*\S',                                    # $db2inst1@potserver:~/ssl> gsk8capicmd_64 ... (user@host:path> prompt)
    r'^\$db2[a-z]*(?:\s+\S|$)',                                                  # $db2 get dbm cfg, $db2audit describe (IBM DB2 prompt without a space)
    r'^install\s+[\w.-]+\s+/(?:s?bin)/\S+$',                                      # modprobe.d: install usb-storage /bin/true
    r'^blacklist\s+[\w.-]+$',                                                     # modprobe.d: blacklist usb-storage
    r'^[A-Za-z_][\w.]*\s*=\s*["\']?You are accessing a U\.S\. Government \(USG\) Information System',   # BANNER=You are accessing ...
    # ls -l / ls -la output: mode (with an SELinux dot, `+` or `@`), links, owner, group, size, date, name; and its `total N` line
    r'^[-dlcbps][-rwxsStT]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+(?:,\s*\d+)?\s+[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}|\d{1,2}:\d{2})\s+\S.*$',
    r'^total\s+\d+\s*$',
    # z/OS JCL: statements, //* comments and `//DSN=...` continuation lines
    r'^//\*.*$',                                                                  # //* Sample procedure ...
    r'^//[A-Z0-9$#@]{0,8}\s+(?:JOB|EXEC|DD|PROC|PEND|SET|OUTPUT|INCLUDE|JCLLIB|IF|ELSE|ENDIF|CNTL|ENDCNTL|XMIT)\b.*$',   # //STEP1 EXEC PGM=X
    r'^//\s*(?:DD|EXEC)\s+\S.*$',                                                 # //DD DSN=SYS1.PROCLIB,DISP=SHR (unnamed DD)
    r'^//[A-Z][A-Z0-9$#@]{0,7}=\S.*$',                                            # //DSN=SYS1.PARMLIB(JES2PARM)
    # ACF2 / MVS commands that stand alone on a line
    r'(?i)^(?:set\s+(?:resource|control|rule|lid)\s*\([^()\n]+\)|list\s+like\s*\([^()\n]*\))(?:\s+\{[^{}\n]*\})?\s*$',   # Set RESOURCE(SPL)
    r'^LIST\s+[A-Z]{3,8}\s*$',                                                    # LIST PSWD
    r'^F\s+ACF2,\S+\s*$',                                                         # F ACF2,REBUILD(PGM)
    r"^COMPILE\s+'[^'\n]*'\s+STORE\s*$",                                          # COMPILE 'ACF2.MVA.OPR(MVS)' STORE
)]
# z/OS keyword lines: `VOLMASK(-)`, `DFTLID() INHERIT NODEMASK(-) ENCRYPT`, `$KEY(S3V)`, `JOBCLASS(*) ACCT=NO, /* x */`
_ZOS_COMMENT_RE = re.compile(r'\s*/\*.*?\*/\s*')
_ZOS_LABEL_RE = re.compile(r'^[A-Z][a-z]+(?: [A-Z][a-z]+){0,2}:\s+(?=\S)')          # All Systems: PROCESS(ACF2) NON-VSAM
_ZOS_TOKEN_RE = re.compile(r'^[$A-Z][A-Z0-9$#@*._-]*(?:\(\))?(?:=[A-Z0-9$#@*._-]+(?:\(\))?)?,?$')
_ZOS_PROSE_WORDS = frozenset('A AN AND OR THE IS ARE NOT TO OF IN FOR WITH THIS THAT MUST WILL BE IF AS BY IT ON '
                             'DEFAULT NULL PRIMARY KEY REFERENCES CHECK CONSTRAINT FROM WHERE SELECT TABLE COLUMN UNIQUE INDEX '
                             'ELSE WHEN THEN END CASE JOIN GROUP ORDER HAVING UNION VALUES INTO'.split())   # + SQL clause words: never SQL leftovers
# z/OS resource / data set names on a line of their own: IEAABD.DMPAUTH.  STGADMIN.IGG.ALTER.SMS  localnodeid.JES2.$TRCLOG.taskid.-.JESTRACE
_ZOS_RES_RE = re.compile(r'^(?:[A-Z0-9$#@*%+-]+|[a-z]{3,12})(?:\.(?:[A-Z0-9$#@*%+-]+|[a-z]{3,12}))*\.?(?:\s+or)?$')
# data set names in z/OS prose: SYS1.PARMLIB, SYS1.PARMLIB(JES2PARM), ACF2.MVA.OPR(MVS); every qualifier 3-8 characters, upper case
_ZOS_DSN_RE = re.compile(
    r"(?<![\w`/\\@.:$#*+-])[A-Z$#@][A-Z0-9$#@]{2,7}(?:\.[A-Z$#@][A-Z0-9$#@]{2,7})+(?:\([A-Za-z0-9$#@]{1,8}\))?"
    r"(?![\w`/\\@:$#*+-]|\.[A-Za-z0-9$#@])")
# command-line options in prose: `--password`, `-p or --password`, `--password (or -p)`; a short flag only next to a long one
_OPT_LONG = r'--[a-z][a-z0-9]*(?:-[a-z0-9]+)*'
_OPT_PAIR_A_RE = re.compile(r'(?<![\w`/*$.-])(-[A-Za-z]) ((?:or|and)) (%s)(?![\w-])' % _OPT_LONG)         # -p or --password
_OPT_PAIR_B_RE = re.compile(r'(?<![\w`/*$.-])(%s) \(((?:or|and)) (-[A-Za-z])\)' % _OPT_LONG)               # --password (or -p)
_OPT_PAIR_C_RE = re.compile(r'(?<![\w`/*$.-])(%s) ((?:or|and)) (-[A-Za-z])(?![\w-])' % _OPT_LONG)          # --password or -p
_OPT_LONG_RE = re.compile(r'(?<![\w`/*$.=-])' + _OPT_LONG + r'(?:=[\w./:,@%-]*[\w/])?(?![\w-])')
# a client command with its options inside parentheses: log in to the database (mariadb -u root -p)
_DB_CLIENT_PAREN_RE = re.compile(r'(?<=\()(?:mariadb|mysql|mysqladmin|mysqldump|mariabackup|psql|sqlplus)(?:\s+-{1,2}[A-Za-z][\w-]*(?:[= ][\w./:@%-]+)?)+(?=\))')
# an interpreter one-liner inside a sentence: python -c 'import crypt; print crypt.crypt("password", ...)'
_INLINE_INTERP_RE = re.compile(r"""(?<![\w`/.-])(?:python3?|perl|ruby)\s+-[ce]\s+(?:'[^'\n]+'|"[^"\n]+")""")
_QUOTE_SPAN_RES = (re.compile(r"(?<![\w])'[^'\n]*'(?![\w])"), re.compile(r'"[^"\n]*"'))


def _inside_quotes(m: 're.Match') -> bool:
    """True when the match lies inside a quoted stretch of its line ('password --encrypted [hash]'): vendor literal text."""
    for rx in _QUOTE_SPAN_RES:
        for q in rx.finditer(m.string):
            if q.start() < m.start() and m.end() <= q.end():
                return True
    return False


_ZOS_DOC_RE = re.compile(r'(?i)\b(?:z/os|zos|racf|acf2|top secret)\b')
_ZOS_TABLE_HDR_RE = re.compile(r'^Parameter\s+Keyword\s+Value$')


def _collapse_parens(s: str) -> Optional[str]:
    """Replace every outermost balanced (...) group by (); None if the parentheses do not balance."""
    depth = 0
    res: List[str] = []
    for ch in s:
        if ch == '(':
            if depth == 0:
                res.append('(')
            depth += 1
        elif ch == ')':
            if depth == 0:
                return None
            depth -= 1
            if depth == 0:
                res.append(')')
        elif depth == 0:
            res.append(ch)
    return ''.join(res) if depth == 0 else None


def _zos_keyword_line(s: str) -> bool:
    """A line made only of upper-case keywords, `KEY(value)` groups and `KEY=VALUE` pairs (ACF2/JES2 parameters)."""
    if len(s) > 400 or '(' not in s and '=' not in s:
        return False
    s = _ZOS_COMMENT_RE.sub(' ', s).strip()
    if s.startswith('- '):
        s = s[2:].lstrip()
    s = _ZOS_LABEL_RE.sub('', s, count=1)
    s = _collapse_parens(s.rstrip('.') if s.endswith(').') else s)
    if not s:
        return False
    s = re.sub(r'(?<=\S)\s+\(\)', '()', s)
    toks = s.split()
    if not toks or not any('(' in t or '=' in t for t in toks):
        return False
    for t in toks:
        if not _ZOS_TOKEN_RE.match(t) or t.rstrip(',') in _ZOS_PROSE_WORDS:
            return False
    return True


def _zos_resource_name(s: str) -> bool:
    """`IEAABD.DMPAUTH.` / `STGADMIN.IGG.ALTER.SMS`: a bare resource or data set name (needs an upper-case qualifier)."""
    s = s.strip()
    return bool(_ZOS_RES_RE.match(s)) and '.' in s and bool(re.search(r'[A-Z]{3}', s))


_DATA_STRICT_RES = [re.compile(x) for x in (
    r'^-{1,2}(?:[A-Za-z]|[a-z][\w-]+)\s+\S',           # audit rules / options: -w /etc/passwd -p wa
    r'^[A-Za-z_][\w.\[\]-]*\s*=\s*\S',                # key=value, key = value, KEY="value"
    r'^\[[\w/.:@-]+\]$',                              # [section]
    r'^\*\s+(?:hard|soft|-)\s+\w+\s+\S+',             # limits.conf
    r'^(?:auth|account|password|session)\s+(?:required|requisite|sufficient|optional|include|'
    r'substack|\[)',                                  # PAM
    r'^/[\w./*-]+:\S',                                # grep -H output
    r'^[\w-]+:[\w./-]+$',                             # system-db:local
    r'^[\w*.,;-]+\.[\w*]+\s+[/@|!-]',                  # syslog selector: auth.* /var/log/secure
    r'^[A-Za-z][\w-]*\s+[\w@.-]+(?:,[\w@.-]+)+$',     # Ciphers a,b,c
    r'^\[?\.\.\.\]?\s*$',                             # ellipsis between output chunks
    r'^set\s+[\w:.]+\s*=\s*\S+$',                    # Solaris /etc/system: set noexec_user_stack=1
    r'^umask\s+[0-7]{3,4}$',                         # umask 077
    r'^set\s+[a-z]+(?:-[a-z0-9]+)+(?:\s+\S.*)?$',        # FortiOS: set admin-concurrent disable
    r'^\(\s*[A-Za-z_][\w$#]*\s*=.*$',                    # Oracle Net: (DESCRIPTION= / (ADDRESS=(PROTOCOL=tcp)...
    r'^(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Z0-9]+)+(?:\s*,\s*(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Z0-9]+)+)*$',   # cipher-suite list
    r'^[A-Za-z]\w*\s+\d+\s=\s\S.*$',                  # PrimaryGroupID 515 = Domain computers
    r'^#[A-Z_][A-Z0-9_]*(?:=\S*)?$',                 # #LOCK_AFTER_RETRIES (a commented-out key)
    r'^(?:block|pass)\s+(?:in|out|drop|return-\w+)\b[^.]*$',   # ipf/pf rules: block in log all
    r'^[a-z]+(?: [a-z]+){1,3} = \S+$',                # audit condition = auditing
    r'^(?:server|peer)\s+(?:\[[^\]\n]+\]|<[^>\n]+>|\S*\.\S+|\d\S*)(?:\s+(?:prefer|iburst|burst|\w+\s+\d+))*$',  # ntp.conf
    r'^\S(?:.*?\S)?(?<![.!?:;,])\s{2,}\S(?:.*?\S)?(?<![.!?:;,])\s{2,}\S',   # column-aligned rows
)]
# A prose line that introduces command output / config text
_XML_LINE_RE = re.compile(r'^<(?:/?[A-Za-z][\w:.-]*|\?[A-Za-z]|!--|![A-Z]).*>$')
# the first line of an element written over several lines: `<Valve className="x"` ... `  prefix="access"` ... `/>`
_XML_OPEN_RE = re.compile(r'^<[A-Za-z][\w:.-]*\s+[\w:.-]+\s*=.*(?<![>.:?!])$')
_XML_BARE_OPEN_RE = re.compile(r'^<[A-Za-z][\w:.-]*$')                       # <defaultProxy   (its attributes follow on the next lines)
# `r -- SELECT (read)`, `arwdDxt -- ALL PRIVILEGES`, `* -- grant option`, `/yyyy -- role that granted it`: a legend of `key -- meaning` lines
_LEGEND_RE = re.compile(r'^(?:[A-Za-z*]|[A-Za-z]{2,10}(?:=\S*)?|=\S+|/\S+) -- \S.*$')
_LEGEND_STRICT_RE = re.compile(r'^(?:[A-Za-z*]|[A-Za-z]{2,10}=\S*|=\S+|/\S+) -- \S.*$')   # a key of one character, or with `=` or `/`
_XML_ATTR_RE = re.compile(r'^\s*[\w:.-]+\s*=\s*\S')
_OUTPUT_INTRO_RE = re.compile(
    r'(?i)\b(?:output|results?|similar to|following (?:lines?|rules?|keywords?|values?|entries|'
    r'settings?|configuration|content|text)|example|as follows|as below|displayed)\b[^.]*:\s*$')

# Registry detection ---------------------------------------------------------
# A registry path alone on a line: HKLM\Software\Adobe\Acrobat Reader\DC\Installer (or the \Software\... tail under an empty
# "Registry Path:"). Segments may hold spaces; the last segment may not.
_REG_SEG = r'\\[^\\\s]+(?: [A-Z0-9][^\\\s]*){0,3}'          # \Segment (extra words must be capitalised)
_REG_PATH_LINE_RE = re.compile(
    r'^(?:(?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)(?:%s)+|(?:%s){2,})\\?(?:\s+=\s+\S[^\n]*)?\s*$' % (_REG_SEG, _REG_SEG))   # an optional `= value` tail: ...\\PopupsAllowedForUrls\\1 = mydomain.com
_REG_PATH_LINE_LOWER_RE = re.compile(                           # HKCU\software\policies\microsoft\office\16.0\common\security\trusted locations
    r'^(?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)(?:\\[^\\\s]+(?: [A-Za-z0-9][^\\\s]*){0,3})+\\?\s*$')
_REG_PATH_STOP_RE = re.compile(r'(?i)\b(?:is|are|was|be|set|to|the|if|and|or|not|should|must|will|for|of|in|as|than|when|that|this|then)\b')


def _reg_path_line(s: str) -> bool:
    """A line that is only a registry path (a hive-prefixed one may hold lower-case words in a segment, but never a stop word)."""
    return bool(_REG_PATH_LINE_RE.match(s) or (_REG_PATH_LINE_LOWER_RE.match(s) and not _REG_PATH_STOP_RE.search(s)))


_REG_START_RE = re.compile(
    r'^(?:Windows Registry Editor Version|\[HKEY_|\s*\*?\s*Registry\s*(?:Hive|Path|Key)\s*[:\\]|'
    r'\s*\*?\s*(?i:Value\s+Name)\s*:)')
_REG_CONT_RE = re.compile(
    r'^(?:\s*\*?\s*Registry\s*(?:Hive|Path|Key)\s*[:\\]|\s*\*?\s*(?i:Value\s+(?:Name|Type|Data))\s*:|'
    r'\s*\*?\s*Type\s*:|\s*\*?\s*Value\s*:|\s*Key\s*:|\[HKEY_|"[^"]+"\s*=|@\s*=|'
    r'\s*\*\s*Note\s*:|\s*0x[0-9A-Fa-f]+\b|\s*Windows Registry Editor Version)')
# a hive name alone on a line, the value of a `Registry Hive:` label that is written on the line below it (Adobe); backticks tolerated
_REG_HIVE_LINE_RE = re.compile(r'^`?(?:HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR)`?\s*$')
_IOS_DOC_RE = re.compile(r'(?i)\b(?:cisco|ios|nx-os|arista|brocade|aruba)\b')
_MOBILE_DOC_RE = re.compile(r'(?i)\b(?:apple|ipados|macos)\b')
_NETWORK_DOC_RE = re.compile(
    r'(?i)\b(?:cisco|juniper|junos|router|switch|network device|ios|nx-os|arista|palo alto|'
    r'f5|firewall|brocade|aruba|infoblox)\b')
_STRONG_STOP_RE = re.compile(
    r'(?i)^(?:if|verify|note|notes|ensure|run|enter|execute|check|review|perform|navigate|open|'
    r'select|click|this|these|the following)\s')
_NAV_LEAD_WORDS = frozenset(
    'select navigate click go open choose expand double-click right-click in on from to under then '
    'and the using use at via see'.split())
# Short unpunctuated entries of a list ("Change schema master", "Enterprise Admins (Users node)"). A UI action
# verb or a connector at the start means an instruction/sentence instead.
_ACTION_START_RE = re.compile(
    r'(?i)^(?:select|click|open|enter|run|navigate|expand|double-click|right-click|verify|ensure|review|start|press|'
    r'go|determine|ask|interview|if|for|to|from|in|on|the|a|an|this|these|that|note|see)\b')
_PAREN_SENT_RE = re.compile(r'^\(.*\)$')
_CONNECTOR_RE = re.compile(r'(?i)^\s*-?(?:or|and)-?\s*:?\s*$')     # or / and / -or- between alternatives
# Compound-statement lines of a shell script. Several start with a prose word ("for", "if",
# "set"), so a command block must recognise them explicitly to keep a script in one piece.
_SHELL_KW_RE = re.compile(
    r'^(?:(?:for|while|until)\b.*(?:\\|;\s*do|\bdo)|if\s+[\[(!].*|if\b.*;\s*then|elif\b.*|'
    r'else|fi|done|then|do|esac|break|continue|case\s.*\sin|set\s+--?(?:\s.*)?)$')
# "..., this is a finding." closes a data block: it is the sentence that follows the example output
_FINDING_RE = re.compile(r'(?i)\b(?:this is|is|not) a finding\b')

# Text-block detection -------------------------------------------------------
_CONF_HEADER_RE = re.compile(r'^#\s+TYPE\s+DATABASE\s+USER\b')          # pg_hba.conf column header
_CONF_STANZA_RE = re.compile(r'^\s*(?:input|module|template|ruleset|action|global|main_queue)\(')  # rsyslog
_POLICY_BULLET_RE = re.compile(r'^\s*[-*]\s+Policy (?:Name|State|Value)(?: \d+)?\s*:')
_LIST_RE = re.compile(r'^\s*(?:[-*]\s+\S|Built-in\s)')
_EVENT_RE = re.compile(r'\(Subcategory:\s|^\s*\d{4}\s+-\s+\S')
_SAMPLE_RE = re.compile(r'Copyright \(c\) Microsoft Corporation|Microsoft \(R\)')
_CERT_RE = re.compile(
    r'^\s*(?:Subject|Issuer|Thumbprint|NotAfter|NotBefore|Serial Number|Not Before|Not After)\s*:|'
    r'(?:BEGIN|END) CERTIFICATE')
_PERM_RE = re.compile(
    r':\s*\((?:[A-Z]{1,2}|[A-Z]+(?:,[A-Z]+)*)\)|'
    r'^\s*(?:NT AUTHORITY|NT SERVICE|BUILTIN|CREATOR OWNER)\\|'
    r'^\s*Successfully processed \d+ files|^\s*S-1-\d+(?:-\d+)+\b|'
    r'^\s*[\w.-]+(?: [\w.-]+){0,5}\s*[-:(]\s*(?:Full [Cc]ontrol|Read(?: &| and)? [Ee]xecute|Modify|Write)\b')
# ACL tables: "Type - Allow for all", "Principal - Access - Applies to", "Users - Read - This key"
_ACL_RE = re.compile(
    r'^\s*(?:(?:Type|Inherited from|Principal|Applies to|Access)\s+-\s+\S[^\n]*|'
    r'[^-\n]{1,60}?\s-\s[^-\n]{1,80}?\s-\s[^\n]{1,80})$')
_PATH_START_RE = re.compile(
    r'^\s*(?:[A-Za-z]:\\|\\\\|(?:HKLM|HKCU|HKU)\\|HKEY_[A-Z_]+\\|%[A-Za-z]+%\\|\\(?:Program Files|Windows))')
_DEF_RE = re.compile(r'^\s*([A-Z][A-Za-z0-9 ()_/.-]{0,50}?):\s+\S')
_DEF_KNOWN_RE = re.compile(
    r'(?i)^(?:registry (?:hive|path|key)|value (?:name|type|data)|type|value|setting|policy path|'
    r'policy (?:name|state|value)(?: \d+)?|'
    r'subject|issuer|thumbprint|serial number|not before|not after|notafter|owner|group|path|'
    r'permissions|mode|status|state|start ?type|startup type|service name|display name|account|'
    r'name|version|command line)$')
_DEF_EXCLUDED_LABEL_RE = re.compile(
    r'(?i)^(?:%s|notes?|warnings?|examples?|important|caution|tip|fix|finding|verify|results?|step)\b'
    % PROSE_STARTERS)

# Inline patterns --------------------------------------------------------------
_PH_OPEN, _PH_CLOSE = '\ue000', '\ue001'
_PH_RE = re.compile('%s(\\d+)%s' % (_PH_OPEN, _PH_CLOSE))

# "If the value for bProtectedMode is not set to ...": a registry value name in prose
# ... but only where the text is about the registry (a path, a REG_ type or the word itself earlier in the section)
_REG_CTX_RE = re.compile(
    r'(?i)\bregistry\b|\bHK(?:LM|CU|U|CR|EY_[A-Z_]+)\b|\bREG_(?:DWORD|QWORD|SZ|MULTI_SZ|EXPAND_SZ|BINARY)\b')
# Registry type and value name written in quotes (or made bold by the old script): `"REG_DWORD = 1"`, `value for "SyncDisabled" is`
_REG_TYPES = r'REG_(?:DWORD|QWORD|SZ|MULTI_SZ|EXPAND_SZ|BINARY)'
_REG_TYPE_Q_RE = re.compile(r'(?:"(%s(?: ?= ?[^"*`\n]{1,60})?)"|(?<![\w`*])\*\*(%s(?: ?= ?[^"*`\n]{1,60})?)\*\*(?![\w*]))' % (_REG_TYPES, _REG_TYPES))
_REG_VALNAME_RE = re.compile(
    r'\b((?:[Tt]he )?[Vv]alue(?: name)?(?: for| of)? )(?:"([A-Za-z][\w.-]{2,60})"|(?<![\w`*])\*\*([A-Za-z][\w.-]{2,60})\*\*(?![\w*]))'
    r'(?=\s+(?:is|are|does|do|has|exists|with)\b)')
_REG_ASSIGN_CODE_RE = re.compile(r'`(%s)` ?= ?((?:0x[0-9A-Fa-f]+|\d+)(?: ?\(\d+\))?)(?![\w`])' % _REG_TYPES)   # old-script `REG_DWORD` = 1
_REG_ASSIGN_RE = re.compile(r'(?<![\w`])%s ?= ?(?:0x[0-9A-Fa-f]+|\d+)(?: ?\(\d+\))?(?![\w`])' % _REG_TYPES)   # REG_DWORD = 1
_VALUE_FOR_RE = re.compile(r'\b((?:[Tt]he )?[Vv]alue(?: for)? )([A-Za-z][A-Za-z0-9_]*)(\s+(?:is|does|are)\b)')
# a lower-case value name (Office: `macroruntimescanscope`) is only taken when the same line names a REG_ type
_VALUE_NAME_STOP = {'the', 'this', 'that', 'these', 'those', 'a', 'an', 'any', 'each', 'all', 'your', 'its', 'which', 'it',
                    'not', 'set', 'is', 'are', 'does', 'do', 'one', 'both', 'either', 'registry', 'policy', 'setting',
                    'name', 'names', 'type', 'data', 'number', 'entry', 'key', 'field'}
# TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: a cipher-suite identifier is code
# $ORACLE_HOME/network/admin, $CATALINA_BASE/webapps/<APP_NAME>/WEB-INF/web.xml, a bare $JAVA_HOME (needs an underscore)
_ENVVAR_PATH_RE = re.compile(
    r'(?<![\w`])\$[A-Z][A-Z0-9_]*(?:(?:/(?:[\w.*-]*[\w*-]|<[A-Za-z][\w -]{0,30}>))+(?:/(?![\w<]))?|(?<=_[A-Z0-9])[A-Z0-9_]*(?![\w/`<]))')
_CIPHER_RE = re.compile(r'(?<![\w`])(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Z0-9]+)+(?![\w`])')
_PLIST_TAG = r'</?(?:key|string|integer|real|array|dict|true|false|data|date|plist)(?:\s[^<>\n]*)?/?>'
# [C:\Program Files\ArcGIS\Server] / [<ARCGIS_HOME>\framework\etc]: a bracketed path placeholder is code, never bold.
# The brackets stay outside the code span, as for every other bracketed path.
_BRACKET_PATH_START = r'(?:[A-Za-z]:\\|\\\\[\w.-]+\\|%[A-Za-z]+%\\|<[\w -]{1,40}>[\\/])'
_BRACKET_PATH_BOLD_RE = re.compile(r'\*\*\[(%s[^\]\[*`\n]*)\]\*\*' % _BRACKET_PATH_START)   # **[C:\x\y]**  (old-script bold)
_BRACKET_PH_PATH_RE = re.compile(r'(?<![\w`])\[(<[\w -]{1,40}>[\\/][^\]\[*`\n]*)\]')            # [<ARCGIS_HOME>\x\y]
# `<Valve className="x" />`, `<Context>`, `<enter>`, `<APP_NAME>` in prose are code: a renderer would take them for HTML and hide them
_XML_TAG = r'</?[A-Za-z][\w:.-]*(?:\s[^<>\n]*?)?\s*/?>'
# deployXML="false", jmxremote.ssl="false": an attribute / property assignment is code, not a quoted word
_ASSIGN_RE = re.compile(r'(?<![\w`.=-])[A-Za-z_][\w.:-]*="[^"`\n]{1,80}"')
# ssmc.webserver.service.network=<interface_name>: a property set to a placeholder is one span
_KEY_PH_RE = re.compile(r'(?<![\w`/.=-])[A-Za-z_][\w.:-]*=<[^<>\n]+>')
# a single-quoted command that holds placeholders is one span, quotes included: 'dig @<Primary_IP> <ZONE> SOA'
_SQ_CMD_PH_RE = re.compile(r"(?<![\w'])'([a-z][\w.-]*\s[^'\n]{0,150}<[^<>\n]+>[^'\n]{0,150})'(?![\w'])")
_ADJ_TAG_SPANS_RE = re.compile(r'`(<[^`\n]*>)` `(<[^`\n]*>)`')
_TAG_PATH_SPANS_RE = re.compile(r'`(<[^`\n]*>)``([^`\n]+)`')       # `<Oracle Home path>``/bin` (new span touching the old-script one)
_XML_RE = re.compile(r'(?<![\w`])%s(?:(?:[\w.\-]{1,60}|\s)?%s)*' % (_XML_TAG, _XML_TAG))
# a placeholder drive: **<drive>:\Program Files\Tanium\http\**  /  <drive>:\Program Files\Tanium
_PH_DRIVE_PATH = r'<[A-Za-z][\w -]{0,20}>:\\'
# <APP NAME>/WEB-INF/web.xml, <install dir>\bin: a placeholder that starts a path
_PH_LEAD_PATH_RE = re.compile(r'(?<![\w`])<[A-Za-z][\w -]{0,30}>(?:[/\\][\w.*-]*[\w*-])+')
# a bold option or word that holds a tag (`**-k <keyname>**`): a renderer hides the tag, so the whole span is code
_BOLD_TAG_RE = re.compile(r'(?<![\w`*])\*\*(?=\S)([^*\n]*<[A-Za-z][\w -]{0,30}>[^*\n]*?)(?<=\S)\*\*(?![\w*])')   # a real opener/closer, not two bold spans' inner `** x **`
# https://<your xylok host>/oauth2/login
_URL_PH = r'<[A-Za-z][\w -]{0,30}>'
_URL_PH_RE = re.compile(r'(?<![\w`])(?:https?|s?ftp|ftps|scp|ssh|ldaps?|smb|nfs|file)://(?:[^\s<>`]|%s)*%s(?:[^\s<>`]|%s)*' % (_URL_PH, _URL_PH, _URL_PH))
_PH_DRIVE_BOLD_RE = re.compile(r'\*\*(%s[^*\n]*)\*\*' % _PH_DRIVE_PATH)
_PH_DRIVE_RE = re.compile(
    r'(?<![\w`])%s(?:[\w.$%%@{}#+()-]+(?: [\w.$%%@{}#+()-]+){0,3}\\)*(?:[^\s,;"\'`()<>]*[^\s,;"\'`().:\]>])?' % _PH_DRIVE_PATH)
_PLIST_BOLD_RE = re.compile(r'\*\*(<[^*\n]*>)\*\*')      # **<key>x</key> <false/>**  (bold came from the XSLT)
_PLIST_QUOTED_RE = re.compile(r'["\u201c](<[^"\u201c\u201d\n]*>)["\u201d]')   # "<key>x</key> <false/>"
_PLIST_RE = re.compile(r'(?<![\w`])%s(?:(?:[\w.\-]{1,60}|\s)?%s)*' % (_PLIST_TAG, _PLIST_TAG))
_EXISTING_SPANS_RE = re.compile(
    r'`[^`\n]+`|\*\*[^*\n]+\*\*|\[[^\]\n]*\]\([^)\n]*\)|(?:https?|s?ftp|ftps|scp|ssh|ldaps?|smb|nfs|file)://(?![^\s<]*<)[^\s)>\]]+')
_QUOTED_RE = re.compile(r'["\u201c]([^"\u201c\u201d\n]{1,200})["\u201d]')
_QUOTED_REG_RE = re.compile(r'"((?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)\\[^"]*)"')
_QUOTED_SHARE_RE = re.compile(r'"((?:ADMIN|IPC|[A-Z])\$)"')
_REG_PATH_RE = re.compile(
    r'\b(?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)'
    # intermediate segments may hold spaces when the extra words are capitalised ("Acrobat Reader"), or be a <placeholder with spaces>
    r'(?:\\(?:<[^<>\n]{1,60}>(?=\\)|[^\\\s,;"\'`]+(?: [A-Z0-9][^\\\s,;"\'`]*)*(?=\\)))*'
    r'\\(?:<[^<>\n]{1,60}>|[^\s,;"\'`]*[^\s,;"\'`.)\]>])')
# a registry path with a <placeholder> segment, coded as one span before the placeholder-led path rule can take its tail
_REG_PATH_PH_RE = re.compile(
    r'\b(?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)(?:\\[^\\\s,;"\'`<]+(?: [A-Z0-9][^\\\s,;"\'`]*)*)*\\<[^<>\n]{1,60}>(?:\\[^\\\s,;"\'`]+)*(?<![.,;)\]])')
_WIN_PATH_RE = re.compile(
    r'(?<![\w`])(?:[A-Za-z]:\\|\\\\[\w.-]+\\)'
    r'(?:[\w.$%@{}#+()-]+(?: [\w.$%@{}#+()-]+){0,3}\\)*'
    r'(?:[^\s,;"\'`()]*[^\s,;"\'`().:\]>])?')
_ENV_PATH_RE = re.compile(r'%[A-Za-z]+%\\[^\s,;"\'`]*[^\s,;"\'`.)\]>]')
_UNIX_PATH_RE = re.compile(
    r'(?<![\w/`.])/(?:etc|var|usr|home|opt|boot|root|sys|proc|dev|tmp|bin|sbin|lib|lib64|srv|mnt|run|media)'
    r'(?:/[^\s,;"\'`()]*[^\s,;"\'`().:\]>])?(?![\w])')
_GUID_RE = re.compile(r'\b[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\b')
_CCI_RE = re.compile(r'\bCCI-\d+\b')
# "Select the Add button." -> "Select the **Add** button." (Title-Case element name, then its kind)
_UI_ELEMENT_RE = re.compile(
    r'\b((?:Select|Click|Choose|Press|Double-click|Right-click)\s+the\s+)([A-Z][\w/-]*(?:\s+[A-Z][\w/-]*)*)'
    r'(\s+(?:buttons?|tab|menu|field|option|checkbox|check box|icon)\b)')
_POLICY_PATH_RE = re.compile(
    r'(Policy Path:\s*)([^\s*`\\\ue000\ue001][^\n*`\ue000\ue001]*?\\[^\n*`\ue000\ue001]*?)(\\?\.?\s*)$')
_BROWSER_URL_RE = re.compile(r'(?<![\w`/])(?:chrome|edge|about)://[\w][\w./#?=&%-]*[\w/]')
_NAV_RE = re.compile(r'\s+(?:->|\u2192|>>|>)\s+(?!\d)')


def _alternation(names: List[str]) -> str:
    return '|'.join(re.escape(n) for n in sorted(set(names), key=len, reverse=True))


def _word_regex(names: List[str]):
    return re.compile(r'(?<![\w`*.])(?:%s)(?![\w`*]|\.\w)' % _alternation(names))


_EXT_ALT = _alternation(FILE_EXTENSIONS)
_NAME_ALT = _alternation(FILE_NAMES)
_UNIX_ROOTS = ('etc|var|usr|home|opt|boot|root|sys|proc|dev|tmp|bin|sbin|lib|lib64|srv|mnt|'
               'run|media')

# Relative Windows paths: .\scripts\x.ps1, ..\conf, config\settings.ini (never DOMAIN\account)
_REL_WIN_PATH_RE = re.compile(
    r'(?<![\w`\\/.:])(?:\.{1,2}\\(?:[\w.$%@{}#+-]+\\)*[\w.$%@{}#+-]+|'
    r'(?:[\w.$%@{}#+-]+\\)+[\w$%@{}#+-]+\.(?i:EXT)\b)'.replace('EXT', _EXT_ALT))
# Relative unix paths: ./run.sh, ../conf, ~/.ssh/config, conf.d/audit.rules
_REL_UNIX_PATH_RE = re.compile(
    r'(?<![\w`/.:~])(?:(?:\./|\.\./|~/)[\w.$%@{}#+/-]*[\w$%@{}#+-]|'
    r'(?:[\w.$%@{}#+-]+/)+[\w$%@{}#+-]+\.(?i:EXT)\b)'.replace('EXT', _EXT_ALT))
# Absolute paths to a file under any root: /ssmc/conf/security_config.properties (the known roots of _UNIX_PATH_RE are not needed)
_ABS_FILE_PATH_RE = re.compile(
    r'(?<![\w`/.:~])/(?:[\w.$%@{}#+-]+/)+[\w$%@{}#+-]+\.(?i:EXT)\b'.replace('EXT', _EXT_ALT))
# Bare file names: sshd_config, audit.rules, config.xml
_FILENAME_RE = re.compile(
    r'(?<![\w`*/\\.@-])(?:NAMES|[\w$%-]+(?:\.[\w$%-]+)*\.(?i:EXT))(?![\w`*@/\\-]|\.\w)'
    .replace('NAMES', _NAME_ALT).replace('EXT', _EXT_ALT))
# A whole quoted string that is a path or file name
_PATHLIKE_RE = re.compile(
    r'^(?:(?:[A-Za-z]:\\|\\\\|%[A-Za-z_]+%|/(?:ROOTS)\b|\.{1,2}[\\/]|~/|'
    r'(?:HKLM|HKCU|HKU|HKEY_[A-Z_]+)\\)[^"\u201c\u201d]*|'
    r'[\w$%.-]+(?:[\\/][\w .$%-]+)*\.(?i:EXT))$'.replace('ROOTS', _UNIX_ROOTS).replace('EXT', _EXT_ALT))

_EXE_RE = re.compile(r'(?<![\w`*.-])(?:%s)(?![\w`*-]|\.\w)' % _alternation(EXECUTABLES))
_KEYWORD_RE = _word_regex(KEYWORDS)
_SOFT_KEYWORD_RE = re.compile(
    r'(?<![\w`*])(to|is|as|=|:)(\s+)(%s)(?![\w`*])' % _alternation(SOFT_KEYWORDS))
_SERVICE_RE = _word_regex(SERVICES)
_GUI_MULTI = [g for g in GUI_LABELS if ' ' in g or g.startswith('.')]
_GUI_SINGLE = [g for g in GUI_LABELS if g not in _GUI_MULTI]
_GUI_MULTI_RE = _word_regex(_GUI_MULTI + TOOLS)
_GUI_SINGLE_RE = re.compile(
    r'(?<![\w`*])(?:{a})(?:\s+(?:{a}))*(?![\w`*])'.format(a=_alternation(_GUI_SINGLE)))


class _Masker:
    """Swaps finished spans for placeholders so later rules cannot touch them."""

    def __init__(self) -> None:
        self.items: List[str] = []

    def put(self, text: str) -> str:
        self.items.append(text)
        return '%s%d%s' % (_PH_OPEN, len(self.items) - 1, _PH_CLOSE)

    def sub(self, pattern, render, text: str) -> str:
        return pattern.sub(lambda m: self.put(render(m)), text)

    def restore(self, text: str) -> str:
        # Placeholders may contain earlier placeholders; unwrap until none remain.
        for _ in range(10):
            if _PH_OPEN not in text:
                break
            text = _PH_RE.sub(lambda m: self.items[int(m.group(1))], text)
        return text


class MarkdownFormatter:
    """Formats STIG rule text (Vulnerability Discussion, Fix Text, Check Content)."""

    _body_start = 0     # index in the output list where the open code block's body begins
    _network = False    # True for network-device STIGs (enables Cisco IOS detection)
    _in_cli_check = False   # re-entrancy guard for the `cli%` data check in _data_strict
    _zos_doc = False    # the front matter names z/OS, RACF or ACF2: data set names in prose are code
    _junos_doc = False  # the front matter names Juniper/Junos: relative `set <keyword> …` lines are configuration
    _cli = 'cisco-ios'  # fence language for device CLI: 'cisco-ios' for IOS-style documents, else 'shell'
    _cli_roots = False  # True for CLI-product STIGs such as NetApp ONTAP (enables CLI_ROOTS)
    _expect_data = False    # previous prose line ended in ':' - config/output lines may follow
    _strong_data = False    # ... and it announced output ("Example output:")
    _strong_block = False   # the open text block holds announced output (runs to a blank line)
    _prev_prose = ''        # the last prose line (markup removed), for config lines that echo it
    _banner = None          # closing delimiter of a device banner that is still open
    _reg_ctx = False        # the current section has mentioned the registry (enables `value for <Name>`)

    # ------------------------------------------------------------------ public

    def format(self, markdown: str) -> str:
        front_matter, body = self._split_front_matter(markdown)
        # Apple's iOS/iPadOS is not Cisco IOS: never treat those documents as network-device STIGs
        self._network = bool(_NETWORK_DOC_RE.search(front_matter)) and not _MOBILE_DOC_RE.search(front_matter)
        self._cli = 'cisco-ios' if (not self._network or _IOS_DOC_RE.search(front_matter)) else 'shell'
        self._cli_roots = bool(_CLI_DOC_RE.search(front_matter))
        self._junos_doc = bool(re.search(r'(?i)\b(?:juniper|junos)\b', front_matter))
        self._zos_doc = bool(_ZOS_DOC_RE.search(front_matter))
        return front_matter + self.format_body(body)

    @staticmethod
    def _split_glued_tags(lines: List[str]) -> List[str]:
        """`... to fit your needs.<head>` followed by markup: the XSLT lost the line break before the tag."""
        out: List[str] = []
        for i, line in enumerate(lines):
            m = _GLUED_TAG_RE.match(line)
            nxt = lines[i + 1] if i + 1 < len(lines) else ''
            if m and len(m.group(1).split()) >= 3 and MarkdownFormatter._xml_line(nxt.strip()):
                out.extend([m.group(1), m.group(2)])
            else:
                out.append(line)
        return out

    def _bullet_run_splits(self, lines: List[str], idx: int) -> bool:
        """True when a block started at the bullet `lines[idx]` would split its list into fenced and plain items.

        The run is the contiguous bullet lines (no blank line between). A prose item above the start line, or a
        non-indented prose item below it (an indented line always continues a block, so it does not split), makes
        the whole list prose."""
        a = idx
        while a > 0 and _BULLET_ITEM_RE.match(lines[a - 1]):
            a -= 1
        b = idx
        while b + 1 < len(lines) and _BULLET_ITEM_RE.match(lines[b + 1]):
            b += 1
        for k in range(a, b + 1):
            if k == idx or self._list_data(lines[k]) or self._data_strict(lines[k]):
                continue
            if k < idx or lines[k][:1] not in (' ', '\t'):
                return True
        return False

    @staticmethod
    def _followed_by_h4(lines: List[str], idx: int) -> bool:
        """True when the next non-blank line after `lines[idx]` is a `#### ` heading (or there is none)."""
        for k in range(idx + 1, len(lines)):
            if lines[k].strip():
                return lines[k].startswith('#### ')
        return True

    def _script_lang(self, lines: List[str], idx: int, end: int) -> str:
        """Language of a script block: the type of its first line that is not a comment."""
        for k in range(idx, end + 1):
            s = lines[k].strip()
            if not s or s.startswith('#'):
                continue
            t = self._command_type(s)
            if t in ('powershell', 'shell', 'sql', 'cisco-ios'):
                return t
            if re.match(r'^az\s+\w', s):
                return 'shell'
            if re.match(r'^(?:\$[\w:]+\s*=|[A-Z][a-z]+-[A-Z]\w+)', s):
                return 'powershell'
            return 'text'
        return 'text'

    def _script_end(self, lines: List[str], idx: int) -> int:
        """Index of the last line of the shell script that starts with the `#!` line at `idx`.

        Blank lines inside the script are kept; a heredoc runs to its delimiter (a stray character in front of it,
        `%EOF`, is tolerated); the script ends at the last script line before a heading, `---`, a finding or a
        sentence of prose."""
        last = idx
        heredoc: Optional[str] = None
        for k in range(idx + 1, min(idx + 250, len(lines))):
            t = lines[k]
            s = t.strip()
            if heredoc is not None:
                if s == heredoc or re.match(r'^[^\w\s]{1,2}\s*%s$' % re.escape(heredoc), s):
                    heredoc = None
                elif _HEADING_RE.match(t) or s == '---':
                    break
                last = k
                continue
            if not s:
                continue
            if ((_HEADING_RE.match(t) and not _HASH_BANNER_RE.search(t)) or s == '---' or _FINDING_RE.search(s)
                    or _STEP_RE.match(s) or re.match(r'(?i)^(?:https?|ftp)://', s)):
                break
            scripty = (s.startswith('#') or _SHELL_KW_RE.match(s) or self._command_type(s)
                       or re.match(r'^[A-Za-z_]\w*=', s) or re.match(r'^(?:fi|done|esac|else|then|do|\}|\{)\b', s))
            if not scripty and (self._looks_like_sentence(s) or _PROSE_RE.match(s)):
                break
            h = _HEREDOC_RE.search(s)
            if h:
                heredoc = h.group(1)
            last = k
        if heredoc is not None:             # the delimiter never came: keep only the paragraph of the `<<`
            for k in range(idx + 1, last + 1):
                if _HEREDOC_RE.search(lines[k]):
                    end = k
                    while end + 1 <= last and lines[end + 1].strip():
                        end += 1
                    return end
        return last

    def format_body(self, body: str) -> str:
        lines = body.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        lines = self._split_glued_tags(lines)
        out: List[str] = []
        active = False                      # inside a content section
        fence: Optional[str] = None         # language of the code block we opened
        keep_next = False                   # a blank line was kept inside the block
        src_fence: Optional[Tuple[str, int]] = None   # fence that already existed in the source
        prev = ''
        skip_to = -1

        for idx, line in enumerate(lines):
            if idx <= skip_to:
                continue
            # Fences already present in the source are copied through untouched.
            if src_fence is not None:
                out.append(line)
                s = line.strip()
                m = _FENCE_RE.match(s)
                if m and s == m.group(1) and m.group(1)[0] == src_fence[0] \
                        and len(m.group(1)) >= src_fence[1]:
                    src_fence = None
                continue

            stripped = line.strip()

            heading = _HEADING_RE.match(line)
            if heading and active and len(heading.group(1)) < 3 \
                    and not heading.group(2).startswith('Group:'):
                heading = None      # '# command' in rule text is a root shell prompt
            if (heading and active and (len(heading.group(1)) >= 5
                                       or (len(heading.group(1)) == 3 and not self._followed_by_h4(lines, idx)))):
                # (a real rule heading `### title` is always followed by `#### …`; one inside the rule text is the vendor's)
                if _HASH_BANNER_RE.search(line):
                    heading = None          # `###### Sets the AAD Admin ... ######`: a comment banner of a script, not a heading
                else:
                    # a vendor sub-heading (`##### Example Monitoring Script`) inside the rule text: the section stays active
                    fence = self._close(out, fence)
                    self._expect_data = self._strong_data = False
                    self._prev_prose = ''
                    out.append(line)
                    prev = line
                    continue
            if heading or stripped == '---':
                self._reg_ctx = False
                fence = self._close(out, fence)
                self._expect_data = self._strong_data = False
                self._prev_prose = ''
                if heading:
                    name = heading.group(2).strip().lower()
                    active = (len(heading.group(1)) == 4
                              and (name in _CONTENT_SECTIONS or (active and name not in _META_SECTIONS)))
                else:
                    active = False
                out.append(line)
                prev = line
                continue

            m = _FENCE_RE.match(stripped)
            if m:
                fence = self._close(out, fence)
                self._expect_data = self._strong_data = False
                self._prev_prose = ''
                src_fence = (m.group(1)[0], len(m.group(1)))
                out.append(line)
                prev = line
                continue

            if not active:
                out.append(line)
                prev = line
                continue

            if not self._reg_ctx and _REG_CTX_RE.search(line):
                self._reg_ctx = True

            lc = _LABEL_CMD_RE.match(stripped)
            if lc and _DOCKER_CMD_RE.match(lc.group(2)):
                fence = self._close(out, fence)
                out.append(lc.group(1) + ':')       # "Add: curl ...": the label stays prose, the command is fenced
                out.append('')
                line = lines[idx] = lc.group(2)
                stripped = line.strip()
            adoc = _ADOC_SRC_RE.match(stripped)
            if adoc and idx + 1 < len(lines) and lines[idx + 1].strip() == '----':
                end = next((j for j in range(idx + 2, len(lines)) if lines[j].strip() == '----'), None)
                if end is not None:
                    fence = self._close(out, fence)
                    lang = 'shell' if (adoc.group(1) or '').lower() in ('bash', 'sh', 'zsh', 'shell') else 'text'
                    out.append('```' + lang)
                    out.extend(lines[idx + 2:end])
                    out.append('```')
                    skip_to = end
                    self._expect_data = self._strong_data = False
                    self._prev_prose = ''
                    prev = ''
                    continue

            if self._banner is None and fence is None and _SHEBANG_RE.match(stripped):
                end = self._script_end(lines, idx)
                out.append('```shell')
                out.extend(lines[idx:end + 1])
                out.append('```')
                skip_to = end
                self._expect_data = self._strong_data = False
                self._prev_prose = ''
                prev = ''
                continue

            if self._banner is None and fence is None and _HASH_ONLY_RE.match(stripped):
                k = idx                     # a comment banner (`######` / `###### title ######` / `######`) that opens a script
                while k + 1 < len(lines) and (_HASH_ONLY_RE.match(lines[k + 1].strip())
                                              or (_HASH_BANNER_RE.search(lines[k + 1]) and lines[k + 1].lstrip().startswith('###'))):
                    k += 1
                nxt = lines[k + 1].strip() if k + 1 < len(lines) else ''
                if (nxt and not _HEADING_RE.match(lines[k + 1]) and not _FINDING_RE.search(nxt)
                        and (self._command_type(nxt) or re.match(r'^[A-Za-z_$][\w$-]*(?:\s|=|$)', nxt))
                        and not self._looks_like_sentence(nxt)):
                    end = self._script_end(lines, idx)
                    out.append('```' + self._script_lang(lines, idx, end))
                    out.extend(lines[idx:end + 1])
                    out.append('```')
                    skip_to = end
                    self._expect_data = self._strong_data = False
                    self._prev_prose = ''
                    prev = ''
                    continue

            if self._banner is None and _DOD_BANNER_START_RE.match(stripped):
                # the banner runs over the opening paragraph, "By using this IS ..." and the "-" conditions (blank
                # lines between them allowed); it ends at the last of those, before the first other non-blank line
                end = idx
                for k in range(idx + 1, min(idx + 40, len(lines))):
                    t = lines[k].strip()
                    if not t:
                        continue
                    if not _DOD_BANNER_BODY_RE.match(t):
                        break
                    end = k
                if end > idx or (_DOD_BANNER_SHORT_RE.match(stripped) and not _FINDING_RE.search(stripped)):
                    fence = self._close(out, fence)
                    out.append('```text')
                    out.extend(lines[idx:end + 1])
                    out.append('```')
                    skip_to = end
                    self._expect_data = self._strong_data = False
                    self._prev_prose = ''
                    prev = ''
                    continue

            if self._banner is None and _OPEN_QUOTE_RE.match(line) and line.count('"') % 2 == 1:
                end = next((j for j in range(idx + 1, min(idx + 80, len(lines)))
                            if lines[j].count('"') % 2 == 1 and lines[j].rstrip().endswith('"')
                            and not _HEADING_RE.match(lines[j])), None)
                if end is not None:
                    # a shell string assignment that spans paragraphs (a banner): keep it as one block,
                    # together with the command that uses it
                    fence = self._close(out, fence)
                    out.append('```shell')
                    out.extend(lines[idx:end + 1])
                    j = end + 1
                    k = j
                    while k < len(lines) and not lines[k].strip():
                        k += 1
                    if k < len(lines) and self._command_type(lines[k]) == 'shell' and k - j <= 2:
                        out.extend(lines[j:k])
                        while k < len(lines) and lines[k].strip() and self._command_type(lines[k]) == 'shell':
                            out.append(lines[k])
                            k += 1
                        end = k - 1
                    out.append('```')
                    skip_to = end
                    self._expect_data = self._strong_data = False
                    self._prev_prose = ''
                    prev = ''
                    continue

            if self._banner is not None and fence is not None:
                if (_STEP_RE.match(stripped) or _HEADING_RE.match(line) or stripped == '---'
                        or (_CISCO_PROMPT_RE.match(stripped) and '(' in stripped.split('#')[0])):
                    self._banner = None     # the banner was never closed in the text
                else:
                    out.append(line)        # banner text (blank lines included) runs to its delimiter
                    self._track_banner(line, fence)
                    prev = line
                    continue

            if not stripped:
                # Registry/text listings often have blank lines between entries; keep them in
                # one block when the next non-blank line still belongs to it.
                if fence is not None and self._blank_continues(fence, lines, idx):
                    out.append('')
                    keep_next = True
                    continue
                fence = self._close(out, fence)
                out.append('')
                prev = line
                continue

            if fence in ('registry', 'text') and _CONNECTOR_RE.match(line) \
                    and self._blank_continues(fence, lines, idx):
                out.append(line)        # "Or" / "And" between two alternatives stays in the block
                prev = line
                keep_next = True
                continue

            if fence is not None:
                forced, keep_next = keep_next, False
                if forced or self._continues(fence, line, prev):
                    out.append(line)
                    self._track_banner(line, fence)
                    if fence == 'shell' and line.strip().startswith('SQL>'):
                        self._in_sqlplus = True
                    prev = line
                    continue
                fence = self._close(out, fence)

            line = line.replace('\u2026', '...')
            fence = self._process_line(lines, idx, line, out)
            if fence == 'shell' and line.strip().startswith('SQL>'):
                self._in_sqlplus = True
            prev = line

        self._close(out, fence)
        return _BLANK_RUN_RE.sub('\n\n', '\n'.join(out))

    def format_inline(self, line: str) -> str:
        if not line.strip() or len(line) > MAX_INLINE_LEN:
            return line
        stripped = line.lstrip()
        if (_HEADING_RE.match(line) or _FENCE_RE.match(stripped) or stripped.startswith(('>', '|'))
                or re.match(r'^\[[^\]]+\]:', stripped)):
            return line

        if self._network:
            sc = _STEP_CMD_RE.match(line)
            if sc and sc.group(2).count('<') >= 2 and not any(w.lower() in _STOPWORDS for w in sc.group(2).split()):
                return '%s`%s`%s' % (sc.group(1), sc.group(2), sc.group(3))     # the whole command, not one span per placeholder

        su = _STEP_UNIX_CMD_RE.match(line)
        if (su and not su.group(2).rstrip().endswith(('.', ':', ';', ','))
                and _STEP_ARG_RE.search(re.sub(r'^(?:sudo\s+)?\S+', '', su.group(2), count=1))
                and not any(w.lower() in _STOPWORDS for w in re.sub(r'`[^`\n]*`', ' ', su.group(2)).split())):
            return '%s`%s`%s' % (su.group(1), su.group(2).replace('`', ''), su.group(3))     # the whole command, not one span per path

        mask = _Masker()
        t = line
        if self._reg_ctx or _REG_CTX_RE.search(line):
            t = _REG_VALNAME_RE.sub(lambda m: m.group(1) + mask.put('`%s`' % (m.group(2) or m.group(3))), t)
            t = _REG_TYPE_Q_RE.sub(lambda m: mask.put('`%s`' % (m.group(1) or m.group(2))), t)
            t = _REG_ASSIGN_CODE_RE.sub(lambda m: mask.put('`%s = %s`' % (m.group(1), m.group(2))), t)
            t = _REG_ASSIGN_RE.sub(lambda m: mask.put('`%s`' % m.group(0)), t)
        t = _PH_DRIVE_BOLD_RE.sub(lambda m: mask.put('`%s`' % m.group(1).strip()), t)
        t = _BRACKET_PATH_BOLD_RE.sub(lambda m: '[' + mask.put('`%s`' % m.group(1).strip()) + ']', t)
        t = _PLIST_BOLD_RE.sub(lambda m: mask.put('`%s`' % m.group(1).strip()), t)
        t = _BOLD_TAG_RE.sub(lambda m: mask.put('`%s`' % m.group(1).strip())
                             if len(re.sub(r'<[^<>\n]*>', '', m.group(1)).split()) <= 3 else m.group(0), t)
        t = _PLIST_QUOTED_RE.sub(
            lambda m: mask.put('`%s`' % m.group(1).strip()) if _PLIST_RE.search(m.group(1)) else m.group(0), t)
        t = mask.sub(_EXISTING_SPANS_RE, lambda m: m.group(0), t)
        t = mask.sub(_BRACKET_PH_PATH_RE, lambda m: '[`%s`]' % m.group(1).strip(), t)
        t = mask.sub(_PLIST_RE, lambda m: '`%s`' % m.group(0).strip(), t)
        t = mask.sub(_ENVVAR_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = _URL_PH_RE.sub(lambda m: mask.put('`%s`' % m.group(0).rstrip('.,;:)')) + m.group(0)[len(m.group(0).rstrip('.,;:)')):], t)
        t = mask.sub(_PH_DRIVE_RE, lambda m: '`%s`' % m.group(0).strip(), t)
        t = mask.sub(_REG_PATH_PH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_PH_LEAD_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_SQ_CMD_PH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_KEY_PH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_XML_RE, lambda m: '`%s`' % m.group(0).strip(), t)
        t = mask.sub(_ASSIGN_RE, lambda m: '`%s`' % mask.restore(m.group(0)).replace('`', ''), t)   # address="<ipAddress>": one span
        t = mask.sub(_INLINE_INTERP_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_QUOTED_REG_RE, lambda m: '`%s`' % m.group(1), t)
        t = mask.sub(_QUOTED_SHARE_RE, lambda m: '`%s`' % m.group(1), t)
        t = mask.sub(_QUOTED_RE, self._render_quoted, t)
        t = _UI_ELEMENT_RE.sub(lambda m: m.group(1) + mask.put('**%s**' % m.group(2)) + m.group(3), t)
        t = _POLICY_PATH_RE.sub(
            lambda m: m.group(1) + mask.put('**%s**' % m.group(2)) + m.group(3), t)
        nav = bool(_NAV_RE.search(t))
        if nav:
            t = self._bold_nav_labels(t, mask)
        if self._reg_ctx or _REG_CTX_RE.search(line):
            typed = bool(re.search(r'\bREG_[A-Z_]+\b', line))
            t = mask.sub(_VALUE_FOR_RE,
                         lambda m: m.group(1) + ('`%s`' % m.group(2) if (re.search(r'[A-Z]', m.group(2)[1:])
                                                 or (typed and len(m.group(2)) >= 4 and m.group(2).lower() not in _VALUE_NAME_STOP))
                                                 else m.group(2)) + m.group(3), t)
        t = mask.sub(_CIPHER_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_ENVVAR_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_BROWSER_URL_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_REG_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_ENV_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_WIN_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_UNIX_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_ABS_FILE_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_REL_WIN_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_REL_UNIX_PATH_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_FILENAME_RE, lambda m: '`%s`' % m.group(0), t)
        if self._zos_doc:
            t = mask.sub(_ZOS_DSN_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_DB_CLIENT_PAREN_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_OPT_PAIR_A_RE, lambda m: m.group(0) if _inside_quotes(m) else '`%s` %s `%s`' % (m.group(1), m.group(2), m.group(3)), t)
        t = mask.sub(_OPT_PAIR_B_RE, lambda m: m.group(0) if _inside_quotes(m) else '`%s` (%s `%s`)' % (m.group(1), m.group(2), m.group(3)), t)
        t = mask.sub(_OPT_PAIR_C_RE, lambda m: m.group(0) if _inside_quotes(m) else '`%s` %s `%s`' % (m.group(1), m.group(2), m.group(3)), t)
        t = mask.sub(_OPT_LONG_RE, lambda m: m.group(0) if _inside_quotes(m) else '`%s`' % m.group(0), t)
        t = mask.sub(_GUID_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_CCI_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_EXE_RE, lambda m: '`%s`' % m.group(0), t)
        t = mask.sub(_GUI_MULTI_RE, lambda m: '**%s**' % m.group(0), t)
        if nav:
            t = mask.sub(_GUI_SINGLE_RE, lambda m: '**%s**' % m.group(0), t)
        t = mask.sub(_KEYWORD_RE, lambda m: '`%s`' % m.group(0), t)
        t = _SOFT_KEYWORD_RE.sub(
            lambda m: '%s%s%s' % (m.group(1), m.group(2), mask.put('`%s`' % m.group(3))), t)
        t = mask.sub(_SERVICE_RE, lambda m: '`%s`' % m.group(0), t)
        if nav:
            t = _NAV_RE.sub(' >> ', t)
        t = mask.restore(t)
        prev = None
        while prev != t:                    # `<keynumber> <algorithm>` `<key>` (old-script span next to a new one) -> one span
            prev = t
            t = _ADJ_TAG_SPANS_RE.sub(lambda m: '`%s %s`' % (m.group(1), m.group(2)), t)
            t = _TAG_PATH_SPANS_RE.sub(lambda m: '`%s%s`' % (m.group(1), m.group(2)), t)
        return t

    @staticmethod
    def _bold_nav_labels(t: str, mask: '_Masker') -> str:
        """In "A >> B >> C" the pieces between two arrows can only be menu/policy labels; the
        capitalised words next to the first and last arrow are labels too."""
        parts = _NAV_RE.split(t)
        seps = _NAV_RE.findall(t)
        if len(parts) < 2:
            return t
        for k in range(1, len(parts) - 1):
            piece = parts[k]
            plain = _PH_RE.sub('', piece).strip()
            if (plain and len(piece.split()) <= 6 and not re.search(r'[.,:;]', piece)
                    and piece.strip() == piece and _PH_OPEN not in piece):
                parts[k] = mask.put('**%s**' % piece)
        m = re.search(r'((?:[A-Z][\w/-]*\s+){0,3}[A-Z][\w/-]*)\s*$', parts[0])
        if m:
            words = m.group(1).split()
            while words and words[0].lower() in _NAV_LEAD_WORDS:
                words.pop(0)
            if words:
                label = ' '.join(words)
                at = parts[0].rfind(label)
                if at >= 0:
                    parts[0] = parts[0][:at] + mask.put('**%s**' % label) + parts[0][at + len(label):]
        m = re.match(r'((?:[A-Z][\w/-]*\s+){0,3}[A-Z][\w/-]*)'
                     r'(?=\s+(?:and|then|to|or|in|on|for|where|until)\b|[,.;:]|\s*$)', parts[-1])
        if m and _PH_OPEN not in m.group(1):
            parts[-1] = mask.put('**%s**' % m.group(1)) + parts[-1][m.end():]
        return ''.join(p + (seps[k] if k < len(seps) else '') for k, p in enumerate(parts))

    # -------------------------------------------------------------- line logic

    def _process_line(self, lines: List[str], idx: int, line: str, out: List[str]) -> Optional[str]:
        """Handle one unfenced, non-blank line. Returns the fence language if one was opened."""
        inline = self._inline_command(line)
        if inline is not None:
            out.append(inline)
            self._expect_data = self._strong_data = False
            return None

        lang = self._block_start(lines, idx, line)
        strong = bool(self._strong_data and lang == 'text')
        data_lang = self._cli if (self._network and self._cli == 'cisco-ios') else 'text'
        if not lang and self._strong_data and (line[:2] == '  ' or (
                not self._looks_like_sentence(line) and not _PROSE_RE.match(line.strip())
                and not _STEP_RE.match(line.strip())
                and not (line.rstrip().endswith(':') and len(line.split()) >= 3)     # `*On-Prem email server used at site:` is a lead-in itself
                and not (re.match(r'^\s*[-*]+\s*[A-Za-z]', line) and line.rstrip().endswith('.') and len(line.split()) >= 6
                         and self._stops(line) >= 2))):                              # `- direct, a proxy is never used and all other fields are ignored.`
            lang, strong = data_lang, True      # first line of announced output
        elif not lang and ((self._expect_data and self._data_loose(line))
                           or self._echoes_prev(line)):
            lang = data_lang
        if lang:
            out.append('```' + lang)
            self._body_start = len(out)
            self._strong_block = strong
            self._expect_data = self._strong_data = False
            self._prev_prose = ''
            out.append(line)
            self._track_banner(line, lang)
            return lang

        text = line.strip()
        self._expect_data = text.endswith(':')
        self._strong_data = self._expect_data and bool(_OUTPUT_INTRO_RE.search(text))
        self._prev_prose = re.sub(r'[`*"]', '', text)
        out.append(self.format_inline(line))
        return None

    def _close(self, out: List[str], fence: Optional[str]) -> Optional[str]:
        self._in_sqlplus = False
        self._strong_block = False
        self._banner = None
        if fence is not None:
            while out and not out[-1].strip():
                out.pop()
            if fence in ('powershell', 'shell', 'sql', 'cisco-ios'):
                self._unquote_body(out, self._body_start)
            out.append('```')
        return None

    def _track_banner(self, line: str, fence: Optional[str] = None) -> None:
        """A device banner is free text between two delimiters (banner login ^C ... ^C)."""
        if self._banner is not None:
            if self._banner == '\0"':                  # an open double quote: runs to the line that closes it
                if len(_UNESC_QUOTE_RE.findall(line)) % 2 == 1:
                    self._banner = None
            elif self._banner.startswith('\0'):        # heredoc: the delimiter stands alone
                if line.strip() == self._banner[1:]:
                    self._banner = None
            elif line.rstrip().endswith(self._banner):
                self._banner = None
            return
        h = _HEREDOC_RE.search(line)
        if h and not line.lstrip().startswith('#'):
            self._banner = '\0' + h.group(1)
            return
        m = _BANNER_RE.search(line)
        if m and m.group(1) not in line[m.end():]:
            self._banner = m.group(1)
            return
        if fence in ('shell', 'cisco-ios') and _opens_long_quote(line):
            self._banner = '\0"'        # set buffer "You are accessing ... (the quote closes paragraphs later)

    @staticmethod
    def _unquote_body(out: List[str], start: int) -> None:
        """A command that the source wraps in quote marks ("Get-X ...") is shown without them."""
        if start >= len(out):
            return
        first = out[start].lstrip()
        tail = out[-1].rstrip()
        core = tail.rstrip(' .;,')
        if first[:1] in ('"', '\u201c') and core[-1:] in ('"', '\u201d') \
                and (start < len(out) - 1 or len(core) >= len(first.rstrip(' .;,')) > 1):
            indent = out[start][:len(out[start]) - len(out[start].lstrip())]
            out[start] = indent + first[1:]
            out[-1] = out[-1].rstrip()
            core_last = out[-1].rstrip(' .;,')
            out[-1] = core_last[:-1] if core_last[-1:] in ('"', '\u201d') else out[-1]
            out[-1] = out[-1].rstrip()


    def _render_quoted(self, m) -> str:
        inner = m.group(1).strip()
        if not inner or '`' in inner or _PH_OPEN in inner:
            return m.group(0)
        # American style puts the comma/period inside the quote marks: "ping," -> **ping**,
        tail = ''
        if len(inner.split()) <= 3 and len(inner) > 1 and inner[-1] in ',;.' and inner[-2] not in ',;.':
            core = inner[:-1].rstrip()
            if core and (inner[-1] != '.' or '.' not in core):
                inner, tail = core, m.group(1).strip()[-1]
        if self._command_type(inner, generic=False) or _PATHLIKE_RE.match(inner):
            if tail == '.':
                return '`%s`' % (inner + tail)      # a final period may belong to the command/path
            return '`%s`%s' % (inner, tail)
        return '**%s**%s' % (inner, tail)

    # --------------------------------------------------------- inline commands

    _TRIGGER_RE = re.compile(
        r'(?i)\b(?:run|enter|type|execute|issue|use)\s+(?:the\s+)?(?:following\s+)?'
        r'(?:command|commands|cmdlet|query|statement)s?\s*(?:below)?\s*[:\-]?\s+(?=\S)')
    _VERB_RE = re.compile(r'(?i)^(\s*)(Enter|Run|Type|Execute)\s+(?=\S)')
    _TAIL_PROSE_RE = re.compile(
        r'(?<![-\w])(?:and then|then|verify|check|if|otherwise|ensure|this)(?![-\w])', re.I)

    def _inline_command(self, line: str) -> Optional[str]:
        """'Run the following command: Foo' / 'Run "Foo".' -> intro followed by `Foo`."""
        m = self._TRIGGER_RE.search(line)
        if m:
            intro = line[:m.end()].rstrip()
            parsed = self._extract_command(line[m.end():])
            if parsed:
                cmd, tail = parsed
                return '%s `%s`%s' % (self.format_inline(intro), cmd, tail)
        m = self._VERB_RE.match(line)
        if m:
            parsed = self._extract_command(line[m.end():])
            if parsed:
                cmd, tail = parsed
                return '%s%s `%s`%s' % (m.group(1).lstrip(), m.group(2), cmd, tail or '.')
        return None

    def _extract_command(self, rest: str) -> Optional[Tuple[str, str]]:
        rest = rest.strip()
        if not rest or '`' in rest:
            return None
        if rest[0] in '"\u201c\'\u2018':
            close = {'"': '"', '\u201c': '\u201d', "'": "'", '\u2018': '\u2019'}[rest[0]]
            end = rest.find(close, 1)
            last = rest.rfind(close)
            # Nested quotes ("sqlcmd -Q "SELECT 1""): use the last quote if only punctuation follows.
            if last > end and len(rest[last + 1:].strip('.,;:!?) ')) == 0:
                end = last
            if end > 1:
                cmd = rest[1:end].strip()
                tail = rest[end + 1:]
                if cmd and self._command_type(cmd, generic=False):
                    return cmd, (self.format_inline(tail) if tail.strip() else tail)
            return None
        cmd = rest.rstrip('.;:!?, ')
        tail = rest[len(cmd):].strip()
        if cmd and len(cmd.split()) <= 14 and not self._TAIL_PROSE_RE.search(cmd) \
                and self._command_type(cmd, generic=False):
            return cmd, tail
        return None

    # ---------------------------------------------------------- command typing

    @staticmethod
    def _looks_like_sentence(s: str) -> bool:
        words = s.split()
        core = s.lstrip('`')            # a sentence that opens with a code span (`SYS1.PARMLIB` is …) is still a sentence
        if not words or not core or not core[0].isupper() or _PS_CMDLET_RE.match(s):
            return False
        end = s.rstrip()[-1]
        if len(words) >= 5 and (end in '.?!' or MarkdownFormatter._stops(s) >= 2):
            return True
        return len(words) >= 3 and end in '.:?!'

    def _command_type(self, line: str, generic: bool = True) -> Optional[str]:
        """Return 'powershell', 'sql', 'shell', 'cisco-ios' or None for a single line."""
        s = line.strip().lstrip('"\u201c\u201d\u2018\'')
        if not s or len(s) > 2000:
            return None
        if _PS_PROMPT_RE.match(s):
            return 'powershell'
        if s.startswith('SQL>'):
            return 'sql'
        if _CISCO_PROMPT_RE.match(s) and (self._network or '(config' in s.split('#')[0]):
            return self._cli if self._network else 'cisco-ios'
        if self._network and _CISCO_PROMPT_EMPTY_RE.match(s) and re.search(r'[(:/]', s):
            return self._cli
        if self._network and (_CISCO_SEQ_RE.match(s) or s == '!' or s.startswith('! ')
                              or s == '^C'):
            return self._cli
        if _SHELL_PROMPT_RE.match(s) or _ONTAP_PROMPT_RE.match(s) or _ROOT_NOSPACE_RE.match(s):
            return 'shell'
        if re.match(r'^[A-Za-z_]\w*=(?:\$\(|`)', s):
            return 'shell'              # x=$(command ...)
        if re.match(r'^set\s+[A-Z_][A-Z0-9_]*=\s*\S', s):
            return 'shell'              # cmd.exe: set JAVA_OPTIONS=-Dx=y %JAVA_OPTIONS%
        if _DOCKER_CMD_RE.match(s) or _ONELINE_LOOP_RE.match(s):
            return 'shell'              # docker ps ... / curl -sk ... / for i in ...; do ...; done
        if _ABS_CMD_RE.match(s) or _LOOP_HEAD_RE.match(s):
            return 'shell'              # /usr/bin/zenity --text-info ... / for x in ...; do
        if _PS_CMDLET_RE.match(s):
            return 'powershell'
        if s in ('SELECT', 'SELECT DISTINCT', 'SELECT TOP') or (
                _SQL_START_RE.match(s) and (s == 'GO' or s.rstrip().endswith(';') or len(s.split()) >= 2)):
            return 'sql'
        if re.match(r"(?i)^print\s+(?:@|')", s):
            return 'sql'                # PRINT @@version
        if _SQLPLUS_RE.match(s) and not s.endswith('.'):
            return 'sql'                # SQL*Plus: set linesize 130 / column x format a20 / spool f.txt
        if _SQL_PROC_RE.match(s) and (s.rstrip().endswith(';') or len(s.split()) >= 2):
            return 'sql'
        if s[0].islower() and not s.endswith(('.', '?', '!')):
            words = s.split()
            bare = re.sub(r'<[^<>\n]*>|(?:^|\s)-\S+', ' ', s)    # options/placeholders are not prose
            if len(words) >= 2 and self._stops(bare) < 2:
                if 2 <= len(words) <= 24 and _CLI_OPT_RE.search(s) and not self._data_strict(s):
                    return self._cli if self._network else 'shell'       # words with -options
                if self._cli_roots and words[0] in CLI_ROOTS and len(words) <= 24:
                    return 'shell'
        if _PROSE_RE.match(s):
            return None
        if _SQL_LOWER_RE.match(s):
            return 'sql'
        if _PS_OTHER_RE.match(s):
            return 'powershell'
        if _CMD_STRONG_RE.match(s):
            toks = s.split()
            word = (toks[1] if toks[0].lower() == 'sudo' and len(toks) > 1 else toks[0]).lower()
            if len(toks) == 1 or (toks[0].lower() == 'sudo' and len(toks) == 2):
                return 'shell' if word in _STANDALONE else None
            if s[0].isupper() and word not in _WINDOWS_TOOLS:
                return None
            if toks[-1 if len(toks) == 2 else 1].endswith(':') and toks[0].lower() != 'sudo':
                return None             # "pkg list: no packages matching ..." is output, not a command
            if self._looks_like_sentence(s) and not _CMD_ARGS_RE.search(s):
                return None
            return 'shell'
        if self._looks_like_sentence(s):
            return None
        if _CMD_WEAK_RE.match(s) and s[0].islower() and _CMD_ARGS_RE.search(s):
            return 'shell'
        if self._network and s[0].islower():
            words = s.split()
            if _CISCO_CMD_RE.match(s) and len(words) >= 2:
                return self._cli
            # Whole lines that start in lower case in a router STIG are CLI, not prose (prose
            # starts upper-case). Not applied to quoted phrases inside a sentence.
            if (generic and len(words) <= 16 and not s.endswith(('.', '?', '!')) and self._stops(s) < 2
                    and not _STEP_RE.match(s)
                    and (len(words) >= 2 or s in _CISCO_SINGLE)):
                return self._cli
        return None

    # ----------------------------------------------------------- block starts

    def _block_start(self, lines: List[str], idx: int, line: str) -> Optional[str]:
        if _REG_START_RE.match(line) or _reg_path_line(line.strip()):
            return 'registry'
        if _SQL_LOWER_START_RE.match(line.strip()) and self._sql_ahead(lines, idx):
            return 'sql'
        if _PY_IMPORT_RE.match(line.strip()) and any(_PY_CODE_RE.match(t) for t in lines[idx + 1:idx + 14]):
            return 'python'          # a Python script pasted into the rule text
        if _CONF_HEADER_RE.match(line.strip()) or (
                line.lstrip().startswith('# ') and idx + 1 < len(lines)
                and _CONF_STANZA_RE.match(lines[idx + 1])):
            return 'text'           # a config-file comment (pg_hba.conf header, rsyslog stanza), not a prompt
        lang = self._command_type(line)
        if lang:
            return lang
        s = line.strip()
        if _ADOC_MARK_RE.match(s):
            return None             # AsciiDoc leftovers ([IMPORTANT], ====) are not data
        if (self._network and idx + 1 < len(lines) and lines[idx + 1].strip()
                and lines[idx + 1][:1] in ' \t' and re.match(r'^[a-z][\w. -]*$', s)
                and len(s.split()) <= 6 and self._stops(s) < 2):
            return self._cli            # a stanza header: the next line is indented
        if self._text_start(lines, idx, line):
            if re.match(r'^[A-Za-z_]\w*=', s) and self._script_ahead(lines, idx):
                return 'shell'      # total=0 / IFS=$'\\n' at the top of a script
            return 'text'
        return None

    @staticmethod
    def _sql_ahead(lines: List[str], idx: int) -> bool:
        """A lower-case `select ...` is SQL when it ends in `;` or a FROM/WHERE/... line follows."""
        if lines[idx].rstrip().endswith(';'):
            return True
        for j in range(idx + 1, min(idx + 12, len(lines))):
            t = lines[j].strip()
            if _HEADING_RE.match(lines[j]):
                break               # the statement can not run past the next heading
            if _SQL_FOLLOW_RE.match(t) or t.endswith(';'):
                return True
        # no terminator and no FROM/WHERE line: accept a complete statement that is followed by a blank line, a
        # heading, the end of the text, a SQL continuation or a new sentence (never by a lower-case prose tail)
        s = lines[idx].strip()
        if not _SQL_LOWER_SHAPE_RE.match(s) or s.endswith(('.', ',', ':')):
            return False
        nxt = lines[idx + 1].strip() if idx + 1 < len(lines) else ''
        return (not nxt or bool(_HEADING_RE.match(lines[idx + 1])) or bool(_SQL_CONT_LOWER_RE.match(nxt))
                or nxt[0].isupper() or bool(_STEP_RE.match(nxt)))

    @staticmethod
    def _script_ahead(lines: List[str], idx: int) -> bool:
        """True if a shell loop/conditional or an absolute-path command follows within a few lines."""
        for j in range(idx + 1, min(idx + 12, len(lines))):
            t = lines[j].strip()
            if _HEADING_RE.match(lines[j]) or t == '---':
                return False
            if _LOOP_HEAD_RE.match(t) or re.match(r'^(?:if\s+\[|done$|fi$)', t) or _ABS_CMD_RE.match(t):
                return True
        return False

    @staticmethod
    def _label_like(line: str) -> bool:
        s = line.strip()
        return (bool(s) and s[0].isupper() and len(s.split()) <= 8 and not s.endswith(('.', ':', ';', '?', '!', ','))
                and not _ACTION_START_RE.match(s) and not _STEP_RE.match(s) and not _HEADING_RE.match(s)
                and not s.startswith(('#', '```', '- ', '* ', '|', '<', '[')) and '  ' not in s)

    @staticmethod
    def _parenthetical_sentence(line: str) -> bool:
        s = line.strip()
        return bool(_PAREN_SENT_RE.match(s)) and len(s.split()) >= 5 and s.endswith(('.)', '!)', '?)'))

    def _text_start(self, lines: List[str], idx: int, line: str) -> bool:
        if self._parenthetical_sentence(line) or _URL_BULLET_RE.match(line) or _OPTION_MAP_RE.match(line):
            return False
        if _BULLET_ITEM_RE.match(line) and self._bullet_run_splits(lines, idx):
            return False        # one list, one kind: a bullet list with a prose item is prose, so it is never split into plain and fenced items
        if (self._expect_data and self._label_like(line) and idx + 2 < len(lines)
                and self._label_like(lines[idx + 1]) and self._label_like(lines[idx + 2])):
            return True     # an announced run of three or more list entries ("... must include:")
        if (self._label_like(line) and idx + 3 < len(lines) and all(self._label_like(lines[idx + k]) for k in (1, 2, 3))
                and not (idx > 0 and self._label_like(lines[idx - 1]))):
            return True     # four or more consecutive list entries, even without an announcing colon
        if (self._list_data(line) or _EVENT_RE.search(line) or _SAMPLE_RE.search(line)
                or _CERT_RE.search(line) or _PERM_RE.search(line) or self._is_acl(line)
                or self._data_strict(line)):
            return True
        if _ZOS_TABLE_HDR_RE.match(line.strip()):
            nxt = next((t.strip() for t in lines[idx + 1:idx + 3] if t.strip()), '')
            if re.match(r'^[A-Z][A-Z0-9_]{3,}\s+\S', nxt):
                return True     # `Parameter Keyword Value` heads a table whose rows follow
        if _LEGEND_RE.match(line.strip()):
            run = 0
            while idx + run < len(lines) and _LEGEND_RE.match(lines[idx + run].strip()):
                run += 1
            if run >= 3:
                return True     # `r -- SELECT` / `w -- UPDATE` / `a -- INSERT`: a legend of three or more lines
        if _zos_resource_name(line):
            body = line.strip()
            if body.rstrip('.').count('.') >= 1 or any(
                    0 <= j < len(lines) and _zos_resource_name(lines[j]) for j in (idx - 1, idx + 1)):
                return True     # IEAABD. / IEAABD.DMPAUTH. (a lone `NONE.` is prose, so one qualifier needs a neighbour)
        if ((_XML_OPEN_RE.match(line.strip()) or _XML_BARE_OPEN_RE.match(line.strip())) and idx + 1 < len(lines)
                and _XML_ATTR_RE.match(lines[idx + 1]) and not _FINDING_RE.search(line)):
            return True     # `<Valve className="x"` with its attributes on the following lines
        if _PATH_START_RE.match(line) and (len(line.split()) <= 4 or line.rstrip()[-1] not in '.:?!'
                                           and len(line.split()) <= 6):
            return True     # a line that is just a path (not a sentence that starts with one)
        return self._is_definition(line, lines[idx + 1] if idx + 1 < len(lines) else '')

    def _is_definition(self, line: str, following: str = '', loose: bool = False) -> bool:
        m = _DEF_RE.match(line)
        if not m or ' -eq ' in line or re.match(r'^[A-Za-z]:\\', line.strip()):
            return False
        label = m.group(1).strip()
        if len(label.split()) > 6:
            return False
        if _DEF_KNOWN_RE.match(label):          # "Type", "Value", ... beat the prose-starter list
            return True
        value = line[m.end() - 1:].strip()
        if value.endswith('.') and (_PROSE_RE.match(value) or (len(value.split()) >= 12 and self._stops(value) >= 3)):
            return False            # `Unix: Remove read/write/execute permissions ….` / `Creating the Key File: To encrypt tables …`: an instruction or a paragraph
        if re.search(r'\s(?:is|are|was|were|must|should|will|can|may|has|have)\s', label):
            return False            # "National Security System is defined as: ..." is a sentence, not a label
        if _DEF_EXCLUDED_LABEL_RE.match(label):
            return False
        if loose:
            return True
        nxt = _DEF_RE.match(following) if following else None
        return bool(nxt and not _DEF_EXCLUDED_LABEL_RE.match(nxt.group(1).strip()))

    # ---------------------------------------------------------- continuations

    def _blank_continues(self, fence: str, lines: List[str], idx: int) -> bool:
        """True if the next non-blank line (after up to 3 blanks) continues the open block."""
        if fence == 'python':       # blank lines are part of a script; it ends at a step marker, heading or prose sentence
            for j in range(idx + 1, min(idx + 8, len(lines))):
                if lines[j].strip():
                    return self._continues('python', lines[j], '')
            return False
        command_fence = fence in ('powershell', 'shell', 'sql', 'cisco-ios')
        if (fence == 'text' and idx > 0 and _ZOS_TABLE_HDR_RE.match(lines[idx - 1].strip())
                and idx + 1 < len(lines) and lines[idx + 1].strip()
                and re.match(r'^[A-Z][A-Z0-9_]{3,}\s+\S', lines[idx + 1].strip())):
            return True             # `Parameter Keyword Value` followed by its rows after a blank line
        for j in range(idx + 1, min(idx + 8, len(lines))):
            nxt = lines[j]
            if not nxt.strip() or (not command_fence and _CONNECTOR_RE.match(nxt)):
                continue                # skip blanks and lone "Or" / "And" between alternatives
            if _HEADING_RE.match(nxt) or nxt.strip() == '---':
                return False
            if command_fence and _CONNECTOR_RE.match(nxt):
                return False            # "or" after a command is prose, not the command's output
            if command_fence:           # another command of the same kind, or its output, joins
                if _STEP_RE.match(nxt.strip()):
                    return False
                return (self._command_type(nxt) == fence or self._data_strict(nxt)
                        or self._data_loose(nxt)
                        or (fence == 'shell' and bool(_SHELL_KW_RE.match(nxt.strip()))))
            return self._continues(fence, nxt, '', after_blank=True)
        return False

    def _continues(self, fence: str, line: str, prev: str, after_blank: bool = False) -> bool:
        if _STEP_RE.match(line.strip()):
            return False            # "c. Record the ..." is prose, whatever block is open
        if _ADOC_BLOCK_RE.match(line.strip()):
            return False            # AsciiDoc "====" / "[NOTE]" end a block (they may be indented)
        if _FINDING_RE.search(line) and fence != 'registry':
            return False            # "or a shorter interval, this is a finding." is prose
        if prev and fence != 'registry' and _ROW2_RE.match(prev.strip()) and _ROW2_RE.match(line.strip()):
            return True             # `dump compression     ON` / `type of dump         fw-assisted`: one more row of the same table
        if fence == 'registry':
            return bool(_REG_CONT_RE.match(line) or _reg_path_line(line.strip()) or _REG_HIVE_LINE_RE.match(line.strip()))
        if fence == 'text':
            return self._text_continues(line, after_blank, prev)
        if fence == 'sql':
            return self._sql_continues(line, prev)
        if fence == 'python':
            return not (re.match(r'^#{3,6}\s', line) or (line[:1] not in ' \t' and _PY_PROSE_RE.match(line.strip())))
        return self._command_continues(line, prev)

    @staticmethod
    def _stops(s: str) -> int:
        return sum(1 for w in re.findall(r"[A-Za-z']+", s.lower()) if w in _STOPWORDS)

    @staticmethod
    def _xml_line(s: str) -> bool:
        """`<filter-name>x</filter-name>`, `<Connector port="8" />`, `<!-- note -->`: a line that is only markup, with at most
        three words of element content (a sentence that merely starts with a tag does not end in `>`)."""
        if not _XML_LINE_RE.match(s):
            return False
        content = re.sub(r'<[^<>\n]*>', ' ', s)
        return len(content.split()) <= 3 and not content.rstrip().endswith(('.', ':', '?', '!'))

    def _data_strict(self, line: str) -> bool:
        s = line.strip()
        if re.match(r'(?i)^[a-z][a-z0-9+.-]*://', s):
            return False
        if MarkdownFormatter._xml_line(s) or (len(s) < 2000 and any(r.match(s) for r in _ANCHORED_RES)):
            return True
        if _zos_keyword_line(s) and not _SQL_START_RE.match(s):
            return True         # (`SET CONTROL(GSO)` / `SHOW CLASMAP` stay SQL: command rules come first)
        if (_CLI_PERCENT_RE.match(s) or (self._network and _COMWARE_PROMPT_RE.match(s))) and not self._in_cli_check:
            self._in_cli_check = True       # _command_type calls _data_strict for the same line: do not recurse
            try:
                taken = self._command_type(line) is not None
            finally:
                self._in_cli_check = False
            if not taken:
                return True     # a `cli% createsnmpuser <name>` line the command rules do not take stays a data line, not prose
        if self._junos_doc and len(s) < 600 and _JUNOS_REL_RE.match(s):
            return True         # relative Junos command under an [edit …] header: set syslog host 10.1.58.2 any info
        return (bool(s) and len(s) < 2000 and any(r.match(s) for r in _DATA_STRICT_RES)
                and (MarkdownFormatter._stops(s) < 4 or ' ' not in s))   # a long comma list has no spaces

    def _data_loose(self, line: str) -> bool:
        """A short line that is not prose; only trusted right after a line ending in ':'."""
        if _URL_BULLET_RE.match(line) or _OPTION_MAP_RE.match(line):
            return False            # a link list is prose
        s = line.strip()
        words = s.split()
        if not s or len(words) > 14 or s.endswith((':', '.', '?', '!')) or \
                re.match(r'(?i)^(?:https?|ftp)://', s):
            return False
        if _FINDING_RE.search(s):
            return False
        if _KEY_SPACE_COLON_RE.match(s):
            return True                 # `Install Path : /opt/ibm/db2/V10.5`: output style, a space before the colon is not prose
        if re.match(r'^[A-Z][A-Za-z ]{2,20}:\s+(?:https?|ftp)://', s):
            return False                # "Reference: https://..." is a citation, not data
        if re.match(r'^\(\**[A-Za-z][^()=]*\)$', s):
            return False                # "(Settings > Bluetooth)" is a GUI path in prose
        if (s[0].isupper() and len(words) >= 4 and self._stops(s) >= 1
                and not re.search(r'[\d=*:/\\|>]', s)):
            return False                # "Allow traffic within the same zone (intra-zone)"
        return not (_STEP_RE.match(s) or _PROSE_RE.match(s) or self._looks_like_sentence(s)
                    or self._stops(s) >= 2)

    def _echoes_prev(self, line: str) -> bool:
        """'PubkeyAuthentication yes' right after 'Set the option PubkeyAuthentication to yes.'"""
        s = line.strip()
        words = s.split()
        if not self._prev_prose or not 2 <= len(words) <= 10 or s.endswith(('.', ':', '?', '!')):
            return False
        first = words[0]
        return (len(first) >= 5 and bool(re.search(r'[A-Z_\d]', first[1:])) and
                first in self._prev_prose and not self._looks_like_sentence(s))

    def _list_data(self, line: str) -> bool:
        """A bullet that is a data entry; a bullet that is a full sentence stays prose."""
        if not _LIST_RE.match(line):
            return False
        if _POLICY_BULLET_RE.match(line):
            return True             # "- Policy Value: Must be set to an organization-approved ..."
        item = re.sub(r'^\s*[-*]\s+', '', line).strip()
        if len(item.split()) >= 4 and item.endswith((';', '; and', '; or', ', and', ', or')):
            return False            # an item of a prose list: "- Transmits MD data to non-DOD servers;"
        if _PROSE_RE.match(item):
            return False            # "- Click "OK"." / "- Verify the settings": an instruction, not data
        if _OPTION_MAP_RE.match(line) or (len(item.split()) >= 8 and item.endswith('.') and self._stops(item) >= 3):
            return False            # `X (1) = description` (a policy option mapping) and `- direct, a proxy is never used and all other fields are ignored.`
        if item.endswith(':') and len(item.split()) >= 3:
            return False            # `*On-Prem email server used at site:` introduces the list below it; it is not an entry
        if ((re.match(r'(?:Select|Tap)\s+\S', item) and not re.search(r'\bFROM\b', item)) or re.search(r'["\u201c\u201d]\.$', item)
                or _URL_BULLET_RE.match(line)):
            return False            # `- Select "Properties".` (an instruction ending in a quoted label) and `- https://...` (a link list)
        words = item.split()
        if (len(words) >= 4 and item.endswith('.') and item[:1].isupper()
                and sum(1 for w in words[1:] if w[:1].islower()) >= 2):
            return False            # "- Only required services are enabled.": a sentence (a Title Case name is data)
        return not (len(item.split()) >= 6 and (item.endswith('.') or self._stops(item) >= 2))

    @staticmethod
    def _is_acl(line: str) -> bool:
        s = line.strip()
        if not _ACL_RE.match(line) or s.endswith('.'):
            return False
        return bool(re.match(r'(?:Type|Inherited from|Principal|Applies to|Access)\s+-\s', s)
                    or not _PROSE_RE.match(s))

    def _text_continues(self, line: str, after_blank: bool = False, prev: str = '') -> bool:
        if _URL_BULLET_RE.match(line) or _OPTION_MAP_RE.match(line):
            return False            # a link list / an option mapping is prose, even inside a block that announced output
        if line[0] in ' \t':
            return True
        if self._parenthetical_sentence(line):
            return False            # "(The 7th character controls anonymous access.)" is prose
        if _CLI_PERCENT_RE.match(line.strip()):
            return True             # a `cli%` prompt line is never prose: a run of them stays one block
        pp = prev.strip()
        if (not after_blank and pp and not pp.endswith(';') and _SQL_CONT_RE.match(line.strip()) and not line.strip().endswith('.')
                and not _FINDING_RE.search(line) and (_SQL_START_RE.match(pp) or _SQL_CONT_RE.match(pp) or pp.endswith(','))):
            return True             # `Listing 3` / `SELECT a, b` / `FROM t` / `WHERE x`: an open SQL statement inside a text block
        if self._strong_block and not after_blank:      # announced output runs to the blank line
            return not (_STRONG_STOP_RE.match(line.strip()) or _STEP_RE.match(line.strip())
                        or _FINDING_RE.search(line))
        if (self._list_data(line) or _EVENT_RE.search(line) or _SAMPLE_RE.search(line)
                or _CERT_RE.search(line) or _PATH_START_RE.match(line) or _PERM_RE.search(line)
                or _zos_resource_name(line)
                or (_LEGEND_RE.match(line.strip()) if not after_blank else _LEGEND_STRICT_RE.match(line.strip()))
                or self._is_acl(line) or self._is_definition(line, loose=True)
                or self._data_strict(line)):
            return True
        if not after_blank and self._data_loose(line):
            return True
        # A short unfinished line directly under a listing is another entry ("Local administrator
        # account(s)"), but never after a blank line, where it is more likely a new paragraph.
        s = line.strip()
        if not after_blank and prev and self._label_like(prev) and self._label_like(line):
            return True             # another entry of a list of short labels, even if it starts with a verb
        return (not after_blank and len(s.split()) <= 8 and not s.endswith(('.', ':', '?', '!'))
                and not _PROSE_RE.match(s) and not _STEP_RE.match(s))

    def _sql_continues(self, line: str, prev: str = '') -> bool:
        """Keep a multi-line statement together: column lists, aliases, joins and conditions."""
        if line[0] in ' \t':
            return True
        s = line.strip()
        if _SQL_START_RE.match(s) or _SQL_CONT_RE.match(s) or _SQL_PROC_RE.match(s):
            return True
        if _FINDING_RE.search(s) or _STEP_RE.match(s):
            return False
        p = prev.strip()
        if _CONNECTOR_RE.match(line) or s.endswith(':'):
            return False                # "or" / "or the following SQL query:" lead into the next listing: prose
        if _SQL_LOWER_START_RE.match(s) or _SQLPLUS_RE.match(s):
            return True                 # the next lower-case statement / SQL*Plus command of the same listing
        if s in ('...', '\u2026') or re.match(r'(?i)^(?:else\s*if|elseif|if|while)\s*\(', s):
            return True                 # T-SQL "If (...)" / "While (...)" and an elided "..." line inside a listing
        if p and not p.endswith(';') and re.match(r'^\[\s*(?:AND|OR|WHERE|ORDER)\b', s):
            return True                 # "[AND PROFILE NOT IN (<list>)]": an optional clause of the query
        if self._parenthetical_sentence(s):
            return False
        open_stmt = bool(p) and not p.endswith((';', '/')) and p != 'GO'
        if s == '/' and open_stmt:
            return True                 # SQL*Plus run terminator
        if (_SQL_CONT_LOWER_RE.match(s) and not s.endswith('.')
                and ((open_stmt and not _FINDING_RE.search(s)) or (_SQL_SYMBOL_RE.search(s) and self._stops(s) < 3))):
            return True                 # lower-case "and x = 1", "from t", "inner join t on ..."
        if p.endswith(',') and _SQL_COLDEF_RE.match(s) and not s.endswith('.'):
            return True                 # a column definition after `ADD PERIOD …,` / `col int,` (its stop words `AS`, `NOT` look like prose)
        if _SQL_OPEN_END_RE.search(p) and not s.endswith('.') and not self._looks_like_sentence(s):
            return True                 # after a trailing "," / "(" / keyword the statement goes on, however punctuated
        if _PROSE_RE.match(s) or self._looks_like_sentence(s) or self._stops(s) >= 2:
            return False
        if _SQL_OPEN_END_RE.search(p) or (p and not p.endswith(';') and p != 'GO'):
            return True                 # the statement is still open (no ";" / GO yet)
        return False

    def _command_continues(self, line: str, prev: str) -> bool:
        s = line.strip()
        if (re.match(r'^(?:set|unset|append|select)\s+[\w-]+(?:\s+(?!(?:the|a|an|up|to|this|all)\b)\S.*)?$|^(?:edit\s+\S.*|next|end|config\s+\w[\w -]*)$', s)
                and re.match(r'^(?:config|set|unset|edit|next|append|select)\b', prev.strip())):
            return True             # FortiOS: config system global / set x y / end
        pp = prev.strip()
        if (pp and not pp.endswith(';') and _SQL_CONT_RE.match(s) and not s.endswith('.') and not _FINDING_RE.search(s)
                and (_SQL_START_RE.match(pp) or _SQL_CONT_RE.match(pp) or pp.endswith(','))):
            return True             # `SELECT a, b` / `FROM t` / `WHERE x` typed under `sqlplus connect as sysdba`: the statement is still open
        if s.startswith('SQL>'):
            self._in_sqlplus = True
        elif getattr(self, '_in_sqlplus', False):
            p = prev.strip()
            if (p and not p.endswith(';') and not _FINDING_RE.search(s) and not _STEP_RE.match(s)
                    and (_SQL_CONT_RE.match(s) or _SQL_CONT_LOWER_RE.match(s) or not _PROSE_RE.match(s))
                    and not s.endswith('.')):
                return True         # the SQL statement typed after "SQL>" is still open
        if _CONNECTOR_RE.match(line):
            return False            # a lone "or" / "and" between two commands is prose
        if line[0] in ' \t':
            return True
        if (self._network and _NET_SET_RE.match(s) and s == s.lower() and self._stops(s) == 0
                and not s.endswith(('.', ':', '?', '!'))):
            return True             # Aruba/Cisco submode: set pfs group20 / set transform-set default-gcm256
        if _SHELL_KW_RE.match(s):
            return True             # for/while/if/set/fi/done lines of a multi-line shell script
        if prev.rstrip().endswith(('\\', '|', '&', '&&', ',', '{', '(', '`')):
            return True
        if s[0] in '|&}){.-$/\\~[<>#"\'%@!;':
            return True
        if self._command_type(s) or self._data_strict(s):
            return True
        if (_PERM_RE.search(s) or _CERT_RE.search(s) or _EVENT_RE.search(s)
                or _SAMPLE_RE.search(s)):
            return True
        if _KEY_SPACE_COLON_RE.match(s) and (not s.endswith(('.', '?', '!')) or s.endswith(('...', '\u2026'))):
            return True             # output line `Install Path : /opt/ibm/db2/V10.5` under its command, whatever its first word
        if _PROSE_RE.match(s) or self._looks_like_sentence(s):
            return False
        words = s.split()
        if len(words) >= 7 and s.endswith(('.', ':')) and not _CMD_ARGS_RE.search(s):
            return False            # long sentence, even if it starts in lowercase
        # Short, non-sentence lines directly under a command are usually its output.
        return True

    # ------------------------------------------------------------------ misc

    @staticmethod
    def _split_front_matter(markdown: str) -> Tuple[str, str]:
        normalized = markdown.replace('\r\n', '\n').replace('\r', '\n')
        if not normalized.startswith('---\n'):
            return '', normalized
        end = normalized.find('\n---\n', 4)
        if end == -1:
            return '', normalized
        end += 5
        return normalized[:end], normalized[end:].lstrip('\n')


def format_markdown(markdown: str) -> str:
    return MarkdownFormatter().format(markdown)
