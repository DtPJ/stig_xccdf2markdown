import re
from typing import Iterable, List, Optional, Tuple


_FENCE_RE = re.compile(r'^(`{3,}|~{3,})')
_HEADING_RE = re.compile(r'^#{1,6}(?:\s|$)')

_POWERSHELL_RE = re.compile(
    r'(?i)(?:^|\s)(?:powershell(?:\.exe)?|pwsh|\b(?:get|set|add|remove|new|install|test|uninstall)-[a-z][a-z0-9-]*\b|\$[a-z_][a-z0-9_]*)'
)
_SQL_RE = re.compile(r'(?i)\b(?:select|insert|update|delete|create|alter|drop|exec(?:ute)?|with|from|where|join|grant|revoke)\b')
_SHELL_RE = re.compile(
    r'(?i)(?:^\s*(?:sudo\s+)?(?:grep|awk|sed|semanage|icacls|netsh|netdom|net\s|find|chmod|chown|ls|cd|cat|cp|mv|rm|mkdir|systemctl|dnf|yum|apt(?:-get)?|ps|kill|firewalld-cmd)\b|^\s*[/\\][^\s]+\.[a-z]+|^\s*[a-z]:\\)',
)
_CISCO_RE = re.compile(r'(?i)^\s*(?:[a-z0-9_.-]+(?:\([a-z0-9_.-]+\))?[>#]|(?:configure\s+(?:terminal|t)|enable|show\s|interface\s|router\s|line\s|ip\s|no\s))')
_REGISTRY_RE = re.compile(r'(?i)^\s*(?:windows registry editor version|hkey_(?:local_machine|current_user|classes_root|users|current_config)|\[[^\]]*\\[^\]]*\])')

_INSTRUCTION_RE = re.compile(
    r'(?i)\b(?:run|use|execute|enter|type|issue|perform|verify|configure|open)\b.{0,30}(?:command|below|following|prompt|console)|'
    r'\b(?:from the command line|at the command prompt|in a command prompt|in a powershell prompt)\b'
)


class MarkdownFormatter:
    """Protect front matter and existing Markdown, then format STIG text heuristically."""

    def format(self, markdown: str) -> str:
        front_matter, body = self._split_front_matter(markdown)
        return front_matter + self.format_body(body)

    def format_body(self, body: str) -> str:
        lines = body.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        output: List[str] = []
        i = 0
        fence_char: Optional[str] = None
        fence_len = 0

        while i < len(lines):
            line = lines[i]

            if fence_char is not None:
                output.append(line)
                if re.match(r'^' + re.escape(fence_char) + '{' + str(fence_len) + r',}\s*$', line):
                    fence_char = None
                    fence_len = 0
                i += 1
                continue

            m = _FENCE_RE.match(line)
            if m:
                run = re.match(r'(`+|~+)', line.strip())
                if run:
                    fence_char = run.group(1)[0]
                    fence_len = len(run.group(1))
                output.append(line)
                i += 1
                continue

            if _HEADING_RE.match(line):
                output.append(line)
                i += 1
                continue

            if self._is_plain_line(line):
                output.append(self.format_inline(line))
                i += 1
                continue

            language, block_end = self._detect_block(lines, i)
            # A block must consume at least one line, otherwise the loop never advances.
            if language and block_end > i:
                block = lines[i:block_end]
                stripped = '\n'.join(block).strip('\n')
                if not self._already_fenced(stripped):
                    fence = '`' * max(3, self._longest_backtick_run(block) + 1)
                    output.append(f'{fence}{language}')
                    output.extend(block)
                    output.append(fence)
                else:
                    output.extend(block)
                i = block_end
                continue

            output.append(self.format_inline(line))
            i += 1

        formatted = '\n'.join(output)
        return re.sub(r'\n{3,}', '\n\n', formatted)

    def format_inline(self, line: str) -> str:
        if not line or _HEADING_RE.match(line) or _FENCE_RE.match(line):
            return line

        # Avoid list metadata and Markdown constructs while making prose identifiers legible.
        stripped = line.strip()
        if stripped.startswith(('- ', '* ', '> ')) or re.match(r'^\[[^\]]+\]:', stripped):
            return line

        result = line
        result = re.sub(r'(["\'])([A-Za-z]:\\[^"\']+|\\\\[^"\']+)(["\'])', r'`\2`', result)
        result = re.sub(r'\b(CCI-(?:[0-9]+))\b', r'`\1`', result)
        return result

    def _detect_block(self, lines: List[str], i: int) -> Tuple[Optional[str], int]:
        line = lines[i].strip()
        if not line:
            return None, i

        if _REGISTRY_RE.match(line):
            end = i + 1
            while end < len(lines) and lines[end].strip() and not _HEADING_RE.match(lines[end].strip()):
                end += 1
            return 'registry', end

        if _POWERSHELL_RE.match(line):
            end = i + 1
            while end < len(lines):
                candidate = lines[end].strip()
                if not candidate:
                    break
                if _HEADING_RE.match(candidate) or _FENCE_RE.match(candidate):
                    break
                if not (_POWERSHELL_RE.match(candidate) or re.match(r'(?i)^(?:where|for|foreach|if|else|try|catch|finally|param|function)\b', candidate)):
                    break
                end += 1
            return 'powershell', end

        if _SQL_RE.search(line) and not _INSTRUCTION_RE.search(line) and not line.endswith('.'):
            end = i
            while end < len(lines):
                candidate = lines[end].strip()
                if not candidate:
                    break
                if _HEADING_RE.match(candidate) or _FENCE_RE.match(candidate):
                    break
                if not (_SQL_RE.search(candidate) or re.match(r'(?i)^\s*(?:GO|--|\(|\)|,|;)', candidate) or ' ' in candidate):
                    break
                end += 1
                if re.match(r'(?i)^\s*GO\s*$', candidate):
                    break
            return 'sql', end

        if _CISCO_RE.match(line):
            end = i + 1
            while end < len(lines):
                candidate = lines[end].strip()
                if not candidate:
                    break
                if _HEADING_RE.match(candidate) or _FENCE_RE.match(candidate):
                    break
                if not _CISCO_RE.match(candidate):
                    break
                end += 1
            return 'cisco-ios', end

        if _SHELL_RE.match(line) and not _INSTRUCTION_RE.search(line):
            end = i + 1
            while end < len(lines):
                candidate = lines[end].strip()
                if not candidate:
                    break
                if _HEADING_RE.match(candidate) or _FENCE_RE.match(candidate):
                    break
                if not (_SHELL_RE.match(candidate) or re.match(r'^\s*(?:[A-Za-z][^:]*:|\S+\\+\S+|\s*$)', candidate)):
                    break
                end += 1
            return 'shell', end

        # Permission, certificate, definition, and key/value blocks.
        if self._is_structured_block(lines, i):
            end = i + 1
            while end < len(lines):
                candidate = lines[end].strip()
                if not candidate:
                    break
                if _HEADING_RE.match(candidate) or _FENCE_RE.match(candidate):
                    break
                if not (':' in candidate or '=' in candidate or re.match(r'(?i)^\S+(?:\s+\S+){1,}', candidate)):
                    break
                end += 1
            return 'text', end

        return None, i

    @staticmethod
    def _is_plain_line(line: str) -> bool:
        """Lines that are Markdown metadata or labels, never code."""
        stripped = line.strip()
        return bool(stripped.startswith('**') or re.match(r'^CAT\s+I{1,3}$', stripped))

    def _is_structured_block(self, lines: List[str], i: int) -> bool:
        sample = [line.strip() for line in lines[i:min(i + 8, len(lines))] if line.strip()]
        if len(sample) < 2:
            return False
        certificate = sum(bool(re.search(r'(?i)^(?:subject|issuer|serial number|thumbprint|not before|not after|signature algorithm)\s*:?', line)) for line in sample)
        icacls = sum(bool(re.search(r'(?i)(?:successfully processed|access|allowed|denied|inherit|(?:OI|CI|IO|N2|NP|F|M|RX|W)\))', line)) for line in sample)
        key_values = sum(bool(re.search(r'^[^\n]{1,60}:\s*\S+', line)) for line in sample)
        return certificate >= 2 or icacls >= 2 or key_values >= 2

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

    @staticmethod
    def _longest_backtick_run(lines: Iterable[str]) -> int:
        longest = 0
        for line in lines:
            runs = re.findall(r'`+', line)
            longest = max(longest, *(len(run) for run in runs), longest)
        return longest

    @staticmethod
    def _already_fenced(text: str) -> bool:
        return bool(re.match(r'^\s*(`{3,}|~{3,})', text))


def format_markdown(markdown: str) -> str:
    return MarkdownFormatter().format(markdown)
