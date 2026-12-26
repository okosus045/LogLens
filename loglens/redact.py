"""Pattern-based redaction, applied before samples, grouping, or export.

This reduces exposure, not a guarantee of anonymization. Raw log data is never
included intentionally in output, but unrecognized secrets may survive.
"""
from __future__ import annotations
import re
import unicodedata

# Long/full patterns first, followed by key/value and generic token patterns.
URL=re.compile(r'(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|smtp)://[^\s<>"\']+')
COOKIE=re.compile(r'(?i)\b(?:authorization|proxy-authorization|set-cookie|cookie)\s*:\s*[^\r\n]+')
AUTH=re.compile(r'(?i)\b(?:Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/%=:\-]+')
KEYS=r'(?:pass(?:word|wd)?|pwd|token|api[ _-]?key|client[ _-]?secret|auth(?:orization)?|secret|cookie|set[ _-]?cookie|session(?:[ _-]?id)?|access[ _-]?token|refresh[ _-]?token|id[ _-]?token|private[ _-]?key|database[ _-]?url|connection[ _-]?string|dsn|smtp[ _-]?password|signature|credential(?:s)?|secret[ _-]?key|request[ _-]?id|trace[ _-]?id|span[ _-]?id|correlation[ _-]?id)'
# Consume a full quoted JSON/text value or an unquoted scalar. For unquoted values,
# stop only at ordinary structural delimiters. Header-style authorization is handled above.
SECRET_PAIR=re.compile(r'(?i)(?<![\w-])(["\']?'+KEYS+r'["\']?\s*(?:[:=]|\bis\b)\s*)(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^\s,;\]}]+)')
SCALAR = r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;\]}]+)"
ENV_PAIR = re.compile(r'(?i)(\b[A-Z0-9_]+_(?:PASSWORD|PASSWD|PWD|TOKEN|API_KEY|SECRET|PRIVATE_KEY|AUTHORIZATION|COOKIE|CREDENTIALS?|ACCESS_KEY|CONNECTION_STRING|DATABASE_URL)\s*[:=]\s*)'+SCALAR)
CLI_SECRET = re.compile(r'(?i)(--(?:password|passwd|token|api-key|client-secret|secret|access-token|refresh-token|private-key)(?:\s*=\s*|\s+))'+SCALAR)
JWT=re.compile(r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b')
PROVIDER=re.compile(r'(?i)(?<!\w)(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16})(?!\w)')
DOT_TOKEN=re.compile(r'(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{4,10}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])')
EMAIL=re.compile(r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b')
UUID=re.compile(r'(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b')
IP4=re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
IP6=re.compile(r'(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.%_-]*(?![\w:])')
HOME_PATH=re.compile(r'(?i)(?:[A-Z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\s"\'<>]+|/(?:home|Users)/[^\s"\'<>]+)')
LONG_TOKEN=re.compile(r'(?<![\w])(?:[A-Za-z0-9_+/=-]{32,})(?![\w])')
LONG_NUMBER=re.compile(r'(?<!\w)\d{9,}(?!\w)')
PRIVATE_BEGIN=re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----',re.I)
PRIVATE_END=re.compile(r'-----END [A-Z0-9 ]*PRIVATE KEY-----',re.I)
ANSI=re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def clean_text(value:str)->str:
    value=ANSI.sub('',value)
    return ''.join(' ' if c in '\t\r\n' else c for c in value if c in '\t\r\n' or not unicodedata.category(c).startswith('C'))


class Redactor:
    def __init__(self):self.private_block=False
    def apply(self,message:str)->str:
        text=clean_text(message)
        if self.private_block:
            if PRIVATE_END.search(text):self.private_block=False
            return '<PRIVATE_KEY_BLOCK>'
        if PRIVATE_BEGIN.search(text):
            if not PRIVATE_END.search(text):self.private_block=True
            return '<PRIVATE_KEY_BLOCK>'
        text=URL.sub('<URL>',text);text=COOKIE.sub('<SENSITIVE_HEADER>',text);text=AUTH.sub('<AUTH>',text)
        for secret_pattern in (ENV_PAIR,CLI_SECRET,SECRET_PAIR):text=secret_pattern.sub(lambda m:m.group(1)+'<REDACTED>',text)
        for pattern,replacement in ((JWT,'<TOKEN>'),(PROVIDER,'<TOKEN>'),(DOT_TOKEN,'<TOKEN>'),(EMAIL,'<EMAIL>'),(UUID,'<UUID>'),(IP4,'<IP>'),(IP6,'<IP>'),(HOME_PATH,'<PATH>'),(LONG_TOKEN,'<LONG_VALUE>'),(LONG_NUMBER,'<NUMBER>')):
            text=pattern.sub(replacement,text)
        return text.strip()


VOLATILE_ID=re.compile(r'(?i)(\b(?:request[_ -]?id|trace[_ -]?id|span[_ -]?id|correlation[_ -]?id|session[_ -]?id|pid|tid)\s*[:=]\s*)[A-Za-z0-9_.-]+')
DURATION=re.compile(r'(?i)(\b(?:duration|elapsed|took|in)\s*[:=]?\s*)\d+(?:\.\d+)?\s*(?:ms|us|ns|s|sec|seconds)\b')


def cluster_key(redacted:str)->str:
    text=VOLATILE_ID.sub(r'\1<ID>',redacted)
    text=DURATION.sub(r'\1<DURATION>',text)
    # Keep meaningful codes, versions and short numbers distinct.
    return re.sub(r'\s+',' ',text).strip().casefold()
