"""Bounded local log snapshots, timestamp classification and redacted grouping."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass,field,asdict
from datetime import datetime,timezone,timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
from typing import Callable

from .redact import Redactor,cluster_key,clean_text

MAX_FILES=8
MIB=1024*1024
DEFAULT_MIB=8
MAX_TOTAL_BYTES=32*MIB
MAX_LINE_BYTES=16*1024
MAX_CLUSTERS=2000
MAX_TIMELINE_BUCKETS=4096
MAX_SAMPLE_CHARS=500

LEVELS={'TRACE':'trace','DEBUG':'debug','INFO':'info','NOTICE':'info','WARN':'warning','WARNING':'warning','ERROR':'error','ERR':'error','FATAL':'fatal','CRITICAL':'fatal','CRIT':'fatal','SEVERE':'error','ALERT':'fatal','EMERG':'fatal'}
FOCUS={'warning','error','fatal'}
ISO=re.compile(r'^\s*\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?)\]?\s*')
TIME_ONLY=re.compile(r'^\s*\[\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\]\s*')
SYSLOG=re.compile(r'^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+')
LEVEL_PREFIX=re.compile(r'^\s*(?:\[(?:[^\]]{0,80}/)?(?P<bracket>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|FATAL|CRITICAL|CRIT|SEVERE|ALERT|EMERG)\]|(?P<plain>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|FATAL|CRITICAL|CRIT|SEVERE|ALERT|EMERG)\b)\s*(?::\s*|-\s+)?\s*',re.I)
LEVEL_FIELD=re.compile(r'(?i)^\s*(?:level|severity|lvl)\s*[:=]\s*(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|FATAL|CRITICAL|CRIT|SEVERE|ALERT|EMERG)\b\s*(?::\s*|-\s+)?\s*')
EXCEPTION_PREFIX=re.compile(r'^\s*(?:Traceback \(most recent call last\)|(?:[\w.]+(?:Error|Exception))\s*:|(?:Error|Exception)\s*:)',re.I)


class Cancelled(Exception):pass


def checkpoint(cancelled):
    if cancelled():raise Cancelled()


@dataclass(frozen=True)
class Parsed:
    level:str
    timestamp:str|None
    basis:str
    hour:str|None
    message:str


@dataclass
class Source:
    source:str
    status:str='complete'
    bytes_read:int=0
    lines:int=0
    long_or_partial_skipped:int=0
    decoding_replacements:int=0
    changed:bool=False


@dataclass
class Cluster:
    id:str
    level:str
    sample:str
    count:int=0
    sources:set[str]=field(default_factory=set)
    first_utc:str|None=None
    last_utc:str|None=None
    first_local:str|None=None
    last_local:str|None=None
    first_assumed_utc:str|None=None
    last_assumed_utc:str|None=None

    def accept(self,source:str,parsed:Parsed):
        self.count+=1;self.sources.add(source)
        if parsed.timestamp and parsed.basis in ('utc','utc-assumed','local-unspecified'):
            a,b={'utc':('first_utc','last_utc'),'utc-assumed':('first_assumed_utc','last_assumed_utc'),'local-unspecified':('first_local','last_local')}[parsed.basis]
            old=getattr(self,a);setattr(self,a,min(old,parsed.timestamp) if old else parsed.timestamp)
            old=getattr(self,b);setattr(self,b,max(old,parsed.timestamp) if old else parsed.timestamp)

    def public(self):
        data=asdict(self);data['sources']=sorted(self.sources);return data


@dataclass
class Report:
    complete:bool=True
    assumed_naive_offset:str|None=None
    sources:list[Source]=field(default_factory=list)
    level_counts:Counter=field(default_factory=Counter)
    clusters:dict[tuple[str,str],Cluster]=field(default_factory=dict)
    timeline:dict[tuple[str,str],Counter]=field(default_factory=dict)
    timestamp_unknown:int=0
    cluster_overflow_lines:int=0
    timeline_overflow_lines:int=0

    def sorted_clusters(self):return sorted(self.clusters.values(),key=lambda c:(-c.count,c.level,c.id))
    def public(self):
        return {'schema':1,'complete':self.complete,'assumed_naive_offset':self.assumed_naive_offset,'sources':[asdict(s) for s in self.sources],'level_counts':dict(self.level_counts),'clusters':[c.public() for c in self.sorted_clusters()],'timeline':[{'basis':basis,'hour':hour,'counts':dict(counts)} for (basis,hour),counts in sorted(self.timeline.items())],'timestamp_unknown':self.timestamp_unknown,'cluster_overflow_lines':self.cluster_overflow_lines,'timeline_overflow_lines':self.timeline_overflow_lines,'privacy_note':'Pattern redaction is not guaranteed anonymization. Review before sharing.','interpretation_note':'Text clusters are repeated-message heuristics, not root-cause findings.'}
    def to_json(self):return json.dumps(self.public(),indent=2,ensure_ascii=False)


def parse_offset(value:str|None)->timezone|None:
    if value is None or value=='':return None
    if value=='Z':return timezone.utc
    m=re.fullmatch(r'([+-])(\d{2}):(\d{2})',value)
    if not m:raise ValueError('Offset must be ±HH:MM or Z')
    hours,minutes=int(m[2]),int(m[3])
    if hours>14 or minutes>59 or hours==14 and minutes!=0:raise ValueError('Offset outside ±14:00')
    return timezone(timedelta(minutes=(hours*60+minutes)*(1 if m[1]=='+' else -1)))


def parse_stamp(raw:str|None,assumed:timezone|None=None)->tuple[str|None,str,str|None]:
    if not raw or not isinstance(raw,str) or len(raw)>48:return None,'unknown',None
    raw=raw.replace(',','.').strip();raw=re.sub(r'\s+(?=[+-]\d{2}:?\d{2}$)','',raw);raw=raw.removesuffix('Z')+'+00:00' if raw.endswith('Z') else raw
    try:
        stamp=datetime.fromisoformat(raw)
        if 'T' not in raw and ' ' not in raw:return None,'unknown',None
        was_assumed=stamp.tzinfo is None and assumed is not None
        if was_assumed:stamp=stamp.replace(tzinfo=assumed)
        if stamp.tzinfo is not None:stamp=stamp.astimezone(timezone.utc);basis='utc-assumed' if was_assumed else 'utc'
        else:basis='local-unspecified'
        return stamp.isoformat(timespec='microseconds'),basis,stamp.replace(minute=0,second=0,microsecond=0).isoformat(timespec='seconds')
    except (ValueError,OverflowError):return None,'unknown',None


def parse_line(line:str,assumed:timezone|None=None)->Parsed:
    text=clean_text(line).strip();level='unknown';raw_stamp=None
    if text.startswith('{'):
        try:obj=json.loads(text)
        except (ValueError,RecursionError):obj=None
        if isinstance(obj,dict):
            raw_stamp=next((obj.get(k) for k in ('timestamp','time','@timestamp','datetime','ts') if isinstance(obj.get(k),str)),None)
            raw_level=next((obj.get(k) for k in ('level','severity','levelname','log.level') if isinstance(obj.get(k),str)),'')
            level=LEVELS.get(raw_level.upper(),'unknown')
            # Never include arbitrary JSON extras. Extract only a message field.
            value=next((obj.get(k) for k in ('message','msg','error','exception') if isinstance(obj.get(k),str)),None)
            text=value if value is not None else '<structured log without text message>'
            stamp,basis,hour=parse_stamp(raw_stamp,assumed)
            return Parsed(level,stamp,basis,hour,text)
    match=ISO.match(text)
    if match:
        raw_stamp=match['ts'];text=text[match.end():]
    else:
        match=TIME_ONLY.match(text) or SYSLOG.match(text)
        if match:text=text[match.end():]
    # Common stack/thread brackets precede severity (e.g. [Server thread/ERROR]).
    match=LEVEL_PREFIX.match(text)
    if not match:
        # Allow one preceding bounded tag e.g. [worker] ERROR.
        prefix=re.match(r'^\[[^\]]{1,80}\]\s*',text)
        if prefix:
            possible=LEVEL_PREFIX.match(text[prefix.end():])
            if possible:text=text[prefix.end():];match=possible
    if match:
        level=LEVELS.get((match['bracket'] or match['plain']).upper(),'unknown');text=text[match.end():]
    else:
        field=LEVEL_FIELD.match(text)
        if field:level=LEVELS.get(field[1].upper(),'unknown');text=text[field.end():]
        elif EXCEPTION_PREFIX.match(text):level='error'
    stamp,basis,hour=parse_stamp(raw_stamp,assumed)
    return Parsed(level,stamp,basis,hour,text or '<empty message>')


def _regular_open(path:Path):
    info=path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400 or not stat.S_ISREG(info.st_mode):raise OSError('Not a regular non-linked file')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0))
    try:
        actual=os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or (info.st_ino,info.st_dev)!=(actual.st_ino,actual.st_dev):raise OSError('File identity changed')
        return os.fdopen(fd,'rb',buffering=0),actual
    except BaseException:os.close(fd);raise


class BudgetReader(io.RawIOBase):
    """Prevent even buffered readahead from exceeding the selected byte budget."""
    def __init__(self,source,limit:int):
        super().__init__();self.source=source;self.limit=limit;self.bytes_read=0
    def readable(self):return True
    def readinto(self,buffer):
        amount=min(len(buffer),self.limit-self.bytes_read)
        if amount<=0:return 0
        read=self.source.readinto(memoryview(buffer)[:amount]) or 0
        self.bytes_read+=read;return read


def _key(stat_value,platform=None):
    identity=(stat_value.st_dev,stat_value.st_ino,stat_value.st_size,stat_value.st_mtime_ns)
    # Windows st_ctime is legacy file creation time, not Unix metadata-change time.
    # It may be inconsistent between freshly created-file handles even when the
    # same file's identity, length and content modification time agree.
    return identity if (platform or os.name)=='nt' else identity+(stat_value.st_ctime_ns,)


def _accept(report:Report,source:Source,parsed:Parsed,redactor:Redactor,all_levels:bool):
    report.level_counts[parsed.level]+=1
    if parsed.hour:
        key=(parsed.basis,parsed.hour)
        if key in report.timeline or len(report.timeline)<MAX_TIMELINE_BUCKETS:report.timeline.setdefault(key,Counter())[parsed.level]+=1
        else:report.timeline_overflow_lines+=1;report.complete=False
    else:report.timestamp_unknown+=1
    # Always redact every message, including not-grouped lines, to maintain multiline PEM state.
    safe=redactor.apply(parsed.message)
    if not all_levels and parsed.level not in FOCUS:return
    normalized=cluster_key(safe);digest=hashlib.sha256((parsed.level+'\0'+normalized).encode('utf-8')).hexdigest();key=(parsed.level,digest)
    existing=report.clusters.get(key)
    if existing is None:
        if len(report.clusters)>=MAX_CLUSTERS:report.cluster_overflow_lines+=1;report.complete=False;return
        existing=Cluster(digest[:16],parsed.level,safe[:MAX_SAMPLE_CHARS] or '<empty message>');report.clusters[key]=existing
    existing.accept(source.source,parsed)


def analyze_files(paths:list[Path|str]|tuple[Path|str,...],max_mib:int=DEFAULT_MIB,naive_offset:str|None=None,all_levels:bool=False,cancelled:Callable[[],bool]=lambda:False,progress:Callable[[str,int,int],None]=lambda *a:None)->Report:
    if not 1<=len(paths)<=MAX_FILES:raise ValueError(f'Select 1–{MAX_FILES} files')
    if type(max_mib)!=int or not 1<=max_mib<=32:raise ValueError('Per-file budget must be 1–32 MiB')
    assumed=parse_offset(naive_offset);report=Report(assumed_naive_offset=naive_offset or None);remaining_total=MAX_TOTAL_BYTES;seen=set()
    for i,path_value in enumerate(paths):
        checkpoint(cancelled);source=Source(f'file-{i+1}');report.sources.append(source);path=Path(path_value).expanduser().absolute();progress(source.source,i+1,len(paths))
        if remaining_total<=0:source.status='total_budget_reached';report.complete=False;continue
        try:handle,before=_regular_open(path)
        except OSError:source.status='inaccessible_or_link';report.complete=False;continue
        identity=(before.st_dev,before.st_ino)
        if identity in seen:
            handle.close();source.status='duplicate_file';report.complete=False;continue
        seen.add(identity)
        budget=min(max_mib*MIB,remaining_total,before.st_size);redactor=Redactor();discard=False
        counted=BudgetReader(handle,budget);consumed=0;discard_tail=b''
        try:
            with handle,io.BufferedReader(counted) as buffered:
                prefix=buffered.peek(min(8,budget))[:min(8,budget)] if budget else b''
                if prefix.startswith((b'\xff\xfe',b'\xfe\xff',b'\x1f\x8b',b'PK\x03\x04')) or b'\x00' in prefix:
                    source.status='unsupported_binary_or_encoding';report.complete=False
                else:
                    while consumed<budget:
                        checkpoint(cancelled)
                        available=budget-consumed;limit=min(MAX_LINE_BYTES+1,available)
                        raw=buffered.readline(limit);consumed+=len(raw)
                        if not raw:break
                        complete_line=raw.endswith(b'\n') or consumed==before.st_size
                        if discard or len(raw)>MAX_LINE_BYTES or not complete_line:
                            if not discard:source.long_or_partial_skipped+=1;source.lines+=1;report.complete=False
                            combined=discard_tail+raw
                            # Track private-key boundaries even in skipped chunks of long lines.
                            if b'PRIVATE KEY-----' in combined:
                                if b'-----BEGIN' in combined:redactor.private_block=True
                                if b'-----END' in combined:redactor.private_block=False
                            discard=not complete_line;discard_tail=combined[-128:] if discard else b''
                            continue
                        source.lines+=1
                        if b'\x00' in raw:source.status='unsupported_binary_or_encoding';report.complete=False;break
                        text=raw.decode('utf-8-sig' if source.lines==1 else 'utf-8',errors='replace');source.decoding_replacements+=text.count('\ufffd')
                        parsed=parse_line(text,assumed);_accept(report,source,parsed,redactor,all_levels)
                        if source.lines%1000==0:progress(source.source,i+1,len(paths))
                    if source.status=='complete' and consumed<before.st_size:
                        source.status='byte_budget_reached' if consumed>=budget else 'short_read';report.complete=False
                    if source.long_or_partial_skipped and source.status=='complete':source.status='lines_skipped'
                    if source.decoding_replacements:
                        report.complete=False
                        if source.status=='complete':source.status='decode_replacements'
                after=os.fstat(handle.fileno())
                try:end=path.lstat()
                except OSError:end=None
                if end is None or _key(before)!=_key(after) or _key(before)!=_key(end):source.changed=True;report.complete=False
        except OSError:source.status='read_error';report.complete=False
        finally:
            source.bytes_read=counted.bytes_read;remaining_total-=counted.bytes_read
    return report
