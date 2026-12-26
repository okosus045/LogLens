from __future__ import annotations
import argparse
from pathlib import Path
from . import __version__
from .core import analyze_files,Cancelled
from .labels import format_report


def main(argv=None):
    parser=argparse.ArgumentParser(description='Local bounded log clustering. Redacted samples only, no uploads or edits.')
    parser.add_argument('files',nargs='*',type=Path,help='explicit local log files (1–8)')
    parser.add_argument('--max-mib',type=int,default=8,help='per-file read limit 1–32 MiB, total 32 MiB')
    parser.add_argument('--naive-offset',help='optional known timezone offset for timestamps without timezone, e.g. +03:00')
    parser.add_argument('--all-levels',action='store_true',help='group all levels rather than warning/error/fatal only')
    parser.add_argument('--json',action='store_true',help='redacted report and hourly timeline')
    parser.add_argument('--lang',choices=['en','ru'],default='en')
    parser.add_argument('--gui',action='store_true',help='native Tk display')
    parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args(argv)
    if args.gui:
        from .gui import launch
        return launch(args.lang)
    try:report=analyze_files(args.files,args.max_mib,args.naive_offset,args.all_levels)
    except ValueError as exc:parser.error(str(exc))
    except (KeyboardInterrupt,Cancelled):return 130
    print(report.to_json() if args.json else format_report(report,args.lang))
    return 0 if report.complete else 1

if __name__=='__main__':raise SystemExit(main())
