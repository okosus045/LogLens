# LogLens

**Preview 0.1.0** — [Download the complete source tree (ZIP)](LogLens-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Group repeated log messages and see when they appeared, without uploading your logs.**

[Русский README](README.ru.md)

A small local tool that reads explicitly selected text logs, counts severity levels, groups similar warning/error/fatal messages and builds an hourly timeline. It masks common secret-like values **before** grouping or retaining examples. The tool uses deterministic patterns, not an external AI service, and does not infer a root cause simply from repeated messages.

## Run

Python 3.10+ and the standard library. The native GUI uses Tkinter (on some Linux distributions it is a separate `python3-tk` system package).

```sh
python -m loglens --gui
python -m loglens /path/to/selected/app.log
python -m loglens /path/to/selected/app.log /path/to/selected/other.log --json > log-report.json
python -m loglens app.log --naive-offset +03:00 --all-levels
```

On Windows use `py -3` if needed and quote paths with spaces. Double-click `LogLens.pyw` for Russian GUI when the Python `.pyw` association is configured. Optional install: `python -m pip install .`, then `log-lens --help`.

### Native interface

- Dark Tk desktop window with explicit file picker (1–8 files), per-file limit, optional known timezone offset and all-level grouping switch. No automatic scanning.
- Message table sorted by occurrence count, redacted sample search, per-cluster time range, hourly timeline tab and coverage tab; summary metrics, cancel and redact-only copy/export.
- Copies a bounded redacted text summary and saves a new JSON file; existing files are not overwritten. The CLI writes to stdout. Never redirect output over an input log.
- Only local file paths appear in the selection list. Report sources are generic `file-1`, `file-2` etc.; absolute paths, base filenames and raw lines are not included intentionally. Review every report before sharing.

## How messages are grouped

Recognizes common text severity prefixes, including Minecraft/Java-style `[Server thread/ERROR]`, standalone `ERROR`, `WARN`, `FATAL`, `level=error`, exceptions and JSON line fields (`level`, `severity`, `levelname`, `log.level`). Word occurrences inside a message are not automatically treated as severity. Errors, warnings and fatal messages are grouped by default; `--all-levels` includes info/debug/trace/unknown. JSON records retain only a selected text message (`message`, `msg`, `error`, `exception` string) and parsed timestamp/severity; arbitrary extra JSON fields are discarded.

Redacted text is normalized for whitespace/case, common request/trace/UUID identifiers and duration values. Meaningful short numeric codes are kept distinct (e.g. HTTP 401 versus 503). This is a repeated-text heuristic, not semantic deduplication: groups may combine unrelated events or split related events. First example per group, count, source numbers and first/last parsed time ranges are retained. The displayed example is not a full log line; maximum 500 characters. A bounded top-40 summary is printed as text; JSON/GUI preserve up to 2,000 groups and exact observed severity counts, with overflow lines explicitly counted.

## Time interpretation

Recognizes full ISO-like `YYYY-MM-DD HH:MM:SS`/`T` timestamps with optional fractional seconds, `Z` or numeric offset. Explicit offsets are normalized to UTC. Naive dates remain in a separate `local-unspecified` timeline (not compared as UTC). If you know the original log timezone, enter `--naive-offset +03:00` or `--naive-offset=-05:00`; those values are labelled **UTC assumed** separately from explicit UTC timestamps. The tool never guesses a system/log timezone. Time-only Minecraft prefixes and syslog prefixes lacking a year may be stripped for grouping but remain unplaced in the hourly timeline. Epoch numbers and named timezones are not interpreted. Stack traces and multiline formats are not stitched into events; each parsed line is counted independently. Timeline buckets are limited to 4,096, overflow counted.

## Privacy and limitations

- Pattern redaction covers common password/token/API-key/secret pairs, secret environment variable names, CLI secret flags, authorization and cookie headers, JWT/provider-like/long token strings, private-key PEM blocks, email, IP/UUID, URLs and recognizable home paths. Raw lines are processed locally; only masked/cropped samples and counts are returned. This is **not guaranteed anonymization**: unknown formats, split secrets, custom IDs, person names, unusual paths, sensitive free text and other data may survive. Review the report before sharing. Do not send sensitive logs to other services based only on this tool.
- Read-only regular selected files; symlinks/junctions skipped, duplicate file identities skipped, no archive decompression, no uploads/network, logging by this tool, input modifications, or automatic file collection. Supports UTF-8/ASCII plain text (UTF-8 BOM accepted); UTF-16/compressed/binary markers are skipped. Invalid UTF-8 is replaced, counted and marked incomplete.
- Up to 8 files; 1–32 MiB user-selected per-file limit (default 8), 32 MiB total. Buffered reads are hard-capped at raw byte budget. Each line limited to 16 KiB; long or truncated lines are skipped, not partially shown. The snapshot reads at most initial file size; if a file changes during inspection, coverage is flagged, not guaranteed consistent. Cancel stops at bounded read checkpoints. No real-time tailing.
- Counts reflect only parsed lines within coverage, not the entire log history. No stack execution, malware detection, service queries, source-code inference, root-cause guarantee or automated repair.

CLI exit code `0` complete bounded read; `1` partial/limited/unreadable data; `2` invalid arguments or unavailable GUI; `130` interrupted. Error-level log records are not a program-failure exit code.

## Tests

```sh
python -m unittest discover -s tests -v
```

34 tests passed: synthetic logs, severity/date/offset parsing, secret-like values and multiline PEM masking, JSON field omission, repeated message grouping, coverage/byte/line/cluster/timeline bounds, file identity/link exclusion, cancellation, unchanged inputs and actual CLI JSON. No user logs or external network touched. GUI code compiles and no-display fallback verified; visual desktop run remains unverified. Redaction tests validate specific patterns, not universal secrecy.

MIT.

- Redaction also handles common equals-separated CLI flags and repeated/escaped Windows home-path separators. This remains pattern-based and cannot guarantee anonymization.

Windows file-change checks use identity, size and modification time; legacy creation-time jitter alone is not treated as content mutation. These metadata checks cannot prove a stable snapshot against concurrent same-size/same-mtime writes.

**Windows UI QA:** hidden Tk 9.0 window creation and natural size check passed after layout adjustment (938×1048 → 938×761). The window has not been visually inspected on screen.
