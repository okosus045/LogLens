# LogLens 0.2 (Rust)
[Русский](README.ru.md)

Native egui GUI and CLI for explicitly selected local text logs. 1–8 files, bounded initial snapshots 1–32 MiB/file (8 default), 32 MiB total, 16 KiB lines. Worker cancellation between chunks/lines. Skip duplicate file identities, direct links/reparse, invalid binary/UTF-16/archive prefixes; invalid UTF-8 replacement flagged. Long/incomplete lines omitted, not sampled. Changed metadata flagged; not proof of a stable concurrent snapshot.

```sh
cargo run --release -- --gui
cargo run --no-default-features -- app.log
cargo run --no-default-features -- app.log other.log --json
cargo run --no-default-features -- app.log --naive-offset +03:00 --all-levels
cargo test --no-default-features
```

Common text/Java/Minecraft severity, selected JSON message and timestamp/severity fields; arbitrary JSON extras dropped and malformed structured records omitted. ISO-like dates normalize explicit offsets to UTC; naive timestamps separate and known user offset labeled assumed UTC. Time-only/syslog without year unplaced. Group warning/error/fatal by default; all levels optional. Pattern redaction before retained samples/grouping: common credentials, headers, token patterns, PEM state (even skipped lines or omitted JSON fields), emails, IPs, UUIDs, URLs, home paths, long values. Rust patterns intentionally may mask more than Python. Redacted whitespace/case/request IDs/durations normalized; short codes kept distinct. Up to 2000 clusters, 4096 hourly buckets, 500-character sample, count and source numbers/time ranges. GUI searchable redacted sample list, time ranges, timeline and coverage; redacted copy and new-only JSON. Text summary top 40. Exit 0 complete, 1 partial, 2 invalid args, 130 cooperative cancellation.

**Not guaranteed anonymization.** Unknown formats, names, private free text, unusual paths, split values can survive. Review before sharing. Reports omit original paths/names and raw lines intentionally. No upload, automatic collection, service interaction or root-cause guarantee. Output creation never overwrites; errors may leave partial new output, no path deletion. CLI stdout must not be redirected over source logs. Real Windows identity/GUI visuals not validated. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](LogLens-0.2.0-native-source.zip)
