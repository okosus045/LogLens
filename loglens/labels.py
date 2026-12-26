"""Human-readable redacted summary."""
from .core import Report
LEVELS={'unknown':('Unknown','Неизвестно'),'trace':('Trace','Трассировка'),'debug':('Debug','Отладка'),'info':('Info','Информация'),'warning':('Warning','Предупреждение'),'error':('Error','Ошибка'),'fatal':('Fatal','Критично')}
BASIS={'utc':('UTC (explicit offset)','UTC (явный пояс)'),'utc-assumed':('UTC (assumed offset)','UTC (заданный пояс)'),'local-unspecified':('Clock time, offset unknown','Локальное время, пояс неизвестен')}
SOURCE={'complete':('Complete','Завершено'),'total_budget_reached':('Total byte limit reached','Общий лимит байтов'),'inaccessible_or_link':('Inaccessible or linked','Недоступно или ссылка'),'duplicate_file':('Duplicate file skipped','Дубликат файла пропущен'),'unsupported_binary_or_encoding':('Unsupported binary/encoding','Неподдерживаемый формат/кодировка'),'byte_budget_reached':('File byte limit reached','Лимит байтов файла'),'short_read':('Short read','Неполное чтение'),'lines_skipped':('Long/partial lines skipped','Длинные/неполные строки пропущены'),'decode_replacements':('UTF-8 decode replacements','Ошибки декодирования UTF-8'),'read_error':('Read failed','Ошибка чтения')}


def format_report(report:Report,language:str,limit:int=40)->str:
    ru=int(language=='ru');lines=['LogLens · '+(('Полное чтение' if report.complete else 'Неполное чтение') if ru else ('Complete bounded read' if report.complete else 'Incomplete read'))]
    lines.append(' · '.join(f'{LEVELS.get(k,(k,k))[ru]}: {v}' for k,v in sorted(report.level_counts.items())))
    lines.append(('Строк без полной даты: ' if ru else 'Lines without full timestamps: ')+str(report.timestamp_unknown))
    lines.append('')
    for source in report.sources:lines.append(f'{source.source} · {SOURCE[source.status][ru]} · {source.bytes_read} B · {source.lines} '+('строк' if ru else 'lines')+(' · '+('файл изменялся' if ru else 'file changed') if source.changed else ''))
    lines.append('');lines.append('Повторяющиеся сообщения (обезличенные примеры)' if ru else 'Repeated messages (redacted samples)')
    for c in report.sorted_clusters()[:limit]:lines.append(f'{c.count}× {LEVELS[c.level][ru]} | {c.sample}')
    if len(report.clusters)>limit:lines.append(('Показано только первых ' if ru else 'Showing first ')+str(limit))
    if report.cluster_overflow_lines:lines.append(('Строк вне лимита кластеров: ' if ru else 'Lines beyond cluster bound: ')+str(report.cluster_overflow_lines))
    if report.timeline_overflow_lines:lines.append(('Строк вне лимита шкалы: ' if ru else 'Lines beyond timeline bound: ')+str(report.timeline_overflow_lines))
    lines.append('Группы — эвристика повторов, не установленная причина. Маскирование не гарантирует анонимность: проверьте перед отправкой.' if ru else 'Groups are repeated-message heuristics, not established causes. Pattern redaction is not guaranteed anonymization; review before sharing.')
    return '\n'.join(lines)
