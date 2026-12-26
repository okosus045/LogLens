"""Native desktop view of redacted log clusters and hourly timeline."""
from __future__ import annotations
from pathlib import Path
from queue import Queue,Empty
import threading
import sys
from .core import Cancelled,analyze_files,parse_offset
from .labels import LEVELS,BASIS,SOURCE,format_report


def launch(language='en'):
    try:
        import tkinter as tk
        from tkinter import ttk,filedialog,messagebox
    except ImportError:print('Tk unavailable; use CLI instead.',file=sys.stderr);return 2
    ru=int(language=='ru')
    def tr(en,rus):return rus if ru else en
    try:root=tk.Tk()
    except tk.TclError:print('No graphical display; use CLI instead.',file=sys.stderr);return 2
    bg,card,border,fg,muted,accent,amber,red='#141824','#20283a','#35415a','#f0f3ff','#b1bdd4','#b1a3ff','#f2bf75','#f59b9b'
    root.title('LogLens • 0.1.0');root.geometry('1060x770');root.minsize(850,650);root.configure(bg=bg);root.option_add('*Font',('Segoe UI',10))
    style=ttk.Style(root);style.theme_use('clam');style.configure('TButton',background='#303e57',foreground=fg,padding=(11,5),bordercolor=border,font=('Segoe UI',10,'bold'));style.map('TButton',background=[('active','#465778'),('disabled','#273143')],foreground=[('disabled','#8290a4')]);style.configure('Accent.TButton',background=accent,foreground='#242044',bordercolor=accent);style.map('Accent.TButton',background=[('active','#cec4ff'),('disabled','#3c405d')],foreground=[('disabled','#9295ac')]);style.configure('TEntry',fieldbackground=bg,foreground=fg,insertcolor=fg,bordercolor=border,padding=6);style.configure('TSpinbox',fieldbackground=bg,foreground=fg,insertcolor=fg,bordercolor=border,padding=4,arrowcolor=fg);style.configure('TCheckbutton',background=card,foreground=fg);style.map('TCheckbutton',background=[('active',card)]);style.configure('Treeview',background=card,fieldbackground=card,foreground=fg,borderwidth=0,rowheight=27,font=('Segoe UI',10));style.configure('Treeview.Heading',background='#303d56',foreground=muted,borderwidth=0,padding=6,font=('Segoe UI',9,'bold'));style.map('Treeview',background=[('selected','#47466b')],foreground=[('selected',fg)]);style.configure('TNotebook',background=bg,borderwidth=0);style.configure('TNotebook.Tab',background='#29364d',foreground=muted,padding=(14,5),font=('Segoe UI',10,'bold'));style.map('TNotebook.Tab',background=[('selected',card)],foreground=[('selected',fg)]);style.configure('Horizontal.TProgressbar',troughcolor='#39445b',background=accent,borderwidth=0,lightcolor=accent,darkcolor=accent)
    def label(parent,text='',**kw):return tk.Label(parent,text=text,bg=kw.pop('bg',card),fg=kw.pop('fg',fg),anchor='w',**kw)
    def panel(parent):return tk.Frame(parent,bg=card,highlightbackground=border,highlightthickness=1)
    shell=tk.Frame(root,bg=bg,padx=22,pady=10);shell.pack(fill='both',expand=True)
    mast=tk.Frame(shell,bg=bg);mast.pack(fill='x',pady=(0,7));label(mast,'LOGLENS',bg=bg,fg=accent,font=('Segoe UI',11,'bold')).pack(anchor='w');label(mast,tr('Find repeated log messages','Найдите повторяющиеся сообщения'),bg=bg,font=('Segoe UI',20,'bold')).pack(anchor='w',pady=(3,2));label(mast,tr('Local files only · bounded reads · pattern-redacted samples','Только локальные файлы · ограниченное чтение · маскирование примеров'),bg=bg,fg=muted).pack(anchor='w')
    controls=panel(shell);controls.pack(fill='x',pady=(0,10));controls.columnconfigure(0,weight=1);controls.columnconfigure(1,weight=0)
    label(controls,tr('EXPLICIT INPUT FILES · LOCAL ONLY','ВЫБРАННЫЕ ФАЙЛЫ · ЛОКАЛЬНО'),fg=muted,font=('Segoe UI',9,'bold')).grid(row=0,column=0,sticky='w',padx=14,pady=(10,4));label(controls,tr('OPTIONS','ПАРАМЕТРЫ'),fg=muted,font=('Segoe UI',9,'bold')).grid(row=0,column=1,sticky='w',padx=14,pady=(10,4))
    files_list=tk.Listbox(controls,height=3,bg=bg,fg=fg,selectbackground='#48476c',highlightbackground=border,highlightthickness=1,relief='flat',exportselection=False);files_list.grid(row=1,column=0,sticky='nsew',padx=(14,6),pady=(0,4));files=[]
    options=tk.Frame(controls,bg=card);options.grid(row=1,column=1,sticky='nsew',padx=14,pady=(0,4));mib=tk.StringVar(value='8');offset=tk.StringVar(value='');all_levels=tk.BooleanVar(value=False)
    label(options,tr('MiB per file','МиБ / файл'),fg=muted).grid(row=0,column=0,sticky='w',padx=(0,7),pady=2);mib_entry=ttk.Spinbox(options,from_=1,to=32,textvariable=mib,width=6);mib_entry.grid(row=0,column=1,pady=2);label(options,tr('Naive offset','Пояс без TZ'),fg=muted).grid(row=1,column=0,sticky='w',padx=(0,7),pady=2);offset_entry=ttk.Entry(options,textvariable=offset,width=8);offset_entry.grid(row=1,column=1,pady=2);all_check=ttk.Checkbutton(options,text=tr('Group all levels','Группировать все уровни'),variable=all_levels);all_check.grid(row=2,column=0,columnspan=2,sticky='w',pady=2)
    def browse():
        selected=filedialog.askopenfilenames(title=tr('Select up to 8 local text logs','Выберите до 8 локальных текстовых логов'),filetypes=[('Log / text','*.log *.txt *.jsonl *.out'),('All files','*')])
        if not selected:return
        if len(selected)>8:messagebox.showerror('LogLens',tr('Select at most 8 files.','Выберите не более 8 файлов.'));return
        files[:]=selected;files_list.delete(0,'end')
        for path in files:files_list.insert('end',path)
    toolbar=tk.Frame(controls,bg=card);toolbar.grid(row=2,column=0,columnspan=2,sticky='ew',padx=14,pady=(0,7))
    status=label(controls,tr('READY','ГОТОВО'),fg=accent,font=('Segoe UI',10,'bold'));status.grid(row=3,column=0,columnspan=2,sticky='w',padx=14,pady=(0,3));message=label(controls,tr('Select text logs. Offset is optional, e.g. +03:00; never guessed.','Выберите текстовые логи. Пояс необязателен, например +03:00; не угадывается.'),fg=muted,wraplength=950,justify='left');message.grid(row=4,column=0,columnspan=2,sticky='ew',padx=14,pady=(0,4));progress=ttk.Progressbar(controls,mode='indeterminate');progress.grid(row=5,column=0,columnspan=2,sticky='ew',padx=14,pady=(0,11))
    metrics=tk.Frame(shell,bg=bg);metrics.pack(fill='x',pady=(0,9));metric_labels=[]
    for i,title in enumerate([tr('LINES PARSED','СТРОК РАЗОБРАНО'),tr('ERROR + FATAL','ОШИБОК'),tr('WARNINGS','ПРЕДУПРЕЖДЕНИЙ'),tr('CLUSTERS','ГРУПП')]):
        box=panel(metrics);box.grid(row=0,column=i,sticky='ew',padx=(0 if i==0 else 4,0));metrics.columnconfigure(i,weight=1);label(box,title,fg=muted,font=('Segoe UI',9,'bold')).pack(anchor='w',padx=10,pady=(4,0));value=label(box,'—',fg=red if i==1 else amber if i==2 else accent,font=('Segoe UI',18,'bold'));value.pack(anchor='w',padx=10,pady=(0,4));metric_labels.append(value)
    notebook=ttk.Notebook(shell);notebook.pack(fill='both',expand=True)
    cluster_tab=panel(notebook);time_tab=panel(notebook);source_tab=panel(notebook);notebook.add(cluster_tab,text=tr('Messages','Сообщения'));notebook.add(time_tab,text=tr('Timeline','Шкала времени'));notebook.add(source_tab,text=tr('Coverage','Покрытие'))
    def table(parent,columns):
        container=tk.Frame(parent,bg=card);container.pack(fill='both',expand=True,padx=12,pady=6);container.rowconfigure(0,weight=1);container.columnconfigure(0,weight=1)
        tree=ttk.Treeview(container,height=3,columns=[c[0] for c in columns],show='headings',selectmode='browse')
        for key,title,width,stretch in columns:tree.heading(key,text=title);tree.column(key,width=width,minwidth=60,stretch=stretch)
        tree.tag_configure('error',foreground=red);tree.tag_configure('warning',foreground=amber)
        yscroll=ttk.Scrollbar(container,orient='vertical',command=tree.yview);xscroll=ttk.Scrollbar(container,orient='horizontal',command=tree.xview);tree.configure(yscrollcommand=yscroll.set,xscrollcommand=xscroll.set);tree.grid(row=0,column=0,sticky='nsew');yscroll.grid(row=0,column=1,sticky='ns');xscroll.grid(row=1,column=0,sticky='ew');return tree
    searchbar=tk.Frame(cluster_tab,bg=card);searchbar.pack(fill='x',padx=12,pady=(8,0));label(searchbar,tr('Filter redacted messages','Фильтр маскированных сообщений'),fg=muted).pack(side='left');search=tk.StringVar();search_entry=ttk.Entry(searchbar,textvariable=search);search_entry.pack(side='left',fill='x',expand=True,padx=8)
    clusters=table(cluster_tab,[('count',tr('Count','Число'),75,False),('level',tr('Level','Уровень'),120,False),('sample',tr('Redacted sample','Маскированный пример'),650,True)])
    detail=label(cluster_tab,tr('Select a cluster for time range. Groups are not confirmed root causes.','Выберите группу для дат. Группы не являются установленными причинами.'),fg=muted,wraplength=950,justify='left');detail.pack(fill='x',padx=12,pady=(0,8))
    timeline=table(time_tab,[('basis',tr('Time basis','Основа времени'),220,True),('hour',tr('Hour','Час'),225,True),('error',tr('Errors/fatal','Ошибки'),100,False),('warning',tr('Warnings','Предупр.'),105,False),('all',tr('All lines','Всего'),95,False)])
    sources=table(source_tab,[('file',tr('File','Файл'),90,False),('status',tr('Coverage','Покрытие'),260,True),('bytes',tr('Bytes','Байты'),110,False),('lines',tr('Lines','Строки'),85,False),('skipped',tr('Skipped','Пропуск'),85,False),('change',tr('Changed','Изменён'),100,False)])
    coverage_note=label(source_tab,'',fg=muted,wraplength=950,justify='left');coverage_note.pack(fill='x',padx=12,pady=(0,8))
    footer=tk.Frame(shell,bg=bg);footer.pack(fill='x',pady=(9,0));label(footer,tr('Redaction is heuristic. Review reports before sharing.','Маскирование эвристическое. Проверьте отчёт перед отправкой.'),bg=bg,fg=muted,font=('Segoe UI',9)).pack(side='left')
    current=[];shown={};active=False;cancel_event=threading.Event();events=Queue()
    def render_clusters(*_):
        for item in clusters.get_children():clusters.delete(item)
        shown.clear()
        if not current:return
        query=search.get().casefold()
        for i,c in enumerate(current[0].sorted_clusters()):
            if query not in c.sample.casefold():continue
            shown[str(i)]=c;clusters.insert('','end',iid=str(i),values=(c.count,LEVELS[c.level][ru],c.sample),tags=('error',) if c.level in ('error','fatal') else ('warning',) if c.level=='warning' else ())
    search.trace_add('write',render_clusters)
    def selected(_=None):
        if clusters.selection() and clusters.selection()[0] in shown:
            c=shown[clusters.selection()[0]];ranges=[]
            for title,start,end in [('UTC',c.first_utc,c.last_utc),(tr('Assumed UTC','UTC предполож.'),c.first_assumed_utc,c.last_assumed_utc),(tr('Local unknown','Локальный пояс неизвестен'),c.first_local,c.last_local)]:
                if start:ranges.append(title+': '+start+' → '+end)
            detail.configure(text=c.sample+'\n'+(' · '.join(ranges) if ranges else tr('No full timestamp for this group.','Нет полной даты у группы.')))
    clusters.bind('<<TreeviewSelect>>',selected)
    def populate(data):
        current[:]=[data];render_clusters()
        for tree in (timeline,sources):
            for i in tree.get_children():tree.delete(i)
        for (basis,hour),counts in sorted(data.timeline.items()):timeline.insert('','end',values=(BASIS[basis][ru],hour,counts.get('error',0)+counts.get('fatal',0),counts.get('warning',0),sum(counts.values())))
        for source in data.sources:sources.insert('','end',values=(source.source,SOURCE[source.status][ru],source.bytes_read,source.lines,source.long_or_partial_skipped,tr('Yes','Да') if source.changed else '—'))
        coverage_note.configure(text=tr('Lines without full timestamps: ','Строк без полной даты: ')+str(data.timestamp_unknown)+' · '+tr('Beyond cluster limit: ','За лимитом групп: ')+str(data.cluster_overflow_lines)+' · '+tr('Beyond timeline limit: ','За лимитом шкалы: ')+str(data.timeline_overflow_lines))
        for label_widget,value in zip(metric_labels,(sum(data.level_counts.values()),data.level_counts.get('error',0)+data.level_counts.get('fatal',0),data.level_counts.get('warning',0),len(data.clusters))):label_widget.configure(text=str(value))
        status.configure(text=tr('ANALYSIS COMPLETE','АНАЛИЗ ЗАВЕРШЁН') if data.complete else tr('PARTIAL COVERAGE','НЕПОЛНОЕ ПОКРЫТИЕ'),fg=accent if data.complete else amber);message.configure(text=tr('Redacted samples generated. Review Coverage for skipped data.','Примеры обработаны. Пропущенные данные смотрите в «Покрытии».'));save_button.configure(state='normal');copy_button.configure(state='normal')
    def finish():
        nonlocal active
        active=False;progress.stop();start_button.configure(state='normal');browse_button.configure(state='normal');cancel_button.configure(state='disabled');mib_entry.configure(state='normal');offset_entry.configure(state='normal');all_check.configure(state='normal')
    def poll():
        try:
            while True:
                kind,data=events.get_nowait()
                if kind=='progress':
                    if not cancel_event.is_set():message.configure(text=f'{data[0]} · {data[1]}/{data[2]}')
                else:
                    finish()
                    if kind=='result' and not cancel_event.is_set():populate(data)
                    elif kind in ('result','cancelled'):status.configure(text=tr('CANCELLED','ОТМЕНЕНО'),fg=muted);message.configure(text=tr('Reading stopped. No files modified.','Чтение остановлено. Файлы не изменялись.'))
                    else:status.configure(text=tr('ERROR','ОШИБКА'),fg=amber);message.configure(text=tr('Could not complete analysis. Check CLI.','Не удалось завершить. Проверьте CLI.'))
        except Empty:pass
        if active:root.after(100,poll)
    def start():
        nonlocal active
        if active:return
        try:
            if not files:raise ValueError(tr('Select at least one file.','Выберите хотя бы один файл.'))
            maximum=int(mib.get());timezone_value=offset.get().strip() or None;parse_offset(timezone_value)
            if not 1<=maximum<=32:raise ValueError(tr('Budget must be 1–32 MiB.','Лимит: 1–32 МиБ.'))
        except ValueError as exc:messagebox.showerror('LogLens',str(exc));return
        active=True;selected_files=list(files);include_all=all_levels.get();cancel_event.clear();current.clear();render_clusters()
        for tree in (timeline,sources):
            for i in tree.get_children():tree.delete(i)
        for metric in metric_labels:metric.configure(text='—')
        start_button.configure(state='disabled');browse_button.configure(state='disabled');cancel_button.configure(state='normal');mib_entry.configure(state='disabled');offset_entry.configure(state='disabled');all_check.configure(state='disabled');save_button.configure(state='disabled');copy_button.configure(state='disabled');status.configure(text=tr('ANALYZING','АНАЛИЗИРУЕМ'),fg=accent);message.configure(text=tr('Reading selected logs locally…','Читаем выбранные логи локально…'));progress.start(12)
        def worker():
            try:value=analyze_files(selected_files,maximum,timezone_value,include_all,cancel_event.is_set,lambda a,b,c:events.put(('progress',(a,b,c))));events.put(('result',value))
            except Cancelled:events.put(('cancelled',None))
            except Exception:events.put(('error',None))
        threading.Thread(target=worker,daemon=True).start();root.after(100,poll)
    def cancel():
        if active:cancel_event.set();cancel_button.configure(state='disabled');status.configure(text=tr('CANCELLING','ОТМЕНА'),fg=muted);message.configure(text=tr('Stopping at next bounded read.','Остановка на ближайшем ограниченном чтении.'))
    def save():
        if not current:return
        path=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('Redacted JSON','*.json')],initialfile='log-lens-report.json')
        if not path:return
        try:
            with Path(path).open('x',encoding='utf-8') as output:output.write(current[0].to_json()+'\n')
        except OSError:messagebox.showerror('LogLens',tr('Choose a new report filename. Existing files are not overwritten.','Выберите новое имя отчёта. Существующие файлы не перезаписываются.'))
    def copy():
        if current:root.clipboard_clear();root.clipboard_append(format_report(current[0],language));status.configure(text=tr('REDACTED SUMMARY COPIED','СВОДКА СКОПИРОВАНА'),fg=accent)
    browse_button=ttk.Button(toolbar,text=tr('Select logs','Выбрать логи'),command=browse);browse_button.pack(side='left');start_button=ttk.Button(toolbar,text=tr('Analyze','Анализировать'),style='Accent.TButton',command=start);start_button.pack(side='left',padx=6);cancel_button=ttk.Button(toolbar,text=tr('Cancel','Отмена'),state='disabled',command=cancel);cancel_button.pack(side='left');save_button=ttk.Button(footer,text=tr('Save redacted JSON','Сохранить отчёт'),state='disabled',command=save);save_button.pack(side='right');copy_button=ttk.Button(footer,text=tr('Copy summary','Копировать сводку'),state='disabled',command=copy);copy_button.pack(side='right',padx=6)
    def resize(event):
        if event.widget==root:
            width=max(420,event.width-82);message.configure(wraplength=width);detail.configure(wraplength=width);coverage_note.configure(wraplength=width)
    root.bind('<Configure>',resize);root.protocol('WM_DELETE_WINDOW',lambda:(cancel_event.set(),root.destroy()));root.mainloop();return 0
