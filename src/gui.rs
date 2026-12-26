use eframe::egui;use loglens::*;use serde_json::Value;
use std::{path::PathBuf,sync::{Arc,atomic::{AtomicBool,Ordering},mpsc},thread};
struct App{paths:Vec<PathBuf>,budget:usize,offset:String,all:bool,report:Option<Value>,status:String,busy:bool,cancel:Arc<AtomicBool>,tx:mpsc::Sender<Res<Value>>,rx:mpsc::Receiver<Res<Value>>,search:String,tab:usize,selected:Option<usize>,lang:String}
impl App{
 fn new(lang:String)->Self{let(tx,rx)=mpsc::channel();Self{paths:vec![],budget:8,offset:String::new(),all:false,report:None,status:"Choose 1–8 local logs.".into(),busy:false,cancel:Arc::new(AtomicBool::new(false)),tx,rx,search:String::new(),tab:0,selected:None,lang}}
 fn work(&mut self,ctx:&egui::Context){self.report=None;self.selected=None;self.busy=true;self.cancel.store(false,Ordering::Relaxed);self.status="Reading bounded snapshots…".into();let paths=self.paths.clone();let budget=self.budget;let off=self.offset.clone();let all=self.all;let tx=self.tx.clone();let cancel=self.cancel.clone();let ctx=ctx.clone();thread::spawn(move||{let r=analyze_files(&paths,budget,Some(&off),all,Some(&cancel));let _=tx.send(r);ctx.request_repaint();});}
}
impl eframe::App for App{fn update(&mut self,ctx:&egui::Context,_:&mut eframe::Frame){
 if let Ok(result)=self.rx.try_recv(){self.busy=false;match result{Ok(r)=>{self.status=if r["complete"]==true{"Bounded snapshot complete".into()}else{"Partial coverage; inspect Coverage tab".into()};self.report=Some(r)},Err(e)=>self.status=e}}
 egui::TopBottomPanel::top("head").show(ctx,|ui|{
 ui.heading("LogLens");ui.label("Local repeated-message review · redacted patterns, not guaranteed anonymization");
 ui.horizontal_wrapped(|ui|{
 ui.add_enabled_ui(!self.busy,|ui|{
 if ui.button("Choose files…").clicked(){if let Some(paths)=rfd::FileDialog::new().pick_files(){if paths.len()>MAX_FILES{self.status="Select at most 8 logs".into()}else{self.paths=paths;self.report=None;}}}
 ui.label("MiB/file");if ui.add(egui::DragValue::new(&mut self.budget).range(1..=32)).changed(){self.report=None;}
 ui.label("Known naive offset");if ui.add(egui::TextEdit::singleline(&mut self.offset).desired_width(80.).hint_text("+03:00")).changed(){self.report=None}
 if ui.checkbox(&mut self.all,"All levels").changed(){self.report=None}
 if ui.add_enabled(!self.paths.is_empty(),egui::Button::new("Analyze")).clicked(){self.work(ctx)}
 });
 if ui.add_enabled(self.busy,egui::Button::new("Cancel")).clicked(){self.cancel.store(true,Ordering::Relaxed);self.status="Cancelling…".into()}
 });
 ui.horizontal(|ui|{
 if let Some(r)=&self.report{if ui.button("Copy redacted summary").clicked(){ctx.copy_text(format_report(r,&self.lang));self.status="Copied redacted summary; inspect before sharing.".into()}
 if ui.button("Export JSON").clicked(){if let Some(p)=rfd::FileDialog::new().set_file_name("log-report.json").save_file(){self.status=match save_report(&p,r){Ok(())=>"New redacted JSON saved".into(),Err(e)=>e}}}}
 ui.label(&self.status);
 });
 egui::CollapsingHeader::new(format!("{} selected paths (local only)",self.paths.len())).show(ui,|ui|{for p in &self.paths{ui.label(p.to_string_lossy());}});
 });
 egui::CentralPanel::default().show(ctx,|ui|{
 if let Some(r)=&self.report{
 ui.label(format!("Levels: {} · Unknown time: {} · Complete: {}",r["level_counts"],r["timestamp_unknown"],r["complete"]));
 ui.horizontal(|ui|for (i,label) in ["Messages","Hourly timeline","Coverage"].iter().enumerate(){ui.selectable_value(&mut self.tab,i,*label);});ui.separator();
 match self.tab{
 0=>{ui.horizontal(|ui|{ui.label("Search redacted samples");ui.text_edit_singleline(&mut self.search);});
 if let Some(a)=r["clusters"].as_array(){let q=self.search.to_lowercase();egui::ScrollArea::vertical().id_salt("clusters").max_height(ui.available_height()*0.65).show(ui,|ui|{for(i,c)in a.iter().enumerate(){let sample=c["sample"].as_str().unwrap_or("");if sample.to_lowercase().contains(&q){if ui.selectable_label(self.selected==Some(i),format!("{} × {} — {}",c["count"],c["level"].as_str().unwrap_or(""),sample)).clicked(){self.selected=Some(i)}}}});
 if let Some(c)=self.selected.and_then(|i|a.get(i)){ui.separator();ui.label(format!("Sources: {} | count {}",c["sources"],c["count"]));for (first,last,title) in [("first_utc","last_utc","Explicit UTC"),("first_assumed_utc","last_assumed_utc","Assumed UTC"),("first_local","last_local","Local unspecified")]{ui.label(format!("{title}: {} — {}",c[first],c[last]));}}}},
 1=>{egui::ScrollArea::vertical().show(ui,|ui|{if let Some(a)=r["timeline"].as_array(){egui::Grid::new("timeline").striped(true).show(ui,|ui|{ui.label("Basis");ui.label("Hour");ui.label("Counts");ui.end_row();for row in a{ui.label(row["basis"].as_str().unwrap_or(""));ui.label(row["hour"].as_str().unwrap_or(""));ui.label(row["counts"].to_string());ui.end_row();}});}});},
 _=>{egui::ScrollArea::vertical().show(ui,|ui|{ui.label(format!("Cluster overflow: {} · timeline overflow: {}",r["cluster_overflow_lines"],r["timeline_overflow_lines"]));if let Some(a)=r["sources"].as_array(){for s in a{ui.group(|ui|{ui.heading(s["source"].as_str().unwrap_or(""));for k in ["status","bytes_read","lines","long_or_partial_skipped","decoding_replacements","changed"]{ui.label(format!("{k}: {}",s[k]));}});}}});}
 }
 }else{ui.label("Select logs and Analyze. Nothing is uploaded or changed.");}
 });
}}
impl Drop for App{fn drop(&mut self){self.cancel.store(true,Ordering::Relaxed)}}
pub fn launch(lang:String)->Res<()>{eframe::run_native("LogLens",eframe::NativeOptions{viewport:egui::ViewportBuilder::default().with_inner_size([1100.,760.]),..Default::default()},Box::new(move|cc|{cc.egui_ctx.set_visuals(egui::Visuals::dark());Ok(Box::new(App::new(lang)))})).map_err(|e|e.to_string())}
