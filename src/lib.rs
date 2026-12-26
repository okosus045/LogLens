pub mod redact;
use redact::{Redactor,cluster_key,clean};use chrono::{NaiveDateTime,FixedOffset,DateTime,Utc,Timelike,TimeZone};
use regex::Regex;use serde::Serialize;use serde_json::{json,Value};use sha2::{Sha256,Digest};
use std::{collections::{BTreeMap,BTreeSet,HashMap,HashSet},fs::{OpenOptions,Metadata,File,symlink_metadata},io::{Read,Write},path::Path,sync::{OnceLock,atomic::{AtomicBool,Ordering}}};
pub const MAX_FILES:usize=8;pub const MIB:usize=1024*1024;pub const MAX_TOTAL_BYTES:usize=32*MIB;pub const MAX_LINE_BYTES:usize=16*1024;pub const MAX_CLUSTERS:usize=2000;pub const MAX_TIMELINE:usize=4096;
pub type Res<T>=Result<T,String>;
fn checkpoint(c:Option<&AtomicBool>)->Res<()>{if c.is_some_and(|x|x.load(Ordering::Relaxed)){Err("Cancelled".into())}else{Ok(())}}
#[derive(Debug)]pub struct Parsed{pub level:&'static str,pub timestamp:Option<String>,pub basis:&'static str,pub hour:Option<String>,pub message:String}
#[derive(Clone,Debug,Serialize)]pub struct Source{source:String,status:String,bytes_read:usize,lines:usize,long_or_partial_skipped:usize,decoding_replacements:usize,changed:bool}
impl Source{fn new(i:usize)->Self{Self{source:format!("file-{i}"),status:"complete".into(),bytes_read:0,lines:0,long_or_partial_skipped:0,decoding_replacements:0,changed:false}}}
#[derive(Clone,Debug,Serialize)]pub struct Cluster{id:String,level:&'static str,sample:String,count:usize,sources:BTreeSet<String>,first_utc:Option<String>,last_utc:Option<String>,first_local:Option<String>,last_local:Option<String>,first_assumed_utc:Option<String>,last_assumed_utc:Option<String>}
impl Cluster{
 fn new(id:String,level:&'static str,sample:String)->Self{Self{id,level,sample,count:0,sources:BTreeSet::new(),first_utc:None,last_utc:None,first_local:None,last_local:None,first_assumed_utc:None,last_assumed_utc:None}}
 fn accept(&mut self,source:&str,p:&Parsed){self.count+=1;self.sources.insert(source.into());if let Some(ts)=&p.timestamp{let (first,last)=match p.basis{"utc"=>(&mut self.first_utc,&mut self.last_utc),"utc-assumed"=>(&mut self.first_assumed_utc,&mut self.last_assumed_utc),"local-unspecified"=>(&mut self.first_local,&mut self.last_local),_=>return};if first.as_ref().is_none_or(|s|ts<s){*first=Some(ts.clone())}if last.as_ref().is_none_or(|s|ts>s){*last=Some(ts.clone())}}}
}
#[derive(Default)]struct Report{complete:bool,offset:Option<String>,sources:Vec<Source>,level_counts:BTreeMap<&'static str,usize>,clusters:HashMap<(&'static str,String),Cluster>,timeline:BTreeMap<(&'static str,String),BTreeMap<&'static str,usize>>,timestamp_unknown:usize,cluster_overflow_lines:usize,timeline_overflow_lines:usize}
impl Report{fn finish(self)->Value{let mut clusters:Vec<_>=self.clusters.into_values().collect();clusters.sort_by(|a,b|b.count.cmp(&a.count).then(a.level.cmp(b.level)).then(a.id.cmp(&b.id)));let timeline:Vec<_>=self.timeline.into_iter().map(|((basis,hour),counts)|json!({"basis":basis,"hour":hour,"counts":counts})).collect();
 json!({"schema":1,"complete":self.complete,"assumed_naive_offset":self.offset,"sources":self.sources,"level_counts":self.level_counts,"clusters":clusters,"timeline":timeline,"timestamp_unknown":self.timestamp_unknown,"cluster_overflow_lines":self.cluster_overflow_lines,"timeline_overflow_lines":self.timeline_overflow_lines,"privacy_note":"Pattern redaction is not guaranteed anonymization. Review before sharing.","interpretation_note":"Text clusters are repeated-message heuristics, not root-cause findings."})}}
fn level(s:&str)->&'static str{match s.to_ascii_uppercase().as_str(){"TRACE"=>"trace","DEBUG"=>"debug","INFO"|"NOTICE"=>"info","WARN"|"WARNING"=>"warning","ERROR"|"ERR"|"SEVERE"=>"error","FATAL"|"CRITICAL"|"CRIT"|"ALERT"|"EMERG"=>"fatal",_=>"unknown"}}
struct Patterns{iso:Regex,time_only:Regex,syslog:Regex,level:Regex,field:Regex,tag:Regex,exception:Regex,offset:Regex}
fn p()->&'static Patterns{static P:OnceLock<Patterns>=OnceLock::new();P.get_or_init(||{
 let r=|s:&str|Regex::new(s).unwrap();let levels="TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|FATAL|CRITICAL|CRIT|SEVERE|ALERT|EMERG";
 Patterns{
 iso:r(r"^\s*\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?)\]?\s*"),time_only:r(r"^\s*\[\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\]\s*"),syslog:r(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"),
 level:r(&format!(r"(?i)^\s*(?:\[(?:[^\]]{{0,80}}/)?(?P<bracket>{levels})\]|(?P<plain>{levels})\b)\s*(?::\s*|-\s+)?\s*")),
 field:r(&format!(r"(?i)^\s*(?:level|severity|lvl)\s*[:=]\s*({levels})\b\s*(?::\s*|-\s+)?\s*")),
 tag:r(r"^\[[^\]]{1,80}\]\s*"),exception:r(r"(?i)^\s*(?:Traceback \(most recent call last\)|(?:[\w.]+(?:Error|Exception))\s*:|(?:Error|Exception)\s*:)"),offset:r(r"^([+-])(\d{2}):(\d{2})$")
 }})}
pub fn parse_offset(s:Option<&str>)->Res<Option<FixedOffset>>{match s{None|Some("")=>Ok(None),Some("Z")=>Ok(FixedOffset::east_opt(0)),Some(v)=>{let c=p().offset.captures(v).ok_or("Offset must be ±HH:MM or Z")?;let h=c[2].parse::<i32>().map_err(|_|"Invalid offset")?;let m=c[3].parse::<i32>().map_err(|_|"Invalid offset")?;if h>14||m>59||(h==14&&m!=0){return Err("Offset outside ±14:00".into())}Ok(FixedOffset::east_opt((h*3600+m*60)*if &c[1]=="+"{1}else{-1}))}}}
fn parse_stamp(raw:Option<&str>,assumed:Option<FixedOffset>)->(Option<String>,&'static str,Option<String>){
 let Some(s)=raw.filter(|s|s.len()<=48)else{return(None,"unknown",None)};
 let mut value=s.trim().replace(',',".");if value.as_bytes().get(10)==Some(&b' '){value.replace_range(10..11,"T")}
 if let Some(i)=value.rfind(['+','-']){if i>10{let suffix=value[i..].to_owned();let base=value[..i].trim_end().to_owned();let fixed=if suffix.len()==5&&suffix.is_ascii(){format!("{}:{}",&suffix[..3],&suffix[3..])}else{suffix};value=base+&fixed}}
 if let Ok(t)=DateTime::parse_from_rfc3339(&value){let utc=t.with_timezone(&Utc);return (Some(utc.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()),"utc",Some(utc.format("%Y-%m-%dT%H:00:00+00:00").to_string()))}
 if let Ok(t)=NaiveDateTime::parse_from_str(&value,"%Y-%m-%dT%H:%M:%S%.f"){if let Some(off)=assumed{if let Some(t)=off.from_local_datetime(&t).single(){let t=t.with_timezone(&Utc);return(Some(t.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()),"utc-assumed",Some(t.format("%Y-%m-%dT%H:00:00+00:00").to_string()))}}
 return(Some(t.format("%Y-%m-%dT%H:%M:%S%.6f").to_string()),"local-unspecified",Some(t.with_minute(0).unwrap().format("%Y-%m-%dT%H:00:00").to_string()))}
 (None,"unknown",None)
}
pub fn parse_line(raw:&str,assumed:Option<FixedOffset>)->Parsed{
 let s=clean(raw);let mut text=s.trim();let mut severity="unknown";let mut stamp=None;
 if text.starts_with('{'){
 if let Ok(Value::Object(obj))=serde_json::from_str::<Value>(text){
 let field=|names:&[&str]|names.iter().find_map(|k|obj.get(*k).and_then(Value::as_str));
 severity=level(field(&["level","severity","levelname","log.level"]).unwrap_or(""));let(timestamp,basis,hour)=parse_stamp(field(&["timestamp","time","@timestamp","datetime","ts"]),assumed);let message=field(&["message","msg","error","exception"]).unwrap_or("<structured log without text message>").to_owned();return Parsed{level:severity,timestamp,basis,hour,message}
 }else{return Parsed{level:severity,timestamp:None,basis:"unknown",hour:None,message:"<invalid structured log omitted>".into()}}}
 if let Some(c)=p().iso.captures(text){stamp=c.name("ts").map(|m|m.as_str());text=&text[c.get(0).unwrap().end()..]}else if let Some(m)=p().time_only.find(text).or_else(||p().syslog.find(text)){text=&text[m.end()..]}
 let mut cap=p().level.captures(text);if cap.is_none(){if let Some(m)=p().tag.find(text){if let Some(c)=p().level.captures(&text[m.end()..]){text=&text[m.end()..];cap=Some(c);}}}
 if let Some(c)=cap{severity=level(c.name("bracket").or_else(||c.name("plain")).unwrap().as_str());text=&text[c.get(0).unwrap().end()..]}else if let Some(c)=p().field.captures(text){severity=level(&c[1]);text=&text[c.get(0).unwrap().end()..]}else if p().exception.is_match(text){severity="error"}
 let(timestamp,basis,hour)=parse_stamp(stamp,assumed);Parsed{level:severity,timestamp,basis,hour,message:if text.is_empty(){"<empty message>".into()}else{text.to_owned()}}
}
fn accept(r:&mut Report,s:&Source,p:Parsed,raw:&str,redactor:&mut Redactor,all:bool){
 *r.level_counts.entry(p.level).or_default()+=1;
 if let Some(h)=&p.hour{let key=(p.basis,h.clone());if r.timeline.contains_key(&key)||r.timeline.len()<MAX_TIMELINE{*r.timeline.entry(key).or_default().entry(p.level).or_default()+=1}else{r.timeline_overflow_lines+=1;r.complete=false}}else{r.timestamp_unknown+=1}
 let safe=redactor.apply_raw(&p.message,raw);if !all&&!matches!(p.level,"warning"|"error"|"fatal"){return}
 let digest=format!("{:x}",Sha256::digest(format!("{}\0{}",p.level,cluster_key(&safe)).as_bytes()));let key=(p.level,digest.clone());
 if !r.clusters.contains_key(&key)&&r.clusters.len()>=MAX_CLUSTERS{r.cluster_overflow_lines+=1;r.complete=false;return}
 let c=r.clusters.entry(key).or_insert_with(||Cluster::new(digest[..16].into(),p.level,if safe.is_empty(){"<empty message>".into()}else{safe.chars().take(500).collect()}));c.accept(&s.source,&p);
}
fn regular(m:&Metadata)->bool{#[cfg(windows)]{use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return false}}m.file_type().is_file()}
#[cfg(unix)]fn identity(f:&File,_:&Path)->Res<String>{use std::os::unix::fs::MetadataExt;let m=f.metadata().map_err(|_|"metadata unavailable")?;Ok(format!("{}:{}",m.dev(),m.ino()))}
#[cfg(windows)]fn identity(f:&File,_:&Path)->Res<String>{
 use std::os::windows::io::AsRawHandle;
 #[repr(C)]struct Info{attributes:u32,creation:[u32;2],access:[u32;2],write:[u32;2],serial:u32,size_hi:u32,size_lo:u32,links:u32,index_hi:u32,index_lo:u32}
 #[link(name="kernel32")]extern "system"{fn GetFileInformationByHandle(h:*mut std::ffi::c_void,info:*mut Info)->i32;}
 let mut info=std::mem::MaybeUninit::<Info>::uninit();if unsafe{GetFileInformationByHandle(f.as_raw_handle(),info.as_mut_ptr())}==0{return Err("File identity unavailable".into())}let i=unsafe{info.assume_init()};Ok(format!("{}:{}:{}",i.serial,i.index_hi,i.index_lo))
}
#[cfg(not(any(unix,windows)))]fn identity(_:&File,p:&Path)->Res<String>{p.canonicalize().map(|p|p.to_string_lossy().into_owned()).map_err(|_|"Identity unavailable".into())}
fn open(path:&Path)->Res<(File,Metadata,String)>{
 let m=symlink_metadata(path).map_err(|_|"inaccessible")?;if !regular(&m){return Err("Not ordinary file".into())}
 let mut opts=OpenOptions::new();opts.read(true);
 #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
 #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;opts.custom_flags(0x00200000);}
 let f=opts.open(path).map_err(|_|"inaccessible")?;let before=f.metadata().map_err(|_|"metadata unavailable")?;if !regular(&before)||before.len()!=m.len()||before.modified().ok()!=m.modified().ok(){return Err("file changed".into())}
 #[cfg(unix)]{use std::os::unix::fs::MetadataExt;if (m.dev(),m.ino())!=(before.dev(),before.ino()){return Err("file changed".into())}}
 let id=identity(&f,path)?;Ok((f,before,id))
}
pub fn analyze_files(paths:&[std::path::PathBuf],max_mib:usize,offset:Option<&str>,all:bool,cancel:Option<&AtomicBool>)->Res<Value>{
 if !(1..=MAX_FILES).contains(&paths.len())||!(1..=32).contains(&max_mib){return Err("Select 1–8 files, budget 1–32 MiB".into())}let assumed=parse_offset(offset)?;
 let mut r=Report{complete:true,offset:offset.filter(|s|!s.is_empty()).map(str::to_owned),..Default::default()};let mut remaining=MAX_TOTAL_BYTES;let mut seen=HashSet::new();
 for (i,path) in paths.iter().enumerate(){checkpoint(cancel)?;let mut source=Source::new(i+1);
 if remaining==0{source.status="total_budget_reached".into();r.complete=false;r.sources.push(source);continue}
 let Ok((mut f,before,id))=open(path)else{source.status="inaccessible_or_link".into();r.complete=false;r.sources.push(source);continue};
 if !seen.insert(id.clone()){source.status="duplicate_file".into();r.complete=false;r.sources.push(source);continue}
 let budget=(before.len().min((max_mib*MIB).min(remaining)as u64))as usize;let mut bytes=Vec::with_capacity(budget.min(MIB));let mut buf=[0u8;65536];let mut failed=false;
 while bytes.len()<budget{checkpoint(cancel)?;let n=(budget-bytes.len()).min(buf.len());match f.read(&mut buf[..n]){Ok(0)=>break,Ok(n)=>bytes.extend_from_slice(&buf[..n]),Err(_)=>{failed=true;break}}}
 source.bytes_read=bytes.len();remaining-=bytes.len();if failed{source.status="read_error".into();r.complete=false}
 if bytes.starts_with(b"\xff\xfe")||bytes.starts_with(b"\xfe\xff")||bytes.starts_with(b"\x1f\x8b")||bytes.starts_with(b"PK\x03\x04")||bytes[..bytes.len().min(8)].contains(&0){source.status="unsupported_binary_or_encoding".into();r.complete=false}
 else{
 let mut consumed=0;let mut redactor=Redactor::default();
 for raw in bytes.split_inclusive(|&b|b==b'\n'){checkpoint(cancel)?;if raw.is_empty(){continue}consumed+=raw.len();source.lines+=1;
 let complete=raw.ends_with(b"\n")||consumed as u64==before.len();
 if raw.len()>MAX_LINE_BYTES||!complete{source.long_or_partial_skipped+=1;r.complete=false;redactor.observe_skipped(raw);continue}
 if raw.contains(&0){source.status="unsupported_binary_or_encoding".into();r.complete=false;break}
 let text=String::from_utf8_lossy(raw);let text=if source.lines==1{text.strip_prefix('\u{feff}').unwrap_or(&text)}else{&text};source.decoding_replacements+=text.matches('\u{fffd}').count();let p=parse_line(text,assumed);accept(&mut r,&source,p,text,&mut redactor,all);
 }
 if source.status=="complete"&&(bytes.len()as u64)<before.len(){source.status=if bytes.len()>=budget{"byte_budget_reached"}else{"short_read"}.into();r.complete=false;}
 if source.status=="complete"&&source.long_or_partial_skipped>0{source.status="lines_skipped".into()}
 if source.decoding_replacements>0{r.complete=false;if source.status=="complete"{source.status="decode_replacements".into()}}
 }
 let stable=f.metadata().ok().is_some_and(|m|m.len()==before.len()&&m.modified().ok()==before.modified().ok());
 let current=open(path).ok().is_some_and(|(_,m,new_id)|new_id==id&&m.len()==before.len()&&m.modified().ok()==before.modified().ok());
 if !stable||!current{source.changed=true;r.complete=false}r.sources.push(source);
 }
 Ok(r.finish())
}
pub fn save_report(path:&Path,v:&Value)->Res<()>{let b=serde_json::to_vec_pretty(v).map_err(|_|"Report serialization failed")?;{let mut o=OpenOptions::new();o.create_new(true).write(true);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}o.open(path)}.and_then(|mut f|f.write_all(&b)).map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{"Output exists; choose new filename".into()}else{"Report write failed".into()})}
pub fn format_report(r:&Value,lang:&str)->String{let mut s=if lang=="ru"{"LogLens — повторяющиеся сообщения, не установленная причина. Маскирование не гарантирует анонимность.\n".to_owned()}else{"LogLens — repeated messages, not root-cause findings. Redaction is not guaranteed anonymization.\n".to_owned()};s.push_str(&format!("Complete: {}\nLevels: {}\n",r["complete"],r["level_counts"]));if let Some(a)=r["clusters"].as_array(){for c in a.iter().take(40){s.push_str(&format!("{} × {} — {}\n",c["count"],c["level"].as_str().unwrap_or(""),c["sample"].as_str().unwrap_or("")))}}s}
