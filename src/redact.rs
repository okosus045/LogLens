use regex::Regex;use std::sync::OnceLock;
struct Patterns{ansi:Regex,controls:Regex,begin:Regex,end:Regex,replacements:Vec<(Regex,&'static str)>,secret:Vec<Regex>,volatile:Regex,duration:Regex}
fn p()->&'static Patterns{static P:OnceLock<Patterns>=OnceLock::new();P.get_or_init(||{
 let r=|s:&str|Regex::new(s).unwrap();let scalar=r#"(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s,;\]}]+)"#;
 let keys=r"(?:pass(?:word|wd)?|pwd|token|api[ _-]?key|client[ _-]?secret|auth(?:orization)?|secret|cookie|set[ _-]?cookie|session(?:[ _-]?id)?|access[ _-]?token|refresh[ _-]?token|id[ _-]?token|private[ _-]?key|database[ _-]?url|connection[ _-]?string|dsn|smtp[ _-]?password|signature|credential(?:s)?|secret[ _-]?key|request[ _-]?id|trace[ _-]?id|span[ _-]?id|correlation[ _-]?id)";
 Patterns{
 ansi:r(r"\x1b\[[0-?]*[ -/]*[@-~]"),controls:r(r"\p{C}"),begin:r(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),end:r(r"(?i)-----END [A-Z0-9 ]*PRIVATE KEY-----"),
 secret:vec![
 r(&format!(r"(?i)(\b[A-Z0-9_]+_(?:PASSWORD|PASSWD|PWD|TOKEN|API_KEY|SECRET|PRIVATE_KEY|AUTHORIZATION|COOKIE|CREDENTIALS?|ACCESS_KEY|CONNECTION_STRING|DATABASE_URL)\s*[:=]\s*){scalar}")),
 r(&format!(r"(?i)(--(?:password|passwd|token|api-key|client-secret|secret|access-token|refresh-token|private-key)(?:\s*=\s*|\s+)){scalar}")),
 r(&format!(r#"(?i)(["']?{keys}["']?\s*(?:[:=]|\bis\b)\s*){scalar}"#)),
 ],
 replacements:vec![
 (r(r#"(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|smtp)://[^\s<>"']+"#),"<URL>"),
 (r(r"(?i)\b(?:authorization|proxy-authorization|set-cookie|cookie)\s*:\s*[^\r\n]+"),"<SENSITIVE_HEADER>"),
 (r(r"(?i)\b(?:Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/%=:\-]+"),"<AUTH>"),
 (r(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),"<TOKEN>"),
 (r(r"(?i)(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16})"),"<TOKEN>"),
 (r(r"[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{4,10}\.[A-Za-z0-9_-]{20,}"),"<TOKEN>"),
 (r(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b"),"<EMAIL>"),
 (r(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b"),"<UUID>"),
 (r(r"(?:\d{1,3}\.){3}\d{1,3}"),"<IP>"),
 (r(r"(?i)(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.%_-]*"),"<IP>"),
 (r(r#"(?i)(?:[A-Z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\s"'<>]+|/(?:home|Users)/[^\s"'<>]+)"#),"<PATH>"),
 (r(r"[A-Za-z0-9_+/=-]{32,}"),"<LONG_VALUE>"),
 (r(r"\d{9,}"),"<NUMBER>"),
 ],volatile:r(r"(?i)(\b(?:request[_ -]?id|trace[_ -]?id|span[_ -]?id|correlation[_ -]?id|session[_ -]?id|pid|tid)\s*[:=]\s*)[A-Za-z0-9_.-]+"),duration:r(r"(?i)(\b(?:duration|elapsed|took|in)\s*[:=]?\s*)\d+(?:\.\d+)?\s*(?:ms|us|ns|s|sec|seconds)\b")
 }})}
pub fn clean(value:&str)->String{let s=p().ansi.replace_all(value,"").replace(['\t','\r','\n']," ");p().controls.replace_all(&s,"").into_owned()}
#[derive(Default)]pub struct Redactor{pub private_block:bool}
impl Redactor{
 pub fn observe_skipped(&mut self,raw:&[u8]){
 // Skipped lines never become samples. Process the bounded slice only
 // for PEM delimiters; most recent marker determines block state.
 let text=String::from_utf8_lossy(raw);
 self.observe_boundaries(&text);
 }
 fn observe_boundaries(&mut self,text:&str)->bool{
 let begin=p().begin.find_iter(text).last().map(|m|m.start());
 let end=p().end.find_iter(text).last().map(|m|m.start());
 let in_block=self.private_block||begin.is_some()||end.is_some();
 if begin.is_some()||end.is_some(){self.private_block=match (begin,end){(Some(a),Some(b))=>a>b,(Some(_),None)=>true,_=>false};}
 in_block
 }
 pub fn apply_raw(&mut self,message:&str,raw:&str)->String{
 // Track PEM markers even when structured parsing discards a field.
 if self.observe_boundaries(raw){return "<PRIVATE_KEY_BLOCK>".into()}
 self.apply(message)
 }
 pub fn apply(&mut self,message:&str)->String{
 let mut s=clean(message);
 if self.private_block{if p().end.is_match(&s){self.private_block=false}return "<PRIVATE_KEY_BLOCK>".into()}
 if p().begin.is_match(&s){self.private_block=!p().end.is_match(&s);return "<PRIVATE_KEY_BLOCK>".into()}
 for (re,replace) in &p().replacements[..3]{s=re.replace_all(&s,*replace).into_owned();}
 for re in &p().secret{s=re.replace_all(&s,|c:&regex::Captures|format!("{}<REDACTED>",&c[1])).into_owned();}
 for(re,replace)in &p().replacements[3..]{s=re.replace_all(&s,*replace).into_owned();}
 s.trim().to_owned()
 }
}
pub fn cluster_key(s:&str)->String{let s=p().volatile.replace_all(s,"$1<ID>");let s=p().duration.replace_all(&s,"$1<DURATION>");s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()}
