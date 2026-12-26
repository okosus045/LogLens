use clap::Parser;use loglens::*;use std::path::PathBuf;
#[cfg(feature="gui")]mod gui;
#[derive(Parser)]#[command(version)]struct Args{files:Vec<PathBuf>,#[arg(long,default_value_t=8)]max_mib:usize,#[arg(long,allow_hyphen_values=true)]naive_offset:Option<String>,#[arg(long)]all_levels:bool,#[arg(long)]json:bool,#[arg(long,default_value="en",value_parser=["en","ru"])]lang:String,#[arg(long)]gui:bool}
fn run()->Res<i32>{let a=Args::parse();if a.gui{#[cfg(feature="gui")]{gui::launch(a.lang)?;return Ok(0)}#[cfg(not(feature="gui"))]{return Err("GUI feature not built".into())}}
 let r=analyze_files(&a.files,a.max_mib,a.naive_offset.as_deref(),a.all_levels,None)?;
 if a.json{println!("{}",serde_json::to_string_pretty(&r).map_err(|_|"Report serialization failed")?)}else{print!("{}",format_report(&r,&a.lang))}
 Ok(if r["complete"]==true{0}else{1})}
fn main(){match run(){Ok(code)=>std::process::exit(code),Err(e)=>{eprintln!("LogLens: {e}");std::process::exit(if e=="Cancelled"{130}else{2})}}}
