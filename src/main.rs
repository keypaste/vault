mod buffer;
mod crypto;
mod inspect;
mod model;
mod operations;
mod shop;
mod storage;

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "invalid_data";
const UNSUPPORTED: &str = "unsupported_format_or_limit";
const IO: &str = "io_error";
const LIMIT: usize = 8 * 1024 * 1024;

use operations::{Edit, Target};
use std::{
    env,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "Rust vault experiment · synthetic data only · public password
  vault demo
  vault create NEW
  vault inspect FILE
  vault copy FILE NEW
  vault lookup FILE PROJECT STAGE VARIABLE
  vault rename FILE NEW VAULT OWNER CURRENT FIELD LABEL
  vault rotate FILE NEW VAULT OWNER CURRENT FIELD  < UTF8_VALUE
  vault replace FILE NEW VAULT OWNER CURRENT FIELD < UTF8_VALUE
  vault delete FILE NEW VAULT OWNER CURRENT FIELD
  vault file FILE NEW VAULT OWNER CURRENT ATTACHMENT < BYTES
  vault review FILE NEW_RECEIPT VAULT OWNER CURRENT SELECTED
  vault restore FILE RECEIPT NEW
Use IDs from inspect. NEW must be a fresh path. Inputs on stdin include any final newline.
";
const USAGE: &str = "usage_error (see vault --help)";

fn input() -> Result<buffer::Buffer> {
    buffer::Buffer::read(io::stdin().lock())
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(|_| IO)?;
    out.write_all(b"\n").map_err(|_| IO)
}

fn target(args: &[String]) -> Target {
    Target {
        vault: args[3].clone(),
        owner: args[4].clone(),
        current: args[5].clone(),
    }
}

fn edit(doc: &mut model::Vault, args: &[String]) -> Result<()> {
    let data;
    let change = match args[0].as_str() {
        "rename" => Edit::Rename(&args[7]),
        "delete" => Edit::Delete,
        "file" => {
            data = input()?;
            Edit::File(&data)
        }
        "rotate" | "replace" => {
            data = input()?;
            let value = std::str::from_utf8(&data).map_err(|_| INVALID)?;
            if args[0] == "rotate" {
                Edit::Rotate(value)
            } else {
                Edit::Replace(value)
            }
        }
        _ => return Err(USAGE),
    };
    match operations::edit(doc, &target(args), &args[6], change) {
        Err(operations::FILE_TOO_LARGE) => {
            // The destination check precedes the serialized size check on every save.
            storage::check_destination(Path::new(&args[2]))?;
            Err(UNSUPPORTED)
        }
        result => result,
    }
}

fn run(args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or("--help");
    let count = match action {
        "--help" | "help" if args.len() <= 1 => {
            return io::stdout().write_all(HELP.as_bytes()).map_err(|_| IO);
        }
        "demo" => 1,
        "create" | "inspect" => 2,
        "copy" => 3,
        "restore" => 4,
        "lookup" => 5,
        "review" | "file" | "delete" | "rotate" | "replace" => 7,
        "rename" => 8,
        _ => return Err(USAGE),
    };
    if args.len() != count {
        return Err(USAGE);
    }
    crypto::init()?;
    if action == "demo" {
        shop::demo()?;
        return io::stdout().write_all(b"Shop encrypted and opened with the public test password\nRename preserved shared fields\nReplacement broke the old links and kept production separate\nRestore recovered the reviewed note and file\n").map_err(|_| IO);
    }
    let source = Path::new(&args[1]);
    if action == "create" {
        return storage::save(source, &shop::shop());
    }
    if action == "copy" {
        return storage::copy(source, Path::new(&args[2]));
    }
    let mut doc = storage::open(source)?;
    match action {
        "inspect" => print_json(&inspect::describe(&doc)),
        "lookup" => print_json(&operations::lookup(&doc, &args[2], &args[3], &args[4])?),
        "review" => {
            let ticket = operations::review(&doc, target(args), &args[6])?;
            drop(doc);
            storage::save_receipt(Path::new(&args[2]), &ticket)
        }
        "restore" => {
            let ticket = storage::read_receipt(Path::new(&args[2]))?;
            operations::restore(&mut doc, &ticket)?;
            storage::save(Path::new(&args[3]), &doc)
        }
        _ => {
            edit(&mut doc, args)?;
            storage::save(Path::new(&args[2]), &doc)
        }
    }
}

fn main() -> ExitCode {
    let args = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| USAGE))
        .collect::<Result<Vec<_>>>();
    match args.and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}
