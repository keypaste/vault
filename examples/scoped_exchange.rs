//! Synthetic integration host for tools/check_scoped_exchange.py. XML contains secrets.
//! The demo accepts both reports automatically. A real host must wait for a separate decision.
use std::{
    collections::BTreeSet,
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use vault::{
    IO, Result,
    scoped::{
        exchange::{Export, Input, KeePassXC, Report},
        *,
    },
};
const PASSWORD: &[u8] = b"public-synthetic-exchange-only";

fn report(label: &str, report: &Report) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{label} differences").map_err(|_| IO)?;
    for difference in report
        .differences()
        .map(|(_, msg)| msg)
        .collect::<BTreeSet<_>>()
    {
        writeln!(stdout, "- {difference}").map_err(|_| IO)?;
    }
    stdout.flush().map_err(|_| IO)
}

fn roundtrip(cli: &KeePassXC, source: Input, dir: &Path, output: &Path) -> Result<()> {
    let grant = GroupKey::generate(Id::random()?, Id::random()?)?;
    let signer = SigningKey::generate()?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let pin = {
        let store = DirectoryStore::open(dir)?;
        let preview = source.preview()?;
        report("Import", preview.report())?;
        let mut group = preview.stage(&store, grant.clone(), writers.clone(), &signer)?;
        drop(source);
        group.save(&store, &signer)?
    };
    let store = DirectoryStore::open(dir)?;
    let group = Group::open(&store, grant, writers, pin)?;
    let plan = Export::preview(&group, &store)?;
    report("Export", plan.report())?;
    cli.write_new(plan, output, PASSWORD)
}

fn run() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let (binary, input, output) = match args.as_slice() {
        [action, binary, input] if action == "preview" => (binary, input, None),
        [action, binary, input, out] if action == "roundtrip" => {
            (binary, input, Some(PathBuf::from(out)))
        }
        _ => {
            return Err(
                "usage: scoped_exchange preview CLI INPUT.kdbx | roundtrip CLI INPUT.kdbx NEW.kdbx",
            );
        }
    };
    let cli = KeePassXC::new(Path::new(binary))?;
    let source = cli.read(Path::new(input), PASSWORD)?;
    if let Some(out) = output {
        let tmp = env::temp_dir().join(format!("vault-synthetic-{}", Id::random()?.hex()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&tmp).map_err(|_| IO)?;
        let result = roundtrip(&cli, source, &tmp, &out);
        fs::remove_dir_all(&tmp).map_err(|_| IO)?;
        result?;
    } else {
        report("Import", source.preview()?.report())?;
    }
    Ok(())
}

fn main() -> ExitCode {
    if let Err(code) = run() {
        eprintln!("{code}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
