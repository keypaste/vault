//! Optional desktop adapter for a trusted, local KeePassXC CLI. Synthetic data only.
use super::{export::Export, import::Import, report::MAX_XML};
use crate::scoped::{envelope::Id, record::Record};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use vault_base::{INVALID, IO, Result, UNSUPPORTED, platform};
use zeroize::Zeroizing;

const CLI_ERROR: &str = "keepassxc_failed";
const CLEANUP: &str = "exchange_cleanup_failed";

/// A snapshot of the CLI's plaintext XML. Only the review of these exact bytes can be staged.
pub struct Input(Zeroizing<Vec<u8>>);

impl Input {
    /// Reject application-private records before staging anything in the destination.
    pub fn screened(&self, inspect: impl FnMut(&Record) -> Result<()>) -> Result<Import<'_>> {
        Import::screened(std::str::from_utf8(&self.0).map_err(|_| INVALID)?, inspect)
    }

    /// For pre-screened synthetic input only.
    pub fn preview(&self) -> Result<Import<'_>> {
        Import::preview(std::str::from_utf8(&self.0).map_err(|_| INVALID)?)
    }
}

/// Explicit trusted executable. No shell, password arguments or captured diagnostics.
pub struct KeePassXC(PathBuf);

impl KeePassXC {
    pub fn new(executable: &Path) -> Result<Self> {
        if !executable.is_absolute() || !executable.is_file() {
            return Err(INVALID);
        }
        Ok(Self(executable.to_owned()))
    }

    /// Open one password-protected database. The external reader processes the whole file.
    pub fn read(&self, source: &Path, password: &[u8]) -> Result<Input> {
        let path = platform::local_path(source)?;
        platform::single_file(&path)?;
        let mut command = Command::new(&self.0);
        command.args(["export", "-q", "-f", "xml"]).arg(path);
        run(&mut command, password, true).map(Input)
    }

    /// On Unix, stream XML to the CLI through a pipe and publish only a new KDBX file.
    /// Hosts without a supported pipe may supply their own sink to [`Export::write`].
    pub fn write_new(&self, plan: Export<'_>, destination: &Path, password: &[u8]) -> Result<()> {
        valid_password(password)?;
        let destination = platform::local_path(destination)?;
        if destination.try_exists().map_err(|_| IO)? {
            return Err("destination_exists");
        }
        let scratch =
            destination.with_file_name(format!(".vault-exchange-{}", Id::random()?.hex()));
        let dir = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&scratch).map_err(|_| IO)?;
        let result = self.write_in(plan, &scratch, &destination, password);
        fs::remove_dir_all(&scratch).map_err(|_| CLEANUP)?;
        result
    }

    fn write_in(
        &self,
        plan: Export<'_>,
        scratch: &Path,
        destination: &Path,
        password: &[u8],
    ) -> Result<()> {
        let database = scratch.join("candidate.kdbx");
        self.stream(plan, &database, password)?;
        platform::single_file(&database)?;
        // Reopen with the intended password before publication. The fixture check compares values.
        let mut verify = Command::new(&self.0);
        verify.args(["export", "-q", "-f", "xml"]).arg(&database);
        run(&mut verify, password, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).map_err(|_| IO)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .open(&database)
            .and_then(|f| f.sync_all())
            .map_err(|_| IO)?;
        // A late destination race must not replace the other writer's file.
        fs::hard_link(&database, destination).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "destination_exists"
            } else {
                IO
            }
        })
    }
}

#[cfg(unix)]
impl KeePassXC {
    fn stream(&self, plan: Export<'_>, database: &Path, password: &[u8]) -> Result<()> {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        let (reader, mut output) = std::io::pipe().map_err(|_| IO)?;
        let fd = reader.as_raw_fd();
        if fd < 3 {
            return Err(IO);
        }
        let mut command = Command::new(&self.0);
        command
            .args(["import", "-q", "-p"])
            .arg(format!("/dev/fd/{fd}"))
            .arg(database)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the reader survives spawn. In the child only, fcntl is async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| CLI_ERROR)?;
        drop(reader);
        // The CLI can consume the database before asking for either password.
        let result = std::thread::scope(|scope| -> Result<()> {
            let mut input = child.stdin.take().ok_or(IO)?;
            let send = std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    for _ in 0..2 {
                        input
                            .write_all(password)
                            .and_then(|_| input.write_all(b"\n"))
                            .map_err(|_| CLI_ERROR)?;
                    }
                    Ok(())
                })
                .map_err(|_| IO)?;
            let written = plan.write(&mut output);
            drop(output);
            written?;
            send.join().map_err(|_| IO)?
        });
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().map_err(|_| CLI_ERROR)?;
        result?;
        if !status.success() {
            return Err(CLI_ERROR);
        }
        Ok(())
    }
}

#[cfg(not(unix))]
impl KeePassXC {
    fn stream(&self, _: Export<'_>, _: &Path, _: &[u8]) -> Result<()> {
        Err("streaming_exchange_unavailable")
    }
}

fn valid_password(password: &[u8]) -> Result<()> {
    if password.is_empty()
        || password.len() > 4096
        || password.iter().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
        || std::str::from_utf8(password).is_err()
    {
        return Err("unsupported_cli_password");
    }
    Ok(())
}

fn run(command: &mut Command, password: &[u8], capture: bool) -> Result<Zeroizing<Vec<u8>>> {
    valid_password(password)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| CLI_ERROR)?;
    let result = (|| {
        let mut input = child.stdin.take().ok_or(IO)?;
        input
            .write_all(password)
            .and_then(|_| input.write_all(b"\n"))
            .map_err(|_| CLI_ERROR)?;
        drop(input);
        let mut data = Zeroizing::new(Vec::new());
        if capture {
            data.reserve_exact(MAX_XML + 2);
            child
                .stdout
                .take()
                .ok_or(IO)?
                .take((MAX_XML + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|_| CLI_ERROR)?;
            if data.len() > MAX_XML {
                return Err(UNSUPPORTED);
            }
        }
        Ok(data)
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| CLI_ERROR)?;
    let data = result?;
    if !status.success() {
        return Err(CLI_ERROR);
    }
    Ok(data)
}
