use std::io::{self, BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

pub fn prompt_hidden(message: impl AsRef<str>) -> io::Result<Zeroizing<String>> {
    let message = message.as_ref();
    if !io::stdin().is_terminal() {
        return Err(io::Error::other(
            "Hidden input requires an interactive terminal",
        ));
    }
    #[cfg(unix)]
    {
        struct EchoGuard(libc::termios);
        impl Drop for EchoGuard {
            fn drop(&mut self) {
                // Restore the terminal settings captured before input.
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
            }
        }

        let fd = libc::STDIN_FILENO;
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        // tcgetattr initializes the termios on success.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let original = unsafe { original.assume_init() };
        let mut hidden = original;
        hidden.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = EchoGuard(original);
        let mut output = io::stdout().lock();
        write!(output, "{message}")?;
        output.flush()?;
        let mut input = io::stdin().lock();
        let mut value = Zeroizing::new(String::new());
        let read = input.read_line(&mut value);
        let restored = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &original) };
        drop(guard);
        if restored != 0 {
            return Err(io::Error::last_os_error());
        }
        writeln!(output)?;
        if read? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Password input ended",
            ));
        }
        let len = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(len);
        Ok(value)
    }
    #[cfg(not(unix))]
    Err(io::Error::other(
        "Hidden terminal input is unavailable on this platform",
    ))
}

pub async fn prompt_master_into(buffer: &mut [u8]) -> io::Result<usize> {
    prompt_into(buffer, "Master password: ", true).await
}

pub async fn prompt_into(buffer: &mut [u8], message: &str, secret: bool) -> io::Result<usize> {
    read_terminal(buffer, message, secret, false, 1024).await
}

pub async fn prompt_offline(
    buffer: &mut rust_file_server::secure_memory::SecretPage,
    message: &str,
    max: usize,
) -> io::Result<usize> {
    // Existing offline envelopes used input with all trailing CR bytes removed.
    read_terminal(buffer, message, true, true, max).await
}

async fn read_terminal(
    buffer: &mut [u8],
    message: &str,
    secret: bool,
    trim_all_cr: bool,
    max: usize,
) -> io::Result<usize> {
    use std::{
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };
    use tokio::io::unix::AsyncFd;

    struct Restore<'a>(&'a AsyncFd<std::fs::File>, libc::termios);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            loop {
                if unsafe { libc::tcsetattr(self.0.as_raw_fd(), libc::TCSAFLUSH, &self.1) } == 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    eprintln!("Terminal restore failed: {error}");
                    break;
                }
            }
        }
    }

    let tty = AsyncFd::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/dev/tty")?,
    )?;
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), original.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let original = unsafe { original.assume_init() };
    let mut hidden = original;
    hidden.c_lflag |= libc::ICANON | libc::ISIG;
    if secret {
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
    }
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &hidden) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = Restore(&tty, original);
    tty.get_ref().write_all(message.as_bytes())?;
    let length = loop {
        let mut ready = tty.readable().await?;
        if let Ok(read) = ready.try_io(|fd| fd.get_ref().read(buffer)) {
            break read?;
        }
    };
    drop(guard);
    if secret {
        tty.get_ref().write_all(b"\n")?;
    }
    let line = &buffer[..length];
    let line = line
        .strip_suffix(b"\n")
        .ok_or_else(|| io::Error::other("Incomplete password input"))?;
    let line = if trim_all_cr {
        &line[..line
            .iter()
            .rposition(|&byte| byte != b'\r')
            .map_or(0, |index| index + 1)]
    } else {
        line.strip_suffix(b"\r").unwrap_or(line)
    };
    if line.is_empty() || line.len() > max || std::str::from_utf8(line).is_err() {
        return Err(io::Error::other(format!(
            "Expected 1–{max} bytes of UTF-8 input"
        )));
    }
    Ok(line.len())
}
