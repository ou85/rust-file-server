use std::io::{self, BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

pub fn prompt_hidden(message: impl AsRef<str>) -> io::Result<Zeroizing<String>> {
    hidden(message.as_ref(), None)
}

pub fn prompt_master(message: &str) -> io::Result<Zeroizing<String>> {
    hidden(message, Some(1024))
}

fn hidden(message: &str, limit: Option<usize>) -> io::Result<Zeroizing<String>> {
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
        let mut value = Zeroizing::new(String::with_capacity(limit.map_or(0, |n| n + 2)));
        let read = match limit {
            Some(max) => (&mut input).take((max + 2) as u64).read_line(&mut value),
            None => input.read_line(&mut value),
        };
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
        if let Some(max) = limit
            && (!value.ends_with('\n') || value.trim_end_matches(['\r', '\n']).len() > max)
        {
            return Err(io::Error::other(
                "Master password input exceeds the terminal limit",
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
    use std::{
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };
    use tokio::io::unix::AsyncFd;

    struct Restore<'a>(&'a AsyncFd<std::fs::File>, libc::termios);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if unsafe { libc::tcsetattr(self.0.as_raw_fd(), libc::TCSAFLUSH, &self.1) } != 0 {
                eprintln!("Terminal restore failed: {}", io::Error::last_os_error());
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
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.len() > 1024 || std::str::from_utf8(line).is_err() {
        return Err(io::Error::other("Expected 1–1024 bytes of UTF-8 input"));
    }
    Ok(line.len())
}
