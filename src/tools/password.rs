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

pub fn prompt(message: impl AsRef<str>) -> io::Result<String> {
    let mut output = io::stdout().lock();
    write!(output, "{}", message.as_ref())?;
    output.flush()?;
    if !io::stdin().is_terminal() {
        let mut value = String::new();
        io::stdin().read_line(&mut value)?;
        return Ok(value.trim_end_matches(['\r', '\n']).to_owned());
    }
    #[cfg(unix)]
    {
        let fd = libc::STDIN_FILENO;
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } == 0 {
            let original = unsafe { original.assume_init() };
            let mut hidden = original;
            hidden.c_lflag &= !libc::ECHO;
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } == 0 {
                let mut value = String::new();
                let result = io::stdin().read_line(&mut value);
                let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &original) };
                writeln!(output)?;
                return result.map(|_| value.trim_end_matches(['\r', '\n']).to_owned());
            }
        }
    }
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value.trim_end_matches(['\r', '\n']).to_owned())
}
