#[cfg(unix)]
#[path = "socket/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "socket/windows.rs"]
mod imp;

pub use imp::*;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn both_directions_end_on_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("Übung-каталог-目录");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("s");
        assert!(connect(&path).is_err_and(|e| is_absent(&e)));
        let listener = Listener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let mut s = listener.accept().unwrap();
            let mut text = String::new();
            s.read_to_string(&mut text).unwrap();
            s.write_all(text.to_uppercase().as_bytes()).unwrap();
        });
        let mut s = connect(&path).unwrap();
        let mut reader = s.try_clone().unwrap();
        let reader = thread::spawn(move || {
            let mut text = String::new();
            reader.read_to_string(&mut text).map(|_| text)
        });
        thread::sleep(Duration::from_millis(50));
        s.write_all(b"hello").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        assert_eq!(reader.join().unwrap().unwrap(), "HELLO");
        server.join().unwrap();
        assert!(connect(&path).is_err_and(|e| is_absent(&e)));
        fs::remove_file(&path).unwrap();
        Listener::bind(&path).unwrap();
    }

    #[test]
    fn long_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d".repeat(60)).join("e".repeat(60));
        fs::create_dir_all(&dir).unwrap();
        match Listener::bind(&dir.join("s")) {
            Ok(_l) => drop(connect(&dir.join("s")).unwrap()),
            Err(e) => assert!(cfg!(windows) && e.to_string().contains("too long"), "{e}"),
        }
    }

    #[test]
    fn waiting_ends() {
        let (mut a, b) = pair().unwrap();
        a.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let e = a.read(&mut [0]).unwrap_err();
        assert!(matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{e}");
        a.set_read_timeout(None).unwrap();
        let [mut c, mut d] = [(); 2].map(|()| a.try_clone().unwrap());
        let reader = thread::spawn(move || c.read(&mut [0]));
        let writer = thread::spawn(move || while d.write_all(&[0; 1 << 16]).is_ok() {});
        thread::sleep(Duration::from_millis(50));
        hang_up(&a);
        assert!(!reader.join().unwrap().is_ok_and(|n| n > 0));
        writer.join().unwrap();
        drop(b);

        let (a, mut b) = pair().unwrap();
        assert!(!is_readable(&a));
        b.write_all(b"x").unwrap();
        assert!(is_readable(&a));
    }

    #[test]
    fn works_with_tokio() {
        let (a, b) = pair().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let [mut a, mut b] = [a, b].map(|s| {
                s.set_nonblocking(true).unwrap();
                AsyncStream::from_std(s).unwrap()
            });
            let server = async {
                let mut data = Vec::new();
                b.read_to_end(&mut data).await.unwrap();
                b.write_all(&data).await.unwrap();
                b.shutdown().await.unwrap();
            };
            let client = async {
                let data = vec![7; 1 << 20];
                a.write_all(&data).await.unwrap();
                a.shutdown().await.unwrap();
                let mut back = Vec::new();
                a.read_to_end(&mut back).await.unwrap();
                assert!(back == data);
            };
            tokio::join!(server, client);
        });
    }

    #[test]
    #[ignore]
    fn child() {
        let mut s = from_stdin().unwrap();
        let mut text = [0; 4];
        s.read_exact(&mut text).unwrap();
        s.write_all(&text).unwrap();
    }

    #[test]
    fn child_processes_get_one_as_input() {
        let (mut ours, theirs) = pair().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "socket::tests::child", "--ignored"])
            .stdin(stdio(theirs).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        ours.write_all(b"ping").unwrap();
        let mut text = String::new();
        let r = ours.read_to_string(&mut text);
        assert!(child.wait().unwrap().success());
        assert_eq!(text, "ping", "{r:?}");

        let (mut ours, theirs) = pair().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "no-such-test"])
            .stdin(stdio(theirs).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let r: io::Result<usize> = ours.read(&mut [0]);
        assert!(!r.is_ok_and(|n| n > 0));
    }
}
