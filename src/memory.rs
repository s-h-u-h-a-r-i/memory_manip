use std::io;
use std::os::fd::AsRawFd;
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

pub struct Process {
    pub pid: u32,
    mem_fd: std::fs::File,
}

impl Process {
    pub fn attach(pid: u32) -> io::Result<Self> {
        let path = format!("/proc/{}/mem", pid);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_LARGEFILE)
            .open(&path)?;

        Ok(Self { pid, mem_fd: file })
    }

    pub fn read_bytes(&self, address: u64, size: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; size];
        let fd = self.mem_fd.as_raw_fd();
        let ret = unsafe {
            libc::pread64(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                size,
                address as i64,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(ret as usize);
        Ok(buf)
    }

    pub fn write_bytes(&self, address: u64, data: &[u8]) -> io::Result<()> {
        let fd = self.mem_fd.as_raw_fd();
        let ret = unsafe {
            libc::pwrite64(
                fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                address as i64,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

}
