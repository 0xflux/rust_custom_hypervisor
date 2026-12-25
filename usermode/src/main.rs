use shared::DOS_DEVICE_NAME;
use std::{error::Error, fs::File, io, os::windows::fs::OpenOptionsExt};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

fn main() -> Result<(), Box<dyn Error>> {
    let path = DOS_DEVICE_NAME.replacen(r"\??\", r"\\.\", 1);
    let driver = File::options()
        .read(true)
        .write(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        .open(&path)
        .map_err(|e| format!("Failed to open {path}: {e}"))?;
    println!("[+] Opened {path}");

    println!("[i] Press Enter to close the driver handle");
    io::stdin().read_line(&mut String::new())?;
    drop(driver);
    Ok(())
}
