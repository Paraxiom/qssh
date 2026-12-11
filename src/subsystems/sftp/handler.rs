// SFTP File Handler
// Manages file operations for SFTP subsystem

use std::path::PathBuf;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use std::io::SeekFrom;

use super::protocol::{FileInfo, FileAttributes, OpenFlags};

/// Represents an open file or directory handle
pub enum FileHandle {
    File {
        path: PathBuf,
        file: File,
        flags: OpenFlags,
    },
    Directory {
        path: PathBuf,
        entries: Vec<FileInfo>,
        position: usize,
    },
}

impl FileHandle {
    /// Open a file with specified flags
    pub async fn open(path: PathBuf, flags: OpenFlags) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut options = OpenOptions::new();

        if flags.read {
            options.read(true);
        }
        if flags.write {
            options.write(true);
        }
        if flags.append {
            options.append(true);
        }
        if flags.create {
            options.create(true);
        }
        if flags.truncate {
            options.truncate(true);
        }
        if flags.exclusive {
            options.create_new(true);
        }

        let file = options.open(&path).await?;

        Ok(FileHandle::File {
            path,
            file,
            flags,
        })
    }

    /// Open a directory for reading
    pub async fn opendir(path: PathBuf) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut entries = Vec::new();
        let mut dir_entries = tokio::fs::read_dir(&path).await?;

        while let Some(entry) = dir_entries.next_entry().await? {
            let metadata = entry.metadata().await?;
            let filename = entry.file_name().to_string_lossy().to_string();

            // Create long name (ls -l style)
            let longname = format_longname(&filename, &metadata);

            entries.push(FileInfo {
                filename,
                longname,
                attrs: FileAttributes::from_metadata(&metadata),
            });
        }

        Ok(FileHandle::Directory {
            path,
            entries,
            position: 0,
        })
    }

    /// Read data from file
    pub async fn read(&mut self, offset: u64, length: usize) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        match self {
            FileHandle::File { file, .. } => {
                file.seek(SeekFrom::Start(offset)).await?;
                // The length is the client's. Until 0.8.0 that much memory
                // was asked for as it came, up to 4 GiB for one request; a
                // refusal of the system to give it ends the whole process.
                // A read may always return less than was asked.
                let mut buffer = vec![0u8; length.min(MAX_READ)];
                let bytes_read = file.read(&mut buffer).await?;
                buffer.truncate(bytes_read);
                Ok(buffer)
            }
            _ => Err("Not a file handle".into()),
        }
    }

    /// Write data to file
    pub async fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        match self {
            FileHandle::File { file, flags, .. } => {
                if !flags.write && !flags.append {
                    return Err("File not opened for writing".into());
                }

                if flags.append {
                    file.seek(SeekFrom::End(0)).await?;
                } else {
                    file.seek(SeekFrom::Start(offset)).await?;
                }

                Ok(file.write(data).await?)
            }
            _ => Err("Not a file handle".into()),
        }
    }

    /// Read directory entries
    pub async fn readdir(&mut self) -> Result<Vec<FileInfo>, Box<dyn std::error::Error + Send + Sync>> {
        match self {
            FileHandle::Directory { entries, position, .. } => {
                // Return batch of entries (max 100 at a time)
                let batch_size = 100;
                let start = *position;
                let end = std::cmp::min(start + batch_size, entries.len());

                if start >= entries.len() {
                    return Ok(Vec::new()); // EOF
                }

                *position = end;
                Ok(entries[start..end].to_vec())
            }
            _ => Err("Not a directory handle".into()),
        }
    }

    /// Close the handle
    pub async fn close(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let FileHandle::File { file, .. } = self {
            file.sync_all().await?;
        }
        Ok(())
    }
}

/// Format a long name string (like ls -l output)
fn format_longname(filename: &str, metadata: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;

    let file_type = if metadata.is_dir() {
        'd'
    } else if metadata.is_symlink() {
        'l'
    } else {
        '-'
    };

    let mode = metadata.mode();
    let perms = format!(
        "{}{}{}{}{}{}{}{}{}",
        if mode & 0o400 != 0 { 'r' } else { '-' },
        if mode & 0o200 != 0 { 'w' } else { '-' },
        if mode & 0o100 != 0 { 'x' } else { '-' },
        if mode & 0o040 != 0 { 'r' } else { '-' },
        if mode & 0o020 != 0 { 'w' } else { '-' },
        if mode & 0o010 != 0 { 'x' } else { '-' },
        if mode & 0o004 != 0 { 'r' } else { '-' },
        if mode & 0o002 != 0 { 'w' } else { '-' },
        if mode & 0o001 != 0 { 'x' } else { '-' },
    );

    let nlinks = metadata.nlink();
    let uid = metadata.uid();
    let gid = metadata.gid();
    let size = metadata.len();

    // Format modification time, in UTC. (The machine's own time zone would need
    // chrono's "clock" feature, whose dependencies include code that is not Rust.)
    //
    // A file's time is what its owner set it to: before 1970 it is negative,
    // and it can be further away than any calendar goes. Until 0.8.0 both
    // ended the session with a panic (a negative time became a huge one),
    // for whoever listed a directory holding such a file.
    let mtime = metadata.mtime();
    let time_str = match chrono::DateTime::<chrono::Utc>::from_timestamp(mtime, 0) {
        Some(datetime) => datetime.format("%b %e %H:%M").to_string(),
        None => "---  - --:--".to_string(),
    };

    format!(
        "{}{} {:3} {:8} {:8} {:8} {} {}",
        file_type,
        perms,
        nlinks,
        uid,
        gid,
        size,
        time_str,
        filename
    )
}
/// The most bytes one read request is answered with. (A whole answer must
/// also fit a transport message of 1 MiB.)
pub const MAX_READ: usize = 256 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_read_is_not_given_the_memory_its_length_asks_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ten");
        std::fs::write(&path, "0123456789").unwrap();
        let flags = OpenFlags { read: true, write: false, append: false, create: false, truncate: false, exclusive: false };
        let mut handle = FileHandle::open(path, flags).await.unwrap();
        // More than any machine has. (A client can ask for 4 GiB at a time.)
        let data = handle.read(0, usize::MAX / 4).await.unwrap();
        assert_eq!(data, b"0123456789");
    }

    /// Until 0.8.0 listing a directory that holds a file dated before 1970
    /// (`touch -d 1960-01-01 file`) or absurdly far ahead panicked.
    #[tokio::test]
    async fn a_file_with_any_time_can_be_listed() {
        let dir = tempfile::tempdir().unwrap();
        let before_1970 = std::time::UNIX_EPOCH - std::time::Duration::from_secs(10 * 365 * 86400);
        let old = dir.path().join("old");
        std::fs::write(&old, "x").unwrap();
        std::fs::File::options().write(true).open(&old).unwrap().set_modified(before_1970).unwrap();

        let listed = FileHandle::opendir(dir.path().to_path_buf()).await;
        assert!(listed.is_ok());

        // Times no calendar holds, as the file system could report them.
        let metadata = std::fs::metadata(&old).unwrap();
        assert!(format_longname("old", &metadata).contains("old"));
        assert!(chrono::DateTime::<chrono::Utc>::from_timestamp(i64::MAX, 0).is_none());
    }
}
