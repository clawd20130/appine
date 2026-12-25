//! The ELF loader (the kernel/exec map).
//!
//! Supports statically linked (`ET_EXEC`) and position-independent (`ET_DYN`) aarch64 programs.
//! For a program with `PT_INTERP` the interpreter (`ld-musl` on Alpine) is loaded as well, and
//! execution starts at the interpreter's entry, which does the dynamic linking. Programs in the
//! store map their segments as private file mappings, so code pages are shared between processes
//! through the host page cache (the kernel/mm map); programs without a host file copy the
//! contents into anonymous memory. The initial stack is built by Linux's conventions, with auxv
//! entries in the same set and order as arm64 Linux gives; the vDSO is mapped below the
//! interpreter.
//!
//! What 6.1's `load_elf_binary` checks before execve's point of no return fails execve here too
//! (the program's headers `ENOEXEC`, the interpreter's path `ENOEXEC`, `ENOENT` or `EACCES`, its
//! headers `ELIBBAD`); what it finds only while mapping, after it, makes the image
//! [`Image::doomed`], and execve kills the process with `SIGSEGV` once committed, as Linux does.

use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use appine_engine::{DbtRegs, PAGE_SIZE, VA_BITS, prot};

use crate::errno::Errno;
use crate::mm::{Mm, flags};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
/// The type of the GNU build ID note (`.note.gnu.build-id`), with name "GNU".
const NT_GNU_BUILD_ID: u32 = 3;
/// The type of the build ID note written by Go's linker (`.note.go.buildid`), with name "Go".
const NT_GO_BUILDID: u32 = 4;
/// The most bytes of `PT_NOTE` read when looking for Go or GNU build ID notes.
const MAX_NOTES: u64 = 4096;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const PHDR_SIZE: u64 = 56;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;
const AT_SYSINFO_EHDR: u64 = 33;
const AT_MINSIGSTKSZ: u64 = 51;

/// The initial stack top (exclusive) and ceiling of the 47-bit default map window inside the
/// 48-bit `TASK_SIZE` (`1 << VA_BITS`): keeping the main stack and non-fixed `mmap` allocations
/// below `1 << 47` preserves compatibility with 47-bit NaN-boxing / pointer-tagging runtimes
/// (such as LuaJIT GC64, SpiderMonkey and JavaScriptCore), analogous to arm64 Linux's
/// `DEFAULT_MAP_WINDOW_64` vs `TASK_SIZE_64` split, while fixed mappings can still use `[0, 1 << 48)`.
pub const STACK_TOP: u64 = 1 << 47;
/// The default stack size limit (the default soft limit of `RLIMIT_STACK`, Linux's `_STK_LIM`),
/// which is also the most host memory reserved below the stack at load time.
pub const STACK_SIZE: u64 = 8 << 20;
/// How much more the initial stack maps below the arguments (`stack_expand` of Linux's
/// `setup_arg_pages`).
const STACK_EXPAND: u64 = 128 << 10;
/// However small the stack size limit, the arguments may take at least this much (Linux's
/// `ARG_MAX`, 32 pages).
const ARG_MAX: u64 = 32 * PAGE_SIZE;
/// Load base of a position-independent main program: 2/3 of the 47-bit default map window
/// (`STACK_TOP`).
pub(crate) const ET_DYN_BASE: u64 = 0x5555_5555_0000;
/// The maximum length of the interpreter path (`PATH_MAX`).
const MAX_INTERP_PATH: u64 = 4096;
/// The end of the user address space (arm64's `TASK_SIZE` with 48-bit addresses).
const TASK_SIZE: u64 = 1 << VA_BITS;
/// `sysconf(_SC_CLK_TCK)`.
pub const CLOCK_TICKS: u64 = 100;

/// Why loading failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Not an ELF file.
    NotElf,
    /// A valid ELF, but not supported yet.
    Unsupported(&'static str),
    /// The ELF structure is corrupt.
    Malformed(&'static str),
    /// Too many arguments and environment variables.
    ArgumentsTooLong,
    /// Creating a mapping failed.
    Memory(Errno),
    /// Reading the file failed.
    Read(Errno),
    /// Reading the interpreter failed.
    Interpreter(Vec<u8>, Errno),
    /// The interpreter is not an aarch64 ELF, or its program headers cannot be read (`ELIBBAD`).
    BadInterpreter(&'static str),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::NotElf => f.write_str("not an ELF file"),
            LoadError::Unsupported(what) => write!(f, "unsupported executable: {what}"),
            LoadError::Malformed(what) => write!(f, "malformed ELF: {what}"),
            LoadError::ArgumentsTooLong => f.write_str("argument list too long"),
            LoadError::Memory(errno) => write!(f, "cannot map memory: {errno}"),
            LoadError::Read(errno) => write!(f, "cannot read the file: {errno}"),
            LoadError::BadInterpreter(what) => write!(f, "bad interpreter: {what}"),
            LoadError::Interpreter(path, errno) => {
                write!(
                    f,
                    "cannot load interpreter {}: {errno}",
                    String::from_utf8_lossy(path)
                )
            }
        }
    }
}

impl std::error::Error for LoadError {}

/// Start-up arguments of a guest program.
#[derive(Debug, Clone, Copy)]
pub struct Args<'a> {
    /// argv.
    pub argv: &'a [Vec<u8>],
    /// envp.
    pub envp: &'a [Vec<u8>],
    /// The program path, put into `AT_EXECFN`.
    pub execfn: &'a [u8],
    /// The new program's real and effective user IDs and group IDs (`AT_UID` and so on).
    pub ids: [u32; 4],
    /// A privileged exec (setuid, setgid, file capabilities, [`crate::cred::Cred::exec`]): sets
    /// `AT_SECURE`.
    pub secure: bool,
    /// The stack size limit (the soft limit of `RLIMIT_STACK`, already clamped to [`STACK_SIZE`]
    /// for a secure exec): decides the address-space layout and initial stack mapping.
    pub stack_limit: u64,
    /// Maximum stack space for argv/envp strings and pointers (`bprm_stack_limits`), computed
    /// before clamping `RLIMIT_STACK` for a secure exec (so a secure exec still allows up to 6 MB).
    pub arg_limit: usize,
}

/// The load result: pc and sp when the guest starts running, and the address ranges of the program
/// and the interpreter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The entry address (the interpreter's entry when there is one).
    pub entry: u64,
    /// The initial stack pointer, pointing at argc.
    pub sp: u64,
    /// `[start, end)` of the main program's mapping.
    pub main: (u64, u64),
    /// The interpreter's path and `[start, end)` of its mapping.
    pub interp: Option<(Vec<u8>, u64, u64)>,
    /// Linux would fail mapping the program or its interpreter after execve's point of no return
    /// (a segment whose file offset and address disagree within the page, one beyond the address
    /// space or with more file than memory, an interpreter that cannot be loaded, an entry beyond
    /// the address space): nothing is mapped, and execve kills the process with `SIGSEGV` once
    /// committed.
    pub doomed: bool,
}

impl Image {
    /// An image Linux would fail to map after the point of no return.
    fn doomed() -> Image {
        Image {
            entry: 0,
            sp: 0,
            main: (0, 0),
            interp: None,
            doomed: true,
        }
    }
}

struct Segment {
    vaddr: u64,
    memsz: u64,
    offset: usize,
    filesz: usize,
    prot: u32,
}

/// An executable file to load: its beginning (or its whole contents), and the host file that can
/// be mapped straight into the guest address space.
pub struct Executable {
    /// The first [`Executable::HEAD`] bytes of the file: the ELF header, program headers,
    /// interpreter path and `#!` line are usually in them. The whole contents when there is no host
    /// file. Earlier the whole file was mapped in and then parsed, costing each execve one more
    /// mapping, page fault and unmapping each for the program and the interpreter.
    head: Arc<[u8]>,
    /// The size of the file.
    len: usize,
    file: Option<Arc<File>>,
    /// Backed by ephemeral storage (tmpfs or a FUSE program snapshot): never persisted in the
    /// store's on-disk DBT cache.
    ephemeral: bool,
}

impl Executable {
    /// How much of the host file's beginning is read in.
    const HEAD: usize = 4096;

    /// A host file (an object in the store).
    pub fn open(file: File) -> Result<Executable, Errno> {
        use std::os::unix::fs::FileExt;
        let io = |e: std::io::Error| Errno(e.raw_os_error().unwrap_or(Errno::EIO.0));
        let len = file.metadata().map_err(io)?.len() as usize;
        let mut head = vec![0u8; len.min(Self::HEAD)];
        file.read_exact_at(&mut head, 0).map_err(io)?;
        Ok(Executable {
            head: head.into(),
            len,
            file: Some(Arc::new(file)),
            ephemeral: false,
        })
    }

    /// Marks this executable as ephemeral (tmpfs or FUSE snapshot) so its segments skip persistent
    /// DBT disk-cache tracking.
    pub(crate) fn ephemeral(mut self) -> Self {
        self.ephemeral = true;
        self
    }

    /// Another handle to the same file ([`ExeCache`]).
    fn share(&self) -> Executable {
        Executable {
            head: self.head.clone(),
            len: self.len,
            file: self.file.clone(),
            ephemeral: self.ephemeral,
        }
    }

    /// Contents in memory, with no host file: the segments are copied into anonymous memory.
    #[cfg(test)]
    pub fn from_bytes(data: Vec<u8>) -> Executable {
        Executable {
            len: data.len(),
            head: data.into(),
            file: None,
            ephemeral: true,
        }
    }

    /// The beginning of the file (at least [`Executable::HEAD`] bytes, or the whole contents if the
    /// file is shorter).
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// The contents `[off, off + n)` of the file; None if it goes past the end of the file.
    fn read(&self, off: u64, n: u64) -> Result<Option<std::borrow::Cow<'_, [u8]>>, Errno> {
        use std::os::unix::fs::FileExt;
        let Some(end) = off.checked_add(n).filter(|&e| e <= self.len as u64) else {
            return Ok(None);
        };
        let (off, end) = (off as usize, end as usize);
        if end <= self.head.len() {
            return Ok(Some(self.head[off..end].into()));
        }
        let file = self.file.as_ref().ok_or(Errno::EIO)?;
        let mut buf = vec![0u8; end - off];
        file.read_exact_at(&mut buf, off as u64)
            .map_err(|e| Errno(e.raw_os_error().unwrap_or(Errno::EIO.0)))?;
        Ok(Some(buf.into()))
    }

    /// The host file (which `/proc/<pid>/exe` records, [`crate::process::ExeFile`]).
    pub fn host(&self) -> Option<Arc<File>> {
        self.file.clone()
    }
}

/// Recently executed program files: the open host file and the beginning read in. Executing the
/// same version ([`crate::mm::content_version`]) again uses them directly, without opening,
/// reading and closing again (each process a shell starts does that once each for the program
/// and the interpreter, all with the BKL held).
#[derive(Default)]
pub struct ExeCache(Mutex<Vec<CachedExe>>);

struct CachedExe {
    /// The inode in the store.
    ino: u64,
    exe: Executable,
    /// The host file's (device number, inode) and the content version when read in.
    version: (u64, u64, u64, u64),
    /// The sequence number of the latest use; when full, the least recently used is removed.
    used: u64,
}

impl ExeCache {
    /// The most programs to remember.
    const MAX: usize = 32;

    /// Opens inode `ino` in the store (`open` opens its host file) as a file to execute.
    pub fn open(
        &self,
        ino: u64,
        open: impl FnOnce() -> Result<File, Errno>,
    ) -> Result<Executable, Errno> {
        let mut cache = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let next = cache.iter().map(|c| c.used).max().unwrap_or(0) + 1;
        if let Some(i) = cache.iter().position(|c| c.ino == ino) {
            let c = &mut cache[i];
            let fd = c.exe.file.as_ref().map(|f| f.as_raw_fd());
            if fd.and_then(Self::version) == Some(c.version) {
                c.used = next;
                return Ok(c.exe.share());
            }
            cache.swap_remove(i);
        }
        drop(cache);
        let exe = Executable::open(open()?)?;
        let version = exe.file.as_ref().and_then(|f| Self::version(f.as_raw_fd()));
        if let Some(version) = version {
            let mut cache = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.len() >= Self::MAX
                && let Some(old) = (0..cache.len()).min_by_key(|&i| cache[i].used)
            {
                cache.swap_remove(old);
            }
            let used = cache.iter().map(|c| c.used).max().unwrap_or(0) + 1;
            cache.push(CachedExe {
                ino,
                exe: exe.share(),
                version,
                used,
            });
        }
        Ok(exe)
    }

    /// Inode `ino`'s data moved to another object (`syscall::fs::rehome`): what was read from the
    /// old one must not be used again, although that object did not change.
    pub fn forget(&self, ino: u64) {
        let mut cache = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|c| c.ino != ino);
    }

    /// The identity and content version of host file `fd`; None when there is no trustworthy
    /// version.
    fn version(fd: i32) -> Option<(u64, u64, u64, u64)> {
        let st = appine_hal::fstat(fd).ok()?;
        let (dev, ino) = (st.st_dev, st.st_ino);
        crate::mm::content_version(&st, dev, ino).map(|(ctime, size)| (dev, ino, ctime, size))
    }

    /// Drops everything (when host memory is tight).
    pub fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// A parsed ELF file.
struct Elf<'a> {
    exe: &'a Executable,
    /// The host file that can be mapped directly.
    fd: Option<i32>,
    e_type: u16,
    entry: u64,
    phnum: u64,
    /// `AT_PHDR` without the bias, as 6.1 finds it: the address of `e_phoff` in the last
    /// `PT_LOAD` whose file contents start at or before it and go past it, else 0 (`PT_PHDR` is
    /// not used).
    phdr_addr: u64,
    interp: Option<Vec<u8>>,
    segments: Vec<Segment>,
    /// A program built by Go (with Go's build ID note).
    go: bool,
    /// The interpreter's GNU build ID note, used to place `ET_DYN` interpreters in a canonical
    /// virtual-address slot independent of `RLIMIT_STACK` and vDSO size.
    build_id: Option<Vec<u8>>,
    /// Unbiased `(start, end)` ranges of non-empty `PT_GNU_RELRO` headers; `Err(())` if any
    /// `p_vaddr + p_memsz` overflowed.
    relros: Result<Vec<(u64, u64)>, ()>,
    /// Mapping it fails as Linux's would after the point of no return ([`Image::doomed`]).
    doomed: bool,
}

impl<'a> Elf<'a> {
    /// Parses the headers in 6.1's order. `interpreter`: the file is a program's interpreter,
    /// whose own `PT_INTERP` is ignored and whose type is checked only when it is loaded.
    fn parse(exe: &'a Executable, interpreter: bool, reads: &mut usize) -> Result<Self, LoadError> {
        let file = exe.head();
        if file.len() < 64 || &file[..4] != b"\x7fELF" {
            return Err(LoadError::NotElf);
        }
        if file[4] != 2 || file[5] != 1 {
            return Err(LoadError::Unsupported("not a 64-bit little-endian ELF"));
        }
        let e_type = u16_at(file, 16)?;
        if !interpreter && e_type != ET_EXEC && e_type != ET_DYN {
            return Err(LoadError::Unsupported("not an executable"));
        }
        if u16_at(file, 18)? != EM_AARCH64 {
            return Err(LoadError::Unsupported("not an aarch64 executable"));
        }
        let entry = u64_at(file, 24)?;
        let phoff = u64_at(file, 32)?;
        // load_elf_phdrs: the entry size, and 1 to 65536 bytes of entries
        if u16_at(file, 54)? as u64 != PHDR_SIZE {
            return Err(LoadError::Malformed("unexpected program header size"));
        }
        let phnum = u16_at(file, 56)? as u64;
        if phnum == 0 || phnum * PHDR_SIZE > 65536 {
            return Err(LoadError::Malformed("bad program header count"));
        }

        let mut elf = Elf {
            exe,
            fd: exe.file.as_ref().map(AsRawFd::as_raw_fd),
            e_type,
            entry,
            phnum,
            phdr_addr: 0,
            interp: None,
            segments: Vec::new(),
            go: false,
            build_id: None,
            relros: Ok(Vec::new()),
            doomed: interpreter && e_type != ET_EXEC && e_type != ET_DYN,
        };
        if phoff.checked_add(phnum * PHDR_SIZE).is_none() {
            return Err(LoadError::Malformed("program header out of range"));
        }
        // Count guest-visible positive reads even when the executable header is cached.
        // A short read before EOF still reports access.
        *reads += usize::from(phoff < exe.len as u64);
        let table = exe
            .read(phoff, phnum * PHDR_SIZE)
            .map_err(LoadError::Read)?
            .ok_or(LoadError::Malformed("truncated"))?;
        let mut property_read = false;
        for ph in (0..phnum as usize).map(|i| i * PHDR_SIZE as usize) {
            let p_type = u32_at(&table, ph)?;
            let flags = u32_at(&table, ph + 4)?;
            let offset = u64_at(&table, ph + 8)?;
            let vaddr = u64_at(&table, ph + 16)?;
            let filesz = u64_at(&table, ph + 32)?;
            let memsz = u64_at(&table, ph + 40)?;
            match p_type {
                // Only the first one counts; its last byte must be NUL and the path ends at the
                // first one (an empty path names the working directory, which open_exec refuses)
                PT_INTERP if !interpreter && elf.interp.is_none() => {
                    if !(2..=MAX_INTERP_PATH).contains(&filesz) {
                        return Err(LoadError::Malformed("bad interpreter path"));
                    }
                    *reads += usize::from(offset < exe.len as u64);
                    let range = exe
                        .read(offset, filesz)
                        .map_err(LoadError::Read)?
                        .ok_or(LoadError::Read(Errno::EIO))?;
                    if range.last() != Some(&0) {
                        return Err(LoadError::Malformed("bad interpreter path"));
                    }
                    let end = range.iter().position(|&b| b == 0).unwrap_or(range.len());
                    elf.interp = Some(range[..end].to_vec());
                }
                PT_GNU_RELRO if memsz > 0 => match vaddr.checked_add(memsz) {
                    Some(end) => {
                        if let Ok(list) = &mut elf.relros {
                            list.push((vaddr, end));
                        }
                    }
                    None => elf.relros = Err(()),
                },
                PT_GNU_PROPERTY => {
                    // parse_elf_properties reads the selected image's last property header.
                    property_read = (1..=1024).contains(&filesz) && offset < exe.len as u64;
                }
                // Main programs check for Go's build ID (Tier 1 register allocation); interpreters
                // extract GNU's build ID for canonical VA placement. Unreadable notes are ignored.
                PT_NOTE
                    if filesz <= MAX_NOTES
                        && ((!interpreter && !elf.go)
                            || (interpreter && elf.build_id.is_none())) =>
                {
                    if let Ok(Some(notes)) = exe.read(offset, filesz) {
                        if !interpreter && !elf.go && has_go_note(&notes) {
                            elf.go = true;
                        }
                        if interpreter
                            && elf.build_id.is_none()
                            && let Some(id) = gnu_build_id(&notes)
                        {
                            elf.build_id = Some(id.to_vec());
                        }
                    }
                }
                PT_LOAD => {
                    if offset <= phoff && phoff - offset < filesz {
                        elf.phdr_addr = (phoff - offset).wrapping_add(vaddr);
                    }
                    // What elf_map and the checks after it refuse once the old program is gone:
                    // file contents that cannot be mapped at the address (the offset and the
                    // address disagree within the page; a segment without file contents maps
                    // none, as since 6.7's elf_load), more file than memory, an address range
                    // beyond the address space. Contents past the end of the file are mapped
                    // (reading them is SIGBUS)
                    let misaligned = filesz > 0 && (offset ^ vaddr) & (PAGE_SIZE - 1) != 0;
                    if misaligned
                        || filesz > memsz
                        || vaddr >= TASK_SIZE
                        || memsz > TASK_SIZE - vaddr
                    {
                        elf.doomed = true;
                    }
                    if memsz == 0 || elf.doomed {
                        continue;
                    }
                    elf.segments.push(Segment {
                        vaddr,
                        memsz,
                        offset: offset as usize,
                        filesz: filesz as usize,
                        prot: to_prot(flags),
                    });
                }
                _ => {}
            }
        }
        *reads += usize::from(property_read && elf.interp.is_none());
        // An interpreter with nothing to map (load_elf_interp's total_size of 0)
        if interpreter && elf.segments.is_empty() {
            elf.doomed = true;
        }
        Ok(elf)
    }

    /// Linux's `start_code`, `end_code`, `start_data` and `end_data` with bias `bias`, as 6.1's
    /// `load_elf_binary` computes them: the lowest start of an executable segment, the highest end
    /// of one's file contents, the highest segment start, the highest end of file contents.
    fn code_and_data(&self, bias: u64) -> ((u64, u64), (u64, u64)) {
        let (mut start_code, mut end_code, mut start_data, mut end_data) = (u64::MAX, 0, 0, 0);
        for s in &self.segments {
            let exec = s.prot & prot::EXEC != 0;
            let file_end = s.vaddr + s.filesz as u64;
            if exec {
                start_code = start_code.min(s.vaddr);
                end_code = end_code.max(file_end);
            }
            start_data = start_data.max(s.vaddr);
            end_data = end_data.max(file_end);
        }
        let b = |a: u64| a.wrapping_add(bias);
        ((b(start_code), b(end_code)), (b(start_data), b(end_data)))
    }

    /// Maps the segments into `mm` with bias `bias`, in order, each over what earlier ones
    /// mapped (6.7's `elf_load`, which the native side of the differential tests runs): the
    /// pages holding its file contents as a private mapping of the host file (copied into
    /// anonymous memory when there is no host file), the rest of its last file page zeroed when it
    /// has more memory than file, and its remaining pages anonymous memory that is readable and
    /// writable, and executable when the segment is (`vm_brk_flags`).
    fn map(&self, mm: &mut Mm, bias: u64) -> Result<Loaded, LoadError> {
        let (_, hi) = self.span();
        if bias
            .checked_add(hi)
            .is_none_or(|end| end > mm.stack_top() - STACK_SIZE)
        {
            return Err(LoadError::Unsupported("segment overlaps the stack"));
        }
        for seg in &self.segments {
            self.map_segment(mm, bias, seg)?;
        }
        Ok(Loaded {
            bias,
            entry: bias.wrapping_add(self.entry),
            phdr: bias.wrapping_add(self.phdr_addr),
            phnum: self.phnum,
            end: bias + hi,
        })
    }

    /// The page range `[start, end)` the segments cover (without the bias); `(0, 0)` with none.
    fn span(&self) -> (u64, u64) {
        self.span_for(PAGE_SIZE)
    }

    /// The `page_size`-aligned range `[start, end)` the segments cover (without the bias).
    fn span_for(&self, page_size: u64) -> (u64, u64) {
        let lo = self.segments.iter().map(|s| s.vaddr).min().unwrap_or(0) & !(page_size - 1);
        let hi = self
            .segments
            .iter()
            .map(|s| s.vaddr + s.memsz)
            .max()
            .unwrap_or(0);
        (lo, hi.next_multiple_of(page_size))
    }

    /// Verifies that an ELF image can be safely mapped natively on a host kernel with page size
    /// `host_page` (4 KiB, 16 KiB, or 64 KiB) without conflicting segment protections,
    /// unpreservable segment overlaps, or misaligned file/RELRO boundaries; callers fall back to
    /// DBT (4 KiB soft-MMU) when this fails.
    fn check_native_page_size(&self, host_page: u64, bias: u64) -> Result<(), LoadError> {
        let relros = self
            .relros
            .as_ref()
            .map_err(|()| LoadError::Unsupported("native ELF PT_GNU_RELRO overflow"))?;
        let mask = host_page - 1;
        let mut prev_end = 0u64;
        for (i, a) in self.segments.iter().enumerate() {
            let a_vaddr = bias
                .checked_add(a.vaddr)
                .ok_or(LoadError::Unsupported("native segment overflow"))?;
            let a_byte_end = a_vaddr
                .checked_add(a.memsz)
                .ok_or(LoadError::Unsupported("native segment end overflow"))?;
            if host_page > PAGE_SIZE && a.filesz > 0 && ((a_vaddr ^ a.offset as u64) & mask) != 0 {
                return Err(LoadError::Unsupported(
                    "native ELF segment misaligned for host page size",
                ));
            }
            let a_start = a_vaddr & !mask;
            let a_end = a_byte_end
                .checked_next_multiple_of(host_page)
                .ok_or(LoadError::Unsupported("native segment end overflow"))?;
            // `guest.c` BOOT_CMD_MAP_SEG can only preserve an immediately preceding segment's last
            // host page when `seg_start + host_page == prev_seg_end` (sorted boundary-page share).
            if a_start < prev_end && a_start.checked_add(host_page) != Some(prev_end) {
                return Err(LoadError::Unsupported(
                    "native ELF segment overlap cannot be preserved by helper",
                ));
            }
            prev_end = a_end;
            for b in &self.segments[i + 1..] {
                let b_vaddr = bias
                    .checked_add(b.vaddr)
                    .ok_or(LoadError::Unsupported("native segment overflow"))?;
                let b_byte_end = b_vaddr
                    .checked_add(b.memsz)
                    .ok_or(LoadError::Unsupported("native segment end overflow"))?;
                let b_start = b_vaddr & !mask;
                let b_end = b_byte_end
                    .checked_next_multiple_of(host_page)
                    .ok_or(LoadError::Unsupported("native segment end overflow"))?;
                if a_start < b_end && b_start < a_end {
                    if a.prot != b.prot {
                        return Err(LoadError::Unsupported(
                            "native ELF segments share host page with different protections",
                        ));
                    }
                    // Same-prot overlap is only preservable if byte ranges are disjoint in order
                    // and they share only the single boundary host page (`b_start + host_page == a_end`).
                    if a_byte_end > b_vaddr || b_start.checked_add(host_page) != Some(a_end) {
                        return Err(LoadError::Unsupported(
                            "native ELF same-prot segment overlap cannot be preserved",
                        ));
                    }
                }
            }
        }
        if host_page > PAGE_SIZE {
            for &(relro_start, relro_end) in relros {
                let r_start = bias
                    .checked_add(relro_start)
                    .ok_or(LoadError::Unsupported("native ELF PT_GNU_RELRO overflow"))?;
                let r_end = bias
                    .checked_add(relro_end)
                    .ok_or(LoadError::Unsupported("native ELF PT_GNU_RELRO overflow"))?;
                if (r_end & mask) != 0 {
                    return Err(LoadError::Unsupported(
                        "native ELF PT_GNU_RELRO end misaligned for host page size",
                    ));
                }
                if (r_start & mask) != 0 {
                    // Standard AArch64 ELFs place PT_GNU_RELRO at the start of the RW PT_LOAD
                    // (e.g. 0x1f8e0 -> 0x20000), leaving [r_page_start, r_start) empty padding.
                    // Reject whenever any PT_LOAD segment has bytes in [r_page_start, r_start),
                    // since ld.so rounding r_start down to r_page_start would mprotect them RO.
                    let r_page_start = r_start & !mask;
                    for s in &self.segments {
                        let s_vaddr = bias.checked_add(s.vaddr).unwrap();
                        let s_end = s_vaddr.checked_add(s.memsz).unwrap();
                        if s_vaddr < r_start && s_end > r_page_start {
                            return Err(LoadError::Unsupported(
                                "native ELF PT_GNU_RELRO start misaligned for host page size",
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Maps one segment ([`Elf::map`]).
    fn map_segment(&self, mm: &mut Mm, bias: u64, seg: &Segment) -> Result<(), LoadError> {
        let start = (bias + seg.vaddr) & !(PAGE_SIZE - 1);
        let data_end = bias + seg.vaddr + seg.filesz as u64;
        let end = (bias + seg.vaddr + seg.memsz).next_multiple_of(PAGE_SIZE);
        let mut anon_start = start;
        if seg.filesz > 0 {
            let file_end = data_end.next_multiple_of(PAGE_SIZE);
            // Page-aligned: parse dooms segments whose offset and address disagree
            let offset = seg.offset as u64 - (bias + seg.vaddr - start);
            let len = file_end - start;
            match self.fd {
                Some(fd) => {
                    let fixed = flags::MAP_PRIVATE | flags::MAP_FIXED;
                    let source = self
                        .exe
                        .ephemeral
                        .then_some(crate::mm::FileSource::Ephemeral);
                    mm.map(
                        start,
                        len,
                        seg.prot,
                        fixed,
                        Some((fd, offset, false)),
                        source,
                    )
                    .map_err(LoadError::Memory)?;
                }
                None => {
                    mm.munmap(start, len).map_err(LoadError::Memory)?;
                    mm.map_anonymous(start, len, seg.prot)
                        .map_err(LoadError::Memory)?;
                    // The file's pages, as a mapping would show them; past its end zeros
                    let n = len.min((self.exe.len as u64).saturating_sub(offset));
                    let data = self
                        .exe
                        .read(offset, n)
                        .map_err(LoadError::Read)?
                        .ok_or(LoadError::Read(Errno::EIO))?;
                    mm.write_kernel(start, &data).map_err(LoadError::Memory)?;
                }
            }
            if seg.memsz > seg.filesz as u64 && file_end > data_end {
                let zeros = vec![0u8; (file_end - data_end) as usize];
                mm.write_kernel(data_end, &zeros)
                    .map_err(LoadError::Memory)?;
            }
            anon_start = file_end;
        }
        if end > anon_start {
            let anon = prot::READ | prot::WRITE | (seg.prot & prot::EXEC);
            mm.munmap(anon_start, end - anon_start)
                .map_err(LoadError::Memory)?;
            mm.map_anonymous(anon_start, end - anon_start, anon)
                .map_err(LoadError::Memory)?;
        }
        Ok(())
    }
}

/// An ELF after mapping into memory.
struct Loaded {
    bias: u64,
    entry: u64,
    phdr: u64,
    phnum: u64,
    end: u64,
}

/// The callback that opens the interpreter file by guest path.
#[cfg(test)]
pub type ReadInterp<'a> = dyn FnMut(&[u8]) -> Result<Executable, Errno> + 'a;

/// Loads ELF file `file` into `mm` and builds the initial stack by Linux's conventions.
///
/// When the program has `PT_INTERP`, `read_interp` reads the interpreter file by guest path.
#[cfg(test)]
pub fn load(
    mm: &mut Mm,
    file: &Executable,
    args: &Args<'_>,
    read_interp: &mut ReadInterp<'_>,
) -> Result<Image, LoadError> {
    load_with_arena(mm, file, args, false, read_interp)
}

/// Loads ELF file `file` into `mm` and builds the initial stack by Linux's conventions, enabling
/// the 32 GiB Direct Arena layout when `direct_arena` is true and the program fits inside the
/// arena.
///
/// When the program has `PT_INTERP`, `read_interp` reads the interpreter file by guest path.
#[cfg(test)]
pub fn load_with_arena(
    mm: &mut Mm,
    file: &Executable,
    args: &Args<'_>,
    direct_arena: bool,
    read_interp: &mut ReadInterp<'_>,
) -> Result<Image, LoadError> {
    load_prepared(
        mm,
        &prepare(file, &mut |path, _| read_interp(path), &mut 0)?,
        args,
        direct_arena,
    )
}

/// A program and its interpreter, already opened and format-checked ([`prepare`]), needing only
/// mapping ([`load_prepared`]).
pub struct Prepared<'a> {
    exe: Elf<'a>,
    interp: Option<(Vec<u8>, Executable)>,
}

/// The first half of loading: parses `file`, and with `PT_INTERP` opens the interpreter with
/// `read_interp`. Opening the interpreter resolves a guest path, so the caller holds the BKL; the
/// second half, [`load_prepared`], touches only the new address space, and execve runs it with
/// the BKL released.
/// `header_reads` counts positive ELF reads on the current file, including reads before an
/// error. Switching to the interpreter passes the program's count to the callback and resets it.
pub fn prepare<'a>(
    file: &'a Executable,
    read_interp: &mut impl FnMut(&[u8], usize) -> Result<Executable, Errno>,
    header_reads: &mut usize,
) -> Result<Prepared<'a>, LoadError> {
    let exe = Elf::parse(file, false, header_reads)?;
    let interp = match &exe.interp {
        Some(path) => {
            // An empty path opens the working directory, which is not a regular file (6.1's
            // do_open_execat)
            if path.is_empty() {
                return Err(LoadError::Interpreter(path.clone(), Errno::EACCES));
            }
            let data = read_interp(path, std::mem::take(header_reads))
                .map_err(|e| LoadError::Interpreter(path.clone(), e))?;
            // Its headers are checked before the point of no return: not an aarch64 ELF, or
            // program headers that cannot be read, is ELIBBAD
            Elf::parse(&data, true, header_reads)
                .map_err(|_| LoadError::BadInterpreter("not an aarch64 ELF"))?;
            Some((path.clone(), data))
        }
        None => None,
    };
    Ok(Prepared { exe, interp })
}

/// One `PT_LOAD` segment prepared for the Native Execution Backend.
pub(crate) struct NativeLoadSeg {
    pub vaddr: u64,
    pub memsz: u64,
    pub file_off: u64,
    pub filesz: u64,
    pub prot: u32,
    pub is_interp: bool,
    pub host_file: Option<Arc<File>>,
    pub fallback_bytes: Option<Vec<u8>>,
}

/// Complete ELF + interpreter load plan for the Native Execution Backend (strictly `< 256 GiB`).
pub(crate) struct NativeElfPlan {
    pub main_entry: u64,
    pub main_phdr: u64,
    pub main_phnum: u64,
    pub main_start: u64,
    pub main_end: u64,
    pub main_code: (u64, u64),
    pub main_data: (u64, u64),
    pub interp_base: u64,
    pub interp_path: Option<Vec<u8>>,
    pub interp_range: Option<(u64, u64)>,
    pub entry: u64,
    pub segments: Vec<NativeLoadSeg>,
}

impl<'a> Prepared<'a> {
    /// Plans ELF + interpreter loading inside the Native Execution Backend's `< 256 GiB` window
    /// for a host kernel with page size `host_page`.
    pub(crate) fn plan_native_with_page_size(
        &self,
        host_page: u64,
    ) -> Result<NativeElfPlan, LoadError> {
        if host_page < PAGE_SIZE || !host_page.is_power_of_two() {
            return Err(LoadError::Unsupported("invalid host page size"));
        }
        let exe = &self.exe;
        if exe.doomed {
            return Err(LoadError::Malformed("doomed ELF"));
        }
        let (lo, hi) = exe.span_for(host_page);
        let main_bias = match exe.e_type {
            ET_DYN if lo <= crate::native::ET_DYN_BASE => crate::native::ET_DYN_BASE - lo,
            _ => 0,
        };
        let main_start = main_bias
            .checked_add(lo)
            .ok_or(LoadError::Unsupported("native main start overflow"))?;
        let main_end = main_bias
            .checked_add(hi)
            .filter(|&e| e <= crate::native::MMAP_FLOOR)
            .ok_or(LoadError::Unsupported(
                "native main ELF exceeds brk floor",
            ))?;
        exe.check_native_page_size(host_page, main_bias)?;

        let mut segments = Vec::new();
        let mut push_segs = |elf: &Elf<'_>, bias: u64, is_interp: bool| -> Result<(), LoadError> {
            for s in &elf.segments {
                let vaddr = bias
                    .checked_add(s.vaddr)
                    .ok_or(LoadError::Unsupported("native segment overflow"))?;
                let (host_file, fallback_bytes) = if s.filesz > 0 {
                    if let Some(f) = elf.exe.host() {
                        (Some(f), None)
                    } else {
                        let n = (s.filesz as u64)
                            .min((elf.exe.len as u64).saturating_sub(s.offset as u64));
                        let data = elf
                            .exe
                            .read(s.offset as u64, n)
                            .map_err(LoadError::Read)?
                            .ok_or(LoadError::Read(Errno::EIO))?;
                        (None, Some(data.into_owned()))
                    }
                } else {
                    (None, None)
                };
                segments.push(NativeLoadSeg {
                    vaddr,
                    memsz: s.memsz,
                    file_off: s.offset as u64,
                    filesz: s.filesz as u64,
                    prot: s.prot,
                    is_interp,
                    host_file,
                    fallback_bytes,
                });
            }
            Ok(())
        };

        push_segs(exe, main_bias, false)?;
        let (main_code, main_data) = exe.code_and_data(main_bias);
        let main_entry = main_bias
            .checked_add(exe.entry)
            .filter(|&e| e < crate::native::GUEST_VA_LIMIT)
            .ok_or(LoadError::Unsupported("native main entry outside guest window"))?;
        let main_phdr = if exe.phdr_addr != 0 {
            main_bias
                .checked_add(exe.phdr_addr)
                .ok_or(LoadError::Unsupported("native phdr overflow"))?
        } else {
            0
        };

        let mut interp_base = 0u64;
        let mut interp_path = None;
        let mut interp_range = None;
        let mut entry = main_entry;

        if let Some((path, data)) = &self.interp {
            let interp = Elf::parse(data, true, &mut 0)?;
            if interp.doomed {
                return Err(LoadError::BadInterpreter("doomed interpreter"));
            }
            let (ilo, ihi) = interp.span_for(host_page);
            let ibias = match interp.e_type {
                ET_DYN => crate::native::INTERP_BASE
                    .checked_sub(ilo)
                    .ok_or(LoadError::BadInterpreter("interp base underflow"))?,
                _ => 0,
            };
            let istart = ibias
                .checked_add(ilo)
                .ok_or(LoadError::BadInterpreter("interp start overflow"))?;
            let iend = ibias
                .checked_add(ihi)
                .filter(|&e| e <= crate::native::STACK_TOP - crate::native::STACK_SIZE)
                .ok_or(LoadError::BadInterpreter("interp exceeds native window"))?;
            if istart < main_end && main_start < iend {
                return Err(LoadError::BadInterpreter(
                    "native interpreter overlaps main executable",
                ));
            }
            interp.check_native_page_size(host_page, ibias)?;
            push_segs(&interp, ibias, true)?;
            interp_base = ibias;
            interp_path = Some(path.clone());
            interp_range = Some((istart, iend));
            entry = ibias
                .checked_add(interp.entry)
                .ok_or(LoadError::BadInterpreter("interp entry overflow"))?;
        }

        if entry >= crate::native::GUEST_VA_LIMIT {
            return Err(LoadError::Unsupported("native entry outside guest window"));
        }

        Ok(NativeElfPlan {
            main_entry,
            main_phdr,
            main_phnum: exe.phnum,
            main_start,
            main_end,
            main_code,
            main_data,
            interp_base,
            interp_path,
            interp_range,
            entry,
            segments,
        })
    }
}

/// Initial guest stack image constructed for the Native Execution Backend.
pub(crate) struct NativeStackImage {
    pub sp: u64,
    pub bytes: Vec<u8>,
    pub args: (u64, u64),
    pub env: (u64, u64),
    pub auxv: Rc<[u64]>,
}

/// Builds the initial Linux ARM64 stack bytes in a host `Vec<u8>` for the Native Execution
/// Backend (`[sp, stack_top)`).
pub(crate) fn build_native_stack(
    stack_top: u64,
    args: &Args<'_>,
    auxv: &[(u64, u64)],
    random: &[u8; 16],
) -> Result<NativeStackImage, LoadError> {
    const PLATFORM: &[u8] = b"aarch64";
    let (argv, envp) = (args.argv, args.envp);
    let extra = [args.execfn, PLATFORM];
    let strings: usize = argv.iter().chain(envp).map(|s| s.len() + 1).sum::<usize>()
        + extra.iter().map(|s| s.len() + 1).sum::<usize>()
        + random.len();
    let words = 1 + argv.len() + 1 + envp.len() + 1 + 2 * (auxv.len() + 1);
    if strings + words * 8 > args.arg_limit {
        return Err(LoadError::ArgumentsTooLong);
    }

    let strings_start = (stack_top - 16 - strings as u64) & !15;
    let sp = (strings_start - words as u64 * 8) & !15;
    let total_len = (stack_top - sp) as usize;
    let mut buf = vec![0u8; total_len];

    let mut cursor = strings_start;
    let mut put = |data: &[u8], nul: bool| -> u64 {
        let at = cursor;
        let off = (at - sp) as usize;
        buf[off..off + data.len()].copy_from_slice(data);
        cursor += data.len() as u64;
        if nul {
            buf[(cursor - sp) as usize] = 0;
            cursor += 1;
        }
        at
    };

    let random_at = put(random, false);
    let mut table = vec![argv.len() as u64];
    let args_start = random_at + random.len() as u64;
    for s in argv {
        table.push(put(s, true));
    }
    table.push(0);
    let env_start = args_start + argv.iter().map(|s| s.len() as u64 + 1).sum::<u64>();
    for s in envp {
        table.push(put(s, true));
    }
    table.push(0);
    let env_end = env_start + envp.iter().map(|s| s.len() as u64 + 1).sum::<u64>();
    let execfn_at = put(args.execfn, true);
    let platform_at = put(PLATFORM, true);
    for &(key, value) in auxv {
        let value = match key {
            AT_RANDOM => random_at,
            AT_EXECFN => execfn_at,
            AT_PLATFORM => platform_at,
            _ => value,
        };
        table.extend([key, value]);
    }
    table.extend([AT_NULL, 0]);
    debug_assert_eq!(table.len(), words);

    for (i, &w) in table.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let auxv_rc = Rc::from(&table[table.len() - 2 * (auxv.len() + 1)..]);
    Ok(NativeStackImage {
        sp,
        bytes: buf,
        args: (args_start, env_start),
        env: (env_start, env_end),
        auxv: auxv_rc,
    })
}

/// Whether `prepared`'s main executable and optional interpreter can fit below the 32 GiB Direct
/// Arena stack floor (`STACK_TOP_DIRECT - STACK_SIZE`).
fn fits_direct_arena(prepared: &Prepared<'_>) -> bool {
    let direct_limit = crate::direct_arena::STACK_TOP_DIRECT - STACK_SIZE;
    let exe = &prepared.exe;
    let (lo, hi) = exe.span();
    let bias = match exe.e_type {
        ET_DYN if lo <= crate::direct_arena::ET_DYN_BASE_DIRECT => {
            crate::direct_arena::ET_DYN_BASE_DIRECT - lo
        }
        _ => 0,
    };
    if bias.checked_add(hi).is_none_or(|end| end > direct_limit) {
        return false;
    }
    if let Some((_, data)) = &prepared.interp {
        let Ok(interp) = Elf::parse(data, true, &mut 0) else {
            return false;
        };
        let (ilo, ihi) = interp.span();
        // Fixed-address interpreters (`ET_EXEC`, bias 0) require `ihi <= direct_limit`.
        // Position-independent interpreters (`ET_DYN`) require both their size `ihi - ilo` and
        // `ihi` to fit below `direct_limit` because `map_programs` maps them at `addr >= ilo`
        // with `addr + (ihi - ilo) <= direct_limit`.
        if ihi > direct_limit || ihi.saturating_sub(ilo) > direct_limit {
            return false;
        }
    }
    true
}

/// The second half of loading: maps the program prepared by [`prepare`] into `mm` and builds the
/// initial stack.
pub fn load_prepared(
    mm: &mut Mm,
    prepared: &Prepared<'_>,
    args: &Args<'_>,
    direct_arena: bool,
) -> Result<Image, LoadError> {
    let exe = &prepared.exe;
    if direct_arena && crate::direct_arena::host_page_eligible() && fits_direct_arena(prepared) {
        mm.enable_direct_arena_layout();
    }
    mm.set_layout(args.stack_limit);
    mm.memops.clear();
    let Some((main, interp_base, interp_range, entry)) = map_programs(mm, prepared, args.execfn)
    else {
        return Ok(Image::doomed());
    };

    // The vDSO, and below it the host's vvar pages when the vDSO is the host's (the kernel/vdso
    // map): its code finds its data at the distance it has in the host
    let vdso = crate::vdso::image();
    let vdso_len = (vdso.len() as u64).next_multiple_of(PAGE_SIZE);
    let vvar = crate::vdso::vvar();
    let vvar_len = vvar.map_or(0, |v| v.len);
    let vdso_base = mm
        .find_free(vvar_len + vdso_len)
        .ok_or(LoadError::Memory(Errno::ENOMEM))?
        + vvar_len;
    if let Some(v) = vvar {
        mm.map_vvar(vdso_base - v.len, v.len, v.host, v.data)
            .map_err(LoadError::Memory)?;
    }
    mm.map_anonymous(vdso_base, vdso_len, prot::READ | prot::EXEC)
        .and_then(|()| mm.write_kernel(vdso_base, vdso))
        .map_err(LoadError::Memory)?;
    mm.vdso = vdso_base;
    mm.vdso_svc = !crate::vdso::host();
    mm.dbt_regs = dbt_regs(exe.go);
    mm.prune_memops(&[]);

    mm.set_brk(main.end);
    (mm.code, mm.data) = exe.code_and_data(main.bias);
    let mut random = [0u8; 16];
    appine_hal::fill_random(&mut random).map_err(|e| LoadError::Memory(Errno(e)))?;
    // arm64's ARCH_DLINFO (AT_SYSINFO_EHDR, AT_MINSIGSTKSZ) comes first
    let auxv = [
        (AT_SYSINFO_EHDR, vdso_base),
        (AT_MINSIGSTKSZ, crate::signal::MIN_SIGSTKSZ),
        (AT_HWCAP, appine_engine::guest_hwcap()),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_CLKTCK, CLOCK_TICKS),
        (AT_PHDR, main.phdr),
        (AT_PHENT, PHDR_SIZE),
        (AT_PHNUM, main.phnum),
        (AT_BASE, interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, main.entry),
        (AT_UID, args.ids[0] as u64),
        (AT_EUID, args.ids[1] as u64),
        (AT_GID, args.ids[2] as u64),
        (AT_EGID, args.ids[3] as u64),
        (AT_SECURE, args.secure as u64),
        (AT_RANDOM, 0),
        (AT_HWCAP2, appine_engine::guest_hwcap2()),
        (AT_EXECFN, 0),
        (AT_PLATFORM, 0),
    ];
    let StackLayout {
        sp,
        args,
        env,
        auxv,
    } = build_stack(mm, args, &auxv, &random)?;
    mm.args = args;
    mm.env = env;
    mm.auxv = auxv;
    Ok(Image {
        entry,
        sp,
        main: (main.bias + exe.span().0, main.end),
        interp: interp_range,
        doomed: false,
    })
}

/// Maps the program and its interpreter: the program, its interpreter's base (`AT_BASE`), the
/// interpreter's path and range, and the entry. None when Linux would fail here, after the point
/// of no return ([`Image::doomed`]): a segment it cannot map, an interpreter it cannot load, an
/// entry beyond the address space.
type Mapped = (Loaded, u64, Option<(Vec<u8>, u64, u64)>, u64);
fn map_programs(mm: &mut Mm, prepared: &Prepared<'_>, execfn: &[u8]) -> Option<Mapped> {
    let exe = &prepared.exe;
    if exe.doomed {
        return None;
    }
    // A position-independent program goes at ET_DYN_BASE, or where it asks when that is above
    let (lo, _) = exe.span();
    let et_dyn_base = mm.et_dyn_base();
    let bias = match exe.e_type {
        ET_DYN if lo <= et_dyn_base => et_dyn_base - lo,
        _ => 0,
    };
    let main = exe.map(mm, bias).ok()?;
    let mut interp_base = 0;
    let mut interp_range = None;
    let mut entry = main.entry;
    if let Some((path, data)) = &prepared.interp {
        // Checked by prepare; what remains is load_elf_interp's, after the point of no return
        let interp = Elf::parse(data, true, &mut 0).ok()?;
        if interp.doomed {
            return None;
        }
        // An ET_EXEC interpreter loads where it says, with a base of 0. Position-independent
        // interpreters (`ld-musl`, `ld-linux`) prefer their canonical Build-ID slot so their Tier 1
        // `.dbt` templates stay valid regardless of `RLIMIT_STACK` or vDSO size.
        let (lo, hi) = interp.span();
        let bias = match interp.e_type {
            ET_DYN => {
                let len = hi - lo;
                let key = canonical_slot_key(
                    interp.build_id.as_deref(),
                    interp.exe.len as u64,
                    interp.exe.head(),
                );
                mm.find_canonical_free(key, len)
                    .filter(|&addr| addr >= lo)
                    .or_else(|| mm.find_free(len))?
                    .checked_sub(lo)?
            }
            _ => 0,
        };
        let loaded = interp.map(mm, bias).ok()?;
        crate::debug::log(format_args!(
            "loaded {} at {:#x}, interpreter at {:#x}",
            String::from_utf8_lossy(execfn),
            main.bias + exe.span().0,
            bias + lo
        ));
        interp_base = bias;
        interp_range = Some((path.clone(), bias + lo, loaded.end));
        entry = loaded.entry;
    }
    (entry < TASK_SIZE).then_some((main, interp_base, interp_range, entry))
}

/// Which register set Tier 1 uses for the program: Go programs use a separate one
/// ([`DbtRegs::Go`]). The environment variable `APPINE_DBT_REGS` (`go` or `default`) makes every
/// program use the same set, for testing the other one.
fn dbt_regs(go: bool) -> DbtRegs {
    static FORCED: OnceLock<Option<DbtRegs>> = OnceLock::new();
    let forced = *FORCED.get_or_init(|| match std::env::var("APPINE_DBT_REGS").as_deref() {
        Ok("go") => Some(DbtRegs::Go),
        Ok("default") => Some(DbtRegs::Default),
        _ => None,
    });
    forced.unwrap_or(if go { DbtRegs::Go } else { DbtRegs::Default })
}

/// The layout of the initial stack.
struct StackLayout {
    /// The stack pointer, pointing at argc.
    sp: u64,
    /// The range of the argv strings.
    args: (u64, u64),
    /// The range of the envp strings.
    env: (u64, u64),
    /// The auxv on the stack (`/proc/<pid>/auxv`).
    auxv: Rc<[u64]>,
}

/// Builds the initial stack in Linux's layout:
///
/// ```text
/// sp → argc | argv[0..n] | NULL | envp[0..m] | NULL | auxv pairs | AT_NULL
///      ...
///      16 bytes of AT_RANDOM | strings of argv, envp, AT_EXECFN, AT_PLATFORM
/// STACK_TOP
/// ```
///
/// The stack is first mapped [`STACK_EXPAND`] further below the arguments (within the stack size
/// limit), then grows down on demand ([`Mm::grow_down`]), the same as Linux's `setup_arg_pages`.
///
/// The values of `AT_RANDOM`, `AT_EXECFN` and `AT_PLATFORM` in `auxv` are filled in here. Returns
/// sp and the ranges of the argv and envp strings.
fn build_stack(
    mm: &mut Mm,
    args: &Args<'_>,
    auxv: &[(u64, u64)],
    random: &[u8; 16],
) -> Result<StackLayout, LoadError> {
    const PLATFORM: &[u8] = b"aarch64";
    let (argv, envp) = (args.argv, args.envp);
    let extra = [args.execfn, PLATFORM];
    let strings: usize = argv.iter().chain(envp).map(|s| s.len() + 1).sum::<usize>()
        + extra.iter().map(|s| s.len() + 1).sum::<usize>()
        + random.len();
    let words = 1 + argv.len() + 1 + envp.len() + 1 + 2 * (auxv.len() + 1);
    if strings + words * 8 > args.arg_limit {
        return Err(LoadError::ArgumentsTooLong);
    }

    let stack_top = mm.stack_top();
    let strings_start = (stack_top - 16 - strings as u64) & !15;
    let sp = (strings_start - words as u64 * 8) & !15;
    let used = stack_top - (sp & !(PAGE_SIZE - 1));
    let limit = args.stack_limit & !(PAGE_SIZE - 1);
    let len = (used + STACK_EXPAND).min(limit).max(used);
    mm.map_stack(len, limit.min(STACK_SIZE))
        .map_err(LoadError::Memory)?;
    mm.set_start_stack(sp);
    let mut cursor = strings_start;
    let mut put = |data: &[u8], nul: bool| -> Result<u64, LoadError> {
        let at = cursor;
        mm.write_kernel(at, data).map_err(LoadError::Memory)?;
        cursor += data.len() as u64;
        if nul {
            mm.write_kernel(cursor, &[0]).map_err(LoadError::Memory)?;
            cursor += 1;
        }
        Ok(at)
    };
    let random_at = put(random, false)?;
    let mut table = vec![argv.len() as u64];
    let args_start = random_at + random.len() as u64;
    for s in argv {
        table.push(put(s, true)?);
    }
    table.push(0);
    let env_start = args_start + argv.iter().map(|s| s.len() as u64 + 1).sum::<u64>();
    for s in envp {
        table.push(put(s, true)?);
    }
    table.push(0);
    let env_end = env_start + envp.iter().map(|s| s.len() as u64 + 1).sum::<u64>();
    let execfn_at = put(args.execfn, true)?;
    let platform_at = put(PLATFORM, true)?;
    for &(key, value) in auxv {
        let value = match key {
            AT_RANDOM => random_at,
            AT_EXECFN => execfn_at,
            AT_PLATFORM => platform_at,
            _ => value,
        };
        table.extend([key, value]);
    }
    table.extend([AT_NULL, 0]);

    debug_assert_eq!(table.len(), words);
    let bytes: Vec<u8> = table.iter().flat_map(|w| w.to_le_bytes()).collect();
    mm.write_kernel(sp, &bytes).map_err(LoadError::Memory)?;
    Ok(StackLayout {
        sp,
        args: (args_start, env_start),
        env: (env_start, env_end),
        auxv: Rc::from(&table[table.len() - 2 * (auxv.len() + 1)..]),
    })
}

/// The most stack space the strings and pointers of argv and envp may take; beyond it is `E2BIG`.
/// The same as Linux's `bprm_stack_limits`: 1/4 of the stack size limit, at most 6 MB (3/4 of
/// `_STK_LIM`), at least [`ARG_MAX`].
pub fn arg_limit(stack_limit: u64) -> usize {
    (STACK_SIZE / 4 * 3).min(stack_limit / 4).max(ARG_MAX) as usize
}

/// Pops the next 4-byte-aligned ELF note `(type, name, desc)` from `notes`, returning `None` on
/// end of slice or malformed/overflowing header lengths.
fn next_note<'a>(notes: &mut &'a [u8]) -> Option<(u32, &'a [u8], &'a [u8])> {
    let namesz = u32_at(notes, 0).ok()? as usize;
    let descsz = u32_at(notes, 4).ok()? as usize;
    let kind = u32_at(notes, 8).ok()?;
    let name_end = 12usize.checked_add(namesz)?;
    let desc_start = 12usize.checked_add(namesz.checked_next_multiple_of(4)?)?;
    let desc_end = desc_start.checked_add(descsz)?;
    let next = desc_start.checked_add(descsz.checked_next_multiple_of(4)?)?;
    if next > notes.len() {
        return None;
    }
    let name = &notes[12..name_end];
    let desc = &notes[desc_start..desc_end];
    *notes = &notes[next..];
    Some((kind, name, desc))
}

/// Whether a `PT_NOTE` contains Go's build ID note.
fn has_go_note(mut notes: &[u8]) -> bool {
    while let Some((kind, name, _)) = next_note(&mut notes) {
        if kind == NT_GO_BUILDID && name.starts_with(b"Go\0") {
            return true;
        }
    }
    false
}

/// Extracts the descriptor bytes of an `NT_GNU_BUILD_ID` note from a `PT_NOTE` slice.
fn gnu_build_id(mut notes: &[u8]) -> Option<&[u8]> {
    while let Some((kind, name, desc)) = next_note(&mut notes) {
        if kind == NT_GNU_BUILD_ID && name == b"GNU\0" && (1..=64).contains(&desc.len()) {
            return Some(desc);
        }
    }
    None
}

fn to_prot(flags: u32) -> u32 {
    let mut p = 0;
    if flags & PF_R != 0 {
        p |= prot::READ;
    }
    if flags & PF_W != 0 {
        // arm64 Linux has no write-only pages: writable implies readable
        p |= prot::READ | prot::WRITE;
    }
    if flags & PF_X != 0 {
        p |= prot::EXEC;
    }
    p
}

fn u16_at(file: &[u8], off: usize) -> Result<u16, LoadError> {
    bytes_at(file, off).map(u16::from_le_bytes)
}

fn u32_at(file: &[u8], off: usize) -> Result<u32, LoadError> {
    bytes_at(file, off).map(u32::from_le_bytes)
}

fn u64_at(file: &[u8], off: usize) -> Result<u64, LoadError> {
    bytes_at(file, off).map(u64::from_le_bytes)
}

fn bytes_at<const N: usize>(file: &[u8], off: usize) -> Result<[u8; N], LoadError> {
    file.get(
        off..off
            .checked_add(N)
            .ok_or(LoadError::Malformed("truncated"))?,
    )
    .map(|b| b.try_into().unwrap())
    .ok_or(LoadError::Malformed("truncated"))
}

// ld-musl-aarch64.so.1 from the SHA-256-pinned Alpine 3.24.3 archive in scripts/fetch-rootfs.
const BUNDLED_LIBC_SIZE: usize = 723_480;
const BUNDLED_LIBC_SHA256: [u8; 32] = [
    0x53, 0x28, 0x2a, 0xcc, 0x2b, 0xe8, 0xa0, 0x8a, 0x9f, 0xdc, 0xf8, 0x80, 0x33, 0x4b, 0xf3, 0x5b,
    0xbf, 0xd0, 0xa1, 0x38, 0x62, 0xb7, 0xf3, 0x61, 0x6b, 0xe3, 0x91, 0x9f, 0xcd, 0xa1, 0x17, 0x93,
];

type MemopCacheKey = (u64, u64, u64, u64);
type MemopCache = Mutex<std::collections::HashMap<MemopCacheKey, Option<Arc<BundledLibc>>>>;

pub(crate) struct BundledLibc {
    snapshot: File,
    snapshot_id: (u64, u64),
    entries: Vec<(u64, u32)>,
}

const MEMOP_CACHE_MAX: usize = 256;
const ELF64_EHDR_SIZE: usize = 64;
const ELF64_SHDR_SIZE: usize = 64;
const ELF64_SYM_SIZE: usize = 24;
const MAX_MEMOP_SHDRS: usize = 4096;
const MAX_MEMOP_TABLE_BYTES: usize = 4 << 20;
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;

fn memop_cache() -> &'static MemopCache {
    static CACHE: OnceLock<MemopCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn memop_kind_for(name: &[u8], bind: u8) -> u32 {
    if bind != STB_GLOBAL && bind != STB_WEAK {
        return 0;
    }
    match name {
        b"memcpy" => appine_engine::MEMOP_MEMCPY,
        b"memset" => appine_engine::MEMOP_MEMSET,
        b"memmove" => appine_engine::MEMOP_MEMMOVE,
        b"memcmp" => appine_engine::MEMOP_MEMCMP,
        b"memchr" => appine_engine::MEMOP_MEMCHR,
        b"strncmp" => appine_engine::MEMOP_STRNCMP,
        b"strlen" => appine_engine::MEMOP_STRLEN,
        b"strcmp" => appine_engine::MEMOP_STRCMP,
        _ => 0,
    }
}

/// Parses an aarch64 ELF64 image via `read_exact` and returns `(st_value, file_offset, kind)` for
/// every recognized libc memop `STT_FUNC` symbol inside an executable `PT_LOAD` segment.
fn parse_elf_memops(read_exact: impl Fn(u64, usize) -> Option<Vec<u8>>) -> Vec<(u64, u64, u32)> {
    let Some(ehdr) = read_exact(0, ELF64_EHDR_SIZE) else {
        return Vec::new();
    };
    if &ehdr[0..4] != b"\x7fELF"
        || ehdr[4] != 2
        || ehdr[5] != 1
        || u16::from_le_bytes(ehdr[18..20].try_into().unwrap()) != EM_AARCH64
    {
        return Vec::new();
    }
    let phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap()) as usize;
    if phoff == 0 || phentsize != PHDR_SIZE as usize || phnum == 0 || phnum > 128 {
        return Vec::new();
    }
    let Some(phdrs) = read_exact(phoff, phentsize * phnum) else {
        return Vec::new();
    };
    // Executable PT_LOAD segments: (p_vaddr, p_offset, p_filesz).
    let mut exec_loads = Vec::new();
    for i in 0..phnum {
        let off = i * phentsize;
        let p_type = u32::from_le_bytes(phdrs[off..off + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(phdrs[off + 4..off + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(phdrs[off + 8..off + 16].try_into().unwrap());
        let p_vaddr = u64::from_le_bytes(phdrs[off + 16..off + 24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(phdrs[off + 32..off + 40].try_into().unwrap());
        if p_type == PT_LOAD && (p_flags & PF_X) != 0 && p_filesz > 0 {
            exec_loads.push((p_vaddr, p_offset, p_filesz));
        }
    }
    if exec_loads.is_empty() {
        return Vec::new();
    }
    let shoff = u64::from_le_bytes(ehdr[40..48].try_into().unwrap());
    let shentsize = u16::from_le_bytes(ehdr[58..60].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(ehdr[60..62].try_into().unwrap()) as usize;
    if shoff == 0 || shentsize != ELF64_SHDR_SIZE || shnum == 0 || shnum > MAX_MEMOP_SHDRS {
        return Vec::new();
    }
    let Some(shdrs) = read_exact(shoff, shentsize * shnum) else {
        return Vec::new();
    };
    let read_sh = |idx: usize| -> Option<(u32, u64, usize, usize, usize)> {
        if idx >= shnum {
            return None;
        }
        let off = idx * shentsize;
        let sh_type = u32::from_le_bytes(shdrs[off + 4..off + 8].try_into().ok()?);
        let sh_offset = u64::from_le_bytes(shdrs[off + 24..off + 32].try_into().ok()?);
        let sh_size = usize::try_from(u64::from_le_bytes(
            shdrs[off + 32..off + 40].try_into().ok()?,
        ))
        .ok()?;
        let sh_link = u32::from_le_bytes(shdrs[off + 40..off + 44].try_into().ok()?) as usize;
        let sh_entsize = usize::try_from(u64::from_le_bytes(
            shdrs[off + 56..off + 64].try_into().ok()?,
        ))
        .ok()?;
        Some((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    };
    let mut found = Vec::new();
    for i in 0..shnum {
        let Some((sh_type, sym_off, sym_size, str_idx, entsize)) = read_sh(i) else {
            continue;
        };
        if (sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM)
            || entsize != ELF64_SYM_SIZE
            || sym_size == 0
            || sym_size > MAX_MEMOP_TABLE_BYTES
        {
            continue;
        }
        let Some((_, str_off, str_size, _, _)) = read_sh(str_idx) else {
            continue;
        };
        if str_size == 0 || str_size > MAX_MEMOP_TABLE_BYTES {
            continue;
        }
        let (Some(syms), Some(strtab)) =
            (read_exact(sym_off, sym_size), read_exact(str_off, str_size))
        else {
            continue;
        };
        let mut cur = 0;
        while cur + entsize <= syms.len() {
            let st_name = u32::from_le_bytes(syms[cur..cur + 4].try_into().unwrap()) as usize;
            let st_info = syms[cur + 4];
            let st_shndx = u16::from_le_bytes(syms[cur + 6..cur + 8].try_into().unwrap());
            let st_value = u64::from_le_bytes(syms[cur + 8..cur + 16].try_into().unwrap());
            cur += entsize;
            if (st_info & 0xf) != STT_FUNC
                || st_shndx == 0
                || st_value == 0
                || st_name >= strtab.len()
            {
                continue;
            }
            let tail = &strtab[st_name..];
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            let kind = memop_kind_for(&tail[..nul], st_info >> 4);
            if kind == 0 {
                continue;
            }
            let Some(&(p_vaddr, p_offset, _)) = exec_loads
                .iter()
                .find(|&&(vaddr, _, filesz)| st_value >= vaddr && st_value - vaddr < filesz)
            else {
                continue;
            };
            let Some(file_off) = p_offset.checked_add(st_value - p_vaddr) else {
                continue;
            };
            if !found.iter().any(|&(v, _, _)| v == st_value) {
                found.push((st_value, file_off, kind));
            }
        }
    }
    found
}

/// Uses the same bytes for verification, symbol discovery and executable mapping. A private
/// file mapping of the original can still see subsequent writes to that file.
pub(crate) fn bundled_libc(fd: i32, version: MemopCacheKey) -> Option<Arc<BundledLibc>> {
    use std::io::Write;

    if version.3 != BUNDLED_LIBC_SIZE as u64 {
        return None;
    }
    if let Some(cached) = memop_cache().lock().unwrap().get(&version).cloned() {
        return cached;
    }
    let image = fd_read_exact(fd, 0, BUNDLED_LIBC_SIZE)?;
    let verified = if sha256(&image) == BUNDLED_LIBC_SHA256 {
        static SNAPSHOT: OnceLock<Arc<BundledLibc>> = OnceLock::new();
        if let Some(libc) = SNAPSHOT.get() {
            Some(libc.clone())
        } else {
            let entries = parse_elf_memops(|off, len| {
                let start = usize::try_from(off).ok()?;
                image
                    .get(start..start.checked_add(len)?)
                    .map(<[u8]>::to_vec)
            })
            .into_iter()
            .map(|(_, offset, kind)| (offset, kind))
            .collect();
            let mut snapshot = appine_hal::memfd(c"appine-bundled-libc").ok()?;
            snapshot.write_all(&image).ok()?;
            let st = appine_hal::fstat(snapshot.as_raw_fd()).ok()?;
            #[allow(clippy::unnecessary_cast)]
            let snapshot_id = (st.st_dev as u64, st.st_ino as u64);
            Some(
                SNAPSHOT
                    .get_or_init(|| {
                        Arc::new(BundledLibc {
                            snapshot,
                            snapshot_id,
                            entries,
                        })
                    })
                    .clone(),
            )
        }
    } else {
        None
    };
    let mut cache = memop_cache().lock().unwrap();
    if cache.len() >= MEMOP_CACHE_MAX {
        cache.clear();
    }
    cache.insert(version, verified.clone());
    verified
}

fn fd_read_exact(fd: i32, off: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = appine_hal::pread(fd, &mut buf[done..], off.checked_add(done as u64)?).ok()?;
        if n == 0 {
            return None;
        }
        done += n;
    }
    Some(buf)
}

fn fd_read_prefix(fd: i32, buf: &mut [u8]) -> Option<usize> {
    let mut done = 0;
    while done < buf.len() {
        let n = appine_hal::pread(fd, &mut buf[done..], done as u64).ok()?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Some(done)
}

/// Stable 64-bit slot key for an `ET_DYN` shared library or dynamic linker, derived from its
/// `NT_GNU_BUILD_ID` when present or `(file_size, header_prefix)` for stripped Build-ID-less ELFs.
fn canonical_slot_key(build_id: Option<&[u8]>, file_size: u64, head: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    if let Some(id) = build_id {
        mix(b"gnu-build-id\0");
        mix(id);
    } else {
        mix(b"elf-header\0");
        mix(&file_size.to_le_bytes());
        mix(&head[..head.len().min(PAGE_SIZE as usize)]);
    }
    // SplitMix64 finalizer so consecutive or short Build-IDs spread uniformly across slots.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[derive(Clone, Copy)]
struct CanonicalElf {
    key: u64,
    span: u64,
    max_align: u64,
}

type CanonicalCacheKey = (u64, u64, u64, u64, u64);
type CanonicalCache = Mutex<std::collections::HashMap<CanonicalCacheKey, Option<CanonicalElf>>>;
const CANONICAL_CACHE_MAX: usize = 1024;
const MAX_CANONICAL_PHDRS: usize = 256;

fn canonical_elf_cache() -> &'static CanonicalCache {
    static CACHE: OnceLock<CanonicalCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn parse_canonical_elf(fd: i32, head: &[u8], file_size: u64) -> Option<CanonicalElf> {
    if head.len() < ELF64_EHDR_SIZE
        || &head[..6] != b"\x7fELF\x02\x01"
        || u16_at(head, 16).ok()? != ET_DYN
        || u16_at(head, 18).ok()? != EM_AARCH64
    {
        return None;
    }
    let phoff = u64_at(head, 32).ok()?;
    let phentsize = u16_at(head, 54).ok()? as usize;
    let phnum = u16_at(head, 56).ok()? as usize;
    if phentsize != PHDR_SIZE as usize || phnum == 0 || phnum > MAX_CANONICAL_PHDRS {
        return None;
    }
    let ph_bytes = phnum.checked_mul(phentsize)?;
    let ph_end = phoff.checked_add(ph_bytes as u64)?;
    let owned_phdrs;
    let phdrs: &[u8] = if ph_end <= head.len() as u64 {
        &head[phoff as usize..ph_end as usize]
    } else {
        owned_phdrs = fd_read_exact(fd, phoff, ph_bytes)?;
        &owned_phdrs
    };

    let mut lo = u64::MAX;
    let mut hi = 0u64;
    let mut max_align = PAGE_SIZE;
    let mut has_exec = false;
    let mut build_id: Option<Vec<u8>> = None;
    for i in 0..phnum {
        let off = i * phentsize;
        let p_type = u32_at(phdrs, off).ok()?;
        let p_flags = u32_at(phdrs, off + 4).ok()?;
        let p_offset = u64_at(phdrs, off + 8).ok()?;
        let p_vaddr = u64_at(phdrs, off + 16).ok()?;
        let p_filesz = u64_at(phdrs, off + 32).ok()?;
        let p_memsz = u64_at(phdrs, off + 40).ok()?;
        match p_type {
            PT_LOAD if p_memsz > 0 => {
                let seg_lo = p_vaddr & !(PAGE_SIZE - 1);
                let seg_hi =
                    p_vaddr.checked_add(p_memsz)?.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
                let p_align = u64_at(phdrs, off + 48).ok()?;
                lo = lo.min(seg_lo);
                hi = hi.max(seg_hi);
                if p_align.is_power_of_two() {
                    max_align = max_align.max(p_align);
                }
                has_exec |= (p_flags & PF_X) != 0;
            }
            PT_NOTE if build_id.is_none() && p_filesz > 0 && p_filesz <= MAX_NOTES => {
                if let Some(note_end) = p_offset.checked_add(p_filesz) {
                    if note_end <= head.len() as u64 {
                        build_id = gnu_build_id(&head[p_offset as usize..note_end as usize])
                            .map(<[u8]>::to_vec);
                    } else if let Some(notes) = fd_read_exact(fd, p_offset, p_filesz as usize) {
                        build_id = gnu_build_id(&notes).map(<[u8]>::to_vec);
                    }
                }
            }
            _ => {}
        }
    }
    if !has_exec || lo >= hi {
        return None;
    }
    Some(CanonicalElf {
        key: canonical_slot_key(build_id.as_deref(), file_size, head),
        span: hi - lo,
        max_align,
    })
}

fn canonical_elf(fd: i32, version: CanonicalCacheKey) -> Option<CanonicalElf> {
    if version.4 < ELF64_EHDR_SIZE as u64 {
        return None;
    }
    if let Some(&cached) = canonical_elf_cache().lock().unwrap().get(&version) {
        return cached;
    }
    let mut buf = [0u8; PAGE_SIZE as usize];
    let n = fd_read_prefix(fd, &mut buf)?;
    let parsed = parse_canonical_elf(fd, &buf[..n], version.4);
    let mut cache = canonical_elf_cache().lock().unwrap();
    if cache.len() >= CANONICAL_CACHE_MAX {
        cache.clear();
    }
    cache.insert(version, parsed);
    parsed
}

/// Returns the canonical virtual-address slot key for an `mmap(NULL, map_len, ..., MAP_PRIVATE,
/// fd, 0)` call that maps a position-independent AArch64 shared library's full `PT_LOAD` span
/// (including `-z separate-code` libraries whose initial `mmap` is `PROT_READ`-only).
pub(crate) fn canonical_library_key(
    fd: i32,
    version: CanonicalCacheKey,
    map_len: u64,
) -> Option<u64> {
    canonical_elf(fd, version)
        .filter(|e| e.span == map_len)
        .map(|e| e.key)
}

/// Returns the canonical virtual-address slot key for glibc's aligned reservation
/// `mmap(NULL, span + p_align, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_DENYWRITE, -1, 0)`
/// issued by `ld-linux-aarch64` before overlaying the shared library via `MAP_FIXED`.
/// Only matches `PAGE_SIZE < max_align <= LEAF_SPAN` so the 2 MiB-aligned canonical slot is
/// already aligned to `max_align` and `MAP_FIXED` lands directly at the slot base.
pub(crate) fn canonical_library_reserve_key(
    fd: i32,
    version: CanonicalCacheKey,
    reserve_len: u64,
) -> Option<u64> {
    let e = canonical_elf(fd, version)?;
    if e.max_align <= PAGE_SIZE || e.max_align > crate::mm::LEAF_SPAN {
        return None;
    }
    let with_align = e.span.checked_add(e.max_align)?;
    let with_align_minus_page = with_align - PAGE_SIZE;
    (reserve_len == with_align || reserve_len == with_align_minus_page).then_some(e.key)
}

/// FIPS 180-4 SHA-256 for one-time bundled libc verification without adding crypto crates.
fn sha256(data: &[u8]) -> [u8; 32] {
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let compress = |state: &mut [u32; 8], block: &[u8]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    };

    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for block in chunks {
        compress(&mut state, block);
    }
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let pad_len = if rem.len() < 56 { 64 } else { 128 };
    tail[pad_len - 8..pad_len].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    compress(&mut state, &tail[..64]);
    if pad_len == 128 {
        compress(&mut state, &tail[64..128]);
    }
    let mut out = [0u8; 32];
    for (dst, word) in out.chunks_exact_mut(4).zip(state) {
        dst.copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl BundledLibc {
    pub(crate) fn snapshot_id(&self) -> (u64, u64) {
        self.snapshot_id
    }

    pub(crate) fn size(&self) -> u64 {
        BUNDLED_LIBC_SIZE as u64
    }

    pub(crate) fn map(&self, offset: u64, len: usize) -> Result<appine_hal::FileMapping, i32> {
        appine_hal::map_file_read_only(self.snapshot.as_raw_fd(), offset, len)
    }

    pub(crate) fn register(
        &self,
        map_off: u64,
        map_start: u64,
        map_len: u64,
        out: &mut Vec<appine_engine::DbtMemop>,
    ) {
        for &(file_off, kind) in &self.entries {
            if file_off >= map_off && file_off - map_off < map_len {
                let pc = map_start + (file_off - map_off);
                if !out.iter().any(|m| m.pc == pc) {
                    out.push(appine_engine::DbtMemop {
                        pc,
                        kind,
                        reserved: 0,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::uaccess::UserSlice;

    /// Builds a minimal ELF with a single PT_LOAD segment, with code at 0x400000 + 0x78.
    pub(crate) fn tiny_elf(e_type: u16, code: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 0x78];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&e_type.to_le_bytes());
        f[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        f[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64;
        f[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        f[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        f[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes());
        let size = (0x78 + code.len()) as u64;
        f[ph + 32..ph + 40].copy_from_slice(&size.to_le_bytes());
        f[ph + 40..ph + 48].copy_from_slice(&size.to_le_bytes());
        f.extend_from_slice(code);
        f
    }

    /// Appends a PT_INTERP program header and a path after `tiny_elf`.
    fn with_interp(f: Vec<u8>, path: &[u8]) -> Vec<u8> {
        with_segment(f, PT_INTERP, &[path, &[0]].concat())
    }

    /// Appends a program header of type `p_type` after `tiny_elf`, with contents `data`.
    fn with_segment(mut f: Vec<u8>, p_type: u32, data: &[u8]) -> Vec<u8> {
        let code = f.split_off(0x78);
        f.truncate(64 + 56);
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        let data_at = 64 + 2 * 56;
        let mut ph = vec![0u8; 56];
        ph[..4].copy_from_slice(&p_type.to_le_bytes());
        ph[8..16].copy_from_slice(&(data_at as u64).to_le_bytes());
        ph[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        f.extend_from_slice(&ph);
        f.extend_from_slice(data);
        f.resize(f.len().next_multiple_of(4), 0);
        let code_at = f.len() as u64;
        f[24..32].copy_from_slice(&(0x400000 + code_at).to_le_bytes());
        f.extend_from_slice(&code);
        let size = f.len() as u64;
        f[64 + 32..64 + 40].copy_from_slice(&size.to_le_bytes());
        f[64 + 40..64 + 48].copy_from_slice(&size.to_le_bytes());
        f
    }

    fn read_u64(mm: &Mm, addr: u64) -> u64 {
        let mut b = [0u8; 8];
        mm.read(UserSlice::new(addr, 8), &mut b).unwrap();
        u64::from_le_bytes(b)
    }

    fn no_interp(_: &[u8]) -> Result<Executable, Errno> {
        Err(Errno::ENOENT)
    }

    fn exe(bytes: &[u8]) -> Executable {
        Executable::from_bytes(bytes.to_vec())
    }

    /// Reads the auxv on the initial stack.
    fn auxv(mm: &Mm, sp: u64) -> BTreeMap<u64, u64> {
        let argc = read_u64(mm, sp);
        let mut p = sp + 8 * (argc + 2);
        while read_u64(mm, p) != 0 {
            p += 8;
        }
        p += 8;
        let mut out = BTreeMap::new();
        loop {
            let (k, v) = (read_u64(mm, p), read_u64(mm, p + 8));
            if k == AT_NULL {
                return out;
            }
            out.insert(k, v);
            p += 16;
        }
    }

    #[test]
    fn go_programs_get_their_own_tier1_registers() {
        let note = |name: &[u8], kind: u32, desc: &[u8]| {
            let mut n = Vec::new();
            for word in [name.len() as u32, desc.len() as u32, kind] {
                n.extend_from_slice(&word.to_le_bytes());
            }
            n.extend_from_slice(name);
            n.resize(n.len().next_multiple_of(4), 0);
            n.extend_from_slice(desc);
            n.resize(n.len().next_multiple_of(4), 0);
            n
        };
        let regs = |notes: &[u8]| {
            let mut mm = Mm::new();
            let elf = with_segment(
                tiny_elf(ET_EXEC, &0xd503201fu32.to_le_bytes()),
                PT_NOTE,
                notes,
            );
            let args = Args {
                argv: &[b"prog".to_vec()],
                envp: &[],
                execfn: b"/bin/prog",
                ids: [0; 4],
                secure: false,
                stack_limit: STACK_SIZE,
                arg_limit: arg_limit(STACK_SIZE),
            };
            load(&mut mm, &exe(&elf), &args, &mut no_interp).unwrap();
            mm.dbt_regs
        };
        // An externally linked Go program (Alpine's go) has a GNU build ID first, then Go's
        let gnu = note(b"GNU\0", 3, &[0xab; 20]);
        let go = note(b"Go\0\0", NT_GO_BUILDID, b"abc/def");
        assert_eq!(regs(&[&gnu[..], &go].concat()), DbtRegs::Go);
        assert_eq!(regs(&go), DbtRegs::Go);
        assert_eq!(regs(&gnu), DbtRegs::Default);
        // A wrong type or a truncated name does not count
        assert_eq!(regs(&note(b"Go\0\0", 1, b"x")), DbtRegs::Default);
        assert_eq!(regs(&go[..14]), DbtRegs::Default);
    }

    #[test]
    fn loads_segment_and_builds_stack() {
        let mut mm = Mm::new();
        let code = 0xd503201fu32.to_le_bytes(); // nop
        let argv = vec![b"prog".to_vec(), b"arg1".to_vec()];
        let envp = vec![b"K=V".to_vec()];
        let args = Args {
            argv: &argv,
            envp: &envp,
            execfn: b"/bin/prog",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };
        let image = load(
            &mut mm,
            &exe(&tiny_elf(ET_EXEC, &code)),
            &args,
            &mut no_interp,
        )
        .unwrap();
        assert_eq!(image.entry, 0x400078);
        assert_eq!(image.sp % 16, 0);
        assert_eq!(read_u64(&mm, 0x400078) as u32, 0xd503201f);
        assert!(mm.mmu().translate(0x400000, prot::EXEC).is_some());
        assert!(mm.mmu().translate(0x400000, prot::WRITE).is_none());

        let sp = image.sp;
        assert_eq!(read_u64(&mm, sp), 2);
        assert_eq!(mm.read_cstr(read_u64(&mm, sp + 8), 64).unwrap(), b"prog");
        assert_eq!(mm.read_cstr(read_u64(&mm, sp + 16), 64).unwrap(), b"arg1");
        assert_eq!(read_u64(&mm, sp + 24), 0);
        assert_eq!(mm.read_cstr(read_u64(&mm, sp + 32), 64).unwrap(), b"K=V");
        assert_eq!(read_u64(&mm, sp + 40), 0);

        let aux = auxv(&mm, sp);
        assert_eq!(aux[&AT_PAGESZ], PAGE_SIZE);
        assert_eq!(aux[&AT_ENTRY], 0x400078);
        assert_eq!(aux[&AT_HWCAP], appine_engine::guest_hwcap());
        assert_eq!(aux[&AT_HWCAP2], appine_engine::guest_hwcap2());
        assert_eq!(aux[&AT_PHDR], 0x400040);
        assert_eq!((aux[&AT_PHENT], aux[&AT_PHNUM]), (56, 1));
        assert_eq!(aux[&AT_BASE], 0);
        assert_eq!(mm.read_cstr(aux[&AT_EXECFN], 64).unwrap(), b"/bin/prog");
        assert_eq!(mm.read_cstr(aux[&AT_PLATFORM], 64).unwrap(), b"aarch64");
        let mut random = [0u8; 16];
        mm.read(UserSlice::new(aux[&AT_RANDOM], 16), &mut random)
            .unwrap();
        assert_ne!(random, [0; 16]);
        assert_eq!(aux[&AT_MINSIGSTKSZ], crate::signal::MIN_SIGSTKSZ);
        // The ranges read by /proc/<pid>/cmdline and environ
        assert_eq!(mm.args.1 - mm.args.0, b"prog\0arg1\0".len() as u64);
        assert_eq!(mm.read_cstr(mm.args.0, 64).unwrap(), b"prog");
        assert_eq!((mm.env.0, mm.env.1 - mm.env.0), (mm.args.1, 4));
        // The vDSO is read-only and executable, starting with an ELF header
        let vdso = aux[&AT_SYSINFO_EHDR];
        assert_eq!(vdso, mm.vdso);
        assert!(mm.mmu().translate(vdso, prot::EXEC).is_some());
        assert!(mm.mmu().translate(vdso, prot::WRITE).is_none());
        let mut magic = [0u8; 4];
        mm.read(UserSlice::new(vdso, 4), &mut magic).unwrap();
        assert_eq!(&magic, b"\x7fELF");
        // With the host's vDSO, the host's vvar data page is readable right where its code
        // expects it, and nothing else of [vvar] is
        if let Some(v) = crate::vdso::vvar() {
            let regions = mm.regions();
            let at = regions.iter().position(|r| r.start == vdso).unwrap();
            let below = &regions[at - 1];
            assert_eq!((below.start, below.end), (vdso - v.len, vdso));
            assert_eq!(below.name.as_deref(), Some(&b"[vvar]"[..]));
            assert!(!below.shared && below.prot == prot::READ);
            let start = vdso - v.len;
            assert!(mm.mmu().translate(start, prot::READ).is_some());
            assert!(mm.mmu().translate(start, prot::WRITE).is_none());
            // (A host in a time namespace, such as a container, has no unreadable part)
            if v.data < v.len {
                assert!(mm.mmu().translate(start + v.data, prot::READ).is_none());
            }
        }
    }

    #[test]
    fn loads_pie_with_interpreter() {
        let code = 0xd503201fu32.to_le_bytes();
        let main = with_interp(tiny_elf(ET_DYN, &code), b"/lib/ld.so");
        let mut ld = tiny_elf(ET_DYN, &code);
        ld[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
        let mut requested = Vec::new();
        let mut read_interp = |path: &[u8]| {
            requested = path.to_vec();
            Ok(exe(&ld))
        };
        let mut mm = Mm::new();
        let args = Args {
            argv: &[b"prog".to_vec()],
            envp: &[],
            execfn: b"prog",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };
        let image = load(&mut mm, &exe(&main), &args, &mut read_interp).unwrap();
        assert_eq!(requested, b"/lib/ld.so");

        let aux = auxv(&mm, image.sp);
        let exe_base = ET_DYN_BASE - 0x400000;
        assert_eq!(aux[&AT_PHDR], exe_base + 0x400040);
        assert_eq!(aux[&AT_PHNUM], 2);
        assert_eq!(aux[&AT_ENTRY], exe_base + u64_at(&main, 24).unwrap());
        // AT_BASE is the interpreter's bias (Linux's load_addr), not its first page: this one's
        // first segment is at 0x400000
        let interp_base = aux[&AT_BASE];
        assert!(interp_base + 0x400000 > ET_DYN_BASE && interp_base.is_multiple_of(PAGE_SIZE));
        assert_eq!(image.entry, interp_base + 0x400078);
        assert!(mm.mmu().translate(image.entry, prot::EXEC).is_some());
        assert!(mm.mmu().translate(aux[&AT_ENTRY], prot::EXEC).is_some());
    }

    #[test]
    fn bss_only_segment_may_point_past_the_end_of_file() {
        // Two program headers: the code segment, and a .bss segment with filesz = 0 and p_offset
        // past the end of the file
        let mut f = tiny_elf(ET_EXEC, &[]);
        f.truncate(64 + 56);
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        let code_at = 64 + 2 * 56;
        f[24..32].copy_from_slice(&(0x400000 + code_at as u64).to_le_bytes());
        let size = (code_at + 4) as u64;
        f[64 + 32..64 + 40].copy_from_slice(&size.to_le_bytes());
        f[64 + 40..64 + 48].copy_from_slice(&size.to_le_bytes());
        let mut bss = vec![0u8; 56];
        bss[..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bss[4..8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        bss[8..16].copy_from_slice(&0xffe8u64.to_le_bytes());
        bss[16..24].copy_from_slice(&0x41ffe8u64.to_le_bytes());
        bss[40..48].copy_from_slice(&0x4000u64.to_le_bytes());
        f.extend_from_slice(&bss);
        f.extend_from_slice(&0xd503201fu32.to_le_bytes());

        // Contents in memory are copied into anonymous memory; a host file is mapped directly
        let path = std::env::temp_dir().join(format!("appine-loader-{}", std::process::id()));
        std::fs::write(&path, &f).unwrap();
        let from_file = Executable::open(File::open(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        for file in [exe(&f), from_file] {
            let mut mm = Mm::new();
            let args = Args {
                argv: &[],
                envp: &[],
                execfn: b"",
                ids: [0; 4],
                secure: false,
                stack_limit: STACK_SIZE,
                arg_limit: arg_limit(STACK_SIZE),
            };
            let image = load(&mut mm, &file, &args, &mut no_interp).unwrap();
            mm.write(UserSlice::new(0x41ffe8, 1), b"x").unwrap();
            mm.write(UserSlice::new(0x423fe0, 1), b"x").unwrap();
            assert_eq!(read_u64(&mm, 0x420000), 0);
            let mut insn = [0u8; 4];
            mm.read(UserSlice::new(image.entry, 4), &mut insn).unwrap();
            assert_eq!(insn, 0xd503201fu32.to_le_bytes());
            // The program break follows right after the last segment
            assert_eq!(mm.brk(0, false), 0x424000);
        }
    }

    #[test]
    fn rejects_unsupported_files() {
        let mut mm = Mm::new();
        let args = Args {
            argv: &[],
            envp: &[],
            execfn: b"",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };
        assert_eq!(
            load(&mut mm, &exe(b"#!/bin/sh\n"), &args, &mut no_interp),
            Err(LoadError::NotElf)
        );
        let missing = with_interp(tiny_elf(ET_EXEC, &[0; 4]), b"/lib/missing.so");
        assert_eq!(
            load(&mut Mm::new(), &exe(&missing), &args, &mut no_interp),
            Err(LoadError::Interpreter(
                b"/lib/missing.so".to_vec(),
                Errno::ENOENT
            ))
        );
    }

    #[test]
    fn unusual_headers_load_as_on_linux() {
        let args = Args {
            argv: &[b"prog".to_vec()],
            envp: &[],
            execfn: b"prog",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };
        let load_one = |f: &[u8]| load(&mut Mm::new(), &exe(f), &args, &mut no_interp);
        let ph = 64;
        // No PT_LOAD: execve succeeds (the program then faults), AT_PHDR 0
        let mut none = tiny_elf(ET_EXEC, &[0; 4]);
        none[ph..ph + 4].copy_from_slice(&0u32.to_le_bytes());
        let image = load_one(&none).unwrap();
        assert!(!image.doomed);
        assert_eq!(image.entry, 0x400078);
        // Program headers outside every PT_LOAD: AT_PHDR 0
        let mut outside = tiny_elf(ET_EXEC, &[0; 4]);
        outside[ph + 8..ph + 16].copy_from_slice(&0x78u64.to_le_bytes());
        outside[ph + 16..ph + 24].copy_from_slice(&0x400078u64.to_le_bytes());
        outside[ph + 32..ph + 40].copy_from_slice(&4u64.to_le_bytes());
        outside[ph + 40..ph + 48].copy_from_slice(&4u64.to_le_bytes());
        let mut mm = Mm::new();
        let image = load(&mut mm, &exe(&outside), &args, &mut no_interp).unwrap();
        assert_eq!(auxv(&mm, image.sp)[&AT_PHDR], 0);
        // An offset that disagrees with the address within the page dooms the image
        let mut unaligned = tiny_elf(ET_EXEC, &[0; 4]);
        unaligned[ph + 8..ph + 16].copy_from_slice(&1u64.to_le_bytes());
        assert!(load_one(&unaligned).unwrap().doomed);
        // So do more file than memory and a segment past the address space
        let mut bigger = tiny_elf(ET_EXEC, &[0; 4]);
        bigger[ph + 40..ph + 48].copy_from_slice(&4u64.to_le_bytes());
        assert!(load_one(&bigger).unwrap().doomed);
        let mut high = tiny_elf(ET_EXEC, &[0; 4]);
        high[ph + 16..ph + 24].copy_from_slice(&(TASK_SIZE - PAGE_SIZE).to_le_bytes());
        high[ph + 40..ph + 48].copy_from_slice(&(2 * PAGE_SIZE).to_le_bytes());
        assert!(load_one(&high).unwrap().doomed);
        // File contents past the end of the file are mapped
        let mut past = tiny_elf(ET_EXEC, &[0; 4]);
        past[ph + 32..ph + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        past[ph + 40..ph + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        assert!(!load_one(&past).unwrap().doomed);
        // The interpreter path ends at its first NUL; the last byte must be NUL; an empty path is
        // EACCES; an interpreter of another architecture ELIBBAD
        let garbage = with_segment(tiny_elf(ET_EXEC, &[0; 4]), PT_INTERP, b"/lib/ld\0x\0");
        let mut asked = Vec::new();
        let _ = load(&mut Mm::new(), &exe(&garbage), &args, &mut |p: &[u8]| {
            asked = p.to_vec();
            Err(Errno::ENOENT)
        });
        assert_eq!(asked, b"/lib/ld");
        let unterminated = with_segment(tiny_elf(ET_EXEC, &[0; 4]), PT_INTERP, b"/lib/ld");
        assert!(matches!(
            load_one(&unterminated),
            Err(LoadError::Malformed(_))
        ));
        let empty = with_segment(tiny_elf(ET_EXEC, &[0; 4]), PT_INTERP, b"\0\0");
        assert_eq!(
            load_one(&empty),
            Err(LoadError::Interpreter(Vec::new(), Errno::EACCES))
        );
        let mut ppc = tiny_elf(ET_DYN, &[0; 4]);
        ppc[18..20].copy_from_slice(&21u16.to_le_bytes());
        let wrong = with_interp(tiny_elf(ET_EXEC, &[0; 4]), b"/lib/ld.so");
        assert!(matches!(
            load(&mut Mm::new(), &exe(&wrong), &args, &mut |_: &[u8]| Ok(
                exe(&ppc)
            )),
            Err(LoadError::BadInterpreter(_))
        ));
    }

    /// Builds a minimal ELF64 aarch64 shared object whose executable PT_LOAD has `p_vaddr != p_offset`
    /// and libc-like symbol names. Neither the name nor a matching file size identifies libc.
    #[test]
    fn unverified_elf_with_libc_symbols_is_not_registered() {
        let p_offset: u64 = 0x1000;
        let p_vaddr: u64 = 0x11000;
        let p_filesz: u64 = 0x1000;

        // String table: NUL + symbol names.
        let mut strtab = vec![0u8];
        let mut add_str = |s: &[u8]| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(s);
            strtab.push(0);
            off
        };
        let s_memcpy = add_str(b"memcpy");
        let s_memset = add_str(b"memset");
        let s_memmove_ifunc = add_str(b"memmove");
        let s_strlen = add_str(b"strlen");
        let s_strcmp = add_str(b"strcmp");
        let s_strcpy = add_str(b"strcpy");

        let mut symtab = vec![0u8; 24]; // STN_UNDEF
        let mut add_sym = |name: u32, bind: u8, typ: u8, value: u64| {
            let mut e = [0u8; 24];
            e[0..4].copy_from_slice(&name.to_le_bytes());
            e[4] = (bind << 4) | (typ & 0xf);
            e[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx != 0
            e[8..16].copy_from_slice(&value.to_le_bytes());
            symtab.extend_from_slice(&e);
        };
        // Global STT_FUNC memcpy -> accepted at file offset 0x1100.
        add_sym(s_memcpy, STB_GLOBAL, STT_FUNC, p_vaddr + 0x100);
        // Local STT_FUNC memset -> must be ignored (user static function).
        add_sym(s_memset, 0, STT_FUNC, p_vaddr + 0x200);
        // Weak STT_FUNC memset -> accepted at file offset 0x1300.
        add_sym(s_memset, STB_WEAK, STT_FUNC, p_vaddr + 0x300);
        // Global STT_GNU_IFUNC (10) memmove -> must be ignored.
        add_sym(s_memmove_ifunc, STB_GLOBAL, 10, p_vaddr + 0x400);
        // Global STT_FUNC strlen -> accepted at file offset 0x1500.
        add_sym(s_strlen, STB_GLOBAL, STT_FUNC, p_vaddr + 0x500);
        // Global STT_FUNC strcmp -> accepted at file offset 0x1600.
        add_sym(s_strcmp, STB_GLOBAL, STT_FUNC, p_vaddr + 0x600);
        // Global strcpy -> not in the supported memop set, must be ignored.
        add_sym(s_strcpy, STB_GLOBAL, STT_FUNC, p_vaddr + 0x700);

        let sym_off: u64 = 0x2000;
        let str_off: u64 = 0x2400;
        let shoff: u64 = 0x2800;
        let total = (shoff as usize) + 3 * ELF64_SHDR_SIZE;
        let mut img = vec![0u8; total];

        // ELF64 aarch64 header.
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        img[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum: NULL, symtab, strtab

        // PT_LOAD (PF_R | PF_X) with p_vaddr != p_offset.
        let ph = 64;
        img[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        img[ph + 8..ph + 16].copy_from_slice(&p_offset.to_le_bytes());
        img[ph + 16..ph + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        img[ph + 32..ph + 40].copy_from_slice(&p_filesz.to_le_bytes());
        img[ph + 40..ph + 48].copy_from_slice(&p_filesz.to_le_bytes());

        img[sym_off as usize..sym_off as usize + symtab.len()].copy_from_slice(&symtab);
        img[str_off as usize..str_off as usize + strtab.len()].copy_from_slice(&strtab);

        // Section 1: SHT_SYMTAB linked to section 2.
        let s1 = shoff as usize + ELF64_SHDR_SIZE;
        img[s1 + 4..s1 + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        img[s1 + 24..s1 + 32].copy_from_slice(&sym_off.to_le_bytes());
        img[s1 + 32..s1 + 40].copy_from_slice(&(symtab.len() as u64).to_le_bytes());
        img[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[s1 + 56..s1 + 64].copy_from_slice(&(ELF64_SYM_SIZE as u64).to_le_bytes());

        // Section 2: SHT_STRTAB.
        let s2 = shoff as usize + 2 * ELF64_SHDR_SIZE;
        img[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        img[s2 + 24..s2 + 32].copy_from_slice(&str_off.to_le_bytes());
        img[s2 + 32..s2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

        // The guest implementation returns a marker instead of copying bytes.
        let entry = p_vaddr + 0x100;
        img[24..32].copy_from_slice(&entry.to_le_bytes());
        let code_at = (p_offset + 0x100) as usize;
        img[code_at..code_at + 4].copy_from_slice(&0xd28a_aaa0u32.to_le_bytes()); // mov x0, #0x5555
        img[code_at + 4..code_at + 8].copy_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0

        // Make this a same-size candidate and verify that the symbols would otherwise match.
        img.resize(BUNDLED_LIBC_SIZE, 0);
        let found = parse_elf_memops(|off, len| {
            let start = off as usize;
            img.get(start..start + len).map(<[u8]>::to_vec)
        });
        assert_eq!(
            found,
            vec![
                (
                    p_vaddr + 0x100,
                    p_offset + 0x100,
                    appine_engine::MEMOP_MEMCPY
                ),
                (
                    p_vaddr + 0x300,
                    p_offset + 0x300,
                    appine_engine::MEMOP_MEMSET
                ),
                (
                    p_vaddr + 0x500,
                    p_offset + 0x500,
                    appine_engine::MEMOP_STRLEN
                ),
                (
                    p_vaddr + 0x600,
                    p_offset + 0x600,
                    appine_engine::MEMOP_STRCMP
                ),
            ]
        );

        use std::io::Write;
        use std::os::fd::AsRawFd;
        let mut fd = appine_hal::memfd(c"test-memop-so").unwrap();
        fd.write_all(&img).unwrap();
        let raw = fd.as_raw_fd();
        let stat = appine_hal::fstat(raw).unwrap();
        #[allow(clippy::unnecessary_cast)]
        let version = (stat.st_dev as u64, stat.st_ino as u64, 0, img.len() as u64);
        assert!(bundled_libc(raw, version).is_none());
        assert!(bundled_libc(raw, version).is_none());

        let args = Args {
            argv: &[],
            envp: &[],
            execfn: b"/bin/custom",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };
        let mut mm = Mm::new();
        let image = load(&mut mm, &exe(&img), &args, &mut no_interp).unwrap();
        assert_ne!(image.entry, 0);
        assert!(mm.memops.is_empty());
        let dbt = mm
            .code_space(&Default::default(), None)
            .and_then(|cs| appine_engine::Dbt::attach(&cs.space, cs.tag));
        // SAFETY: the address space outlives the CPU.
        let mut cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        cpu.state_mut().pc = image.entry;
        cpu.state_mut().x[2] = 256;
        let exit = if let Some(mut dbt) = dbt {
            dbt.run(&mut cpu)
        } else {
            cpu.run()
        };
        assert!(matches!(exit, appine_engine::Exit::Svc { imm: 0 }));
        assert_eq!(cpu.state().x[0], 0x5555);
    }

    #[test]
    fn parse_elf_memops_rejects_oversized_shentsize() {
        let mut hdr = [0u8; 64 + 56];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2;
        hdr[5] = 1;
        hdr[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        hdr[32..40].copy_from_slice(&64u64.to_le_bytes());
        hdr[40..48].copy_from_slice(&128u64.to_le_bytes());
        hdr[54..56].copy_from_slice(&56u16.to_le_bytes());
        hdr[56..58].copy_from_slice(&1u16.to_le_bytes());
        hdr[58..60].copy_from_slice(&u16::MAX.to_le_bytes()); // invalid e_shentsize
        hdr[60..62].copy_from_slice(&4096u16.to_le_bytes());
        hdr[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        hdr[68..72].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        hdr[96..104].copy_from_slice(&4096u64.to_le_bytes());
        let found = parse_elf_memops(|off, len| {
            let start = usize::try_from(off).ok()?;
            let end = start.checked_add(len)?;
            hdr.get(start..end).map(|s| s.to_vec())
        });
        assert!(found.is_empty());
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        let vectors: &[(&[u8], [u8; 32])] = &[
            (
                b"",
                [
                    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
                    0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95,
                    0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
                ],
            ),
            (
                b"abc",
                [
                    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                    0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                    0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
                ],
            ),
            (
                // 56 bytes: crosses the 55-byte single-block padding boundary.
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                [
                    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c,
                    0x3e, 0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec,
                    0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
                ],
            ),
        ];
        for &(input, expected) in vectors {
            assert_eq!(sha256(input), expected);
        }
    }

    #[test]
    fn secure_exec_keeps_preclamp_arg_limit_up_to_six_mb() {
        let elf = tiny_elf(ET_EXEC, &[0; 4]);
        // 3 MiB exceeds arg_limit(STACK_SIZE = 8 MiB) == 2 MiB, but fits within arg_limit(32 MiB) == 6 MiB.
        let arg_chunk = vec![b'x'; 64 * 1024];
        let argv_3m: Vec<Vec<u8>> = (0..48).map(|_| arg_chunk.clone()).collect();
        let args_ok = Args {
            argv: &argv_3m,
            envp: &[],
            execfn: b"/bin/suid",
            ids: [1000, 0, 1000, 0],
            secure: true,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(32 << 20),
        };
        let mut mm = Mm::new();
        let image = load(&mut mm, &exe(&elf), &args_ok, &mut no_interp).unwrap();
        assert_eq!(auxv(&mm, image.sp)[&AT_SECURE], 1);

        // Over 6 MiB still fails with ArgumentsTooLong.
        let argv_7m: Vec<Vec<u8>> = (0..112).map(|_| arg_chunk.clone()).collect();
        let args_too_big = Args {
            argv: &argv_7m,
            ..args_ok
        };
        assert_eq!(
            load(&mut Mm::new(), &exe(&elf), &args_too_big, &mut no_interp),
            Err(LoadError::ArgumentsTooLong)
        );
    }

    fn append_note(buf: &mut Vec<u8>, kind: u32, name: &[u8], desc: &[u8]) {
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        buf.extend_from_slice(&kind.to_le_bytes());
        buf.extend_from_slice(name);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        buf.extend_from_slice(desc);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    /// Appends a `PT_NOTE` holding an `NT_GNU_BUILD_ID` note to a minimal `tiny_elf` image.
    fn with_gnu_build_id(mut elf: Vec<u8>, build_id: &[u8]) -> Vec<u8> {
        let phnum = u16_at(&elf, 56).unwrap();
        let phoff = u64_at(&elf, 32).unwrap() as usize;
        let ph_end = phoff + (phnum as usize) * (PHDR_SIZE as usize);
        let note_off = elf.len() + PHDR_SIZE as usize;
        // Splice a new PT_NOTE phdr after existing phdrs and append the note payload at EOF.
        elf.splice(ph_end..ph_end, [0u8; PHDR_SIZE as usize]);
        elf[56..58].copy_from_slice(&(phnum + 1).to_le_bytes());
        let mut note = Vec::new();
        append_note(&mut note, NT_GNU_BUILD_ID, b"GNU\0", build_id);
        assert_eq!(elf.len(), note_off);
        elf.extend_from_slice(&note);
        // Shift entry past the spliced phdr and widen PT_LOAD[0] to cover the appended note.
        let entry = u64_at(&elf, 24).unwrap() + PHDR_SIZE;
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        let total = elf.len() as u64;
        elf[phoff + 32..phoff + 40].copy_from_slice(&total.to_le_bytes());
        elf[phoff + 40..phoff + 48].copy_from_slice(&total.to_le_bytes());
        let mut ph = [0u8; PHDR_SIZE as usize];
        ph[0..4].copy_from_slice(&PT_NOTE.to_le_bytes());
        ph[4..8].copy_from_slice(&PF_R.to_le_bytes());
        ph[8..16].copy_from_slice(&(note_off as u64).to_le_bytes());
        ph[16..24].copy_from_slice(&(0x400000 + note_off as u64).to_le_bytes());
        ph[32..40].copy_from_slice(&(note.len() as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(note.len() as u64).to_le_bytes());
        ph[48..56].copy_from_slice(&4u64.to_le_bytes());
        elf[ph_end..ph_end + PHDR_SIZE as usize].copy_from_slice(&ph);
        elf
    }

    #[test]
    fn gnu_build_id_extracts_note_and_rejects_malformed() {
        let want = [0xab; 20];
        let mut notes = Vec::new();
        // Leading unrelated note (NT_GO_BUILDID) followed by NT_GNU_BUILD_ID.
        append_note(&mut notes, NT_GO_BUILDID, b"Go\0", b"ab");
        append_note(&mut notes, NT_GNU_BUILD_ID, b"GNU\0", &want);
        assert_eq!(gnu_build_id(&notes), Some(want.as_slice()));

        // Malformed cases: truncated, zero-length, oversized (> 64), overflowing sizes.
        assert_eq!(gnu_build_id(&notes[..notes.len() - 1]), None);
        let mut empty = Vec::new();
        append_note(&mut empty, NT_GNU_BUILD_ID, b"GNU\0", &[]);
        assert_eq!(gnu_build_id(&empty), None);
        let mut huge = Vec::new();
        append_note(&mut huge, NT_GNU_BUILD_ID, b"GNU\0", &[1u8; 65]);
        assert_eq!(gnu_build_id(&huge), None);
        let mut overflow = Vec::new();
        overflow.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow.extend_from_slice(&20u32.to_le_bytes());
        overflow.extend_from_slice(&NT_GNU_BUILD_ID.to_le_bytes());
        assert_eq!(gnu_build_id(&overflow), None);
    }

    #[test]
    fn interpreter_places_at_canonical_slot_across_stack_limits() {
        use crate::mm::{CANONICAL_LIB_END, CANONICAL_LIB_START};

        let code = 0xd503201fu32.to_le_bytes();
        let main = with_interp(tiny_elf(ET_DYN, &code), b"/lib/ld.so");
        let ld = with_gnu_build_id(tiny_elf(ET_DYN, &code), &[0x42; 20]);

        let load_with_stack = |stack_limit: u64| {
            let mut mm = Mm::new();
            let args = Args {
                argv: &[b"prog".to_vec()],
                envp: &[],
                execfn: b"prog",
                ids: [0; 4],
                secure: false,
                stack_limit,
                arg_limit: arg_limit(stack_limit),
            };
            let image = load(&mut mm, &exe(&main), &args, &mut |_| Ok(exe(&ld))).unwrap();
            assert!(!image.doomed);
            image.interp.unwrap().1
        };

        // Different RLIMIT_STACK values (8 MiB vs 64 MiB) shift mmap_top, yet the interpreter
        // must land at the exact same 2 MiB-aligned canonical slot in [96 TiB, 126 TiB).
        let base_8m = load_with_stack(STACK_SIZE);
        let base_64m = load_with_stack(64 << 20);
        assert_eq!(base_8m, base_64m);
        assert!((CANONICAL_LIB_START..CANONICAL_LIB_END).contains(&base_8m));
        assert_eq!(base_8m % (2 << 20), 0);

        // Unlimited stack drops mmap_top below 96 TiB: must fall back cleanly to find_free.
        let base_unlim = load_with_stack(u64::MAX);
        assert!(base_unlim < CANONICAL_LIB_START);
        assert_ne!(base_unlim, 0);
    }

    /// Builds an ELF with two small `PT_LOAD` segments (code at `0x400000` and a second 1-page
    /// zero-filled segment at `second_vaddr`), giving a large virtual span with only 8 KiB mapped.
    fn two_segment_elf(e_type: u16, code: &[u8], second_vaddr: u64) -> Vec<u8> {
        let mut f = tiny_elf(e_type, &[]);
        f.truncate(64 + 56);
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        let code_at = 64 + 2 * 56;
        f[24..32].copy_from_slice(&(0x400000 + code_at as u64).to_le_bytes());
        let size = (code_at + code.len()) as u64;
        f[64 + 32..64 + 40].copy_from_slice(&size.to_le_bytes());
        f[64 + 40..64 + 48].copy_from_slice(&size.to_le_bytes());
        let mut bss = vec![0u8; 56];
        bss[..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bss[4..8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        bss[16..24].copy_from_slice(&second_vaddr.to_le_bytes());
        bss[40..48].copy_from_slice(&PAGE_SIZE.to_le_bytes());
        f.extend_from_slice(&bss);
        f.extend_from_slice(code);
        f
    }

    #[test]
    fn direct_arena_falls_back_when_et_dyn_or_interp_exceeds_arena() {
        use crate::direct_arena::{ET_DYN_BASE_DIRECT, STACK_TOP_DIRECT};

        let code = 0xd503201fu32.to_le_bytes();
        let args = Args {
            argv: &[b"prog".to_vec()],
            envp: &[],
            execfn: b"/bin/prog",
            ids: [0; 4],
            secure: false,
            stack_limit: STACK_SIZE,
            arg_limit: arg_limit(STACK_SIZE),
        };

        // 1. Small ET_DYN binary fits inside Direct Arena.
        let small = exe(&tiny_elf(ET_DYN, &code));
        let prep_small = prepare(&small, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(fits_direct_arena(&prep_small));
        let mut mm = Mm::new();
        let img = load_prepared(&mut mm, &prep_small, &args, true).unwrap();
        assert!(!img.doomed);
        if crate::direct_arena::host_page_eligible() {
            assert_eq!(mm.stack_top(), STACK_TOP_DIRECT);
            assert_eq!(img.main.0, ET_DYN_BASE_DIRECT);
        }

        // 2. ET_DYN with high base beyond STACK_TOP_DIRECT - STACK_SIZE falls back to 47-bit layout.
        let mut high_base_bytes = tiny_elf(ET_DYN, &code);
        high_base_bytes[24..32].copy_from_slice(&(STACK_TOP_DIRECT + 0x78).to_le_bytes());
        high_base_bytes[64 + 16..64 + 24].copy_from_slice(&STACK_TOP_DIRECT.to_le_bytes());
        let high_base = exe(&high_base_bytes);
        let prep_high = prepare(&high_base, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(!fits_direct_arena(&prep_high));
        let mut mm = Mm::new();
        let img = load_prepared(&mut mm, &prep_high, &args, true).unwrap();
        assert!(!img.doomed);
        assert_eq!(mm.stack_top(), STACK_TOP);
        assert_eq!(img.main.0, ET_DYN_BASE);
        assert!(img.sp > STACK_TOP_DIRECT);

        // 3. ET_DYN with low base (0x400000 <= ET_DYN_BASE_DIRECT) whose shifted end exceeds
        //    STACK_TOP_DIRECT - STACK_SIZE (2 GiB + 31 GiB > 32 GiB - 8 MiB) falls back cleanly.
        let huge_span = exe(&two_segment_elf(ET_DYN, &code, 31 << 30));
        let prep_huge = prepare(&huge_span, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(!fits_direct_arena(&prep_huge));
        let mut mm = Mm::new();
        let img = load_prepared(&mut mm, &prep_huge, &args, true).unwrap();
        assert!(!img.doomed);
        assert_eq!(mm.stack_top(), STACK_TOP);
        assert_eq!(img.main.0, ET_DYN_BASE);

        // 4. Small ET_DYN with a fixed-address ET_EXEC interpreter above STACK_TOP_DIRECT - STACK_SIZE
        //    falls back cleanly.
        let with_ld = exe(&with_interp(tiny_elf(ET_DYN, &code), b"/lib/ld.so"));
        let mut high_exec_ld = tiny_elf(ET_EXEC, &code);
        high_exec_ld[24..32].copy_from_slice(&(STACK_TOP_DIRECT + 0x78).to_le_bytes());
        high_exec_ld[64 + 16..64 + 24].copy_from_slice(&STACK_TOP_DIRECT.to_le_bytes());
        let prep_exec_interp =
            prepare(&with_ld, &mut |_, _| Ok(exe(&high_exec_ld)), &mut 0).unwrap();
        assert!(!fits_direct_arena(&prep_exec_interp));
        let mut mm = Mm::new();
        let img = load_prepared(&mut mm, &prep_exec_interp, &args, true).unwrap();
        assert!(!img.doomed);
        assert_eq!(mm.stack_top(), STACK_TOP);

        // 5. Small ET_DYN with an oversized ET_DYN interpreter (span > STACK_TOP_DIRECT - STACK_SIZE)
        //    falls back cleanly.
        let huge_dyn_ld = two_segment_elf(ET_DYN, &code, STACK_TOP_DIRECT);
        let prep_dyn_interp = prepare(&with_ld, &mut |_, _| Ok(exe(&huge_dyn_ld)), &mut 0).unwrap();
        assert!(!fits_direct_arena(&prep_dyn_interp));
        let mut mm = Mm::new();
        let img = load_prepared(&mut mm, &prep_dyn_interp, &args, true).unwrap();
        assert!(!img.doomed);
        assert_eq!(mm.stack_top(), STACK_TOP);
    }

    #[test]
    fn plan_native_validates_16k_host_page_compatibility() {
        let code = 0xd503201fu32.to_le_bytes();
        let page16k = 16384u64;

        // 1. Standard 64 KiB-separated RX + RW ELF (like Alpine/Debian AArch64 binaries) succeeds
        //    on both 4 KiB and 16 KiB hosts with 16 KiB-aligned main_start / main_end.
        let good64k = exe(&two_segment_elf(ET_DYN, &code, 0x410000));
        let prep_good = prepare(&good64k, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        let plan4 = prep_good.plan_native_with_page_size(PAGE_SIZE).unwrap();
        let plan16 = prep_good.plan_native_with_page_size(page16k).unwrap();
        assert_eq!(plan4.main_start, crate::native::ET_DYN_BASE);
        assert_eq!(plan16.main_start, crate::native::ET_DYN_BASE);
        assert_eq!(plan16.main_end % page16k, 0);

        // 2. 4 KiB-separated RX (0x400000) + RW (0x401000) shares the same 16 KiB page with
        //    different protections: allowed on 4 KiB host, rejected on 16 KiB host for DBT fallback.
        let shared16k = exe(&two_segment_elf(ET_DYN, &code, 0x401000));
        let prep_shared = prepare(&shared16k, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_shared.plan_native_with_page_size(PAGE_SIZE).is_ok());
        assert!(prep_shared.plan_native_with_page_size(page16k).is_err());

        // 3. Segment with (vaddr ^ offset) % 4096 == 0 but % 16384 != 0: allowed on 4 KiB host,
        //    rejected on 16 KiB host.
        let mut mis16k_bytes = two_segment_elf(ET_DYN, &code, 0x411000);
        // Second PT_LOAD starts at phdr index 1 (offset 64 + 56): set filesz=4, offset=0x0
        // so (0x411000 ^ 0) & 0x3fff == 0x1000 != 0.
        mis16k_bytes[64 + 56 + 32..64 + 56 + 40].copy_from_slice(&4u64.to_le_bytes());
        let mis16k = exe(&mis16k_bytes);
        let prep_mis = prepare(&mis16k, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_mis.plan_native_with_page_size(PAGE_SIZE).is_ok());
        assert!(prep_mis.plan_native_with_page_size(page16k).is_err());

        // 4. PT_GNU_RELRO ending on a 4 KiB (non-16 KiB) boundary is rejected on 16 KiB host
        //    while accepted when ending on a 16 KiB boundary.
        let make_relro_elf = |relro_end: u64| {
            let mut f = two_segment_elf(ET_DYN, &code, 0x410000);
            let mut relro = vec![0u8; 56];
            relro[..4].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());
            relro[4..8].copy_from_slice(&PF_R.to_le_bytes());
            relro[16..24].copy_from_slice(&0x410000u64.to_le_bytes());
            let relro_len = relro_end - 0x410000;
            relro[32..40].copy_from_slice(&relro_len.to_le_bytes());
            relro[40..48].copy_from_slice(&relro_len.to_le_bytes());
            // Insert PT_GNU_RELRO header right after the 2 PT_LOAD headers and shift code.
            let old_code = f[64 + 2 * 56..].to_vec();
            f.truncate(64 + 2 * 56);
            f.extend_from_slice(&relro);
            f.extend_from_slice(&old_code);
            f[56..58].copy_from_slice(&3u16.to_le_bytes());
            let new_code_at = 64 + 3 * 56;
            f[24..32].copy_from_slice(&(0x400000 + new_code_at as u64).to_le_bytes());
            let new_size = (new_code_at + old_code.len()) as u64;
            f[64 + 32..64 + 40].copy_from_slice(&new_size.to_le_bytes());
            f[64 + 40..64 + 48].copy_from_slice(&new_size.to_le_bytes());
            f
        };
        let bad_relro = exe(&make_relro_elf(0x411000));
        let prep_bad_relro = prepare(&bad_relro, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_bad_relro.plan_native_with_page_size(PAGE_SIZE).is_ok());
        assert!(prep_bad_relro.plan_native_with_page_size(page16k).is_err());

        let good_relro = exe(&make_relro_elf(0x414000));
        let prep_good_relro = prepare(&good_relro, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_good_relro.plan_native_with_page_size(page16k).is_ok());

        // 5. Compatible main ELF with a 4 KiB-only PT_INTERP is also rejected on 16 KiB host.
        let with_ld = exe(&with_interp(
            two_segment_elf(ET_DYN, &code, 0x410000),
            b"/lib/ld.so",
        ));
        let bad_ld = two_segment_elf(ET_DYN, &code, 0x401000);
        let prep_bad_ld = prepare(&with_ld, &mut |_, _| Ok(exe(&bad_ld)), &mut 0).unwrap();
        assert!(prep_bad_ld.plan_native_with_page_size(PAGE_SIZE).is_ok());
        assert!(prep_bad_ld.plan_native_with_page_size(page16k).is_err());

        // 6. PT_GNU_RELRO whose relro_start is misaligned INSIDE a segment (so rounding down to
        //    16 KiB would mprotect preceding writable data RO) is rejected on 16 KiB host, while
        //    a standard AArch64 layout where relro_start == PT_LOAD.vaddr and relro_end is 16 KiB
        //    aligned is accepted.
        let make_relro_range_elf = |load_vaddr: u64, load_len: u64, relro_start: u64, relro_len: u64| {
            let mut f = two_segment_elf(ET_DYN, &code, load_vaddr);
            // Update second PT_LOAD memsz.
            f[64 + 56 + 40..64 + 56 + 48].copy_from_slice(&load_len.to_le_bytes());
            let mut relro = vec![0u8; 56];
            relro[..4].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());
            relro[4..8].copy_from_slice(&PF_R.to_le_bytes());
            relro[16..24].copy_from_slice(&relro_start.to_le_bytes());
            relro[32..40].copy_from_slice(&relro_len.to_le_bytes());
            relro[40..48].copy_from_slice(&relro_len.to_le_bytes());
            let old_code = f[64 + 2 * 56..].to_vec();
            f.truncate(64 + 2 * 56);
            f.extend_from_slice(&relro);
            f.extend_from_slice(&old_code);
            f[56..58].copy_from_slice(&3u16.to_le_bytes());
            let new_code_at = 64 + 3 * 56;
            f[24..32].copy_from_slice(&(0x400000 + new_code_at as u64).to_le_bytes());
            let new_size = (new_code_at + old_code.len()) as u64;
            f[64 + 32..64 + 40].copy_from_slice(&new_size.to_le_bytes());
            f[64 + 40..64 + 48].copy_from_slice(&new_size.to_le_bytes());
            f
        };
        let bad_relro_start = exe(&make_relro_range_elf(0x410000, 0x5000, 0x411000, 0x3000));
        let prep_bad_rs =
            prepare(&bad_relro_start, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_bad_rs.plan_native_with_page_size(PAGE_SIZE).is_ok());
        assert!(prep_bad_rs.plan_native_with_page_size(page16k).is_err());

        // Standard ELF RELRO starting at PT_LOAD.vaddr (0x41f8e0) and ending at 16 KiB (0x420000).
        let std_relro = exe(&make_relro_range_elf(0x41f8e0, 0xc90, 0x41f8e0, 0x720));
        let prep_std_relro = prepare(&std_relro, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_std_relro.plan_native_with_page_size(page16k).is_ok());

        // 7. PT_GNU_RELRO p_vaddr + p_memsz overflow is rejected on all page sizes.
        let overflow_relro = exe(&make_relro_range_elf(0x410000, 0x4000, u64::MAX - 0x10, 0x100));
        let prep_ov = prepare(&overflow_relro, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_ov.plan_native_with_page_size(PAGE_SIZE).is_err());
        assert!(prep_ov.plan_native_with_page_size(page16k).is_err());

        // 8. Overlapping same-prot segments that guest.c cannot preserve (e.g. second starts
        //    inside first) are rejected.
        let mut same_prot_overlap = two_segment_elf(ET_DYN, &code, 0x400000);
        // Set both PT_LOAD segments to PF_R | PF_X and overlapping at 0x400000..0x401000.
        same_prot_overlap[64 + 56 + 4..64 + 56 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        let overlap_exe = exe(&same_prot_overlap);
        let prep_overlap = prepare(&overlap_exe, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_overlap.plan_native_with_page_size(PAGE_SIZE).is_err());
        assert!(prep_overlap.plan_native_with_page_size(page16k).is_err());

        // 9. ET_EXEC interpreter overlapping main executable is rejected.
        let main_exec = exe(&with_interp(tiny_elf(ET_EXEC, &code), b"/lib/ld.so"));
        let overlapping_exec_ld = tiny_elf(ET_EXEC, &code);
        let prep_exec_ov =
            prepare(&main_exec, &mut |_, _| Ok(exe(&overlapping_exec_ld)), &mut 0).unwrap();
        assert!(prep_exec_ov.plan_native_with_page_size(PAGE_SIZE).is_err());

        // 10. Main ELF extending past MMAP_FLOOR (64 GiB) is rejected so brk stays valid.
        let past_floor = exe(&two_segment_elf(
            ET_EXEC,
            &code,
            crate::native::MMAP_FLOOR,
        ));
        let prep_past_floor =
            prepare(&past_floor, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_past_floor.plan_native_with_page_size(PAGE_SIZE).is_err());

        // 11. Overflowing entry point (main_bias + entry) is rejected instead of wrapping.
        let mut bad_entry = tiny_elf(ET_DYN, &code);
        bad_entry[24..32].copy_from_slice(&(u64::MAX - 0x10).to_le_bytes());
        let bad_entry_exe = exe(&bad_entry);
        let prep_bad_entry =
            prepare(&bad_entry_exe, &mut |_, _| Err(Errno::ENOENT), &mut 0).unwrap();
        assert!(prep_bad_entry.plan_native_with_page_size(PAGE_SIZE).is_err());
    }
}
