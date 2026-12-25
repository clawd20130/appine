//! The render node's PRIME and dma-buf ABI end to end: `tests/guest/prime.c`, built statically
//! with `musl-gcc`, runs on Tier 0 and Tier 1 in an empty store against a fake renderer passed to
//! [`Machine::start_with_devices`], once with the renderer's dma-buf switch off ("prime off") and
//! once with it on ("prime on"). The fake counts what it still holds, so a run that leaks a
//! resource or a buffer past the guest's exit fails.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::any::Any;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use appine_kernel::errno::Errno;
use appine_kernel::gpu::{
    BLOB_MAPPABLE, BLOB_SHAREABLE, Blob, Context, Mapping, Renderer, Resource, SharedBuffer,
};
use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TIERS: [Tier; 2] = [Tier::Interpreter, Tier::Dbt];

// ---- The fake renderer ----

/// What the fake host still holds.
#[derive(Default)]
struct Live {
    resources: AtomicUsize,
    buffers: AtomicUsize,
}

/// Anonymous host memory standing in for a mapped host allocation.
struct Memory {
    base: NonNull<u8>,
    len: usize,
}
// SAFETY: the memory is only reached through `base`, by the kernel's mappings.
unsafe impl Send for Memory {}
unsafe impl Sync for Memory {}
// SAFETY: page-aligned anonymous memory of `len` bytes, unmapped only on drop.
unsafe impl Mapping for Memory {
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    fn size(&self) -> usize {
        self.len
    }
}
impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: mapped by appine_hal::map_anonymous in `FakeContext::create`.
        unsafe { appine_hal::unmap(self.base, self.len) };
    }
}

struct FakeResource(Arc<Live>);
impl Resource for FakeResource {}
impl Drop for FakeResource {
    fn drop(&mut self) {
        self.0.resources.fetch_sub(1, Ordering::SeqCst);
    }
}

struct FakeBuffer {
    size: u64,
    memory: Option<Arc<Memory>>,
    live: Arc<Live>,
}
impl SharedBuffer for FakeBuffer {
    fn size(&self) -> u64 {
        self.size
    }
    fn mapping(&self) -> Option<Arc<dyn Mapping>> {
        self.memory.clone().map(|m| m as Arc<dyn Mapping>)
    }
}
impl Drop for FakeBuffer {
    fn drop(&mut self) {
        self.live.buffers.fetch_sub(1, Ordering::SeqCst);
    }
}

struct FakeContext(Arc<Live>);

impl FakeContext {
    fn resource(&self) -> Arc<dyn Resource> {
        self.0.resources.fetch_add(1, Ordering::SeqCst);
        Arc::new(FakeResource(self.0.clone()))
    }
}

impl Context for FakeContext {
    fn create(&self, _id: u32, _blob: u64, size: u64, flags: u32) -> Result<Blob, Errno> {
        let memory = (flags & BLOB_MAPPABLE != 0).then(|| {
            let len = size as usize;
            let base = appine_hal::map_anonymous(len, false).map_err(Errno)?;
            Ok(Arc::new(Memory { base, len }))
        });
        let memory = memory.transpose()?;
        let shared = (flags & BLOB_SHAREABLE != 0).then(|| {
            self.0.buffers.fetch_add(1, Ordering::SeqCst);
            Arc::new(FakeBuffer {
                size,
                memory: memory.clone(),
                live: self.0.clone(),
            }) as Arc<dyn SharedBuffer>
        });
        Ok(Blob {
            resource: self.resource(),
            mapping: memory.map(|m| m as Arc<dyn Mapping>),
            shared,
        })
    }

    fn import(&self, _id: u32, buffer: &Arc<dyn SharedBuffer>) -> Result<Arc<dyn Resource>, Errno> {
        let buffer: &dyn Any = &**buffer;
        buffer.downcast_ref::<FakeBuffer>().ok_or(Errno::EINVAL)?;
        Ok(self.resource())
    }

    /// Every submission completes at once: its fence is readable.
    fn submit(
        &self,
        _ring: u32,
        _command: &[u8],
        fence: bool,
        _buffers: Vec<Arc<dyn Resource>>,
    ) -> Result<Option<OwnedFd>, Errno> {
        if !fence {
            return Ok(None);
        }
        let (read, write) = appine_hal::pipe_nonblock().map_err(Errno)?;
        appine_hal::write(write.as_raw_fd(), b"1").map_err(Errno)?;
        Ok(Some(read))
    }
}

struct FakeRenderer {
    dmabuf: bool,
    live: Arc<Live>,
}

impl Renderer for FakeRenderer {
    fn capset(&self) -> &[u8] {
        &[]
    }
    fn open(&self) -> Result<Arc<dyn Context>, Errno> {
        Ok(Arc::new(FakeContext(self.live.clone())))
    }
    fn dmabuf(&self) -> bool {
        self.dmabuf
    }
}

// ---- Guest plumbing (as in audio.rs) ----

fn output(name: &str) -> (PathBuf, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let tmp = dir.join(format!("gpu-{name}.{}.{n}", std::process::id()));
    (dir.join(format!("gpu-{name}")), tmp)
}

fn prime_guest() -> Option<&'static [u8]> {
    static BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BYTES
        .get_or_init(|| {
            let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guest/prime.c");
            let (out, tmp) = output("prime");
            let status = Command::new("musl-gcc")
                .args(["-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&tmp)
                .arg(&src)
                .status();
            let Ok(status) = status else {
                assert!(
                    std::env::var_os("APPINE_REQUIRE_MUSL").is_none_or(|v| v != "1"),
                    "musl-gcc not found; install musl-tools"
                );
                eprintln!("skipping prime: musl-gcc not found");
                return None;
            };
            assert!(status.success(), "compiling {} failed", src.display());
            std::fs::rename(&tmp, &out).unwrap();
            Some(std::fs::read(out).unwrap())
        })
        .as_deref()
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_empty_store(tag: &str) -> TempDir {
    let (_, empty_dir) = output(&format!("{tag}-empty"));
    let (_, tar_path) = output(&format!("{tag}-empty.tar.gz"));
    let (_, store) = output(&format!("{tag}-store"));
    std::fs::create_dir_all(&empty_dir).unwrap();
    let tar = Command::new("tar")
        .arg("-czf")
        .arg(&tar_path)
        .arg("-C")
        .arg(&empty_dir)
        .arg(".")
        .status()
        .expect("tar failed");
    assert!(tar.success(), "creating empty rootfs tarball failed");
    appine_kernel::import_rootfs(&store, &tar_path).unwrap();
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_file(&tar_path);
    TempDir(store)
}

fn read_console_all(machine: &Machine, id: u32) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match machine.read_console(id, &mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => panic!("read_console failed: {e:?}"),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs `/prime <mode>` with the fake renderer's switch at `dmabuf` and checks that it passed and
/// that the renderer holds nothing once the machine is gone.
fn run_prime(mode: &str, dmabuf: bool) {
    let Some(bytes) = prime_guest() else {
        return;
    };
    for tier in TIERS {
        let store = make_empty_store(&format!("prime-{mode}-{tier:?}"));
        appine_kernel::write_file(&store.0, "/prime", bytes, 0o755, true, 0, 0).unwrap();
        let options = MachineOptions {
            tier,
            native_guest: None,
            rootfs: Some(store.0.clone()),
            memory_limit: None,
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        };
        let live = Arc::new(Live::default());
        let renderer: Arc<dyn Renderer> = Arc::new(FakeRenderer {
            dmabuf,
            live: live.clone(),
        });
        let machine = Machine::start_with_devices(&options, Some(renderer), None, None).unwrap();
        let console = machine.open_console(24, 120).unwrap();
        let argv = [b"prime".to_vec(), mode.as_bytes().to_vec()];
        let env = [PATH.as_bytes().to_vec()];
        let pid = machine
            .spawn(b"/prime", &argv, &env, Stdio::Console(console))
            .unwrap();
        let text = read_console_all(&machine, console);
        let status = machine.wait(pid);
        let kills = machine.take_kills();
        let _ = machine.close_console(console);
        drop(machine);

        assert!(kills.is_empty(), "tier {tier:?}: kills {kills:?}\n{text}");
        assert_eq!(status, ExitStatus::Exited(0), "tier {tier:?}:\n{text}");
        assert!(
            text.ends_with("all ok\r\n") || text.ends_with("all ok\n"),
            "tier {tier:?}:\n{text}"
        );
        assert_eq!(live.resources.load(Ordering::SeqCst), 0, "tier {tier:?}");
        assert_eq!(live.buffers.load(Ordering::SeqCst), 0, "tier {tier:?}");
    }
}

#[test]
fn prime_is_absent_with_the_dmabuf_switch_off() {
    run_prime("off", false);
}

#[test]
fn prime_and_dma_bufs_with_the_dmabuf_switch_on() {
    run_prime("on", true);
}
