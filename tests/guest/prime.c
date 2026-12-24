// The render node's PRIME and dma-buf ABI as Mesa's Venus driver
// (vn_renderer_virtgpu.c) and its WSI use it, checked from a guest process.
// hosts/cli/tests/gpu.rs runs it against a fake renderer: "prime off" expects
// the render node without dma-bufs (the default), "prime on" the dma-buf switch
// on. Prints "all ok" when every check passed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct drm_get_cap {
    uint64_t capability, value;
};
struct drm_virtgpu_context_set_param {
    uint64_t param, value;
};
struct drm_virtgpu_context_init {
    uint32_t num_params, pad;
    uint64_t ctx_set_params;
};
struct drm_virtgpu_resource_create_blob {
    uint32_t blob_mem, blob_flags, bo_handle, res_handle;
    uint64_t size;
    uint32_t pad, cmd_size;
    uint64_t cmd, blob_id;
};
struct drm_virtgpu_map {
    uint64_t offset;
    uint32_t handle, pad;
};
struct drm_virtgpu_resource_info {
    uint32_t bo_handle, res_handle, size, blob_mem;
};
struct drm_virtgpu_execbuffer {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t fence_fd;
    uint32_t ring_idx, syncobj_stride, num_in_syncobjs, num_out_syncobjs;
    uint64_t in_syncobjs, out_syncobjs;
};
struct drm_prime_handle {
    uint32_t handle, flags;
    int32_t fd;
};
struct drm_gem_close {
    uint32_t handle, pad;
};
struct dma_buf_sync_file {
    uint32_t flags;
    int32_t fd;
};
struct sync_file_info {
    char name[32];
    int32_t status;
    uint32_t flags, num_fences, pad;
    uint64_t sync_fence_info;
};

#define DRM_IOCTL_GET_CAP 0xc010640cu
#define DRM_IOCTL_GEM_CLOSE 0x40086409u
#define DRM_IOCTL_PRIME_HANDLE_TO_FD 0xc00c642du
#define DRM_IOCTL_PRIME_FD_TO_HANDLE 0xc00c642eu
#define DRM_IOCTL_VIRTGPU_MAP 0xc0106441u
#define DRM_IOCTL_VIRTGPU_EXECBUFFER 0xc0406442u
#define DRM_IOCTL_VIRTGPU_RESOURCE_INFO 0xc0106445u
#define DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB 0xc030644au
#define DRM_IOCTL_VIRTGPU_CONTEXT_INIT 0xc010644bu
#define DMA_BUF_IOCTL_SYNC 0x40086200u
#define DMA_BUF_IOCTL_EXPORT_SYNC_FILE 0xc0086202u
#define DMA_BUF_IOCTL_IMPORT_SYNC_FILE 0x40086203u
#define SYNC_IOC_FILE_INFO 0xc0383e04u
#define DRM_CAP_PRIME 5
#define DRM_RDWR O_RDWR
#define DRM_CLOEXEC O_CLOEXEC
#define MAPPABLE 1u
#define SHAREABLE 2u
#define SIZE 65536

static int failures;
#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            printf("FAIL %s:%d: %s (errno %d)\n", __FILE__, __LINE__, #cond, errno); \
            failures++;                                                   \
        }                                                                 \
    } while (0)

static int open_render(void) {
    int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    struct drm_virtgpu_context_set_param venus = {.param = 1, .value = 4};
    struct drm_virtgpu_context_init init = {.num_params = 1, .ctx_set_params = (uintptr_t)&venus};
    CHECK(fd >= 0 && ioctl(fd, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init) == 0);
    return fd;
}

static int64_t get_cap(int fd, uint64_t cap) {
    struct drm_get_cap req = {.capability = cap};
    return ioctl(fd, DRM_IOCTL_GET_CAP, &req) ? -1 : (int64_t)req.value;
}

// A host-3D blob's GEM handle, or 0 with errno set.
static uint32_t create(int fd, uint32_t flags) {
    struct drm_virtgpu_resource_create_blob req = {
        .blob_mem = 2, .blob_flags = flags, .size = SIZE, .blob_id = 1};
    return ioctl(fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &req) ? 0 : req.bo_handle;
}

static int export(int fd, uint32_t handle, uint32_t flags) {
    struct drm_prime_handle req = {.handle = handle, .flags = flags, .fd = -1};
    return ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &req) ? -1 : req.fd;
}

static uint32_t import(int fd, int dmabuf) {
    struct drm_prime_handle req = {.fd = dmabuf};
    return ioctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &req) ? 0 : req.handle;
}

static struct drm_virtgpu_resource_info info(int fd, uint32_t handle) {
    struct drm_virtgpu_resource_info req = {.bo_handle = handle};
    CHECK(ioctl(fd, DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &req) == 0);
    return req;
}

static uint8_t *map_gem(int fd, uint32_t handle) {
    struct drm_virtgpu_map req = {.handle = handle};
    if (ioctl(fd, DRM_IOCTL_VIRTGPU_MAP, &req))
        return MAP_FAILED;
    return mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)req.offset);
}

static int gem_close(int fd, uint32_t handle) {
    struct drm_gem_close req = {.handle = handle};
    return ioctl(fd, DRM_IOCTL_GEM_CLOSE, &req);
}

static int fence(int fd) {
    struct drm_virtgpu_execbuffer req = {.flags = 2, .fence_fd = -1};
    return ioctl(fd, DRM_IOCTL_VIRTGPU_EXECBUFFER, &req) ? -1 : req.fence_fd;
}

static void off(void) {
    int r = open_render();
    CHECK(get_cap(r, DRM_CAP_PRIME) == 0);
    CHECK(create(r, SHAREABLE) == 0 && errno == EINVAL);
    CHECK(create(r, MAPPABLE | SHAREABLE) == 0 && errno == EINVAL);
    uint32_t h = create(r, MAPPABLE);
    CHECK(h != 0);
    CHECK(export(r, h, DRM_CLOEXEC | DRM_RDWR) == -1 && errno == ENOTTY);
    CHECK(import(r, r) == 0 && errno == ENOTTY);
    int f = fence(r);
    struct sync_file_info sfi = {0};
    CHECK(f >= 0 && ioctl(f, SYNC_IOC_FILE_INFO, &sfi) == -1 && errno == ENOTTY);
    close(f);
    close(r);
}

static void send_fd(int sock, int fd, ino_t ino) {
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {.iov_base = &ino, .iov_len = sizeof(ino)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    CHECK(sendmsg(sock, &msg, 0) == sizeof(ino));
}

// The receiving process: the same buffer, imported into its own render node.
static int child(int sock) {
    ino_t ino = 0;
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {.iov_base = &ino, .iov_len = sizeof(ino)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
    CHECK(recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) == sizeof(ino));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    int fd = -1;
    if (c && c->cmsg_type == SCM_RIGHTS)
        memcpy(&fd, CMSG_DATA(c), sizeof(int));
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_ino == ino && st.st_size == SIZE);
    int r = open_render();
    uint32_t h = import(r, fd);
    CHECK(h != 0 && info(r, h).size == SIZE);
    uint8_t *mem = map_gem(r, h);
    CHECK(mem != MAP_FAILED && mem[SIZE - 1] == 7);
    return failures != 0;
}

static void on(void) {
    int r = open_render();
    CHECK(get_cap(r, DRM_CAP_PRIME) == 3);
    for (uint32_t flags = 4; flags < 8; flags++)
        CHECK(create(r, flags) == 0 && errno == EINVAL);
    uint32_t h = create(r, MAPPABLE | SHAREABLE);
    CHECK(h != 0);
    uint8_t *gem = map_gem(r, h);
    CHECK(gem != MAP_FAILED);
    memset(gem, 0x5a, SIZE);
    gem[SIZE - 1] = 7;

    // vn_renderer_virtgpu.c exports with DRM_CLOEXEC | DRM_RDWR for a mappable blob.
    int fd = export(r, h, DRM_CLOEXEC | DRM_RDWR);
    struct stat st;
    CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) && fstat(fd, &st) == 0 && st.st_size == SIZE);
    CHECK(lseek(fd, 0, SEEK_END) == SIZE && lseek(fd, 0, SEEK_SET) == 0);
    CHECK(lseek(fd, 0, SEEK_CUR) == -1 && errno == EINVAL);
    uint8_t *view = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(view != MAP_FAILED && view[0] == 0x5a && view[SIZE - 1] == 7);
    uint64_t sync = 1 | 2;
    CHECK(ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) == 0);
    sync |= 4;
    CHECK(ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) == 0);

    // virtgpu_bo_create_from_dma_buf: re-importing gives the same handle.
    CHECK(import(r, fd) == h);
    struct drm_virtgpu_resource_info i = info(r, h);
    CHECK(i.res_handle == h && i.size == SIZE && i.blob_mem == 2);
    int r2 = open_render();
    uint32_t h2 = import(r2, fd);
    CHECK(h2 != 0 && import(r2, fd) == h2 && info(r2, h2).size == SIZE);
    uint8_t *other = map_gem(r2, h2);
    CHECK(other != MAP_FAILED && other[SIZE - 1] == 7);

    // wsi_common_drm.c's implicit-sync probe and every acquire: export a sync
    // file, check it as sync_valid_fd does, and import one back.
    struct dma_buf_sync_file ex = {.flags = 3, .fd = -1};
    CHECK(ioctl(fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &ex) == 0 && ex.fd >= 0);
    struct sync_file_info sfi = {0};
    CHECK(ioctl(ex.fd, SYNC_IOC_FILE_INFO, &sfi) == 0 && sfi.status == 1 && sfi.num_fences == 1);
    struct pollfd p = {.fd = ex.fd, .events = POLLIN};
    CHECK(poll(&p, 1, 0) == 1);
    int f = fence(r);
    struct dma_buf_sync_file im = {.flags = 2, .fd = f};
    CHECK(f >= 0 && ioctl(fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &im) == 0);
    CHECK(ioctl(fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &(struct dma_buf_sync_file){.flags = 2, .fd = r}) == -1 &&
          errno == EINVAL);

    // Another process gets it over SCM_RIGHTS.
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        close(sv[0]);
        _exit(child(sv[1]));
    }
    send_fd(sv[0], fd, st.st_ino);
    int status = -1;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    // GEM_CLOSE leaves the dma-buf and the mappings; importing again makes a
    // new handle.
    CHECK(gem_close(r, h) == 0);
    CHECK(gem_close(r, h) == -1 && errno == ENOENT);
    CHECK(view[SIZE - 1] == 7 && gem[SIZE - 1] == 7);
    uint32_t again = import(r, fd);
    CHECK(again != 0 && again != h);

    // A shareable blob that is not mappable: it exports, but maps neither way.
    uint32_t dark = create(r, SHAREABLE);
    CHECK(dark != 0 && map_gem(r, dark) == MAP_FAILED && errno == EINVAL);
    int dfd = export(r, dark, DRM_CLOEXEC);
    CHECK(dfd >= 0 && mmap(NULL, SIZE, PROT_READ, MAP_SHARED, dfd, 0) == MAP_FAILED && errno == EINVAL);
    CHECK(export(r, 9999, 0) == -1 && errno == ENOENT);
    CHECK(export(r, dark, O_NONBLOCK) == -1 && errno == EINVAL);
    CHECK(import(r, r2) == 0 && errno == EINVAL);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2 || (strcmp(argv[1], "off") && strcmp(argv[1], "on"))) {
        printf("usage: prime off|on\n");
        return 2;
    }
    if (!strcmp(argv[1], "on"))
        on();
    else
        off();
    if (failures)
        return 1;
    printf("all ok\n");
    return 0;
}
