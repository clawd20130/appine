// Runs the Venus worker (worker.c) and its client (client.c) over a socket
// pair, with the decoder's entry points stubbed and fake AHBs. Checks the
// requests for guest dma-bufs: GPU_CREATE's blob flags, which reach the decoder only
// with the context's dma-buf switch on, and GPU_IMPORT, the only request that
// carries an fd (a socket holding an AHB).
#include "transport.h"
#include "probe.h"
#include "vkr_context.h"
#include "vkr_renderer.h"
#include <android/hardware_buffer.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

void appine_venus_worker(int fd);
int appine_gpu_open(int fd, int probe, int dmabuf, struct gpu_route *route);
int appine_gpu_reverse_allocator(int fd, const struct gpu_route *route);
int appine_gpu_create(int fd, uint32_t id, uint64_t blob, uint64_t size, uint32_t flags, int *type,
                      uint8_t uuid[16], uint32_t *index, uint64_t *allocation, int *handle);
int appine_gpu_import(int fd, uint32_t id, uint64_t size, int ahb);
int appine_gpu_submit(int fd, uint32_t ring, const uint8_t *cmd, size_t len, int *fence);
void appine_gpu_release(int fd, uint32_t resource);

static int failures;
#define EXPECT(cond)                                                                  \
    do {                                                                              \
        if (!(cond)) {                                                                \
            printf("CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
            failures++;                                                               \
        }                                                                             \
    } while (0)

// ---- Fake AHBs: a reference count. A socket carries the pointer; receiving
// it takes a reference, as the NDK's receive makes a new one.

struct AHardwareBuffer {
    int refs;
};
static int live_ahbs;

static AHardwareBuffer *new_ahb(void) {
    AHardwareBuffer *b = calloc(1, sizeof(*b));
    b->refs = 1;
    __atomic_add_fetch(&live_ahbs, 1, __ATOMIC_SEQ_CST);
    return b;
}
static int refs(AHardwareBuffer *b) {
    return __atomic_load_n(&b->refs, __ATOMIC_SEQ_CST);
}
void AHardwareBuffer_acquire(AHardwareBuffer *b) {
    __atomic_add_fetch(&b->refs, 1, __ATOMIC_SEQ_CST);
}
void AHardwareBuffer_release(AHardwareBuffer *b) {
    if (!__atomic_sub_fetch(&b->refs, 1, __ATOMIC_SEQ_CST)) {
        __atomic_sub_fetch(&live_ahbs, 1, __ATOMIC_SEQ_CST);
        free(b);
    }
}
int AHardwareBuffer_sendHandleToUnixSocket(const AHardwareBuffer *b, int socket) {
    return write(socket, &b, sizeof(b)) == sizeof(b) ? 0 : -EINVAL;
}
int AHardwareBuffer_recvHandleFromUnixSocket(int socket, AHardwareBuffer **out) {
    AHardwareBuffer *b;
    if (read(socket, &b, sizeof(b)) != sizeof(b))
        return -EINVAL;
    AHardwareBuffer_acquire(b);
    *out = b;
    return 0;
}
// Like appine_export_ahb (dmabuf_ahb.c).
static int export_ahb(AHardwareBuffer *b) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair))
        return -1;
    int result = AHardwareBuffer_sendHandleToUnixSocket(b, pair[0]);
    close(pair[0]);
    return result ? (close(pair[1]), -1) : pair[1];
}

// ---- The decoder's entry points, recording what the worker asked for.

static struct {
    int creates;
    uint32_t flags;
    int imports;
    uint32_t id;
    AHardwareBuffer *buffer;
    uint64_t size;
    int submits;
    size_t last_cmd_size;
    uint8_t last_cmd[24576];
} calls;
enum { REFUSED_ID = 13, MAX_RESOURCES = 8 };
static struct {
    uint32_t id;
    AHardwareBuffer *buffer;
} resources[MAX_RESOURCES];

size_t vkr_get_capset(void *capset, uint32_t flags) {
    (void)capset;
    (void)flags;
    return 0;
}
bool vkr_renderer_init(uint32_t flags, const struct vkr_renderer_callbacks *cbs) {
    (void)flags;
    (void)cbs;
    return true;
}
struct vkr_context *vkr_context_create(uint32_t ctx_id, vkr_renderer_retire_fence_callback_type cb, size_t debug_len,
                                       const char *debug_name) {
    (void)ctx_id;
    (void)cb;
    (void)debug_len;
    (void)debug_name;
    return calloc(1, sizeof(struct vkr_context));
}
void vkr_context_destroy(struct vkr_context *ctx) {
    free(ctx);
}
bool vkr_context_submit_fence(struct vkr_context *ctx, uint32_t flags, uint32_t ring_idx, uint64_t fence_id) {
    (void)ctx;
    (void)flags;
    (void)ring_idx;
    (void)fence_id;
    return true;
}
bool vkr_context_submit_cmd(struct vkr_context *ctx, const void *buffer, size_t size) {
    (void)ctx;
    calls.submits++;
    calls.last_cmd_size = size;
    if (buffer && size > 0 && size <= sizeof(calls.last_cmd))
        memcpy(calls.last_cmd, buffer, size);
    return true;
}
bool vkr_context_create_resource(struct vkr_context *ctx, uint32_t res_id, uint64_t blob_id, uint64_t blob_size,
                                 uint32_t blob_flags, struct virgl_context_blob *out_blob) {
    (void)ctx;
    (void)res_id;
    (void)blob_id;
    calls.creates++;
    calls.flags = blob_flags;
    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC))
        return false;
    close(pipe_fds[1]);
    *out_blob = (struct virgl_context_blob){
        .type = VIRGL_RESOURCE_FD_OPAQUE,
        .u.fd = pipe_fds[0],
        .vulkan_info = {.allocation_size = blob_size, .memory_type_index = 5, .device_uuid = {7}},
    };
    return true;
}
bool vkr_context_import_android_resource(struct vkr_context *ctx, uint32_t res_id, struct AHardwareBuffer *buffer,
                                         uint64_t size) {
    (void)ctx;
    calls.imports++;
    calls.id = res_id;
    calls.buffer = buffer;
    calls.size = size;
    for (int i = 0; res_id != REFUSED_ID && i < MAX_RESOURCES; i++) {
        if (!resources[i].buffer) {
            resources[i].id = res_id;
            resources[i].buffer = buffer;
            return true;
        }
    }
    AHardwareBuffer_release(buffer);
    return false;
}
void vkr_context_destroy_resource(struct vkr_context *ctx, uint32_t res_id) {
    (void)ctx;
    for (int i = 0; i < MAX_RESOURCES; i++) {
        if (resources[i].buffer && resources[i].id == res_id) {
            AHardwareBuffer_release(resources[i].buffer);
            resources[i].buffer = NULL;
        }
    }
}
bool appine_gpu_probe_forward(FILE *out, struct gpu_route *route) {
    (void)out;
    (void)route;
    return false;
}
bool appine_gpu_probe_reverse(FILE *out, struct gpu_route *route) {
    (void)out;
    (void)route;
    return false;
}
int __android_log_write(int prio, const char *tag, const char *text) {
    (void)prio;
    return fprintf(stderr, "%s: %s\n", tag, text);
}
int __android_log_print(int prio, const char *tag, const char *fmt, ...) {
    (void)prio;
    va_list va;
    va_start(va, fmt);
    fprintf(stderr, "%s: ", tag);
    int n = vfprintf(stderr, fmt, va);
    va_end(va);
    return n;
}

// ---- A worker on its own thread, as GpuService runs it.

struct connection {
    int fd;
    pthread_t thread;
};
static void *serve(void *fd) {
    appine_venus_worker((int)(intptr_t)fd);
    return NULL;
}
static struct connection connect_worker(void) {
    int pair[2];
    struct connection c = {.fd = -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return c;
    struct timeval timeout = {.tv_sec = 5};
    setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    if (pthread_create(&c.thread, NULL, serve, (void *)(intptr_t)pair[1])) {
        close(pair[0]);
        close(pair[1]);
        return c;
    }
    c.fd = pair[0];
    return c;
}
static void disconnect(struct connection *c) {
    close(c->fd);
    pthread_join(c->thread, NULL);
}
static bool send_request(int fd, const struct gpu_request *req, int attached);
// GPU_OPEN with this dmabuf value. appine_gpu_open sends only 0 or 1; the
// worker takes any value but 1 as off, as the decoder does.
static struct connection open_worker(uint32_t dmabuf) {
    struct connection c = connect_worker();
    struct gpu_route route;
    if (dmabuf <= 1) {
        EXPECT(c.fd >= 0 && appine_gpu_open(c.fd, 0, (int)dmabuf, &route) == 0);
    } else {
        struct gpu_request req = {.op = GPU_OPEN, .dmabuf = dmabuf};
        struct gpu_reply reply;
        EXPECT(c.fd >= 0 && send_request(c.fd, &req, -1) &&
               recv(c.fd, &reply, sizeof(reply), 0) == sizeof(reply) && !reply.error);
    }
    return c;
}
// Sends a request as client.c does, with fds[0..count) attached when count > 0.
static bool send_request_fds(int fd, const struct gpu_request *req, const int *fds, int count) {
    union {
        struct cmsghdr alignment;
        char data[CMSG_SPACE(2 * sizeof(int))];
    } control = {0};
    struct iovec head = {.iov_base = (void *)req, .iov_len = sizeof(*req)};
    struct msghdr msg = {.msg_iov = &head, .msg_iovlen = 1};
    if (count > 0) {
        msg.msg_control = control.data;
        msg.msg_controllen = CMSG_SPACE((size_t)count * sizeof(int));
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN((size_t)count * sizeof(int));
        memcpy(CMSG_DATA(c), fds, (size_t)count * sizeof(int));
    }
    return sendmsg(fd, &msg, MSG_NOSIGNAL) == sizeof(*req);
}
static bool send_request(int fd, const struct gpu_request *req, int attached) {
    return send_request_fds(fd, req, &attached, attached >= 0 ? 1 : 0);
}
// Whether the worker hung up without a reply.
static bool hung_up(int fd) {
    char reply[sizeof(struct gpu_reply)];
    return recv(fd, reply, sizeof(reply), 0) == 0;
}
// Whether the peer of the socket the worker received has been closed there.
static bool peer_closed(int fd) {
    char c;
    return read(fd, &c, 1) == 0;
}

// ---- Cases.

static uint32_t created_flags(uint32_t dmabuf, uint32_t flags) {
    struct connection c = open_worker(dmabuf);
    int type = -1, handle = -1;
    uint8_t uuid[16];
    uint32_t index = 0;
    uint64_t allocation = 0;
    const int creates = calls.creates;
    calls.flags = 0xdead;
    EXPECT(appine_gpu_create(c.fd, 1, 99, 8192, flags, &type, uuid, &index, &allocation, &handle) == 0);
    EXPECT(calls.creates == creates + 1);
    EXPECT(type == VIRGL_RESOURCE_FD_OPAQUE && handle >= 0 && index == 5 && allocation == 8192 && uuid[0] == 7);
    if (handle >= 0)
        close(handle);
    disconnect(&c);
    return calls.flags;
}

static void flags_reach_the_decoder_only_when_on(void) {
    for (uint32_t flags = 1; flags <= 3; flags++) {
        EXPECT(created_flags(1, flags) == flags);
        // Off (GPU_OPEN dmabuf 0, or any value but 1): MAPPABLE, whatever the guest asked.
        EXPECT(created_flags(0, flags) == VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE);
        EXPECT(created_flags(2, flags) == VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE);
    }
    printf("flags: on passes 1, 2, 3; off (0, 2) gives 1\n");
}

static void import_adds_a_resource_holding_the_ahb(void) {
    struct connection c = open_worker(1);
    AHardwareBuffer *ahb = new_ahb();
    int socket = export_ahb(ahb);
    const int imports = calls.imports;
    EXPECT(appine_gpu_import(c.fd, 42, 12288, socket) == 0);
    close(socket);
    EXPECT(calls.imports == imports + 1 && calls.id == 42 && calls.size == 12288 && calls.buffer == ahb);
    EXPECT(refs(ahb) == 2);
    appine_gpu_release(c.fd, 42);
    EXPECT(refs(ahb) == 1);

    // The decoder refuses it: the worker's reference is gone and the guest
    // sees EIO.
    socket = export_ahb(ahb);
    EXPECT(appine_gpu_import(c.fd, REFUSED_ID, 4096, socket) == EIO);
    close(socket);
    EXPECT(calls.id == REFUSED_ID && refs(ahb) == 1);

    // A socket that carries no AHB.
    int pair[2];
    EXPECT(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
    close(pair[0]);
    const int before = calls.imports;
    EXPECT(appine_gpu_import(c.fd, 43, 4096, pair[1]) == EIO);
    close(pair[1]);
    EXPECT(calls.imports == before);
    disconnect(&c);

    // A context with the switch off imports nothing; the AHB stays unreceived.
    c = open_worker(0);
    socket = export_ahb(ahb);
    EXPECT(appine_gpu_import(c.fd, 44, 4096, socket) == EIO);
    close(socket);
    EXPECT(calls.imports == before && refs(ahb) == 1);
    disconnect(&c);
    // A context on the reverse route ignores dmabuf=1: GPU_CREATE clamps to MAPPABLE and
    // GPU_IMPORT fails without receiving the AHB.
    c = open_worker(1);
    struct gpu_route route = {.cpu_type = 4, .gpu_type = 0};
    int alloc_fd = appine_gpu_reverse_allocator(c.fd, &route);
    EXPECT(alloc_fd >= 0);
    int type = -1, handle = -1;
    uint8_t uuid[16];
    uint32_t index = 0;
    uint64_t allocation = 0;
    calls.flags = 0xdead;
    EXPECT(appine_gpu_create(c.fd, 1, 99, 8192, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE, &type, uuid, &index,
                             &allocation, &handle) == 0);
    EXPECT(calls.flags == VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE);
    if (handle >= 0)
        close(handle);
    socket = export_ahb(ahb);
    EXPECT(appine_gpu_import(c.fd, 45, 4096, socket) == EIO);
    close(socket);
    EXPECT(calls.imports == before && refs(ahb) == 1);
    if (alloc_fd >= 0)
        close(alloc_fd);
    disconnect(&c);

    AHardwareBuffer_release(ahb);
    printf("import: resource holds the AHB until GPU_RELEASE; refused, empty, switch-off and reverse-route imports fail\n");
}

// Only GPU_IMPORT carries an fd, and always one; anything else ends the
// connection, and the worker closes what it received.
static void fds_only_with_import(void) {
    struct gpu_request create = {.op = GPU_CREATE, .id = 1, .blob = 1, .size = 4096, .flags = 1};
    struct gpu_request import = {.op = GPU_IMPORT, .id = 1, .size = 4096};
    struct gpu_request opening = {.op = GPU_OPEN, .dmabuf = 1};
    const struct {
        const char *name;
        bool opened;
        const struct gpu_request *req;
        int fds;
    } cases[] = {
        {"GPU_CREATE with an fd", true, &create, 1},
        {"GPU_CREATE with two fds", true, &create, 2},
        {"GPU_IMPORT without an fd", true, &import, 0},
        {"GPU_IMPORT with two fds", true, &import, 2},
        {"GPU_IMPORT before GPU_OPEN", false, &import, 1},
        {"GPU_OPEN with an fd", false, &opening, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct connection c = cases[i].opened ? open_worker(1) : connect_worker();
        int send_fds[2] = {-1, -1};
        int peer_fds[2] = {-1, -1};
        for (int j = 0; j < cases[i].fds; j++) {
            int pair[2] = {-1, -1};
            EXPECT(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
            send_fds[j] = pair[0];
            peer_fds[j] = pair[1];
        }
        const int imports = calls.imports;
        EXPECT(send_request_fds(c.fd, cases[i].req, send_fds, cases[i].fds));
        for (int j = 0; j < cases[i].fds; j++)
            if (send_fds[j] >= 0)
                close(send_fds[j]);
        bool ok = hung_up(c.fd) && calls.imports == imports;
        for (int j = 0; j < cases[i].fds; j++)
            ok = ok && (peer_fds[j] < 0 || peer_closed(peer_fds[j]));
        if (!ok)
            printf("CHECK FAILED: %s did not end the connection\n", cases[i].name);
        failures += !ok;
        for (int j = 0; j < cases[i].fds; j++)
            if (peer_fds[j] >= 0)
                close(peer_fds[j]);
        disconnect(&c);
    }
    printf("protocol: an fd on another request, or GPU_IMPORT without one, ends the connection\n");
}

static void submits_handle_inline_and_chunked_commands(void) {
    struct connection c = open_worker(1);
    int fence = -1;
    const int before = calls.submits;

    // Empty submit (fence-only): must not invoke vkr_context_submit_cmd.
    EXPECT(appine_gpu_submit(c.fd, 0, NULL, 0, &fence) == 0);
    EXPECT(calls.submits == before && fence >= 0);
    if (fence >= 0) {
        close(fence);
        fence = -1;
    }

    // Inline small (32B), inline boundary (512B), chunked stack-buffer (513B, 2048B, 4096B),
    // single-chunk heap-fallback (4097B), and multi-chunk heap-fallback (20000B > GPU_CHUNK).
    const size_t sizes[] = {32, GPU_INLINE_CMD, GPU_INLINE_CMD + 1, 2048, 4096, 4097, 20000};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        const size_t len = sizes[i];
        uint8_t *cmd = malloc(len);
        EXPECT(cmd != NULL);
        if (!cmd)
            break;
        for (size_t j = 0; j < len; j++)
            cmd[j] = (uint8_t)((i * 37 + j * 13 + 7) & 0xff);
        int *fence_out = (i == 0 || len == 4097) ? &fence : NULL;
        EXPECT(appine_gpu_submit(c.fd, (uint32_t)(i & 1), cmd, len, fence_out) == 0);
        EXPECT(calls.submits == before + (int)i + 1 && calls.last_cmd_size == len &&
               memcmp(calls.last_cmd, cmd, len) == 0);
        if (fence_out) {
            EXPECT(fence >= 0);
        }
        if (fence >= 0) {
            close(fence);
            fence = -1;
        }
        free(cmd);
    }
    disconnect(&c);

    // Malformed inline length (size=8 with 16 trailing bytes).
    c = open_worker(1);
    struct {
        struct gpu_request req;
        uint8_t extra[16];
    } bad_len = {.req = {.op = GPU_SUBMIT, .ring = 0, .size = 8}};
    EXPECT(send(c.fd, &bad_len, sizeof(bad_len), MSG_NOSIGNAL) == (ssize_t)sizeof(bad_len));
    EXPECT(hung_up(c.fd));
    disconnect(&c);

    // Truncated header (< sizeof(struct gpu_request)).
    c = open_worker(1);
    uint8_t short_req[sizeof(struct gpu_request) - 4] = {0};
    EXPECT(send(c.fd, short_req, sizeof(short_req), MSG_NOSIGNAL) == (ssize_t)sizeof(short_req));
    EXPECT(hung_up(c.fd));
    disconnect(&c);

    // Oversized datagram (> sizeof(struct gpu_request) + GPU_INLINE_CMD, triggers MSG_TRUNC).
    c = open_worker(1);
    struct {
        struct gpu_request req;
        uint8_t extra[GPU_INLINE_CMD + 4];
    } too_big = {.req = {.op = GPU_SUBMIT, .ring = 0, .size = GPU_INLINE_CMD + 4}};
    EXPECT(send(c.fd, &too_big, sizeof(too_big), MSG_NOSIGNAL) == (ssize_t)sizeof(too_big));
    EXPECT(hung_up(c.fd));
    disconnect(&c);

    // Non-GPU_SUBMIT op carrying trailing bytes.
    c = open_worker(1);
    struct {
        struct gpu_request req;
        uint8_t extra[8];
    } bad_op = {.req = {.op = GPU_RELEASE, .id = 1}};
    EXPECT(send(c.fd, &bad_op, sizeof(bad_op), MSG_NOSIGNAL) == (ssize_t)sizeof(bad_op));
    EXPECT(hung_up(c.fd));
    disconnect(&c);

    // Coalesced GPU_SUBMIT carrying an unexpected fd must hang up and close the fd.
    c = open_worker(1);
    int pair[2] = {-1, -1};
    EXPECT(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
    struct {
        struct gpu_request req;
        uint8_t cmd[16];
    } with_fd = {.req = {.op = GPU_SUBMIT, .ring = 0, .size = 16}};
    union {
        struct cmsghdr alignment;
        char data[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct iovec iov = {.iov_base = &with_fd, .iov_len = sizeof(with_fd)};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control.data,
                         .msg_controllen = sizeof(control.data)};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pair[0], sizeof(int));
    EXPECT(sendmsg(c.fd, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(with_fd));
    close(pair[0]);
    EXPECT(hung_up(c.fd) && peer_closed(pair[1]));
    close(pair[1]);
    disconnect(&c);

    printf("submit: empty, inline (32B, 512B), chunked (513B, 2048B, 4096B, 4097B, 20000B), and malformed packets handled\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    flags_reach_the_decoder_only_when_on();
    import_adds_a_resource_holding_the_ahb();
    fds_only_with_import();
    submits_handle_inline_and_chunked_commands();
    printf("== live AHBs at exit: %d\n", live_ahbs);
    if (live_ahbs)
        failures++;
    if (failures)
        printf("worker_test: %d checks failed\n", failures);
    else
        printf("worker_test: all checks passed\n");
    return failures != 0;
}
