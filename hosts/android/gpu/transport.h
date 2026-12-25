#pragma once
#include <stddef.h>
#include <stdint.h>
#include "virgl_resource.h"
#include "reverse.h"

// Each connection serves one Venus context. Fixed-size requests precede chunked
// command data, except small GPU_SUBMIT payloads (up to GPU_INLINE_CMD bytes),
// which are coalesced into the request datagram. Only GPU_IMPORT carries an fd:
// a socket holding a reference to the AHB of another context's guest dma-buf
// (appine_export_ahb).
enum gpu_op { GPU_OPEN, GPU_CREATE, GPU_RELEASE, GPU_SUBMIT, GPU_REVERSE_ALLOCATOR, GPU_IMPORT };
struct gpu_request {
    enum gpu_op op;
    union {
        uint32_t probe; // GPU_OPEN
        uint32_t id;    // GPU_CREATE, GPU_RELEASE or GPU_IMPORT
    };
    uint64_t blob;
    uint64_t size;
    uint32_t ring;
    uint32_t fence;
    // GPU_OPEN: the dma-buf emulation switch (dmabuf.h), 1 = on. Passed once
    // at machine start from Settings.gpuDmabuf.
    uint32_t dmabuf;
    // GPU_CREATE: the guest's VIRTGPU_BLOB_FLAG_USE_* bits. The worker uses
    // MAPPABLE alone unless the context's switch is on.
    uint32_t flags;
    struct gpu_route route;
};
struct gpu_reply {
    int error;
    int type;
    struct virgl_resource_vulkan_info info;
    struct gpu_route route;
};
#define GPU_CHUNK 16384
#define GPU_INLINE_CMD 512

static inline size_t gpu_chunk_size(size_t remaining) {
    return remaining < GPU_CHUNK ? remaining : GPU_CHUNK;
}
