// A fake host for decoder_test.c: an Adreno-like Vulkan driver with
// VK_ANDROID_external_memory_android_hardware_buffer but neither dma-buf
// extension, and the NDK's AHardwareBuffer functions. Every call the decoder
// makes is printed in a stable form (no pointers or fd numbers), so two
// decoder builds driven the same way print the same trace.
#define VK_USE_PLATFORM_ANDROID_KHR
#include <android/hardware_buffer.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#include "fake_host.h"

#define HOST(...) printf("  host: " __VA_ARGS__)

static const char *stype(VkStructureType type) {
    switch ((int)type) {
    case VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO: return "ExportMemoryAllocateInfo";
    case VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR: return "ImportMemoryFdInfoKHR";
    case VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID: return "ImportAndroidHardwareBufferInfoANDROID";
    case VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO: return "MemoryDedicatedAllocateInfo";
    case VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO: return "MemoryAllocateFlagsInfo";
    case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO: return "PhysicalDeviceExternalImageFormatInfo";
    case VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES: return "ExternalImageFormatProperties";
    case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT: return "PhysicalDeviceImageDrmFormatModifierInfoEXT";
    case VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_USAGE_ANDROID: return "AndroidHardwareBufferUsageANDROID";
    case VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO: return "ImageFormatListCreateInfo";
    case VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID: return "AndroidHardwareBufferFormatPropertiesANDROID";
    case VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO: return "ExternalMemoryImageCreateInfo";
    default: return NULL;
    }
}

// Prints a pNext chain, with the fields the decoder's choices show in.
static void chain(const void *next) {
    for (const VkBaseInStructure *s = next; s; s = s->pNext) {
        const char *name = stype(s->sType);
        if (name)
            printf(" +%s", name);
        else
            printf(" +sType(%d)", (int)s->sType);
        switch ((int)s->sType) {
        case VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO:
            printf("(handleTypes=0x%x)", ((const VkExportMemoryAllocateInfo *)s)->handleTypes);
            break;
        case VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR: {
            const VkImportMemoryFdInfoKHR *i = (const void *)s;
            printf("(handleType=0x%x fd=%s)", i->handleType, i->fd >= 0 ? "valid" : "invalid");
            break;
        }
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO:
            printf("(handleType=0x%x)", ((const VkPhysicalDeviceExternalImageFormatInfo *)s)->handleType);
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT:
            printf("(modifier=0x%llx)",
                   (unsigned long long)((const VkPhysicalDeviceImageDrmFormatModifierInfoEXT *)s)->drmFormatModifier);
            break;
        case VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO:
            printf("(handleTypes=0x%x)", ((const VkExternalMemoryImageCreateInfo *)s)->handleTypes);
            break;
        case VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO: {
            const VkImageFormatListCreateInfo *l = (const void *)s;
            printf("(");
            for (uint32_t i = 0; i < l->viewFormatCount; i++)
                printf("%s%d", i ? "," : "", l->pViewFormats[i]);
            printf(")");
            break;
        }
        default:
            break;
        }
    }
    printf("\n");
}

// AHardwareBuffer

struct AHardwareBuffer {
    int id;
    int refs;
    AHardwareBuffer_Desc desc;
};
static int ahb_count, ahb_live;

static AHardwareBuffer *ahb_new(const AHardwareBuffer_Desc *desc) {
    AHardwareBuffer *b = calloc(1, sizeof(*b));
    b->id = ++ahb_count;
    b->refs = 1;
    b->desc = *desc;
    // Gralloc pads image rows; a BLOB's stride is its width.
    b->desc.stride = desc->format == AHARDWAREBUFFER_FORMAT_BLOB ? desc->width : (desc->width + 31) & ~31u;
    ahb_live++;
    return b;
}

static int failing_allocations, failing_imports, failing_ahb_properties;
static uint32_t blob_memory_types;
static uint32_t host_api_version = VK_API_VERSION_1_3;
static bool host_has_memory_fd = true;
static bool host_has_image_format_list = false;
static char last_device_exts[16][VK_MAX_EXTENSION_NAME_SIZE];
static uint32_t last_device_ext_count;
static int memory_calls, image_calls;

void fake_host_fail_allocations(int count) {
    failing_allocations = count;
}

void fake_host_blob_memory_types(uint32_t types) {
    blob_memory_types = types;
}

void fake_host_fail_imports(int count) {
    failing_imports = count;
}

void fake_host_fail_ahb_properties(int count) {
    failing_ahb_properties = count;
}

void fake_host_set_caps(uint32_t api_version, bool has_memory_fd, bool has_image_format_list) {
    host_api_version = api_version;
    host_has_memory_fd = has_memory_fd;
    host_has_image_format_list = has_image_format_list;
}

bool fake_host_last_device_has_extension(const char *name) {
    for (uint32_t i = 0; i < last_device_ext_count; i++)
        if (!strcmp(last_device_exts[i], name))
            return true;
    return false;
}

int fake_host_memory_calls(void) {
    return memory_calls;
}

void fake_host_reset_memory_calls(void) {
    memory_calls = 0;
}

int fake_host_image_calls(void) {
    return image_calls;
}

void fake_host_reset_image_calls(void) {
    image_calls = 0;
}

int AHardwareBuffer_allocate(const AHardwareBuffer_Desc *desc, AHardwareBuffer **out) {
    if (failing_allocations > 0) {
        failing_allocations--;
        HOST("AHardwareBuffer_allocate %ux%ux%u format=0x%x -> forced failure\n", desc->width, desc->height,
             desc->layers, desc->format);
        return -12; // -ENOMEM
    }
    *out = ahb_new(desc);
    HOST("AHardwareBuffer_allocate %ux%ux%u format=0x%x usage=0x%llx -> ahb#%d\n", desc->width, desc->height,
         desc->layers, desc->format, (unsigned long long)desc->usage, (*out)->id);
    return 0;
}

void AHardwareBuffer_acquire(AHardwareBuffer *b) {
    b->refs++;
}

void AHardwareBuffer_release(AHardwareBuffer *b) {
    if (--b->refs)
        return;
    HOST("AHardwareBuffer freed ahb#%d\n", b->id);
    ahb_live--;
    free(b);
}

void AHardwareBuffer_describe(const AHardwareBuffer *b, AHardwareBuffer_Desc *desc) {
    *desc = b->desc;
}

int AHardwareBuffer_sendHandleToUnixSocket(const AHardwareBuffer *b, int socket) {
    HOST("AHardwareBuffer_sendHandleToUnixSocket ahb#%d\n", b->id);
    char id = (char)b->id;
    return write(socket, &id, 1) == 1 ? 0 : -1;
}

int AHardwareBuffer_recvHandleFromUnixSocket(int socket, AHardwareBuffer **out) {
    (void)socket;
    (void)out;
    HOST("AHardwareBuffer_recvHandleFromUnixSocket\n");
    return -1;
}

int fake_host_live_ahbs(void) {
    return ahb_live;
}

// Mesa's os_misc.c, which the Android build replaces with android_os.c.
const char *os_get_option(const char *name) {
    return getenv(name);
}

void os_log_message(const char *message) {
    fputs(message, stderr);
}

// Vulkan

struct VkInstance_T {
    int unused;
};
struct VkPhysicalDevice_T {
    int unused;
};
struct VkDevice_T {
    int unused;
};
struct VkQueue_T {
    int unused;
};
static struct VkInstance_T instance;
static struct VkPhysicalDevice_T gpu;
static struct VkDevice_T device;
static struct VkQueue_T queue;

static const VkExtensionProperties device_extensions[] = {
    {"VK_KHR_external_memory_fd", 1},
    {"VK_KHR_external_fence_fd", 1},
    {"VK_KHR_external_semaphore_fd", 1},
    {"VK_ANDROID_external_memory_android_hardware_buffer", 5},
    {"VK_EXT_queue_family_foreign", 1},
    {"VK_KHR_sampler_ycbcr_conversion", 14},
    {"VK_KHR_swapchain", 70},
};
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

// The memory types of an Adreno 829 host, from its vkjson.
static const VkPhysicalDeviceMemoryProperties memory_properties = {
    .memoryTypeCount = 10,
    .memoryTypes = {{1, 0}, {1, 0}, {1, 0}, {11, 0}, {7, 0}, {7, 0}, {15, 0}, {15, 0}, {33, 1}, {17, 0}},
    .memoryHeapCount = 2,
    .memoryHeaps = {{8ull << 30, VK_MEMORY_HEAP_DEVICE_LOCAL_BIT}, {256ull << 20, VK_MEMORY_HEAP_DEVICE_LOCAL_BIT}},
};

static VkResult VKAPI_CALL EnumerateInstanceVersion(uint32_t *version) {
    *version = VK_API_VERSION_1_3;
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL EnumerateInstanceExtensionProperties(const char *layer, uint32_t *count,
                                                                VkExtensionProperties *props) {
    (void)layer;
    (void)props;
    *count = 0;
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL EnumerateInstanceLayerProperties(uint32_t *count, VkLayerProperties *props) {
    (void)props;
    *count = 0;
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL CreateInstance(const VkInstanceCreateInfo *info, const VkAllocationCallbacks *alloc,
                                          VkInstance *out) {
    (void)alloc;
    HOST("vkCreateInstance api=0x%x layers=%u extensions=%u\n", info->pApplicationInfo->apiVersion,
         info->enabledLayerCount, info->enabledExtensionCount);
    *out = &instance;
    return VK_SUCCESS;
}

static void VKAPI_CALL DestroyInstance(VkInstance i, const VkAllocationCallbacks *alloc) {
    (void)i;
    (void)alloc;
    HOST("vkDestroyInstance\n");
}

static VkResult VKAPI_CALL EnumeratePhysicalDevices(VkInstance i, uint32_t *count, VkPhysicalDevice *out) {
    (void)i;
    if (out && *count)
        out[0] = &gpu;
    *count = 1;
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL EnumeratePhysicalDeviceGroups(VkInstance i, uint32_t *count,
                                                        VkPhysicalDeviceGroupProperties *out) {
    (void)i;
    if (out && *count) {
        out[0].physicalDeviceCount = 1;
        out[0].physicalDevices[0] = &gpu;
        out[0].subsetAllocation = VK_FALSE;
    }
    *count = 1;
    return VK_SUCCESS;
}

static void VKAPI_CALL GetPhysicalDeviceProperties(VkPhysicalDevice p, VkPhysicalDeviceProperties *props) {
    (void)p;
    *props = (VkPhysicalDeviceProperties){
        .apiVersion = host_api_version,
        .vendorID = 0x5143,
        .deviceID = 0x44050001,
        .deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU,
        .deviceName = "Fake Adreno",
        .limits = {.maxImageDimension2D = 16384, .nonCoherentAtomSize = 64},
    };
}

static void VKAPI_CALL GetPhysicalDeviceProperties2(VkPhysicalDevice p, VkPhysicalDeviceProperties2 *props) {
    GetPhysicalDeviceProperties(p, &props->properties);
    for (VkBaseOutStructure *s = props->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES) {
            VkPhysicalDeviceIDProperties *id = (void *)s;
            for (uint32_t i = 0; i < VK_UUID_SIZE; i++)
                id->deviceUUID[i] = (uint8_t)(0xa0 + i);
        }
    }
}

static void VKAPI_CALL GetPhysicalDeviceFeatures(VkPhysicalDevice p, VkPhysicalDeviceFeatures *features) {
    (void)p;
    memset(features, 0, sizeof(*features));
}

static void VKAPI_CALL GetPhysicalDeviceFeatures2(VkPhysicalDevice p, VkPhysicalDeviceFeatures2 *features) {
    GetPhysicalDeviceFeatures(p, &features->features);
}

static void VKAPI_CALL GetPhysicalDeviceMemoryProperties(VkPhysicalDevice p, VkPhysicalDeviceMemoryProperties *props) {
    (void)p;
    *props = memory_properties;
}

static void VKAPI_CALL GetPhysicalDeviceMemoryProperties2(VkPhysicalDevice p, VkPhysicalDeviceMemoryProperties2 *props) {
    GetPhysicalDeviceMemoryProperties(p, &props->memoryProperties);
}

static void VKAPI_CALL GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice p, uint32_t *count,
                                                              VkQueueFamilyProperties *props) {
    (void)p;
    if (props && *count)
        props[0] = (VkQueueFamilyProperties){
            .queueFlags = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT, .queueCount = 1};
    *count = 1;
}

static void VKAPI_CALL GetPhysicalDeviceQueueFamilyProperties2(VkPhysicalDevice p, uint32_t *count,
                                                               VkQueueFamilyProperties2 *props) {
    VkQueueFamilyProperties family;
    uint32_t one = 1;
    GetPhysicalDeviceQueueFamilyProperties(p, &one, &family);
    if (props && *count)
        props[0].queueFamilyProperties = family;
    *count = 1;
}

static VkResult VKAPI_CALL EnumerateDeviceExtensionProperties(VkPhysicalDevice p, const char *layer, uint32_t *count,
                                                              VkExtensionProperties *props) {
    (void)p;
    (void)layer;
    VkExtensionProperties list[COUNT(device_extensions) + 1];
    uint32_t total = 0;
    for (size_t i = 0; i < COUNT(device_extensions); i++) {
        if (!host_has_memory_fd && !strcmp(device_extensions[i].extensionName, "VK_KHR_external_memory_fd"))
            continue;
        list[total++] = device_extensions[i];
    }
    if (host_has_image_format_list)
        list[total++] = (VkExtensionProperties){"VK_KHR_image_format_list", 1};
    if (!props) {
        *count = total;
        return VK_SUCCESS;
    }
    uint32_t n = *count < total ? *count : total;
    memcpy(props, list, n * sizeof(*props));
    *count = n;
    return n < total ? VK_INCOMPLETE : VK_SUCCESS;
}

static void VKAPI_CALL GetPhysicalDeviceExternalFenceProperties(VkPhysicalDevice p,
                                                                const VkPhysicalDeviceExternalFenceInfo *info,
                                                                VkExternalFenceProperties *props) {
    (void)p;
    HOST("vkGetPhysicalDeviceExternalFenceProperties handleType=0x%x\n", info->handleType);
    props->exportFromImportedHandleTypes = info->handleType;
    props->compatibleHandleTypes = info->handleType;
    props->externalFenceFeatures =
        VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT;
}

static void VKAPI_CALL GetPhysicalDeviceExternalSemaphoreProperties(VkPhysicalDevice p,
                                                                    const VkPhysicalDeviceExternalSemaphoreInfo *info,
                                                                    VkExternalSemaphoreProperties *props) {
    (void)p;
    HOST("vkGetPhysicalDeviceExternalSemaphoreProperties handleType=0x%x\n", info->handleType);
    props->exportFromImportedHandleTypes = info->handleType;
    props->compatibleHandleTypes = info->handleType;
    props->externalSemaphoreFeatures =
        VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT;
}

static void VKAPI_CALL GetPhysicalDeviceFormatProperties(VkPhysicalDevice p, VkFormat format,
                                                         VkFormatProperties *props) {
    (void)p;
    HOST("vkGetPhysicalDeviceFormatProperties format=%d\n", format);
    *props = (VkFormatProperties){
        .optimalTilingFeatures = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT};
}

static void VKAPI_CALL GetPhysicalDeviceFormatProperties2(VkPhysicalDevice p, VkFormat format,
                                                          VkFormatProperties2 *props) {
    printf("  host: vkGetPhysicalDeviceFormatProperties2 format=%d", format);
    chain(props->pNext);
    props->formatProperties = (VkFormatProperties){
        .optimalTilingFeatures = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT};
    (void)p;
}

static VkResult VKAPI_CALL GetPhysicalDeviceImageFormatProperties2(VkPhysicalDevice p,
                                                                   const VkPhysicalDeviceImageFormatInfo2 *info,
                                                                   VkImageFormatProperties2 *props) {
    (void)p;
    printf("  host: vkGetPhysicalDeviceImageFormatProperties2 format=%d type=%d tiling=%d usage=0x%x flags=0x%x",
           info->format, info->type, info->tiling, info->usage, info->flags);
    chain(info->pNext);
    VkExternalMemoryHandleTypeFlagBits handle = 0;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO)
            handle = ((const VkPhysicalDeviceExternalImageFormatInfo *)s)->handleType;
    if (info->tiling == VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT ||
        (handle && handle != VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID &&
         handle != VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    props->imageFormatProperties = (VkImageFormatProperties){
        .maxExtent = {16384, 16384, 1},
        .maxMipLevels = 15,
        .maxArrayLayers = 2048,
        .sampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT,
        .maxResourceSize = 1ull << 31,
    };
    for (VkBaseOutStructure *s = props->pNext; s; s = s->pNext) {
        if (s->sType != VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES || !handle)
            continue;
        VkExternalMemoryProperties *e = &((VkExternalImageFormatProperties *)s)->externalMemoryProperties;
        e->externalMemoryFeatures =
            VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT |
            (handle == VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID
                 ? VK_EXTERNAL_MEMORY_FEATURE_DEDICATED_ONLY_BIT
                 : 0);
        e->exportFromImportedHandleTypes = handle;
        e->compatibleHandleTypes = handle;
    }
    return VK_SUCCESS;
}

static void VKAPI_CALL GetPhysicalDeviceExternalBufferProperties(VkPhysicalDevice p,
                                                                 const VkPhysicalDeviceExternalBufferInfo *info,
                                                                 VkExternalBufferProperties *props) {
    (void)p;
    HOST("vkGetPhysicalDeviceExternalBufferProperties usage=0x%x flags=0x%x handleType=0x%x\n", info->usage,
         info->flags, info->handleType);
    VkExternalMemoryProperties *e = &props->externalMemoryProperties;
    *e = (VkExternalMemoryProperties){0};
    if (info->handleType == VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID ||
        info->handleType == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT) {
        e->externalMemoryFeatures = VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT;
        e->exportFromImportedHandleTypes = info->handleType;
        e->compatibleHandleTypes = info->handleType;
    }
}

static PFN_vkVoidFunction VKAPI_CALL GetDeviceProcAddr(VkDevice d, const char *name);

static VkResult VKAPI_CALL CreateDevice(VkPhysicalDevice p, const VkDeviceCreateInfo *info,
                                        const VkAllocationCallbacks *alloc, VkDevice *out) {
    (void)p;
    (void)alloc;
    last_device_ext_count = 0;
    printf("  host: vkCreateDevice queues=%u extensions:", info->queueCreateInfoCount);
    for (uint32_t i = 0; i < info->enabledExtensionCount; i++) {
        printf(" %s", info->ppEnabledExtensionNames[i]);
        if (last_device_ext_count < COUNT(last_device_exts)) {
            snprintf(last_device_exts[last_device_ext_count++], VK_MAX_EXTENSION_NAME_SIZE, "%s",
                     info->ppEnabledExtensionNames[i]);
        }
    }
    printf("\n");
    *out = &device;
    return VK_SUCCESS;
}

static void VKAPI_CALL DestroyDevice(VkDevice d, const VkAllocationCallbacks *alloc) {
    (void)d;
    (void)alloc;
    HOST("vkDestroyDevice\n");
}

static void VKAPI_CALL GetDeviceQueue(VkDevice d, uint32_t family, uint32_t index, VkQueue *out) {
    (void)d;
    HOST("vkGetDeviceQueue family=%u index=%u\n", family, index);
    *out = &queue;
}

static void VKAPI_CALL GetDeviceQueue2(VkDevice d, const VkDeviceQueueInfo2 *info, VkQueue *out) {
    (void)d;
    HOST("vkGetDeviceQueue2 family=%u index=%u flags=0x%x\n", info->queueFamilyIndex, info->queueIndex, info->flags);
    *out = &queue;
}

static VkResult VKAPI_CALL DeviceWaitIdle(VkDevice d) {
    (void)d;
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL QueueWaitIdle(VkQueue q) {
    (void)q;
    return VK_SUCCESS;
}

// Device memory: handles count up from 1; a memory remembers its AHB.
#define MAX_MEMORY 64
static struct {
    VkDeviceSize size;
    uint32_t type;
    AHardwareBuffer *ahb;
    bool live;
} memories[MAX_MEMORY];
static uint64_t memory_count;
static bool last_alloc_had_dedicated;
static bool last_alloc_had_flags;

// An image AHB's allocation size need not be whole pages: this one carries 64
// bytes past its pixels.
static VkDeviceSize ahb_size(const AHardwareBuffer *b) {
    if (b->desc.format == AHARDWAREBUFFER_FORMAT_BLOB)
        return b->desc.width;
    return (VkDeviceSize)b->desc.stride * b->desc.height * 4 + 64;
}

// BLOBs can be host-visible; images only device-local or visible+coherent.
static uint32_t ahb_memory_types(const AHardwareBuffer *b) {
    if (b->desc.format == AHARDWAREBUFFER_FORMAT_BLOB)
        return blob_memory_types ? blob_memory_types : 0x3f8;
    return 0x0f7;
}

uint32_t fake_host_last_memory_type(void) {
    return memories[memory_count].type;
}

bool fake_host_last_alloc_had_dedicated(void) {
    return last_alloc_had_dedicated;
}

bool fake_host_last_alloc_had_flags(void) {
    return last_alloc_had_flags;
}

VkResult VKAPI_CALL vkAllocateMemory(VkDevice d, const VkMemoryAllocateInfo *info, const VkAllocationCallbacks *alloc,
                                     VkDeviceMemory *out) {
    (void)d;
    (void)alloc;
    last_alloc_had_dedicated = false;
    last_alloc_had_flags = false;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO)
            last_alloc_had_dedicated = true;
        if (s->sType == VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO)
            last_alloc_had_flags = true;
    }
    printf("  host: vkAllocateMemory size=%llu type=%u", (unsigned long long)info->allocationSize,
           info->memoryTypeIndex);
    chain(info->pNext);
    if (memory_count + 1 >= MAX_MEMORY)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext) {
        if (s->sType != VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID)
            continue;
        const AHardwareBuffer *b = ((const VkImportAndroidHardwareBufferInfoANDROID *)s)->buffer;
        if (failing_imports > 0) {
            failing_imports--;
            HOST("  refuses ahb#%d (forced)\n", b->id);
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
        // VUID-VkMemoryAllocateInfo-memoryTypeIndex-02385
        if (info->memoryTypeIndex >= 32 || !(ahb_memory_types(b) & (1u << info->memoryTypeIndex))) {
            HOST("  refuses ahb#%d: type %u is not in its types 0x%x\n", b->id, info->memoryTypeIndex,
                 ahb_memory_types(b));
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
    }
    uint64_t id = ++memory_count;
    memories[id].size = info->allocationSize;
    memories[id].type = info->memoryTypeIndex;
    memories[id].live = true;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID) {
            AHardwareBuffer *b = ((const VkImportAndroidHardwareBufferInfoANDROID *)s)->buffer;
            AHardwareBuffer_acquire(b);
            memories[id].ahb = b;
            HOST("  imports ahb#%d\n", b->id);
        } else if (s->sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO &&
                   (((const VkExportMemoryAllocateInfo *)s)->handleTypes &
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID)) {
            AHardwareBuffer_Desc desc = {.width = (uint32_t)info->allocationSize,
                                         .height = 1,
                                         .layers = 1,
                                         .format = AHARDWAREBUFFER_FORMAT_BLOB,
                                         .usage = AHARDWAREBUFFER_USAGE_GPU_DATA_BUFFER};
            memories[id].ahb = ahb_new(&desc);
            HOST("  exports ahb#%d\n", memories[id].ahb->id);
        } else if (s->sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR) {
            // Importing an fd takes it over.
            close(((const VkImportMemoryFdInfoKHR *)s)->fd);
        }
    }
    *out = (VkDeviceMemory)(uintptr_t)id;
    HOST("  -> mem#%llu\n", (unsigned long long)id);
    return VK_SUCCESS;
}

static uint64_t memory_id(VkDeviceMemory m) {
    return (uint64_t)(uintptr_t)m;
}

static void VKAPI_CALL FreeMemory(VkDevice d, VkDeviceMemory m, const VkAllocationCallbacks *alloc) {
    (void)d;
    (void)alloc;
    uint64_t id = memory_id(m);
    if (!id)
        return;
    HOST("vkFreeMemory mem#%llu\n", (unsigned long long)id);
    memories[id].live = false;
    if (memories[id].ahb)
        AHardwareBuffer_release(memories[id].ahb);
    memories[id].ahb = NULL;
}

static VkResult VKAPI_CALL GetMemoryFdKHR(VkDevice d, const VkMemoryGetFdInfoKHR *info, int *fd) {
    (void)d;
    HOST("vkGetMemoryFdKHR mem#%llu handleType=0x%x\n", (unsigned long long)memory_id(info->memory),
         info->handleType);
    if (info->handleType != VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    *fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    return *fd >= 0 ? VK_SUCCESS : VK_ERROR_TOO_MANY_OBJECTS;
}

static VkResult VKAPI_CALL GetMemoryFdPropertiesKHR(VkDevice d, VkExternalMemoryHandleTypeFlagBits type, int fd,
                                                    VkMemoryFdPropertiesKHR *props) {
    (void)d;
    (void)fd;
    HOST("vkGetMemoryFdPropertiesKHR handleType=0x%x\n", type);
    // VK_ERROR_INVALID_EXTERNAL_HANDLE for opaque fds, and dma-bufs are not
    // supported at all.
    props->memoryTypeBits = 0;
    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
}

static VkResult VKAPI_CALL GetMemoryAndroidHardwareBufferANDROID(VkDevice d,
                                                                 const VkMemoryGetAndroidHardwareBufferInfoANDROID *info,
                                                                 struct AHardwareBuffer **out) {
    (void)d;
    uint64_t id = memory_id(info->memory);
    HOST("vkGetMemoryAndroidHardwareBufferANDROID mem#%llu\n", (unsigned long long)id);
    if (!memories[id].ahb)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    AHardwareBuffer_acquire(memories[id].ahb);
    *out = memories[id].ahb;
    return VK_SUCCESS;
}

static VkFormat ahb_vk_format(uint32_t format) {
    switch (format) {
    case AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM: return VK_FORMAT_R8G8B8A8_UNORM;
    case 5: return VK_FORMAT_B8G8R8A8_UNORM;
    case AHARDWAREBUFFER_FORMAT_R8G8B8_UNORM: return VK_FORMAT_R8G8B8_UNORM;
    case AHARDWAREBUFFER_FORMAT_R5G6B5_UNORM: return VK_FORMAT_R5G6B5_UNORM_PACK16;
    case AHARDWAREBUFFER_FORMAT_R16G16B16A16_FLOAT: return VK_FORMAT_R16G16B16A16_SFLOAT;
    case AHARDWAREBUFFER_FORMAT_R10G10B10A2_UNORM: return VK_FORMAT_A2B10G10R10_UNORM_PACK32;
    default: return VK_FORMAT_UNDEFINED;
    }
}

static VkResult VKAPI_CALL GetAndroidHardwareBufferPropertiesANDROID(VkDevice d, const struct AHardwareBuffer *b,
                                                                     VkAndroidHardwareBufferPropertiesANDROID *props) {
    (void)d;
    HOST("vkGetAndroidHardwareBufferPropertiesANDROID ahb#%d\n", b->id);
    if (failing_ahb_properties > 0) {
        failing_ahb_properties--;
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    props->allocationSize = ahb_size(b);
    props->memoryTypeBits = ahb_memory_types(b);
    for (VkBaseOutStructure *s = props->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID)
            ((VkAndroidHardwareBufferFormatPropertiesANDROID *)s)->format = ahb_vk_format(b->desc.format);
    return VK_SUCCESS;
}

// Images and buffers, for the emulation's dedicated allocations.
static uint64_t object_count = 1000;

static struct fake_host_image last_image;
const struct fake_host_image *fake_host_last_image(void) {
    return &last_image;
}

static VkResult VKAPI_CALL CreateImage(VkDevice d, const VkImageCreateInfo *info, const VkAllocationCallbacks *alloc,
                                       VkImage *out) {
    (void)d;
    (void)alloc;
    image_calls++;
    last_image = (struct fake_host_image){.format = info->format, .flags = info->flags};
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext) {
        const VkImageFormatListCreateInfo *l = (const void *)s;
        for (uint32_t i = 0; s->sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO && i < l->viewFormatCount &&
                             last_image.view_count < COUNT(last_image.views);
             i++)
            last_image.views[last_image.view_count++] = l->pViewFormats[i];
    }
    printf("  host: vkCreateImage format=%d %ux%u tiling=%d usage=0x%x flags=0x%x", info->format, info->extent.width,
           info->extent.height, info->tiling, info->usage, info->flags);
    chain(info->pNext);
    *out = (VkImage)(uintptr_t)++object_count;
    return VK_SUCCESS;
}

static void VKAPI_CALL DestroyImage(VkDevice d, VkImage image, const VkAllocationCallbacks *alloc) {
    (void)d;
    (void)alloc;
    if (image)
        HOST("vkDestroyImage\n");
}

static void VKAPI_CALL GetImageMemoryRequirements(VkDevice d, VkImage image, VkMemoryRequirements *reqs) {
    (void)d;
    HOST("vkGetImageMemoryRequirements image=%s\n", image ? "valid" : "null");
    *reqs = (VkMemoryRequirements){0};
}

static void VKAPI_CALL GetImageMemoryRequirements2(VkDevice d, const VkImageMemoryRequirementsInfo2 *info,
                                                   VkMemoryRequirements2 *reqs) {
    (void)d;
    HOST("vkGetImageMemoryRequirements2 image=%s\n", info->image ? "valid" : "null");
    reqs->memoryRequirements = (VkMemoryRequirements){0};
}

static void VKAPI_CALL GetDeviceImageMemoryRequirements(VkDevice d, const VkDeviceImageMemoryRequirements *info,
                                                        VkMemoryRequirements2 *reqs) {
    (void)d;
    (void)info;
    image_calls++;
    HOST("vkGetDeviceImageMemoryRequirements\n");
    reqs->memoryRequirements = (VkMemoryRequirements){0};
}

static void VKAPI_CALL GetDeviceImageSubresourceLayout(VkDevice d, const VkDeviceImageSubresourceInfo *info,
                                                       VkSubresourceLayout2 *layout) {
    (void)d;
    (void)info;
    image_calls++;
    HOST("vkGetDeviceImageSubresourceLayout\n");
    layout->subresourceLayout = (VkSubresourceLayout){0};
}

static VkResult VKAPI_CALL BindImageMemory(VkDevice d, VkImage image, VkDeviceMemory memory, VkDeviceSize offset) {
    (void)d;
    (void)image;
    (void)memory;
    (void)offset;
    memory_calls++;
    HOST("vkBindImageMemory\n");
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL BindImageMemory2(VkDevice d, uint32_t count, const VkBindImageMemoryInfo *infos) {
    (void)d;
    (void)count;
    (void)infos;
    memory_calls++;
    HOST("vkBindImageMemory2\n");
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL BindBufferMemory(VkDevice d, VkBuffer buffer, VkDeviceMemory memory, VkDeviceSize offset) {
    (void)d;
    (void)buffer;
    (void)memory;
    (void)offset;
    memory_calls++;
    HOST("vkBindBufferMemory\n");
    return VK_SUCCESS;
}

static VkResult VKAPI_CALL BindBufferMemory2(VkDevice d, uint32_t count, const VkBindBufferMemoryInfo *infos) {
    (void)d;
    (void)count;
    (void)infos;
    memory_calls++;
    HOST("vkBindBufferMemory2\n");
    return VK_SUCCESS;
}

static void VKAPI_CALL GetDeviceMemoryCommitment(VkDevice d, VkDeviceMemory memory, VkDeviceSize *committed) {
    (void)d;
    (void)memory;
    memory_calls++;
    HOST("vkGetDeviceMemoryCommitment\n");
    *committed = 0;
}

static uint64_t VKAPI_CALL GetDeviceMemoryOpaqueCaptureAddress(VkDevice d,
                                                               const VkDeviceMemoryOpaqueCaptureAddressInfo *info) {
    (void)d;
    (void)info;
    memory_calls++;
    HOST("vkGetDeviceMemoryOpaqueCaptureAddress\n");
    return 0;
}

static VkResult VKAPI_CALL CreateBuffer(VkDevice d, const VkBufferCreateInfo *info, const VkAllocationCallbacks *alloc,
                                        VkBuffer *out) {
    (void)d;
    (void)alloc;
    printf("  host: vkCreateBuffer size=%llu usage=0x%x", (unsigned long long)info->size, info->usage);
    chain(info->pNext);
    *out = (VkBuffer)(uintptr_t)++object_count;
    return VK_SUCCESS;
}

static void VKAPI_CALL DestroyBuffer(VkDevice d, VkBuffer buffer, const VkAllocationCallbacks *alloc) {
    (void)d;
    (void)alloc;
    if (buffer)
        HOST("vkDestroyBuffer\n");
}

struct entry {
    const char *name;
    PFN_vkVoidFunction function;
};
#define E(name) {"vk" #name, (PFN_vkVoidFunction)name}
static const struct entry instance_entries[] = {
    E(EnumerateInstanceVersion),
    E(EnumerateInstanceExtensionProperties),
    E(EnumerateInstanceLayerProperties),
    E(CreateInstance),
    E(DestroyInstance),
    E(EnumeratePhysicalDevices),
    E(EnumeratePhysicalDeviceGroups),
    E(GetPhysicalDeviceProperties),
    E(GetPhysicalDeviceProperties2),
    E(GetPhysicalDeviceFeatures),
    E(GetPhysicalDeviceFeatures2),
    E(GetPhysicalDeviceMemoryProperties),
    E(GetPhysicalDeviceMemoryProperties2),
    E(GetPhysicalDeviceQueueFamilyProperties),
    E(GetPhysicalDeviceQueueFamilyProperties2),
    E(EnumerateDeviceExtensionProperties),
    E(GetPhysicalDeviceExternalFenceProperties),
    E(GetPhysicalDeviceExternalSemaphoreProperties),
    E(GetPhysicalDeviceFormatProperties),
    E(GetPhysicalDeviceFormatProperties2),
    E(GetPhysicalDeviceImageFormatProperties2),
    E(GetPhysicalDeviceExternalBufferProperties),
    E(CreateDevice),
    {"vkGetDeviceProcAddr", (PFN_vkVoidFunction)GetDeviceProcAddr},
};
static const struct entry device_entries[] = {
    E(DestroyDevice),
    E(GetDeviceQueue),
    E(GetDeviceQueue2),
    E(DeviceWaitIdle),
    E(QueueWaitIdle),
    {"vkAllocateMemory", (PFN_vkVoidFunction)vkAllocateMemory},
    E(FreeMemory),
    E(GetMemoryFdKHR),
    E(GetMemoryFdPropertiesKHR),
    E(GetMemoryAndroidHardwareBufferANDROID),
    E(GetAndroidHardwareBufferPropertiesANDROID),
    E(CreateImage),
    E(DestroyImage),
    E(GetImageMemoryRequirements),
    E(GetImageMemoryRequirements2),
    E(GetDeviceImageMemoryRequirements),
    E(GetDeviceImageSubresourceLayout),
    E(BindImageMemory),
    E(BindImageMemory2),
    E(BindBufferMemory),
    E(BindBufferMemory2),
    E(GetDeviceMemoryCommitment),
    E(GetDeviceMemoryOpaqueCaptureAddress),
    E(CreateBuffer),
    E(DestroyBuffer),
};

static PFN_vkVoidFunction lookup(const struct entry *entries, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++)
        if (!strcmp(entries[i].name, name))
            return entries[i].function;
    // Core 1.1 commands are also looked up with their KHR names.
    size_t n = strlen(name);
    if (n > 3 && !strcmp(name + n - 3, "KHR")) {
        char core[128];
        if (n - 3 < sizeof(core)) {
            memcpy(core, name, n - 3);
            core[n - 3] = '\0';
            for (size_t i = 0; i < count; i++)
                if (!strcmp(entries[i].name, core))
                    return entries[i].function;
        }
    }
    return NULL;
}

static PFN_vkVoidFunction VKAPI_CALL GetDeviceProcAddr(VkDevice d, const char *name) {
    (void)d;
    return lookup(device_entries, COUNT(device_entries), name);
}

PFN_vkVoidFunction VKAPI_CALL vkGetDeviceProcAddr(VkDevice d, const char *name) {
    return GetDeviceProcAddr(d, name);
}

PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance i, const char *name) {
    (void)i;
    PFN_vkVoidFunction f = lookup(instance_entries, COUNT(instance_entries), name);
    return f ? f : lookup(device_entries, COUNT(device_entries), name);
}
