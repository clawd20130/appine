#include "dmabuf.h"
#include <string.h>

// Venus's private import struct (venus-protocol/vn_protocol_renderer_defines.h).
#define IMPORT_MEMORY_RESOURCE_INFO_MESA ((VkStructureType)1000384002)

static const char *const emulated[] = {
    VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME,
    VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME,
};
#define EMULATED_COUNT (sizeof(emulated) / sizeof(emulated[0]))

static VkBaseOutStructure *find(const void *chain, VkStructureType type) {
    for (VkBaseOutStructure *s = ((const VkBaseOutStructure *)chain)->pNext; s; s = s->pNext)
        if (s->sType == type)
            return s;
    return NULL;
}

// Unlinks the first type struct after chain's head. *prev receives the struct
// that pointed to it, for relink.
static VkBaseOutStructure *unlink_struct(void *chain, VkStructureType type, VkBaseOutStructure **prev) {
    for (VkBaseOutStructure *p = chain; p->pNext; p = p->pNext) {
        VkBaseOutStructure *s = p->pNext;
        if (s->sType == type) {
            p->pNext = s->pNext;
            if (prev)
                *prev = p;
            return s;
        }
    }
    return NULL;
}

static void relink(VkBaseOutStructure *prev, VkBaseOutStructure *s) {
    if (s) {
        s->pNext = prev->pNext;
        prev->pNext = s;
    }
}

// Single-plane color formats of AHardwareBuffer Format Equivalence, plus BGRA,
// and the SRGB formats the Wayland WSI offers first, on their UNORM AHBs.
static const struct {
    VkFormat vk;
    uint32_t ahb;
    uint32_t bpp;
} formats[] = {
    {VK_FORMAT_R8G8B8A8_UNORM, APPINE_AHB_R8G8B8A8_UNORM, 4},
    {VK_FORMAT_B8G8R8A8_UNORM, APPINE_AHB_B8G8R8A8_UNORM, 4},
    {VK_FORMAT_R8G8B8_UNORM, APPINE_AHB_R8G8B8_UNORM, 3},
    {VK_FORMAT_R5G6B5_UNORM_PACK16, APPINE_AHB_R5G6B5_UNORM, 2},
    {VK_FORMAT_R16G16B16A16_SFLOAT, APPINE_AHB_R16G16B16A16_FLOAT, 8},
    {VK_FORMAT_A2B10G10R10_UNORM_PACK32, APPINE_AHB_R10G10B10A2_UNORM, 4},
    {VK_FORMAT_R8G8B8A8_SRGB, APPINE_AHB_R8G8B8A8_UNORM, 4},
    {VK_FORMAT_B8G8R8A8_SRGB, APPINE_AHB_B8G8R8A8_UNORM, 4},
};
#define FORMAT_COUNT (sizeof(formats) / sizeof(formats[0]))

bool appine_dmabuf_format(VkFormat format, uint32_t *ahb_format, uint32_t *bpp) {
    for (size_t i = 0; i < FORMAT_COUNT; i++) {
        if (formats[i].vk == format) {
            if (ahb_format)
                *ahb_format = formats[i].ahb;
            if (bpp)
                *bpp = formats[i].bpp;
            return true;
        }
    }
    return false;
}

VkFormat appine_dmabuf_host_format(VkFormat format) {
    switch (format) {
    case VK_FORMAT_R8G8B8A8_SRGB:
        return VK_FORMAT_R8G8B8A8_UNORM;
    case VK_FORMAT_B8G8R8A8_SRGB:
        return VK_FORMAT_B8G8R8A8_UNORM;
    default:
        return format;
    }
}

bool appine_dmabuf_ahb_size(const struct appine_ahb_desc *desc, uint64_t *size) {
    if (desc->layers != 1 || !desc->width || !desc->height)
        return false;
    if (desc->format == APPINE_AHB_BLOB) {
        *size = desc->width;
        return desc->height == 1;
    }
    for (size_t i = 0; i < FORMAT_COUNT; i++) {
        if (formats[i].ahb == desc->format && desc->stride >= desc->width) {
            *size = (uint64_t)desc->stride * desc->height * formats[i].bpp;
            return true;
        }
    }
    return false;
}

uint64_t appine_dmabuf_image_usage(VkImageUsageFlags usage, VkImageCreateFlags flags) {
    // The compositor samples every buffer, which also satisfies VUID 02386.
    uint64_t ahb = APPINE_AHB_GPU_SAMPLED_IMAGE | APPINE_AHB_CPU_READ_OFTEN | APPINE_AHB_CPU_WRITE_OFTEN;
    if (usage & (VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT))
        ahb |= APPINE_AHB_GPU_FRAMEBUFFER;
    if (usage & VK_IMAGE_USAGE_STORAGE_BIT)
        ahb |= APPINE_AHB_GPU_DATA_BUFFER;
    if (flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT)
        ahb |= APPINE_AHB_GPU_CUBE_MAP;
    if (flags & VK_IMAGE_CREATE_PROTECTED_BIT)
        ahb |= APPINE_AHB_PROTECTED_CONTENT;
    return ahb;
}

uint64_t appine_dmabuf_buffer_usage(void) {
    return APPINE_AHB_GPU_DATA_BUFFER | APPINE_AHB_CPU_READ_OFTEN | APPINE_AHB_CPU_WRITE_OFTEN;
}

bool appine_dmabuf_wanted(bool host_ahb, bool host_dma_buf, bool host_modifier,
                          bool host_memory_fd, bool host_image_format_list) {
    return host_ahb && host_memory_fd && host_image_format_list && !host_dma_buf && !host_modifier;
}

bool appine_dmabuf_image_has_dmabuf(const VkImageCreateInfo *info) {
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO &&
            (((const VkExternalMemoryImageCreateInfo *)s)->handleTypes &
             VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT))
            return true;
    }
    return false;
}

uint32_t appine_dmabuf_add_extensions(VkExtensionProperties *exts, uint32_t count,
                                      uint32_t (*spec_version)(const char *name)) {
    for (size_t i = 0; i < EMULATED_COUNT; i++) {
        uint32_t version = spec_version(emulated[i]);
        bool present = false;
        for (uint32_t j = 0; j < count; j++)
            present |= !strcmp(exts[j].extensionName, emulated[i]);
        if (present || !version)
            continue;
        memset(&exts[count], 0, sizeof(exts[count]));
        strcpy(exts[count].extensionName, emulated[i]);
        exts[count++].specVersion = version;
    }
    return count;
}

uint32_t appine_dmabuf_filter_extensions(const char **names, uint32_t count) {
    uint32_t kept = 0;
    for (uint32_t i = 0; i < count; i++) {
        bool drop = false;
        for (size_t j = 0; j < EMULATED_COUNT; j++)
            drop |= !strcmp(names[i], emulated[j]);
        if (!drop)
            names[kept++] = names[i];
    }
    return kept;
}

// The guest's dma-buf images are single 2D planes: one level, one layer, one
// sample, no disjoint or sparse binding.
static bool plain_2d(VkImageType type, VkFormat format, VkImageCreateFlags flags) {
    const VkImageCreateFlags unsupported = VK_IMAGE_CREATE_DISJOINT_BIT | VK_IMAGE_CREATE_SPARSE_BINDING_BIT |
                                           VK_IMAGE_CREATE_SPARSE_RESIDENCY_BIT |
                                           VK_IMAGE_CREATE_SPARSE_ALIASED_BIT;
    return type == VK_IMAGE_TYPE_2D && !(flags & unsupported) && appine_dmabuf_format(format, NULL, NULL);
}

// Points the external-memory struct of chain at AHBs, or chains local. Fails
// for a handle type other than DMA_BUF.
static bool use_ahb(void *chain, VkStructureType type, VkExternalMemoryHandleTypeFlags *handles,
                    VkBaseOutStructure *local) {
    if (handles) {
        if (*handles & ~VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT)
            return false;
        *handles = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
        return true;
    }
    VkBaseOutStructure *head = chain;
    local->sType = type;
    local->pNext = head->pNext;
    head->pNext = local;
    return true;
}

// An SRGB image's host image takes the UNORM format of its AHB, mutable with
// SRGB views: VUID-VkImageCreateInfo-pNext-02396 forbids MUTABLE_FORMAT only
// with an external format, and "AHardwareBuffer Usage Equivalence" recommends a
// VkImageFormatListCreateInfo with it. local's list replaces the guest's, with
// its formats too (VUID-VkImageViewCreateInfo-pNext-01585).
static bool srgb_views(VkImageCreateInfo *info, struct appine_dmabuf_chain *local) {
    const VkFormat srgb = info->format, unorm = appine_dmabuf_host_format(srgb);
    if (unorm == srgb)
        return true;
    const VkImageFormatListCreateInfo *guest =
        (const void *)find(info, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO);
    if (guest && find(guest, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO))
        return false;
    const bool was_mutable = info->flags & VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    info->format = unorm;
    info->flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    // A mutable image without a list allows every compatible view.
    if (was_mutable && (!guest || !guest->viewFormatCount))
        return true;
    uint32_t count = 0;
    local->formats[count++] = unorm;
    local->formats[count++] = srgb;
    for (uint32_t i = 0; guest && i < guest->viewFormatCount; i++) {
        bool listed = false;
        for (uint32_t j = 0; j < count; j++)
            listed |= local->formats[j] == guest->pViewFormats[i];
        if (listed)
            continue;
        if (count == APPINE_DMABUF_VIEW_FORMATS)
            return false;
        local->formats[count++] = guest->pViewFormats[i];
    }
    while (unlink_struct(info, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO, NULL))
        ;
    local->list = (VkImageFormatListCreateInfo){.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO,
                                                .pNext = info->pNext,
                                                .viewFormatCount = count,
                                                .pViewFormats = local->formats};
    info->pNext = &local->list;
    return true;
}

VkResult appine_dmabuf_rewrite_image(VkImageCreateInfo *info, struct appine_dmabuf_chain *local,
                                     struct appine_dmabuf_image *img) {
    *img = (struct appine_dmabuf_image){.format = info->format,
                                        .host_format = appine_dmabuf_host_format(info->format),
                                        .width = info->extent.width,
                                        .height = info->extent.height};
    if (info->tiling != VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT ||
        !plain_2d(info->imageType, info->format, info->flags) || !info->extent.width || !info->extent.height ||
        info->extent.depth != 1 || info->mipLevels != 1 || info->arrayLayers != 1 ||
        info->samples != VK_SAMPLE_COUNT_1_BIT)
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    appine_dmabuf_format(info->format, &img->ahb_format, &img->bpp);

    const VkImageDrmFormatModifierListCreateInfoEXT *list = (const void *)unlink_struct(
        info, VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT, NULL);
    const VkImageDrmFormatModifierExplicitCreateInfoEXT *explicit = (const void *)unlink_struct(
        info, VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT, NULL);
    if (!list == !explicit || // VUID-VkImageCreateInfo-tiling-02261
        find(info, VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT) ||
        find(info, VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (list) {
        bool linear = false;
        for (uint32_t i = 0; i < list->drmFormatModifierCount; i++)
            linear |= list->pDrmFormatModifiers[i] == APPINE_DRM_FORMAT_MOD_LINEAR;
        if (!linear)
            return VK_ERROR_FORMAT_NOT_SUPPORTED;
    } else {
        if (explicit->drmFormatModifier != APPINE_DRM_FORMAT_MOD_LINEAR ||
            explicit->drmFormatModifierPlaneCount != 1 || !explicit->pPlaneLayouts)
            return VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT;
        const VkSubresourceLayout plane = explicit->pPlaneLayouts[0];
        const VkDeviceSize min_pitch = (VkDeviceSize)img->width * img->bpp;
        if (plane.offset != 0 || plane.rowPitch < min_pitch || plane.rowPitch % img->bpp != 0 ||
            plane.rowPitch / img->bpp > UINT32_MAX || plane.rowPitch > UINT64_MAX / img->height)
            return VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT;
        const VkDeviceSize min_size = plane.rowPitch * img->height;
        if (plane.size && plane.size < min_size)
            return VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT;
        img->explicit_layout = true;
        img->plane = plane;
    }

    VkExternalMemoryImageCreateInfo *external =
        (void *)find(info, VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO);
    if (external && find(external, VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (!use_ahb(info, VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
                 external ? &external->handleTypes : NULL, (VkBaseOutStructure *)&local->external))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (!external)
        local->external.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    if (!srgb_views(info, local))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    // AHB images take their layout from the buffer; external formats require
    // optimal tiling, and Venus's own AHB support offers only optimal.
    info->tiling = VK_IMAGE_TILING_OPTIMAL;
    img->ahb_usage = appine_dmabuf_image_usage(info->usage, info->flags);
    return VK_SUCCESS;
}

void appine_dmabuf_rewrite_buffer(VkBufferCreateInfo *info) {
    for (VkBaseOutStructure *s = (void *)info->pNext; s; s = s->pNext) {
        if (s->sType != VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO)
            continue;
        VkExternalMemoryBufferCreateInfo *external = (void *)s;
        if (external->handleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT)
            external->handleTypes = (external->handleTypes & ~VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT) |
                                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    }
}

void appine_dmabuf_fix_external_properties(VkExternalMemoryProperties *props) {
    const VkExternalMemoryHandleTypeFlags ahb = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    props->compatibleHandleTypes =
        props->compatibleHandleTypes & ahb ? VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT : 0;
    props->exportFromImportedHandleTypes =
        props->exportFromImportedHandleTypes & ahb ? VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT : 0;
    if (!props->compatibleHandleTypes)
        props->externalMemoryFeatures = 0;
}

VkResult appine_dmabuf_image_format_properties(PFN_vkGetPhysicalDeviceImageFormatProperties2 host,
                                               VkPhysicalDevice device,
                                               VkPhysicalDeviceImageFormatInfo2 *info,
                                               VkImageFormatProperties2 *props) {
    VkPhysicalDeviceExternalImageFormatInfo *external =
        (void *)find(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO);
    const bool dup_external =
        external && find(external, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO) != NULL;
    bool any_dma_buf = false;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO &&
            ((const VkPhysicalDeviceExternalImageFormatInfo *)s)->handleType ==
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT)
            any_dma_buf = true;
    const bool dma_buf = external && external->handleType == VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
    if (info->tiling != VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT) {
        // Only modifier images can be dma-bufs, and modifier structs cannot reach the host.
        if (any_dma_buf || find(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT))
            return VK_ERROR_FORMAT_NOT_SUPPORTED;
        return host(device, info, props);
    }
    VkBaseOutStructure *prev = NULL;
    VkPhysicalDeviceImageDrmFormatModifierInfoEXT *modifier = (void *)unlink_struct(
        info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT, &prev);
    VkResult result = VK_ERROR_FORMAT_NOT_SUPPORTED;
    VkPhysicalDeviceExternalImageFormatInfo local = {0};
    const VkExternalMemoryHandleTypeFlagBits handle = external ? external->handleType : 0;
    if (!modifier || find(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT) ||
        dup_external || modifier->drmFormatModifier != APPINE_DRM_FORMAT_MOD_LINEAR ||
        !plain_2d(info->type, info->format, info->flags) || (handle && !dma_buf))
        goto out;
    // Every modifier image is AHB-backed, external or not.
    if (external)
        external->handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    else
        use_ahb(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL, (void *)&local);
    local.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    // The host image is what appine_dmabuf_rewrite_image creates.
    const VkFormat format = info->format;
    const VkImageCreateFlags flags = info->flags;
    info->format = appine_dmabuf_host_format(format);
    if (info->format != format)
        info->flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    info->tiling = VK_IMAGE_TILING_OPTIMAL;
    result = host(device, info, props);
    info->tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
    info->format = format;
    info->flags = flags;
    if (external)
        external->handleType = handle;
    else
        unlink_struct(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL);
    if (result == VK_SUCCESS) {
        VkImageFormatProperties *p = &props->imageFormatProperties;
        p->maxExtent.depth = 1;
        p->maxMipLevels = 1;
        p->maxArrayLayers = 1;
        p->sampleCounts &= VK_SAMPLE_COUNT_1_BIT;
        VkExternalImageFormatProperties *ext =
            (void *)find(props, VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES);
        if (ext && handle)
            appine_dmabuf_fix_external_properties(&ext->externalMemoryProperties);
        else if (ext)
            ext->externalMemoryProperties = (VkExternalMemoryProperties){0};
    }
out:
    if (modifier)
        relink(prev, (VkBaseOutStructure *)modifier);
    return result;
}

void appine_dmabuf_format_properties(PFN_vkGetPhysicalDeviceFormatProperties2 host, VkPhysicalDevice device,
                                     VkFormat format, VkFormatProperties2 *props) {
    VkBaseOutStructure *prev1 = NULL, *prev2 = NULL;
    VkDrmFormatModifierPropertiesListEXT *list =
        (void *)unlink_struct(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT, &prev1);
    VkDrmFormatModifierPropertiesList2EXT *list2 =
        (void *)unlink_struct(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_2_EXT, &prev2);
    // Strip any duplicate modifier lists so none can reach the host, and restore them after.
    VkBaseOutStructure *extra = NULL;
    VkBaseOutStructure *dup;
    while ((dup = unlink_struct(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT, NULL)) ||
           (dup = unlink_struct(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_2_EXT, NULL))) {
        dup->pNext = extra;
        extra = dup;
    }
    host(device, format, props);
    while (extra) {
        VkBaseOutStructure *next = extra->pNext;
        if (extra->sType == VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT)
            ((VkDrmFormatModifierPropertiesListEXT *)extra)->drmFormatModifierCount = 0;
        else
            ((VkDrmFormatModifierPropertiesList2EXT *)extra)->drmFormatModifierCount = 0;
        relink((VkBaseOutStructure *)props, extra);
        extra = next;
    }
    relink(prev2, (VkBaseOutStructure *)list2);
    relink(prev1, (VkBaseOutStructure *)list);

    // The host image behind LINEAR has optimal tiling.
    const VkFormatFeatureFlags features = props->formatProperties.optimalTilingFeatures & ~VK_FORMAT_FEATURE_DISJOINT_BIT;
    const VkFormatProperties3 *props3 = (const void *)find(props, VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_3);
    const VkFormatFeatureFlags2 features2 =
        (props3 ? props3->optimalTilingFeatures : features) & ~VK_FORMAT_FEATURE_2_DISJOINT_BIT;
    const bool supported = appine_dmabuf_format(format, NULL, NULL) && features;
    if (list) {
        if (list->pDrmFormatModifierProperties && supported && list->drmFormatModifierCount)
            list->pDrmFormatModifierProperties[0] = (VkDrmFormatModifierPropertiesEXT){
                .drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR,
                .drmFormatModifierPlaneCount = 1,
                .drmFormatModifierTilingFeatures = features,
            };
        list->drmFormatModifierCount =
            supported && (!list->pDrmFormatModifierProperties || list->drmFormatModifierCount) ? 1 : 0;
    }
    if (list2) {
        if (list2->pDrmFormatModifierProperties && supported && list2->drmFormatModifierCount)
            list2->pDrmFormatModifierProperties[0] = (VkDrmFormatModifierProperties2EXT){
                .drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR,
                .drmFormatModifierPlaneCount = 1,
                .drmFormatModifierTilingFeatures = features2,
            };
        list2->drmFormatModifierCount =
            supported && (!list2->pDrmFormatModifierProperties || list2->drmFormatModifierCount) ? 1 : 0;
    }
}

void appine_dmabuf_external_buffer_properties(PFN_vkGetPhysicalDeviceExternalBufferProperties host,
                                              VkPhysicalDevice device, VkPhysicalDeviceExternalBufferInfo *info,
                                              VkExternalBufferProperties *props) {
    if (info->handleType != VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT) {
        host(device, info, props);
        return;
    }
    info->handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
    host(device, info, props);
    info->handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
    appine_dmabuf_fix_external_properties(&props->externalMemoryProperties);
}

uint32_t appine_dmabuf_image_memory_types(uint32_t types, const VkPhysicalDeviceMemoryProperties *props) {
    uint32_t hidden = 0;
    for (uint32_t i = 0; i < props->memoryTypeCount && i < 32; i++)
        if (props->memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
            hidden |= 1u << i;
    return types & ~hidden ? types & ~hidden : types;
}

static bool same_memory_type(const VkMemoryType *a, const VkMemoryType *b) {
    return a->propertyFlags == b->propertyFlags && a->heapIndex == b->heapIndex;
}

uint32_t appine_dmabuf_import_memory_type(uint32_t index, uint32_t allowed,
                                          const VkPhysicalDeviceMemoryProperties *guest,
                                          const VkPhysicalDeviceMemoryProperties *host) {
    uint32_t count = guest->memoryTypeCount < host->memoryTypeCount ? guest->memoryTypeCount : host->memoryTypeCount;
    if (count > 32)
        count = 32;
    if (index >= count)
        return UINT32_MAX;
    if (allowed & (1u << index))
        return index;
    for (uint32_t i = 0; i < count; i++)
        if ((allowed & (1u << i)) && same_memory_type(&guest->memoryTypes[i], &guest->memoryTypes[index]) &&
            same_memory_type(&host->memoryTypes[i], &host->memoryTypes[index]))
            return i;
    return UINT32_MAX;
}

void appine_dmabuf_image_requirements(const struct appine_dmabuf_image *img, VkMemoryRequirements2 *reqs) {
    VkMemoryRequirements *r = &reqs->memoryRequirements;
    if (img->explicit_layout) {
        // The size is known once the imported AHB is bound; this lower bound
        // passes the import check, which takes the AHB's own size.
        VkDeviceSize plane = img->plane.size;
        if (!plane)
            plane = img->height && img->plane.rowPitch <= UINT64_MAX / img->height
                        ? img->plane.rowPitch * img->height
                        : UINT64_MAX;
        const VkDeviceSize size =
            img->plane.offset <= UINT64_MAX - plane ? img->plane.offset + plane : UINT64_MAX;
        *r = (VkMemoryRequirements){.size = size, .alignment = 4096, .memoryTypeBits = img->memory_types};
    } else {
        const VkDeviceSize size = (img->size + APPINE_DMABUF_PAGE - 1) & ~(APPINE_DMABUF_PAGE - 1);
        *r = (VkMemoryRequirements){.size = size, .alignment = 4096, .memoryTypeBits = img->memory_types};
    }
    VkMemoryDedicatedRequirements *dedicated = (void *)find(reqs, VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS);
    if (dedicated) {
        // "Android Hardware Buffer Image Resources": AHB images require it.
        dedicated->prefersDedicatedAllocation = VK_TRUE;
        dedicated->requiresDedicatedAllocation = VK_TRUE;
    }
}

bool appine_dmabuf_plane_layout(const struct appine_dmabuf_image *img, const struct appine_ahb_desc *desc,
                                VkImageAspectFlags aspect, VkSubresourceLayout *layout) {
    *layout = (VkSubresourceLayout){0};
    if (aspect != VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT && aspect != VK_IMAGE_ASPECT_COLOR_BIT)
        return false;
    if (!desc) {
        if (!img->explicit_layout)
            return false;
        *layout = img->plane;
        return true;
    }
    const VkDeviceSize pitch = (VkDeviceSize)desc->stride * img->bpp;
    const VkDeviceSize size = pitch * desc->height;
    *layout = (VkSubresourceLayout){.rowPitch = pitch, .size = size, .arrayPitch = size, .depthPitch = size};
    return true;
}

bool appine_dmabuf_matches(const struct appine_dmabuf_image *img, const struct appine_ahb_desc *desc) {
    if (desc->format != img->ahb_format || desc->width != img->width || desc->height != img->height ||
        desc->layers != 1 || desc->stride < desc->width)
        return false;
    // A linear AHB's plane 0 starts at offset 0 with stride * bpp bytes a row.
    return !img->explicit_layout ||
           (img->plane.offset == 0 && img->plane.rowPitch == (VkDeviceSize)desc->stride * img->bpp);
}

static VkExternalMemoryHandleTypeFlags export_handle_types(const void *chain) {
    VkExternalMemoryHandleTypeFlags types = 0;
    for (const VkBaseInStructure *s = ((const VkBaseInStructure *)chain)->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO)
            types |= ((const VkExportMemoryAllocateInfo *)s)->handleTypes;
    return types;
}

enum appine_dmabuf_alloc appine_dmabuf_classify(const VkMemoryAllocateInfo *info, bool resource_ahb,
                                                bool dedicated_image, const struct appine_dmabuf_image *image) {
    const VkExternalMemoryHandleTypeFlags export_types = export_handle_types(info);
    const bool bad_export = (export_types & ~VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT) != 0;
    if (find(info, IMPORT_MEMORY_RESOURCE_INFO_MESA)) {
        if (!resource_ahb)
            return APPINE_DMABUF_NONE;
        if (bad_export || (dedicated_image && !image))
            return APPINE_DMABUF_INVALID;
        return APPINE_DMABUF_IMPORT;
    }
    if (image)
        return bad_export ? APPINE_DMABUF_INVALID : APPINE_DMABUF_IMAGE;
    if (!(export_types & VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT))
        return APPINE_DMABUF_NONE;
    if (bad_export || dedicated_image)
        return APPINE_DMABUF_INVALID;
    return APPINE_DMABUF_BUFFER;
}

void appine_dmabuf_strip_allocate_info(VkMemoryAllocateInfo *info) {
    while (unlink_struct(info, IMPORT_MEMORY_RESOURCE_INFO_MESA, NULL))
        ;
    while (unlink_struct(info, VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL))
        ;
}
