// End-to-end guest integration test suite for Appine's virtual ALSA subsystem
// (/dev/snd/{controlC0,pcmC0D0p,pcmC0D0c,timer}, /proc/asound/*, /sys/class/sound/*).
//
// Self-contained Linux 6.12 aarch64 ALSA UAPI structs so `musl-gcc -static`
// builds cleanly without kernel sound headers installed in the musl sysroot.
//
// Modes (argv[1], default "all"):
//   all            - discovery, mixer-test style control conformance, RW formats,
//                    MMAP + SYNC_PTR + poll/epoll + pause/drop, XRUN + freewheeling
//                    + rewind/forward, 16-stream concurrency + fork/SIGKILL,
//                    capture (RW/MMAP/EPOLLET/pause/drain/drop), timer
//   waveform       - plays three S16_LE streams (full volume, attenuated, muted) so
//                    the host PacedNullAudioBackend can assert rendered amplitudes
//   capture_denied - verifies /dev/snd/pcmC0D0c fails with EACCES when host
//                    capture_access refuses recording while playback stays openable
//   absent         - verifies /dev/snd, /proc/asound, /sys/class/sound are absent
//                    when no AudioBackend is attached

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", __FILE__,       \
                    __LINE__, #cond, errno, strerror(errno));                  \
            _exit(1);                                                          \
        }                                                                      \
    } while (0)

#define CHECK_EQ(a, b)                                                         \
    do {                                                                       \
        long long _a = (long long)(a);                                         \
        long long _b = (long long)(b);                                         \
        if (_a != _b) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld) (errno=%d)\n", \
                    __FILE__, __LINE__, #a, _a, #b, _b, errno);                \
            _exit(1);                                                          \
        }                                                                      \
    } while (0)

#define CHECK_ERR(expr, expected_errno)                                        \
    do {                                                                       \
        errno = 0;                                                             \
        long _rc = (long)(expr);                                               \
        if (_rc != -1 || errno != (expected_errno)) {                          \
            fprintf(stderr,                                                    \
                    "FAIL %s:%d: %s returned %ld errno=%d (expected -1/%d)\n", \
                    __FILE__, __LINE__, #expr, _rc, errno, (expected_errno));  \
            _exit(1);                                                          \
        }                                                                      \
    } while (0)

/* ---- Linux 6.12 aarch64 ALSA UAPI constants and structs ---- */

#define SNDRV_CTL_IOCTL_PVERSION        0x80045500U
#define SNDRV_CTL_IOCTL_CARD_INFO       0x81785501U
#define SNDRV_CTL_IOCTL_ELEM_LIST       0xc0505510U
#define SNDRV_CTL_IOCTL_ELEM_INFO       0xc1105511U
#define SNDRV_CTL_IOCTL_ELEM_READ       0xc4c85512U
#define SNDRV_CTL_IOCTL_ELEM_WRITE      0xc4c85513U
#define SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS 0xc0045516U
#define SNDRV_CTL_IOCTL_TLV_READ        0xc008551aU
#define SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE 0x80045530U
#define SNDRV_CTL_IOCTL_PCM_INFO        0xc1205531U

#define SNDRV_CTL_ELEM_TYPE_BOOLEAN 1U
#define SNDRV_CTL_ELEM_TYPE_INTEGER 2U
#define SNDRV_CTL_ELEM_ACCESS_READ  (1U << 0)
#define SNDRV_CTL_ELEM_ACCESS_WRITE (1U << 1)
#define SNDRV_CTL_ELEM_ACCESS_TLV_READ (1U << 4)
#define SNDRV_CTL_EVENT_ELEM        0U
#define SNDRV_CTL_EVENT_MASK_VALUE  (1U << 0)

#define SNDRV_CTL_TLVT_CONTAINER      0U
#define SNDRV_CTL_TLVT_DB_MINMAX_MUTE 5U

#define SNDRV_PCM_IOCTL_PVERSION      0x80044100U
#define SNDRV_PCM_IOCTL_INFO          0x81204101U
#define SNDRV_PCM_IOCTL_TTSTAMP       0x40044103U
#define SNDRV_PCM_IOCTL_HW_REFINE     0xc2604110U
#define SNDRV_PCM_IOCTL_HW_PARAMS     0xc2604111U
#define SNDRV_PCM_IOCTL_HW_FREE       0x00004112U
#define SNDRV_PCM_IOCTL_SW_PARAMS     0xc0884113U
#define SNDRV_PCM_IOCTL_STATUS        0x80984120U
#define SNDRV_PCM_IOCTL_DELAY         0x80084121U
#define SNDRV_PCM_IOCTL_HWSYNC        0x00004122U
#define SNDRV_PCM_IOCTL_SYNC_PTR      0xc0884123U
#define SNDRV_PCM_IOCTL_STATUS_EXT    0xc0984124U
#define SNDRV_PCM_IOCTL_PREPARE       0x00004140U
#define SNDRV_PCM_IOCTL_START         0x00004142U
#define SNDRV_PCM_IOCTL_DROP          0x00004143U
#define SNDRV_PCM_IOCTL_DRAIN         0x00004144U
#define SNDRV_PCM_IOCTL_PAUSE         0x40044145U
#define SNDRV_PCM_IOCTL_REWIND        0x40084146U
#define SNDRV_PCM_IOCTL_FORWARD       0x40084149U
#define SNDRV_PCM_IOCTL_WRITEI_FRAMES 0x40184150U
#define SNDRV_PCM_IOCTL_READI_FRAMES  0x80184151U

#define SNDRV_PCM_MMAP_OFFSET_DATA    0x00000000ULL
#define SNDRV_PCM_MMAP_OFFSET_STATUS  0x80000000ULL
#define SNDRV_PCM_MMAP_OFFSET_CONTROL 0x81000000ULL

#define SNDRV_PCM_ACCESS_MMAP_INTERLEAVED 0U
#define SNDRV_PCM_ACCESS_RW_INTERLEAVED   3U
#define SNDRV_PCM_SUBFORMAT_STD           0U

#define SNDRV_PCM_FORMAT_U8       1U
#define SNDRV_PCM_FORMAT_S16_LE   2U
#define SNDRV_PCM_FORMAT_S24_LE   6U
#define SNDRV_PCM_FORMAT_S32_LE   10U
#define SNDRV_PCM_FORMAT_FLOAT_LE 14U
#define SNDRV_PCM_FORMAT_S24_3LE  32U

#define SNDRV_PCM_STATE_SETUP    1U
#define SNDRV_PCM_STATE_PREPARED 2U
#define SNDRV_PCM_STATE_RUNNING  3U
#define SNDRV_PCM_STATE_XRUN     4U
#define SNDRV_PCM_STATE_DRAINING 5U
#define SNDRV_PCM_STATE_PAUSED   6U

#define SNDRV_PCM_TSTAMP_ENABLE       1U
#define SNDRV_PCM_TSTAMP_TYPE_MONOTONIC 1U

#define SNDRV_PCM_SYNC_PTR_HWSYNC    (1U << 0)
#define SNDRV_PCM_SYNC_PTR_APPL      (1U << 1)
#define SNDRV_PCM_SYNC_PTR_AVAIL_MIN (1U << 2)

#define SNDRV_PCM_HW_PARAM_ACCESS   0
#define SNDRV_PCM_HW_PARAM_FORMAT   1
#define SNDRV_PCM_HW_PARAM_SUBFORMAT 2
#define SNDRV_PCM_HW_PARAM_FIRST_INTERVAL 8
#define SNDRV_PCM_HW_PARAM_CHANNELS 10
#define SNDRV_PCM_HW_PARAM_RATE     11
#define SNDRV_PCM_HW_PARAM_PERIOD_SIZE 13
#define SNDRV_PCM_HW_PARAM_PERIODS  15
#define SNDRV_PCM_HW_PARAM_BUFFER_SIZE 17

#define SNDRV_TIMER_IOCTL_PVERSION    0x80045400U
#define SNDRV_TIMER_IOCTL_NEXT_DEVICE 0xc0145401U
#define SNDRV_TIMER_IOCTL_SELECT      0x40345410U
#define SNDRV_TIMER_IOCTL_PARAMS      0x40505412U
#define SNDRV_TIMER_IOCTL_START       0x000054a0U
#define SNDRV_TIMER_IOCTL_STOP        0x000054a1U
#define SNDRV_TIMER_IOCTL_TREAD64     0x400454a4U

#define SNDRV_TIMER_CLASS_NONE     (-1)
#define SNDRV_TIMER_CLASS_GLOBAL   1
#define SNDRV_TIMER_SCLASS_NONE    0
#define SNDRV_TIMER_GLOBAL_SYSTEM  0
#define SNDRV_TIMER_PSFLG_AUTO     (1U << 0)
#define SNDRV_TIMER_EVENT_TICK     1U

struct snd_ctl_card_info {
    int32_t card;
    int32_t pad;
    uint8_t id[16];
    uint8_t driver[16];
    uint8_t name[32];
    uint8_t longname[80];
    uint8_t reserved_[16];
    uint8_t mixername[80];
    uint8_t components[128];
};

struct snd_ctl_elem_id {
    uint32_t numid;
    uint32_t iface;
    uint32_t device;
    uint32_t subdevice;
    uint8_t name[44];
    uint32_t index;
};

struct snd_ctl_elem_list {
    uint32_t offset;
    uint32_t space;
    uint32_t used;
    uint32_t count;
    struct snd_ctl_elem_id *pids;
    uint8_t reserved[56];
};

struct snd_ctl_elem_info {
    struct snd_ctl_elem_id id;
    uint32_t type;
    uint32_t access;
    uint32_t count;
    int32_t owner;
    union {
        struct {
            int64_t min;
            int64_t max;
            int64_t step;
        } integer;
        uint8_t raw[128];
    } value;
    uint8_t reserved[64];
};

struct snd_ctl_elem_value {
    struct snd_ctl_elem_id id;
    uint32_t indirect;
    uint32_t pad;
    union {
        int64_t integer[128];
        uint8_t raw[1024];
    } value;
    uint8_t reserved[128];
};

struct snd_ctl_tlv_buf {
    uint32_t numid;
    uint32_t length;
    uint32_t data[32];
};

struct snd_ctl_event {
    int32_t type;
    uint32_t mask;
    struct snd_ctl_elem_id id;
};

struct snd_pcm_info {
    uint32_t device;
    uint32_t subdevice;
    int32_t stream;
    int32_t card;
    uint8_t id[64];
    uint8_t name[80];
    uint8_t subname[32];
    int32_t dev_class;
    int32_t dev_subclass;
    uint32_t subdevices_count;
    uint32_t subdevices_avail;
    uint8_t sync[16];
    uint8_t reserved[64];
};

struct snd_mask {
    uint32_t bits[8];
};

struct snd_interval {
    uint32_t min;
    uint32_t max;
    uint32_t flags;
};

struct snd_pcm_hw_params {
    uint32_t flags;
    struct snd_mask masks[3];
    struct snd_mask mres[5];
    struct snd_interval intervals[12];
    struct snd_interval ires[9];
    uint32_t rmask;
    uint32_t cmask;
    uint32_t info;
    uint32_t msbits;
    uint32_t rate_num;
    uint32_t rate_den;
    uint64_t fifo_size;
    uint8_t reserved[64];
};

struct snd_pcm_sw_params {
    int32_t tstamp_mode;
    uint32_t period_step;
    uint32_t sleep_min;
    uint32_t pad0;
    uint64_t avail_min;
    uint64_t xfer_align;
    uint64_t start_threshold;
    uint64_t stop_threshold;
    uint64_t silence_threshold;
    uint64_t silence_size;
    uint64_t boundary;
    uint32_t proto;
    uint32_t tstamp_type;
    uint8_t reserved[56];
};

struct snd_pcm_status {
    uint32_t state;
    uint32_t pad0;
    struct timespec trigger_tstamp;
    struct timespec tstamp;
    uint64_t appl_ptr;
    uint64_t hw_ptr;
    int64_t delay;
    uint64_t avail;
    uint64_t avail_max;
    uint64_t overrange;
    uint32_t suspended_state;
    uint32_t audio_tstamp_data;
    struct timespec audio_tstamp;
    struct timespec driver_tstamp;
    uint32_t audio_tstamp_accuracy;
    uint8_t reserved[20];
};

struct snd_pcm_mmap_status {
    uint32_t state;
    int32_t pad1;
    uint64_t hw_ptr;
    struct timespec tstamp;
    uint32_t suspended_state;
    uint32_t pad3;
    struct timespec audio_tstamp;
};

struct snd_pcm_mmap_control {
    uint64_t appl_ptr;
    uint64_t avail_min;
};

struct snd_pcm_sync_ptr {
    uint32_t flags;
    uint32_t pad0;
    union {
        struct snd_pcm_mmap_status status;
        uint8_t reserved[64];
    } s;
    union {
        struct snd_pcm_mmap_control control;
        uint8_t reserved[64];
    } c;
};

struct snd_xferi {
    int64_t result;
    void *buf;
    uint64_t frames;
};

struct snd_timer_id {
    int32_t dev_class;
    int32_t dev_sclass;
    int32_t card;
    int32_t device;
    int32_t subdevice;
};

struct snd_timer_select {
    struct snd_timer_id id;
    uint8_t reserved[32];
};

struct snd_timer_params {
    uint32_t flags;
    uint32_t ticks;
    uint32_t queue_size;
    uint32_t reserved0;
    uint32_t filter;
    uint8_t reserved[60];
};

struct snd_timer_read {
    uint32_t resolution;
    uint32_t ticks;
};

struct snd_timer_tread {
    int32_t event;
    int32_t pad0;
    struct timespec tstamp;
    uint32_t val;
    uint32_t pad1;
};

_Static_assert(sizeof(struct snd_ctl_card_info) == 376, "card_info");
_Static_assert(sizeof(struct snd_ctl_elem_id) == 64, "elem_id");
_Static_assert(sizeof(struct snd_ctl_elem_list) == 80, "elem_list");
_Static_assert(sizeof(struct snd_ctl_elem_info) == 272, "elem_info");
_Static_assert(sizeof(struct snd_ctl_elem_value) == 1224, "elem_value");
_Static_assert(sizeof(struct snd_ctl_event) == 72, "ctl_event");
_Static_assert(sizeof(struct snd_pcm_info) == 288, "pcm_info");
_Static_assert(sizeof(struct snd_pcm_hw_params) == 608, "hw_params");
_Static_assert(sizeof(struct snd_pcm_sw_params) == 136, "sw_params");
_Static_assert(sizeof(struct snd_pcm_status) == 152, "pcm_status");
_Static_assert(sizeof(struct snd_pcm_sync_ptr) == 136, "sync_ptr");
_Static_assert(sizeof(struct snd_xferi) == 24, "xferi");
_Static_assert(sizeof(struct snd_timer_id) == 20, "timer_id");
_Static_assert(sizeof(struct snd_timer_select) == 52, "timer_select");
_Static_assert(sizeof(struct snd_timer_params) == 80, "timer_params");
_Static_assert(sizeof(struct snd_timer_read) == 8, "timer_read");
_Static_assert(sizeof(struct snd_timer_tread) == 32, "timer_tread");

/* ---- Helpers ---- */

static void read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1);
    CHECK(n >= 0);
    buf[n] = '\0';
    close(fd);
}

static void hw_params_any(struct snd_pcm_hw_params *hw) {
    memset(hw, 0, sizeof(*hw));
    for (int i = 0; i < 3; i++) {
        for (int w = 0; w < 8; w++) {
            hw->masks[i].bits[w] = 0xffffffffU;
        }
    }
    for (int i = 0; i < 12; i++) {
        hw->intervals[i].min = 0;
        hw->intervals[i].max = 0xffffffffU;
        hw->intervals[i].flags = 0;
    }
    hw->rmask = 0xffffffffU;
}

static void mask_set_single(struct snd_mask *m, uint32_t bit) {
    memset(m, 0, sizeof(*m));
    m->bits[bit / 32U] = 1U << (bit % 32U);
}

static void interval_set_single(struct snd_interval *iv, uint32_t val) {
    iv->min = val;
    iv->max = val;
    iv->flags = (1U << 2); /* integer */
}

static void configure_pcm(int fd, uint32_t access, uint32_t fmt,
                          uint32_t channels, uint32_t rate,
                          uint32_t period_frames, uint32_t periods,
                          uint32_t *out_period, uint32_t *out_buffer,
                          uint64_t *out_boundary) {
    struct snd_pcm_hw_params hw;
    hw_params_any(&hw);
    mask_set_single(&hw.masks[SNDRV_PCM_HW_PARAM_ACCESS], access);
    mask_set_single(&hw.masks[SNDRV_PCM_HW_PARAM_FORMAT], fmt);
    mask_set_single(&hw.masks[SNDRV_PCM_HW_PARAM_SUBFORMAT],
                    SNDRV_PCM_SUBFORMAT_STD);
    interval_set_single(&hw.intervals[SNDRV_PCM_HW_PARAM_CHANNELS -
                                      SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                        channels);
    interval_set_single(&hw.intervals[SNDRV_PCM_HW_PARAM_RATE -
                                      SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                        rate);
    interval_set_single(&hw.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE -
                                      SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                        period_frames);
    interval_set_single(&hw.intervals[SNDRV_PCM_HW_PARAM_PERIODS -
                                      SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                        periods);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_HW_REFINE, &hw), 0);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw), 0);

    uint32_t p = hw.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE -
                              SNDRV_PCM_HW_PARAM_FIRST_INTERVAL]
                     .min;
    uint32_t b = hw.intervals[SNDRV_PCM_HW_PARAM_BUFFER_SIZE -
                              SNDRV_PCM_HW_PARAM_FIRST_INTERVAL]
                     .min;
    CHECK_EQ(p, period_frames);
    CHECK_EQ(b, period_frames * periods);

    struct snd_pcm_sw_params sw;
    memset(&sw, 0, sizeof(sw));
    sw.tstamp_mode = SNDRV_PCM_TSTAMP_ENABLE;
    sw.period_step = 1;
    sw.avail_min = p;
    sw.start_threshold = (periods >= 4) ? (p * 2) : p;
    sw.stop_threshold = b;
    sw.tstamp_type = SNDRV_PCM_TSTAMP_TYPE_MONOTONIC;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw), 0);
    CHECK(sw.boundary >= b);
    CHECK_EQ(sw.boundary % b, 0);

    int32_t ttype = SNDRV_PCM_TSTAMP_TYPE_MONOTONIC;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_TTSTAMP, &ttype), 0);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PREPARE), 0);

    if (out_period) *out_period = p;
    if (out_buffer) *out_buffer = b;
    if (out_boundary) *out_boundary = sw.boundary;
}

static void set_master_volume(int ctl_fd, int64_t vol, int64_t unmuted) {
    struct snd_ctl_elem_value val;
    memset(&val, 0, sizeof(val));
    val.id.numid = 1; /* Master Playback Volume */
    val.value.integer[0] = vol;
    CHECK_EQ(ioctl(ctl_fd, SNDRV_CTL_IOCTL_ELEM_WRITE, &val), 0);

    memset(&val, 0, sizeof(val));
    val.id.numid = 2; /* Master Playback Switch */
    val.value.integer[0] = unmuted;
    CHECK_EQ(ioctl(ctl_fd, SNDRV_CTL_IOCTL_ELEM_WRITE, &val), 0);
}

static void sync_ptr_read(int fd, struct snd_pcm_sync_ptr *sp) {
    memset(sp, 0, sizeof(*sp));
    sp->flags = SNDRV_PCM_SYNC_PTR_HWSYNC | SNDRV_PCM_SYNC_PTR_APPL |
                SNDRV_PCM_SYNC_PTR_AVAIL_MIN;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_SYNC_PTR, sp), 0);
}

static void sync_ptr_write(int fd, uint64_t appl_ptr, uint64_t avail_min,
                           struct snd_pcm_sync_ptr *sp) {
    memset(sp, 0, sizeof(*sp));
    sp->flags = 0; /* write appl_ptr & avail_min */
    sp->c.control.appl_ptr = appl_ptr;
    sp->c.control.avail_min = avail_min;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_SYNC_PTR, sp), 0);
}

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

/* ---- Test cases ---- */

static void test_absent(void) {
    struct stat st;
    CHECK_ERR(stat("/dev/snd", &st), ENOENT);
    CHECK_ERR(stat("/proc/asound", &st), ENOENT);
    CHECK_ERR(stat("/sys/class/sound", &st), ENOENT);
    CHECK_ERR(stat("/sys/dev/char/116:0", &st), ENOENT);
}

static void test_discovery(void) {
    struct stat st;
    CHECK_EQ(stat("/dev/snd/controlC0", &st), 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK_EQ(major(st.st_rdev), 116);
    CHECK_EQ(minor(st.st_rdev), 0);
    CHECK_EQ(st.st_mode & 0777, 0666);

    CHECK_EQ(stat("/dev/snd/pcmC0D0p", &st), 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK_EQ(major(st.st_rdev), 116);
    CHECK_EQ(minor(st.st_rdev), 16);
    CHECK_EQ(st.st_mode & 0777, 0666);

    CHECK_EQ(stat("/dev/snd/pcmC0D0c", &st), 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK_EQ(major(st.st_rdev), 116);
    CHECK_EQ(minor(st.st_rdev), 24);
    CHECK_EQ(st.st_mode & 0777, 0666);

    CHECK_EQ(stat("/dev/snd/timer", &st), 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK_EQ(major(st.st_rdev), 116);
    CHECK_EQ(minor(st.st_rdev), 33);
    CHECK_EQ(st.st_mode & 0777, 0666);

    char buf[512];
    read_file_str("/proc/asound/cards", buf, sizeof(buf));
    CHECK(strstr(buf, "Appine") != NULL);
    read_file_str("/proc/asound/devices", buf, sizeof(buf));
    CHECK(strstr(buf, "24: [ 0- 0]: digital audio capture") != NULL);
    read_file_str("/proc/asound/pcm", buf, sizeof(buf));
    CHECK(strstr(buf, "00-00:") != NULL);
    CHECK(strstr(buf, "playback 16") != NULL);
    CHECK(strstr(buf, "capture 16") != NULL);
    read_file_str("/proc/asound/card0/id", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "Appine\n"), 0);
    read_file_str("/proc/asound/card0/pcm0p/sub0/status", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "closed\n"), 0);
    read_file_str("/proc/asound/card0/pcm0c/info", buf, sizeof(buf));
    CHECK(strstr(buf, "stream: CAPTURE") != NULL);
    CHECK(strstr(buf, "subdevices_avail: 16") != NULL);
    read_file_str("/proc/asound/card0/pcm0c/sub0/status", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "closed\n"), 0);

    char linkbuf[128];
    ssize_t ln = readlink("/proc/asound/Appine", linkbuf, sizeof(linkbuf) - 1);
    CHECK(ln > 0);
    linkbuf[ln] = '\0';
    CHECK_EQ(strcmp(linkbuf, "card0"), 0);

    CHECK_EQ(stat("/sys/class/sound/card0", &st), 0);
    CHECK_EQ(stat("/sys/class/sound/controlC0/dev", &st), 0);
    read_file_str("/sys/class/sound/controlC0/dev", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "116:0\n"), 0);
    read_file_str("/sys/class/sound/pcmC0D0p/dev", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "116:16\n"), 0);
    read_file_str("/sys/class/sound/pcmC0D0c/dev", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "116:24\n"), 0);
    read_file_str("/sys/dev/char/116:24/dev", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "116:24\n"), 0);
    read_file_str("/sys/dev/char/116:33/dev", buf, sizeof(buf));
    CHECK_EQ(strcmp(buf, "116:33\n"), 0);

    int ctl = open("/dev/snd/controlC0", O_RDWR);
    CHECK(ctl >= 0);
    CHECK_ERR(lseek(ctl, 0, SEEK_SET), ESPIPE);

    uint32_t ver = 0;
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_PVERSION, &ver), 0);
    CHECK(ver >= 0x00020000U);

    struct snd_ctl_card_info ci;
    memset(&ci, 0, sizeof(ci));
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_CARD_INFO, &ci), 0);
    CHECK_EQ(ci.card, 0);
    CHECK_EQ(strcmp((const char *)ci.id, "Appine"), 0);

    int32_t dev = -1;
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, &dev), 0);
    CHECK_EQ(dev, 0);
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, &dev), 0);
    CHECK_EQ(dev, -1);

    struct snd_pcm_info pi;
    memset(&pi, 0, sizeof(pi));
    pi.device = 0;
    pi.subdevice = 0;
    pi.stream = 0; /* playback */
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_PCM_INFO, &pi), 0);
    CHECK_EQ(pi.subdevices_count, 16);

    memset(&pi, 0, sizeof(pi));
    pi.device = 0;
    pi.subdevice = 0;
    pi.stream = 1; /* capture */
    CHECK_EQ(ioctl(ctl, SNDRV_CTL_IOCTL_PCM_INFO, &pi), 0);
    CHECK_EQ(pi.stream, 1);
    CHECK_EQ(pi.subdevices_count, 16);
    close(ctl);
}

/* Modeled after Linux kselftest tools/testing/selftests/alsa/mixer-test.c */
static void test_mixer_conformance(void) {
    int fd1 = open("/dev/snd/controlC0", O_RDWR | O_NONBLOCK);
    int fd2 = open("/dev/snd/controlC0", O_RDWR | O_NONBLOCK);
    CHECK(fd1 >= 0 && fd2 >= 0);

    struct snd_ctl_elem_list list;
    memset(&list, 0, sizeof(list));
    CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_ELEM_LIST, &list), 0);
    CHECK(list.count >= 3 && list.count <= 32);

    struct snd_ctl_elem_id ids[32];
    memset(ids, 0, sizeof(ids));
    list.space = list.count;
    list.pids = ids;
    CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_ELEM_LIST, &list), 0);
    CHECK_EQ(list.used, list.count);

    int32_t subscribe = 1;
    CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS, &subscribe), 0);

    /* Iterate every control element like kselftest mixer-test. */
    for (uint32_t i = 0; i < list.used; i++) {
        struct snd_ctl_elem_info info;
        memset(&info, 0, sizeof(info));
        info.id = ids[i];
        CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_ELEM_INFO, &info), 0);
        CHECK(info.count > 0 && info.count <= 128);
        CHECK((info.access & SNDRV_CTL_ELEM_ACCESS_READ) != 0);

        struct snd_ctl_elem_value orig;
        memset(&orig, 0, sizeof(orig));
        orig.id = info.id;
        CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_ELEM_READ, &orig), 0);

        if (info.type == SNDRV_CTL_ELEM_TYPE_INTEGER) {
            CHECK(info.value.integer.min <= info.value.integer.max);
            for (uint32_t c = 0; c < info.count; c++) {
                CHECK(orig.value.integer[c] >= info.value.integer.min);
                CHECK(orig.value.integer[c] <= info.value.integer.max);
            }
        } else if (info.type == SNDRV_CTL_ELEM_TYPE_BOOLEAN) {
            for (uint32_t c = 0; c < info.count; c++) {
                CHECK(orig.value.integer[c] == 0 || orig.value.integer[c] == 1);
            }
        }

        if (info.access & SNDRV_CTL_ELEM_ACCESS_TLV_READ) {
            struct snd_ctl_tlv_buf tlv;
            memset(&tlv, 0, sizeof(tlv));
            tlv.numid = info.id.numid;
            tlv.length = sizeof(tlv.data);
            CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_TLV_READ, &tlv), 0);
            CHECK(tlv.length >= 8);
            if (info.id.numid == 1) {
                CHECK_EQ(tlv.data[0], SNDRV_CTL_TLVT_DB_MINMAX_MUTE);
            } else if (info.id.numid == 3) {
                CHECK_EQ(tlv.data[0], SNDRV_CTL_TLVT_CONTAINER);
            }
        }

        if (info.access & SNDRV_CTL_ELEM_ACCESS_WRITE) {
            int64_t lo = (info.type == SNDRV_CTL_ELEM_TYPE_BOOLEAN)
                             ? 0
                             : info.value.integer.min;
            int64_t hi = (info.type == SNDRV_CTL_ELEM_TYPE_BOOLEAN)
                             ? 1
                             : info.value.integer.max;

            /* Out-of-range writes must be rejected with EINVAL. */
            struct snd_ctl_elem_value bad = orig;
            bad.value.integer[0] = hi + 1;
            CHECK_ERR(ioctl(fd2, SNDRV_CTL_IOCTL_ELEM_WRITE, &bad), EINVAL);
            bad.value.integer[0] = lo - 1;
            CHECK_ERR(ioctl(fd2, SNDRV_CTL_IOCTL_ELEM_WRITE, &bad), EINVAL);

            /* Write boundary values via fd2, verify read-back and fd1 event. */
            int64_t probes[3] = {lo, (lo + hi) / 2, hi};
            int64_t cur = orig.value.integer[0];
            for (int p = 0; p < 3; p++) {
                int64_t target = probes[p];
                struct snd_ctl_elem_value w = orig;
                for (uint32_t c = 0; c < info.count; c++) {
                    w.value.integer[c] = target;
                }
                CHECK_EQ(ioctl(fd2, SNDRV_CTL_IOCTL_ELEM_WRITE, &w), 0);

                struct snd_ctl_elem_value rb;
                memset(&rb, 0, sizeof(rb));
                rb.id = info.id;
                CHECK_EQ(ioctl(fd1, SNDRV_CTL_IOCTL_ELEM_READ, &rb), 0);
                CHECK_EQ(rb.value.integer[0], target);

                struct pollfd pfd = {.fd = fd1, .events = POLLIN};
                if (target != cur) {
                    CHECK_EQ(poll(&pfd, 1, 100), 1);
                    CHECK((pfd.revents & POLLIN) != 0);
                    struct snd_ctl_event ev;
                    CHECK_EQ(read(fd1, &ev, sizeof(ev)),
                             (ssize_t)sizeof(ev));
                    CHECK_EQ(ev.type, SNDRV_CTL_EVENT_ELEM);
                    CHECK_EQ(ev.mask, SNDRV_CTL_EVENT_MASK_VALUE);
                    CHECK_EQ(ev.id.numid, info.id.numid);
                } else {
                    /* No-op write must not emit a spurious event. */
                    CHECK_EQ(poll(&pfd, 1, 0), 0);
                }
                cur = target;
            }

            /* Restore original value and drain any event. */
            CHECK_EQ(ioctl(fd2, SNDRV_CTL_IOCTL_ELEM_WRITE, &orig), 0);
            struct snd_ctl_event ev;
            while (read(fd1, &ev, sizeof(ev)) > 0) {
            }
        } else {
            /* Read-only control must reject writes with EPERM. */
            CHECK_ERR(ioctl(fd2, SNDRV_CTL_IOCTL_ELEM_WRITE, &orig), EPERM);
        }
    }

    close(fd1);
    close(fd2);
}

static void fill_sine_frames(uint32_t fmt, uint32_t channels, uint32_t frames,
                             uint32_t rate, uint8_t *out) {
    const double two_pi = 6.283185307179586;
    for (uint32_t f = 0; f < frames; f++) {
        double s = 0.5 * sin(two_pi * 440.0 * (double)f / (double)rate);
        for (uint32_t ch = 0; ch < channels; ch++) {
            size_t idx = (size_t)f * channels + ch;
            switch (fmt) {
            case SNDRV_PCM_FORMAT_U8:
                out[idx] = (uint8_t)(128 + (int)(s * 120.0));
                break;
            case SNDRV_PCM_FORMAT_S16_LE: {
                int16_t v = (int16_t)(s * 32767.0);
                memcpy(out + idx * 2, &v, 2);
                break;
            }
            case SNDRV_PCM_FORMAT_S24_LE: {
                int32_t v = (int32_t)(s * 8388607.0) & 0x00ffffff;
                memcpy(out + idx * 4, &v, 4);
                break;
            }
            case SNDRV_PCM_FORMAT_S24_3LE: {
                int32_t v = (int32_t)(s * 8388607.0);
                out[idx * 3 + 0] = (uint8_t)(v & 0xff);
                out[idx * 3 + 1] = (uint8_t)((v >> 8) & 0xff);
                out[idx * 3 + 2] = (uint8_t)((v >> 16) & 0xff);
                break;
            }
            case SNDRV_PCM_FORMAT_S32_LE: {
                int32_t v = (int32_t)(s * 2147483647.0);
                memcpy(out + idx * 4, &v, 4);
                break;
            }
            case SNDRV_PCM_FORMAT_FLOAT_LE: {
                float v = (float)s;
                memcpy(out + idx * 4, &v, 4);
                break;
            }
            default:
                CHECK(0);
            }
        }
    }
}

static size_t format_bytes(uint32_t fmt) {
    switch (fmt) {
    case SNDRV_PCM_FORMAT_U8:
        return 1;
    case SNDRV_PCM_FORMAT_S16_LE:
        return 2;
    case SNDRV_PCM_FORMAT_S24_3LE:
        return 3;
    case SNDRV_PCM_FORMAT_S24_LE:
    case SNDRV_PCM_FORMAT_S32_LE:
    case SNDRV_PCM_FORMAT_FLOAT_LE:
        return 4;
    default:
        return 0;
    }
}

static void test_pcm_rw_formats(void) {
    const uint32_t formats[6] = {
        SNDRV_PCM_FORMAT_U8,      SNDRV_PCM_FORMAT_S16_LE,
        SNDRV_PCM_FORMAT_S24_LE,  SNDRV_PCM_FORMAT_S24_3LE,
        SNDRV_PCM_FORMAT_S32_LE,  SNDRV_PCM_FORMAT_FLOAT_LE,
    };
    const uint32_t rate = 48000;
    const uint32_t channels = 2;
    const uint32_t period = 480; /* 10 ms per period */
    const uint32_t periods = 4;  /* 40 ms total buffer */

    int fd = open("/dev/snd/pcmC0D0p", O_RDWR);
    CHECK(fd >= 0);
    CHECK_ERR(lseek(fd, 0, SEEK_SET), ESPIPE);

    uint32_t pver = 0;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PVERSION, &pver), 0);
    CHECK(pver >= 0x0002000eU);
    struct snd_pcm_info pi;
    memset(&pi, 0, sizeof(pi));
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_INFO, &pi), 0);
    CHECK_EQ(pi.subdevices_count, 16);

    uint8_t *buf = malloc((size_t)period * channels * 4);
    CHECK(buf != NULL);

    for (size_t i = 0; i < 6; i++) {
        uint32_t fmt = formats[i];
        configure_pcm(fd, SNDRV_PCM_ACCESS_RW_INTERLEAVED, fmt, channels, rate,
                      period, periods, NULL, NULL, NULL);
        fill_sine_frames(fmt, channels, period, rate, buf);

        /* Write 5 periods (> 4-period buffer) so blocking WRITEI_FRAMES sleeps
         * and wakes via the paced backend's eventfd. */
        for (int p = 0; p < 5; p++) {
            struct snd_xferi xfer = {.result = 0, .buf = buf, .frames = period};
            CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), 0);
            CHECK_EQ(xfer.result, (int64_t)period);
        }

        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_HWSYNC), 0);
        int64_t delay = -1;
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DELAY, &delay), 0);
        CHECK(delay >= 0);

        struct snd_pcm_status st;
        memset(&st, 0, sizeof(st));
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS_EXT, &st), 0);
        CHECK(st.state == SNDRV_PCM_STATE_RUNNING ||
              st.state == SNDRV_PCM_STATE_SETUP);
        CHECK(st.appl_ptr >= 5 * period);

        /* DRAIN waits until all frames finish rendering and transitions to SETUP. */
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DRAIN), 0);
        memset(&st, 0, sizeof(st));
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
        CHECK_EQ(st.state, SNDRV_PCM_STATE_SETUP);
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_HW_FREE), 0);
    }

    free(buf);
    close(fd);
}

static void test_pcm_mmap_poll_pause(void) {
    const uint32_t rate = 48000;
    const uint32_t channels = 2;
    const uint32_t period = 480; /* 10 ms */
    const uint32_t periods = 4;  /* 40 ms */
    uint32_t buf_frames = 0;
    uint64_t boundary = 0;

    int fd = open("/dev/snd/pcmC0D0p", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0);
    configure_pcm(fd, SNDRV_PCM_ACCESS_MMAP_INTERLEAVED,
                  SNDRV_PCM_FORMAT_S16_LE, channels, rate, period, periods,
                  NULL, &buf_frames, &boundary);

    /* Status/control mmap offsets must fail with ENXIO (forces SYNC_PTR). */
    void *bad = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd,
                     (off_t)SNDRV_PCM_MMAP_OFFSET_STATUS);
    CHECK(bad == MAP_FAILED && errno == ENXIO);
    bad = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
               (off_t)SNDRV_PCM_MMAP_OFFSET_CONTROL);
    CHECK(bad == MAP_FAILED && errno == ENXIO);

    size_t frame_bytes = channels * format_bytes(SNDRV_PCM_FORMAT_S16_LE);
    size_t map_len = (size_t)buf_frames * frame_bytes;
    uint8_t *ring = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                         (off_t)SNDRV_PCM_MMAP_OFFSET_DATA);
    CHECK(ring != MAP_FAILED);

    /* Pre-fill entire buffer via mmap and publish appl_ptr via SYNC_PTR. */
    fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, channels, buf_frames, rate, ring);

    struct snd_pcm_sync_ptr sp;
    sync_ptr_write(fd, buf_frames, period, &sp);
    /* appl_ptr >= start_threshold auto-starts the substream. */
    CHECK_EQ(sp.s.status.state, SNDRV_PCM_STATE_RUNNING);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.fd = fd};
    CHECK_EQ(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), 0);

    uint64_t appl = buf_frames;
    for (int iter = 0; iter < 4; iter++) {
        if (iter % 2 == 0) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            int n = poll(&pfd, 1, 2000);
            CHECK_EQ(n, 1);
            CHECK((pfd.revents & POLLOUT) != 0);
        } else {
            struct epoll_event out_ev;
            int n = epoll_wait(ep, &out_ev, 1, 2000);
            CHECK_EQ(n, 1);
            CHECK((out_ev.events & EPOLLOUT) != 0);
        }

        sync_ptr_read(fd, &sp);
        CHECK_EQ(sp.s.status.state, SNDRV_PCM_STATE_RUNNING);

        uint64_t hw = sp.s.status.hw_ptr;
        uint64_t avail = (hw + buf_frames - appl) % boundary;
        CHECK(avail >= period);

        /* Refill one period in-place in the mapped ring. */
        uint32_t offset_frames = (uint32_t)(appl % buf_frames);
        fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, channels, period, rate,
                         ring + offset_frames * frame_bytes);
        appl = (appl + period) % boundary;
        sync_ptr_write(fd, appl, period, &sp);
    }

    /* PAUSE freezes hw_ptr; RESUME (PAUSE 0) continues advancing it.
     * Linux ALSA passes the pause flag (0/1) directly by value, not by pointer. */
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PAUSE, 1), 0);
    sync_ptr_read(fd, &sp);
    CHECK_EQ(sp.s.status.state, SNDRV_PCM_STATE_PAUSED);
    uint64_t paused_hw = sp.s.status.hw_ptr;
    sleep_ms(20);
    sync_ptr_read(fd, &sp);
    CHECK_EQ(sp.s.status.hw_ptr, paused_hw);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PAUSE, 0), 0);
    int resumed = 0;
    for (int i = 0; i < 40; i++) {
        sync_ptr_read(fd, &sp);
        if (sp.s.status.hw_ptr > paused_hw ||
            sp.s.status.state == SNDRV_PCM_STATE_XRUN) {
            resumed = 1;
            break;
        }
        sleep_ms(5);
    }
    CHECK(resumed);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DROP), 0);
    CHECK_EQ(munmap(ring, map_len), 0);
    close(ep);
    close(fd);
}

static void test_xrun_freewheel_rewind(void) {
    const uint32_t rate = 48000;
    const uint32_t channels = 2;
    const uint32_t period = 240; /* 5 ms */
    const uint32_t periods = 2;  /* 10 ms buffer */
    uint32_t buf_frames = 0;
    uint64_t boundary = 0;

    int fd = open("/dev/snd/pcmC0D0p", O_RDWR);
    CHECK(fd >= 0);
    configure_pcm(fd, SNDRV_PCM_ACCESS_RW_INTERLEAVED, SNDRV_PCM_FORMAT_S16_LE,
                  channels, rate, period, periods, NULL, &buf_frames,
                  &boundary);

    uint8_t *buf = malloc((size_t)period * channels * 2);
    CHECK(buf != NULL);
    fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, channels, period, rate, buf);

    struct snd_xferi xfer = {.result = 0, .buf = buf, .frames = period};
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), 0);

    /* Wait past the 10 ms buffer so the paced backend triggers XRUN. */
    struct snd_pcm_status st;
    int saw_xrun = 0;
    for (int i = 0; i < 100; i++) {
        memset(&st, 0, sizeof(st));
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
        if (st.state == SNDRV_PCM_STATE_XRUN) {
            saw_xrun = 1;
            break;
        }
        sleep_ms(5);
    }
    CHECK(saw_xrun);

    xfer.result = 0;
    CHECK_ERR(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), EPIPE);

    /* Recover from XRUN via PREPARE and switch to explicit-start freewheeling mode. */
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PREPARE), 0);
    struct snd_pcm_sw_params sw;
    memset(&sw, 0, sizeof(sw));
    sw.tstamp_mode = SNDRV_PCM_TSTAMP_ENABLE;
    sw.period_step = 1;
    sw.avail_min = period;
    sw.start_threshold = boundary; /* explicit START */
    sw.stop_threshold = boundary;  /* freewheeling */
    sw.tstamp_type = SNDRV_PCM_TSTAMP_TYPE_MONOTONIC;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw), 0);

    xfer.result = 0;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), 0);
    memset(&st, 0, sizeof(st));
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK_EQ(st.state, SNDRV_PCM_STATE_PREPARED);

    /* Deterministically rewind and forward while PREPARED, then START explicitly. */
    uint64_t rew = 60;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_REWIND, &rew), 0);
    CHECK_EQ(rew, 60);
    uint64_t fwd = 60;
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_FORWARD, &fwd), 0);
    CHECK_EQ(fwd, 60);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_START), 0);

    /* Sleep well past buffer duration: freewheeling must remain RUNNING. */
    sleep_ms(30);
    memset(&st, 0, sizeof(st));
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK_EQ(st.state, SNDRV_PCM_STATE_RUNNING);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DROP), 0);
    free(buf);
    close(fd);
}

static void *concurrent_player(void *arg) {
    int fd = *(int *)arg;
    const uint32_t rate = 48000;
    const uint32_t channels = 2;
    const uint32_t period = 480; /* 10 ms */
    configure_pcm(fd, SNDRV_PCM_ACCESS_RW_INTERLEAVED, SNDRV_PCM_FORMAT_S16_LE,
                  channels, rate, period, 4, NULL, NULL, NULL);
    uint8_t buf[480 * 2 * 2];
    fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, channels, period, rate, buf);
    for (int i = 0; i < 3; i++) {
        struct snd_xferi xfer = {.result = 0, .buf = buf, .frames = period};
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), 0);
    }
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DRAIN), 0);
    return NULL;
}

static void test_concurrency_fork_sigkill(void) {
    /* Open all 16 substreams and confirm the 17th fails with EBUSY. */
    int fds[16];
    for (int i = 0; i < 16; i++) {
        fds[i] = open("/dev/snd/pcmC0D0p", O_RDWR);
        CHECK(fds[i] >= 0);
    }
    CHECK_ERR(open("/dev/snd/pcmC0D0p", O_RDWR), EBUSY);

    /* Run 4 concurrent playback threads across 4 substreams. */
    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        CHECK_EQ(pthread_create(&th[i], NULL, concurrent_player, &fds[i]), 0);
    }
    for (int i = 0; i < 4; i++) {
        CHECK_EQ(pthread_join(th[i], NULL), 0);
    }
    for (int i = 0; i < 16; i++) {
        close(fds[i]);
    }

    /* Fork a child holding an active mmapped stream and SIGKILL it mid-play. */
    int ready[2];
    CHECK_EQ(pipe(ready), 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        int pfd = open("/dev/snd/pcmC0D0p", O_RDWR);
        CHECK(pfd >= 0);
        uint32_t buf_frames = 0;
        configure_pcm(pfd, SNDRV_PCM_ACCESS_MMAP_INTERLEAVED,
                      SNDRV_PCM_FORMAT_S16_LE, 2, 48000, 480, 4, NULL,
                      &buf_frames, NULL);
        size_t len = (size_t)buf_frames * 4;
        uint8_t *ring = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, pfd,
                             (off_t)SNDRV_PCM_MMAP_OFFSET_DATA);
        CHECK(ring != MAP_FAILED);
        fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, 2, buf_frames, 48000, ring);
        struct snd_pcm_sync_ptr sp;
        sync_ptr_write(pfd, buf_frames, 480, &sp);
        CHECK_EQ(sp.s.status.state, SNDRV_PCM_STATE_RUNNING);
        char c = 'R';
        CHECK_EQ(write(ready[1], &c, 1), 1);
        for (;;) {
            sleep_ms(100);
        }
    }
    close(ready[1]);
    char c = 0;
    CHECK_EQ(read(ready[0], &c, 1), 1);
    close(ready[0]);
    CHECK_EQ(kill(pid, SIGKILL), 0);
    int wstatus = 0;
    CHECK_EQ(waitpid(pid, &wstatus, 0), pid);
    CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);

    /* Confirm all 16 slots are available again after child SIGKILL. */
    for (int i = 0; i < 16; i++) {
        fds[i] = open("/dev/snd/pcmC0D0p", O_RDWR);
        CHECK(fds[i] >= 0);
    }
    for (int i = 0; i < 16; i++) {
        close(fds[i]);
    }
}

static void test_timer(void) {
    int fd = open("/dev/snd/timer", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0);
    CHECK_ERR(lseek(fd, 0, SEEK_SET), ESPIPE);

    uint32_t ver = 0;
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_PVERSION, &ver), 0);
    CHECK(ver >= 0x00020000U);

    struct snd_timer_id tid;
    memset(&tid, 0, sizeof(tid));
    tid.dev_class = SNDRV_TIMER_CLASS_NONE;
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_NEXT_DEVICE, &tid), 0);
    CHECK_EQ(tid.dev_class, SNDRV_TIMER_CLASS_GLOBAL);
    CHECK_EQ(tid.device, SNDRV_TIMER_GLOBAL_SYSTEM);

    struct snd_timer_select sel;
    memset(&sel, 0, sizeof(sel));
    sel.id.dev_class = SNDRV_TIMER_CLASS_GLOBAL;
    sel.id.dev_sclass = SNDRV_TIMER_SCLASS_NONE;
    sel.id.card = -1;
    sel.id.device = SNDRV_TIMER_GLOBAL_SYSTEM;
    sel.id.subdevice = 0;
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_SELECT, &sel), 0);

    struct snd_timer_params tp;
    memset(&tp, 0, sizeof(tp));
    tp.flags = SNDRV_TIMER_PSFLG_AUTO;
    tp.ticks = 5; /* 5 ms */
    tp.queue_size = 64;
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_PARAMS, &tp), 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_START), 0);

    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    CHECK_EQ(poll(&pfd, 1, 1000), 1);
    CHECK((pfd.revents & POLLIN) != 0);
    struct snd_timer_read tr;
    CHECK_EQ(read(fd, &tr, sizeof(tr)), (ssize_t)sizeof(tr));
    CHECK(tr.resolution > 0 && tr.ticks >= 1);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_STOP), 0);

    /* TREAD64 cannot be toggled once a timer is selected (Linux EBUSY). */
    int32_t tread = 1;
    CHECK_ERR(ioctl(fd, SNDRV_TIMER_IOCTL_TREAD64, &tread), EBUSY);
    close(fd);

    /* Fresh fd: TREAD64 before SELECT returns 32-byte timestamped tick events. */
    fd = open("/dev/snd/timer", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_TREAD64, &tread), 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_SELECT, &sel), 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_PARAMS, &tp), 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_START), 0);
    pfd.fd = fd;
    CHECK_EQ(poll(&pfd, 1, 1000), 1);
    struct snd_timer_tread tr64;
    CHECK_EQ(read(fd, &tr64, sizeof(tr64)), (ssize_t)sizeof(tr64));
    CHECK_EQ(tr64.event, SNDRV_TIMER_EVENT_TICK);
    CHECK(tr64.val >= 1);
    CHECK(tr64.tstamp.tv_sec > 0 || tr64.tstamp.tv_nsec > 0);
    CHECK_EQ(ioctl(fd, SNDRV_TIMER_IOCTL_STOP), 0);
    close(fd);
}

static void play_one_waveform(int ctl_fd, int64_t vol, int64_t unmuted) {
    set_master_volume(ctl_fd, vol, unmuted);
    int fd = open("/dev/snd/pcmC0D0p", O_RDWR);
    CHECK(fd >= 0);
    const uint32_t rate = 48000;
    const uint32_t period = 480; /* 10 ms */
    configure_pcm(fd, SNDRV_PCM_ACCESS_RW_INTERLEAVED, SNDRV_PCM_FORMAT_S16_LE,
                  2, rate, period, 4, NULL, NULL, NULL);
    uint8_t buf[480 * 2 * 2];
    fill_sine_frames(SNDRV_PCM_FORMAT_S16_LE, 2, period, rate, buf);
    for (int i = 0; i < 3; i++) {
        struct snd_xferi xfer = {.result = 0, .buf = buf, .frames = period};
        CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer), 0);
    }
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DRAIN), 0);
    close(fd);
}

static void test_pcm_capture(void) {
    /* 1. RW capture: READI_FRAMES, POLLIN, PAUSE/RESUME, DRAIN, DROP, wrong-direction EINVAL. */
    int fd = open("/dev/snd/pcmC0D0c", O_RDWR);
    CHECK(fd >= 0);

    struct snd_pcm_info pi;
    memset(&pi, 0, sizeof(pi));
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_INFO, &pi), 0);
    CHECK_EQ(pi.stream, 1);

    uint8_t dummy[64] = {0};
    CHECK_ERR(write(fd, dummy, sizeof(dummy)), EINVAL);

    const uint32_t rate = 48000;
    const uint32_t period = 480; /* 10 ms */
    uint32_t b = 0;
    configure_pcm(fd, SNDRV_PCM_ACCESS_RW_INTERLEAVED, SNDRV_PCM_FORMAT_S16_LE,
                  2, rate, period, 4, NULL, &b, NULL);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_START), 0);
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    CHECK_EQ(poll(&pfd, 1, 1000), 1);
    CHECK((pfd.revents & POLLIN) != 0);

    int16_t samples[480 * 2];
    memset(samples, 0, sizeof(samples));
    struct snd_xferi xfer = {.result = 0, .buf = samples, .frames = period};
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_READI_FRAMES, &xfer), 0);
    CHECK_EQ(xfer.result, period);
    int nonzero = 0;
    for (uint32_t i = 0; i < period * 2; i++) {
        if (samples[i] != 0) nonzero++;
    }
    CHECK(nonzero > 0);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PAUSE, 1), 0);
    struct snd_pcm_status st;
    memset(&st, 0, sizeof(st));
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK_EQ(st.state, SNDRV_PCM_STATE_PAUSED);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_PAUSE, 0), 0);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK_EQ(st.state, SNDRV_PCM_STATE_RUNNING);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DRAIN), 0);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK(st.state == SNDRV_PCM_STATE_DRAINING || st.state == SNDRV_PCM_STATE_SETUP);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DROP), 0);
    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_STATUS, &st), 0);
    CHECK_EQ(st.state, SNDRV_PCM_STATE_SETUP);
    close(fd);

    /* 2. MMAP capture + SYNC_PTR + EPOLLIN | EPOLLET re-triggering while still readable. */
    fd = open("/dev/snd/pcmC0D0c", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0);
    configure_pcm(fd, SNDRV_PCM_ACCESS_MMAP_INTERLEAVED, SNDRV_PCM_FORMAT_S16_LE,
                  2, rate, period, 4, NULL, &b, NULL);
    /* Lower avail_min to half a period so advancing appl_ptr slightly keeps avail >= avail_min. */
    struct snd_pcm_sync_ptr sp;
    sync_ptr_write(fd, 0, period / 2, &sp);

    size_t ring_bytes = (size_t)b * 4;
    void *ring = mmap(NULL, ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                      SNDRV_PCM_MMAP_OFFSET_DATA);
    CHECK(ring != MAP_FAILED);

    int ep = epoll_create1(0);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.u64 = 0x5150ULL};
    CHECK_EQ(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), 0);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_START), 0);
    struct epoll_event out_ev;
    CHECK_EQ(epoll_wait(ep, &out_ev, 1, 1000), 1);
    CHECK((out_ev.events & EPOLLIN) != 0);
    CHECK_EQ(out_ev.data.u64, 0x5150ULL);

    /* Wait until at least one full period is buffered, consume 10 frames via SYNC_PTR (so avail
       stays well above avail_min = period / 2 and read(2) is never called), then confirm a later
       capture burst re-triggers EPOLLIN | EPOLLET. */
    sync_ptr_read(fd, &sp);
    while (sp.s.status.hw_ptr < period) {
        sleep_ms(2);
        sync_ptr_read(fd, &sp);
    }
    sync_ptr_write(fd, 10, period / 2, &sp);
    /* Drain any edge that arrived during the wait above while keeping avail >= avail_min. */
    (void)epoll_wait(ep, &out_ev, 1, 0);
    CHECK_EQ(epoll_wait(ep, &out_ev, 1, 1000), 1);
    CHECK((out_ev.events & EPOLLIN) != 0);
    CHECK_EQ(out_ev.data.u64, 0x5150ULL);

    CHECK_EQ(ioctl(fd, SNDRV_PCM_IOCTL_DROP), 0);
    close(ep);
    CHECK_EQ(munmap(ring, ring_bytes), 0);
    close(fd);
}

static void test_capture_denied(void) {
    CHECK_ERR(open("/dev/snd/pcmC0D0c", O_RDWR), EACCES);
    char buf[512];
    read_file_str("/proc/asound/card0/pcm0c/info", buf, sizeof(buf));
    CHECK(strstr(buf, "subdevices_avail: 16") != NULL);

    int play = open("/dev/snd/pcmC0D0p", O_RDWR);
    CHECK(play >= 0);
    close(play);
}

static void test_waveform(void) {
    int ctl = open("/dev/snd/controlC0", O_RDWR);
    CHECK(ctl >= 0);
    /* Stream 0: full volume (100, unmuted) -> peak ~0.5 */
    play_one_waveform(ctl, 100, 1);
    /* Stream 1: mid volume (60, unmuted) -> clearly attenuated */
    play_one_waveform(ctl, 60, 1);
    /* Stream 2: muted (100, switch=0) -> exact 0.0 */
    play_one_waveform(ctl, 100, 0);
    /* Restore full volume */
    set_master_volume(ctl, 100, 1);
    close(ctl);
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "all";
    if (strcmp(mode, "absent") == 0) {
        test_absent();
    } else if (strcmp(mode, "waveform") == 0) {
        test_waveform();
    } else if (strcmp(mode, "capture_denied") == 0) {
        test_capture_denied();
    } else if (strcmp(mode, "all") == 0) {
        test_discovery();
        test_mixer_conformance();
        test_pcm_rw_formats();
        test_pcm_mmap_poll_pause();
        test_xrun_freewheel_rewind();
        test_concurrency_fork_sigkill();
        test_pcm_capture();
        test_timer();
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    puts("all ok");
    return 0;
}
