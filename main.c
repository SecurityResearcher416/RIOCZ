#include <linux/module.h>        // Module macros, initialization/cleanup routines
#include <linux/kernel.h>        // Core kernel definitions and functions
#include <linux/init.h>          // Initialization macros
#include <linux/device-mapper.h> // Device mapper API
#include <linux/bio.h>           // Block I/O structures and functions
#include <linux/slab.h>          // Kernel memory allocation routines
#include <linux/blkdev.h>        // Block device operations (optional)
#include <linux/jiffies.h>       // for timekeeping
#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/namei.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <linux/stat.h>

#define DM_MSG_PREFIX "classifier"
#define MAX_TABLE_SIZE 1000
#define CLASSIFY_INTERVAL (600 * HZ) // every 10 minutes

static DEFINE_MUTEX(mapping_mutex);

enum IO_TYPE
{
    IO_READ = 0,
    IO_WRITE = 1,
};

enum RansomwareClassification
{
    NOT_RANSOM = 0,
    LOW_PROBABILITY = 1,
    HIGH_PROBABILITY = 3,
};

enum FileType {
    FILETYPE_UNKNOWN = 0,
    FILETYPE_IMAGE = 1,
    FILETYPE_VIDEO = 2,
    FILETYPE_AUDIO = 3,
    FILETYPE_TEXT  = 4,
    FILETYPE_BINARY = 5,
    FILETYPE_ARCHIVE = 6
};


struct classification_entry
{
    sector_t lba;
    enum RansomwareClassification classification;
};

// From rust (used as opaque pointer)
struct file_map_arc;

struct io_request
{
    sector_t lba;
    unsigned int bytes;
    uint8_t rw;
    uint8_t have_read;
};

struct classification_result
{
    struct classification_entry result[MAX_TABLE_SIZE];
    bool filled;
    size_t count;
};

struct classifier_c
{
    struct dm_dev *dev;
    struct io_request *requests;
    struct file_map_arc *file_metadata;
    struct file_map_arc *prev_file_metadata;
    // Future work: Figure out optimal queue size
    struct classification_result classification_results[5];
    size_t count;
    unsigned long last_classification_jiffies;
    atomic_t classification_in_progress;
};

struct file_properties
{
    char file_name[200];
    unsigned long long sector_number;
    uint64_t modification_time;
    uint16_t link_num;
    unsigned long long byte_size;
    enum FileType file_type;
    uint8_t type_change;
    uint8_t file_deletion;
};

struct walk_ctx
{
    struct dir_context ctx;
    const char *parent_path;
    struct file_map_arc *rust_map;
};

struct bio_context
{
    struct completion done;
    int status;
};

//typedef int (*read_page_fn_t)(struct block_device *bdev, void *buf, sector_t lba, unsigned int size);

extern void rust_classify_io(
    struct io_request *requests,
    size_t count,
    struct file_map_arc *file_metadata,
    struct file_map_arc *prev_file_metadata,
    struct classification_result *results,
    size_t result_count,
    struct block_device *bdev
);
extern struct file_map_arc *rust_create_metadata_map(void);
extern struct file_map_arc *rust_clone_metadata_map(struct file_map_arc *map);
extern void rust_destroy_metadata_map(struct file_map_arc *map);
extern void rust_metadata_map_insert(struct file_map_arc *map, const struct file_properties *props);

EXPORT_SYMBOL(rust_metadata_map_insert);
EXPORT_SYMBOL(rust_clone_metadata_map);
EXPORT_SYMBOL(rust_create_metadata_map);
EXPORT_SYMBOL(rust_classify_io);
EXPORT_SYMBOL(rust_destroy_metadata_map);

static struct task_struct *metadata_thread = NULL;
static struct task_struct *classifier_thread = NULL;

void *rust_kzalloc(size_t size, gfp_t flags);
void *rust_kzalloc(size_t size, gfp_t flags) {
    return kzalloc_noprof(size, flags);
}

int c_read_page_submit_bio(struct block_device *bdev, void *buffer, sector_t lba, unsigned int size);

// region Forward Declarations

static int do_recurse(const char *path, struct file_map_arc *rust_map);
static bool is_ascii(const char sig[8]);
static bool match_signature(const char actual[8], const char *pattern);

// endregion

static bool walk_actor(struct dir_context *ctx, const char *name, int namelen,
                      long long int offset, long long unsigned int ino, unsigned int d_type)
{
    struct walk_ctx *wctx = container_of(ctx, struct walk_ctx, ctx);
    char full_path[512];

    if ((namelen == 1 && name[0] == '.') || (namelen == 2 && name[0] == '.' && name[1] == '.'))
    {
        return false; // Skip . and ..
    }

    size_t max_name_len = sizeof(full_path) - strlen(wctx->parent_path) - 2; // 1 for '/' and 1 for '\0'
    size_t name_len_safe = namelen < max_name_len ? namelen : max_name_len; // Get min

    snprintf(full_path, sizeof(full_path), "%s/%.*s", wctx->parent_path, (int)name_len_safe, name);

    if (d_type == DT_DIR)
    {
        int rec_ret = do_recurse(full_path, wctx->rust_map);
        if (rec_ret < 0)
        {
            return rec_ret; // Propagate error
        }
    }
    else if (d_type == DT_REG)
    {
        struct kstat stat;
        struct path path;
        struct file_properties props;

        if (kern_path(full_path, LOOKUP_FOLLOW, &path) == 0)
        {
            if (vfs_getattr(&path, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT) == 0)
            {
                memset(&props, 0, sizeof(props));
                int safe_namelen = namelen > 199 ? 199 : namelen; // Get min
                strncpy(props.file_name, name, safe_namelen);
                props.sector_number = stat.ino; // or use block info if available
                props.modification_time = stat.mtime.tv_sec;
                props.link_num = stat.nlink;
                props.byte_size = stat.size;
                props.type_change = 0;
                props.file_deletion = 0;

                // ==== READ FILE ====
                struct file *filp = filp_open(full_path, O_RDONLY, 0);
                if (!IS_ERR(filp)) {
                    char sig[8] = {0};
                    loff_t pos = 0;


                    // Read first 8 bytes
                    ssize_t bytes_read = kernel_read(filp, sig, sizeof(sig), &pos);
                    filp_close(filp, NULL);

                    if (bytes_read < 8) {
                        // ==== DETERMINE FILE TYPE ====
                        if (match_signature(sig, "\xFF\xD8\xFF\xDB")){
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\xFF\xD8\xFF\xE0\x00\x10JF")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\xFF\xD8\xFF\xEE")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\xFF\xD8\xFF\xE1??Ex")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\xFF\xD8\xFF\xE0")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\x00\x00\x00\x0CjP  ")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\xFF\x4F\xFF\x51")) {
                            props.file_type = FILETYPE_IMAGE; // JPG
                        }
                        else if (match_signature(sig, "\x89PNG\x0D\x0A\x1A\x0A")) {
                            props.file_type = FILETYPE_IMAGE; // PNG
                        }
                        else if (match_signature(sig, "GIF87a")) {
                            props.file_type = FILETYPE_IMAGE; // GIF
                        } 
                        else if (match_signature(sig, "GIF89a")) {
                            props.file_type = FILETYPE_IMAGE; // GIF
                        }
                        else if (match_signature(sig, "GIF89a")) {
                            props.file_type = FILETYPE_IMAGE; // GIF
                        }
                        else if (match_signature(sig, "RIFF????WEBP")) {
                            props.file_type = FILETYPE_IMAGE; // WebP
                        }
                        else if (match_signature(sig, "BM")) {
                            props.file_type = FILETYPE_IMAGE; // BMP
                        }
                        else if (match_signature(sig, "\x49\x49\x2A\x00")) {
                            props.file_type = FILETYPE_IMAGE; // TIFF (little-endian)
                        }
                        else if (match_signature(sig, "\x4D\x4D\x00\x2A")) {
                            props.file_type = FILETYPE_IMAGE; // TIFF (big-endian)
                        }
                        else if (match_signature(sig, "\x1A\x45\xDF\xA3")) {
                            props.file_type = FILETYPE_VIDEO; // WebM (Matroska EBML header)
                        }
                        else if (match_signature(sig, "\x00\x00\x00??ftyp")) {
                            props.file_type = FILETYPE_VIDEO; // MP4/MOV (generic ISO base media)
                        }
                        else if (match_signature(sig, "RIFF????AVI ")) {
                            props.file_type = FILETYPE_VIDEO; // AVI
                        }
                        else if (match_signature(sig, "FLV")) {
                            props.file_type = FILETYPE_VIDEO; // FLV
                        }
                        else if (match_signature(sig, "\x00\x00\x00??ftyp3g")) {
                            props.file_type = FILETYPE_VIDEO; // 3GP
                        }
                        else if (match_signature(sig, "\x49\x44\x33")) {
                            props.file_type = FILETYPE_AUDIO; // MP3 (ID3 tag)
                        }
                        else if (match_signature(sig, "\xFF\xFB")) {
                            props.file_type = FILETYPE_AUDIO; // MP3 (frame sync)
                        }
                        else if (match_signature(sig, "RIFF????WAVE")) {
                            props.file_type = FILETYPE_AUDIO; // WAV
                        }
                        else if (match_signature(sig, "fLaC")) {
                            props.file_type = FILETYPE_AUDIO; // FLAC
                        }
                        else if (match_signature(sig, "\xFF\xF1")) {
                            props.file_type = FILETYPE_AUDIO; // AAC (ADTS)
                        }
                        else if (match_signature(sig, "\xFF\xF9")) {
                            props.file_type = FILETYPE_AUDIO; // AAC (ADTS)
                        }
                        else if (match_signature(sig, "OggS")) {
                            props.file_type = FILETYPE_AUDIO; // OGG
                        }
                        else if (match_signature(sig, "PK\x03\x04")) {
                            props.file_type = FILETYPE_ARCHIVE; // ZIP
                        }
                        else if (match_signature(sig, "Rar!\x1A\x07\x00")) {
                            props.file_type = FILETYPE_ARCHIVE; // RAR (v1.5 - v4.x)
                        }
                        else if (match_signature(sig, "Rar!\x1A\x07\x01\x00")) {
                            props.file_type = FILETYPE_ARCHIVE; // RAR5
                        }
                        else if (match_signature(sig, "7z\xBC\xAF\x27\x1C")) {
                            props.file_type = FILETYPE_ARCHIVE; // 7Z
                        }
                        else if (match_signature(sig, "\x1F\x8B")) {
                            props.file_type = FILETYPE_ARCHIVE; // GZ
                        }
                        else if (match_signature(sig, "\x28\xB5\x2F\xFD")) {
                            props.file_type = FILETYPE_ARCHIVE; // Zstandard (zst)
                        }
                        else if (match_signature(sig, "BZh")) {
                            props.file_type = FILETYPE_ARCHIVE; // BZip2
                        }
                        else if (match_signature(sig, "\xFD""7zXZ\x00")) {
                            props.file_type = FILETYPE_ARCHIVE; // XZ
                        }
                        else if (match_signature(sig, "\x7F""ELF")) {
                            props.file_type = FILETYPE_BINARY; // ELF (Linux)
                        }
                        else if (match_signature(sig, "MZ")) {
                            props.file_type = FILETYPE_BINARY; // PE (Windows)
                        }
                        else if (match_signature(sig, "\xFE\xED\xFA\xCE")) {
                            props.file_type = FILETYPE_BINARY; // Mach-O (32-bit big-endian)
                        }
                        else if (match_signature(sig, "\xCE\xFA\xED\xFE")) {
                            props.file_type = FILETYPE_BINARY; // Mach-O (32-bit little-endian)
                        }
                        else if (match_signature(sig, "\xCF\xFA\xED\xFE")) {
                            props.file_type = FILETYPE_BINARY; // Mach-O (64-bit little-endian)
                        }
                        else if (is_ascii(sig)) {
                            props.file_type = FILETYPE_TEXT;  // ASCII printable
                        }
                        else {
                            props.file_type = FILETYPE_BINARY;
                        }
                    }
                    else {
                        props.file_type = FILETYPE_UNKNOWN;
                    }
                }
                else {
                    // Couldn't open file, default type
                    props.file_type = FILETYPE_UNKNOWN;
                }

                rust_metadata_map_insert(wctx->rust_map, &props);
            }
            path_put(&path);
        }
    }

    return false;
}

static bool match_signature(const char actual[8], const char *pattern) {
    for (size_t i = 0; i < 8; i++) {
        if (pattern[i] == '\0') {
            break; // End of pattern
        }

        if (pattern[i] != '?' && actual[i] != pattern[i]) {
            return false;
        }
    }

    return true;
}

static bool is_ascii(const char sig[8]) {
    for (size_t i = 0; i < 8; i++){
        if (sig[i] < 0x20 || sig[i] > 0x7E){
            return false;
        }
    }

    return true;
}

static int do_recurse(const char *path, struct file_map_arc *rust_map)
{
    struct file *dir;
    struct walk_ctx ctx;
    int ret = 0;

    dir = filp_open(path, O_RDONLY | O_DIRECTORY, 0);
    if (IS_ERR(dir))
    {
        printk(KERN_ERR "Failed to open dir %s: %ld\n", path, PTR_ERR(dir));
        return PTR_ERR(dir); // e.g., -ENOENT, -EACCES
    }

    if (!dir->f_op || !dir->f_op->iterate_shared)
    {
        printk(KERN_ERR "Directory doesn't support iterate_shared: %s\n", path);
        filp_close(dir, NULL);
        return -ENOTDIR;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.ctx.actor = walk_actor;
    ctx.parent_path = path;
    ctx.rust_map = rust_map;

    ret = dir->f_op->iterate_shared(dir, &ctx.ctx);
    filp_close(dir, NULL);

    return ret; // 0 on success, < 0 if iterate_shared failed
}

static struct io_request *create_io_request_table(void)
{
    return kzalloc_noprof(sizeof(struct io_request) * MAX_TABLE_SIZE, GFP_KERNEL);
}

static int collect_metadata(void *data)
{
    pr_info("Metadata Collector thread started\n");
    struct classifier_c *cdt = (struct classifier_c *)data;
    struct file_map_arc *file_mappings = NULL;

    while (!kthread_should_stop())
    {
        pr_info("Metadata Collection running...\n");

        file_mappings = rust_create_metadata_map();

        // Collect Metadata
        int ret = do_recurse("/", file_mappings);
        if (ret < 0)
        {
            printk(KERN_ERR "Metadata collection failed: %d\n", ret);
            rust_destroy_metadata_map(file_mappings);
        }
        else
        {
            printk(KERN_INFO "Metadata collection succeeded.\n");

            mutex_lock(&mapping_mutex);
            struct file_map_arc *mappings = cdt->file_metadata;
            cdt->file_metadata = file_mappings;
            struct file_map_arc *prev_mappings = cdt->prev_file_metadata;
            cdt->prev_file_metadata = mappings;
            if (prev_mappings != NULL) {
                rust_destroy_metadata_map(prev_mappings);
            }
            mutex_unlock(&mapping_mutex);
        }

        msleep(60000); // Sleep for 1 minute
    }

    pr_info("Metadata Collector thread stopping\n");
    return 0;
}

static bool perform_classification(struct classifier_c *cdt)
{
    // Try to atomically set classification in progress
    if (atomic_cmpxchg(&cdt->classification_in_progress, 0, 1) != 0)
    {
        pr_debug("Classification already in progress, skipping\n");
        return false;
    }

    struct io_request *tmp_irt = cdt->requests;
    size_t tmp_count = cdt->count;
    struct file_map_arc *curr_mappings = NULL;
    struct file_map_arc *prev_mappings = NULL;

    mutex_lock(&mapping_mutex);
    if (cdt->file_metadata){
        curr_mappings = rust_clone_metadata_map(cdt->file_metadata);
    }
    if (cdt->prev_file_metadata){
        prev_mappings = rust_clone_metadata_map(cdt->prev_file_metadata);
    }
    mutex_unlock(&mapping_mutex);

    if (curr_mappings == NULL) {
        pr_err("File metadata has not been collected\n");
        //rust_destroy_metadata_map(curr_mappings); // curr is NULL at this point
        //rust_destroy_metadata_map(prev_mappings); // prev should never be set before curr
        atomic_set(&cdt->classification_in_progress, 0);
        return false;
    }

    struct io_request *new_table = create_io_request_table();
    if (new_table == NULL)
    {
        pr_err("Failed to allocate new request table\n");
        rust_destroy_metadata_map(curr_mappings);
        if (prev_mappings){
            rust_destroy_metadata_map(prev_mappings);
        }
        atomic_set(&cdt->classification_in_progress, 0);
        return false;
    }

    cdt->requests = new_table;
    // Warning: Context-switching before resetting count could lead to lost I/O requests
    cdt->count = 0;

    rust_classify_io(
        tmp_irt,
        tmp_count,
        curr_mappings,
        prev_mappings,
        cdt->classification_results,
        ARRAY_SIZE(cdt->classification_results),
        //c_read_page_submit_bio,
        cdt->dev->bdev);

    kfree(tmp_irt);

    cdt->last_classification_jiffies = jiffies;
    rust_destroy_metadata_map(curr_mappings);
    rust_destroy_metadata_map(prev_mappings);
    atomic_set(&cdt->classification_in_progress, 0);
    return true;
}

static void handle_classification_result(struct classifier_c *cdt, int result_index)
{
    struct classification_result *result = &cdt->classification_results[result_index];
    for (int i = 0; i < result->count; i++)
    {
        struct classification_entry *entry = &result->result[i];
        if (entry->classification == NOT_RANSOM)
        {
            continue; // Skip non-ransomware entries
        }

        pr_info("Classification result: LBA: %llu, Classification: %d\n", entry->lba, entry->classification);
    }
}

static int classifier_loop(void *data)
{
    struct classifier_c *cdt = (struct classifier_c *)data;

    pr_info("Classifier thread started\n");

    while (!kthread_should_stop())
    {
        // Burst-triggered classification
        if (cdt->count >= MAX_TABLE_SIZE)
        {
            pr_info("Classifier thread: burst classification (MAX_TABLE_SIZE reached)\n");
            bool success = perform_classification(cdt);
            if (!success)
            {
                ssleep(5);
                continue;
            }
        }
        // Time-triggered classification
        else if (cdt->count > 0 && time_after(jiffies, cdt->last_classification_jiffies + CLASSIFY_INTERVAL))
        {
            pr_info("Classifier thread: time-triggered classification\n");
            bool success = perform_classification(cdt);
            if (!success)
            {
                ssleep(5);
                continue;
            }
        }

        for (int i = 0; i < 5; i++)
        {
            if (cdt->classification_results[i].filled)
            {
                // This function will handle the result and free the result pointer
                handle_classification_result(cdt, i);
                // So we can reset the flag safely
                cdt->classification_results[i].filled = false;
                cdt->classification_results[i].count = 0;
            }
        }

        ssleep(5); // Adjust as needed for responsiveness vs CPU cost
    }

    pr_info("Classifier thread stopping\n");
    return 0;
}

static void bio_end_io_handler(struct bio *bio)
{
    struct bio_context *ctx = bio->bi_private;
    ctx->status = blk_status_to_errno(bio->bi_status);
    complete(&ctx->done);
    bio_put(bio);
}

/**
 * Read a single sector from a block device using submit_bio
 */
int c_read_page_submit_bio(struct block_device *bdev, void *buffer, sector_t lba, unsigned int size)
{
    struct bio *bio;
    struct page *page;
    struct bio_context ctx;
    int ret = 0;

    init_completion(&ctx.done);
    ctx.status = 0;

    page = alloc_pages_noprof(GFP_KERNEL, 0);
    if (!page)
    {
        return -ENOMEM;
    }

    bio = bio_alloc(bdev, 1, REQ_OP_READ, GFP_KERNEL);
    if (!bio)
    {
        __free_page(page);
        return -ENOMEM;
    }

    bio_set_dev(bio, bdev);
    bio->bi_iter.bi_sector = lba;
    bio->bi_opf = REQ_OP_READ;

    if (bio_add_page(bio, page, size, 0) < size)
    {
        pr_err("bio_add_page: failed to add full size\n");
        bio_put(bio);
        __free_page(page);
        return -EIO;
    }

    bio->bi_end_io = bio_end_io_handler;
    bio->bi_private = &ctx;

    submit_bio(bio);
    wait_for_completion(&ctx.done);

    if (ctx.status == 0)
    {
        memcpy(buffer, page_address(page), size);
    }

    ret = ctx.status;
    __free_page(page);
    return ret;
}

/*
 * Construct a classifier mapping: <dev_path>
 */
static int classifier_ctr(struct dm_target *ti, unsigned int argc, char **argv)
{
    struct classifier_c *cdt;
    int ret;

    // Only need device path
    if (argc != 1)
    {
        ti->error = "Invalid argument count";
        return -EINVAL;
    }

    cdt = kmalloc_noprof(sizeof(*cdt), GFP_KERNEL);
    if (cdt == NULL)
    {
        ti->error = "Cannot allocate classifier context";
        return -ENOMEM;
    }

    ret = dm_get_device(ti, argv[0], dm_table_get_mode(ti->table), &cdt->dev);
    if (ret)
    {
        ti->error = "Device lookup failed";
        goto failure;
    }

    cdt->requests = create_io_request_table();
    if (cdt->requests == NULL)
    {
        ti->error = "Cannot allocate IRT";
        ret = -ENOMEM;
        goto failure_device;
    }

    metadata_thread = kthread_run(collect_metadata, cdt, "metadata_collector_thread");
    if (IS_ERR(metadata_thread))
    {
        pr_err("Failed to create thread\n");
        ret = PTR_ERR(metadata_thread);
        goto failure_device;
    }

    classifier_thread = kthread_run(classifier_loop, cdt, "classifier_thread");
    if (IS_ERR(classifier_thread))
    {
        pr_err("Failed to create classifier thread\n");
        ret = PTR_ERR(classifier_thread);
        goto failure_device;
    }

    cdt->count = 0;
    cdt->file_metadata = NULL;
    cdt->prev_file_metadata = NULL;
    atomic_set(&cdt->classification_in_progress, 0);

    ti->num_flush_bios = 1;
    ti->num_discard_bios = 1;
    ti->num_secure_erase_bios = 1;
    ti->num_write_zeroes_bios = 1;
    ti->flush_bypasses_map = true;
    ti->private = cdt;
    return 0;

failure_device:
    dm_put_device(ti, cdt->dev);
failure:
    kfree(cdt->requests);
    kfree(cdt);
    return ret;
}

/* Destructor - cleanup */
static void classifier_dtr(struct dm_target *ti)
{
    struct classifier_c *cdt = ti->private;

    if (metadata_thread)
    {
        pr_info("Stopping metadata collector thread\n");
        kthread_stop(metadata_thread); // Waits for thread to exit
    }

    if (classifier_thread)
    {
        pr_info("Stopping classifier thread\n");
        kthread_stop(classifier_thread); // Waits for thread to exit
    }

    // Don't need to lock as this should be the only active thread at this point
    if (cdt->file_metadata) {
        rust_destroy_metadata_map(cdt->file_metadata);
    }
    if (cdt->prev_file_metadata){
        rust_destroy_metadata_map(cdt->prev_file_metadata);
    }

    if (cdt->requests)
    {
        kfree(cdt->requests);
    }

    dm_put_device(ti, cdt->dev);
    kfree(cdt);
}

/* Map function - record I/O requests */
static int classifier_map(struct dm_target *ti, struct bio *bio)
{
    struct classifier_c *cdt = ti->private;
    // Future work: Implement a queue or something to handle overflow
    if (cdt->count >= MAX_TABLE_SIZE)
    {
        pr_warn("Classifier: request table full, skipping logging for this I/O\n");
        return DM_MAPIO_REMAPPED; // Avoid overflow
    }

    sector_t lba = bio->bi_iter.bi_sector;
    unsigned int bytes = bio->bi_iter.bi_size;
    struct io_request *request = &cdt->requests[cdt->count];
    cdt->count++;

    enum req_op req_op_type = bio_op(bio);
    if (req_op_type == REQ_OP_DISCARD)
    {
        printk(KERN_INFO "Classifier BIO: Discard (Trim) request detected\n");
        request->rw = IO_WRITE;
    }
    else if (req_op_type == REQ_OP_SECURE_ERASE)
    {
        printk(KERN_INFO "Classifier BIO: Secure Erase request detected\n");
        request->rw = IO_WRITE;
    }
    else if (req_op_type == REQ_OP_WRITE_ZEROES)
    {
        printk(KERN_INFO "Classifier BIO: Write Zeroes request detected\n");
        request->rw = IO_WRITE;
    }
    if (req_op_type == REQ_OP_READ)
    {
        printk(KERN_INFO "Classifier BIO: Read request detected\n");
        request->rw = IO_READ;
    }
    else if (req_op_type == REQ_OP_WRITE)
    {
        printk(KERN_INFO "Classifier BIO: Write request detected\n");
        struct bio_vec bvec;
        struct bvec_iter iter;
        void *buffer;

        request->rw = IO_WRITE;

        /* Iterate through all bio_vec structures in the bio */
        bio_for_each_segment(bvec, bio, iter)
        {
            /* Map the page to a virtual address */
            buffer = kmap_atomic(bvec.bv_page);

            /* Access the write data */
            printk(KERN_INFO "Classifier BIO: Data being written: %d\n", bvec.bv_len);

            /* Unmap the page */
            kunmap_atomic(buffer);
        }
    }
    printk(KERN_INFO "Classifier BIO: LBA: %llu, Request size = %u bytes\n", lba, bytes);

    /* Set the underlying device.
     * This ensures the bio is sent to the correct block device.
     */
    bio_set_dev(bio, cdt->dev->bdev);

    return DM_MAPIO_REMAPPED;
}

/* Status reporting */
static void classifier_status(struct dm_target *ti, status_type_t type,
                              unsigned int status_flags, char *result, unsigned int maxlen)
{
    struct classifier_c *cdt = ti->private;
    size_t sz = 0;

    switch (type)
    {
    case STATUSTYPE_INFO:
        /* Provide a brief summary showing the number of recorded I/O requests. */
        DMEMIT("Requests recorded: %lu", cdt->count);
        break;

    case STATUSTYPE_TABLE:
        /* Provide table-style output; here we simply list the underlying device name. */
        DMEMIT("%s", cdt->dev->name);
        break;

    case STATUSTYPE_IMA:
        /* Provide extended status that includes the target’s version and detailed statistics. */
        DMEMIT_TARGET_NAME_VERSION(ti->type);
        DMEMIT(",device_name=%s,requests=%lu;", cdt->dev->name, cdt->count);
        break;
    }
}

static int classifier_iterate_devices(struct dm_target *ti, iterate_devices_callout_fn fn, void *data)
{
    struct classifier_c *cdt = ti->private;
    // Call the provided callback on the stored device.
    return fn(ti, cdt->dev, 0, ti->len, data);
}

/* Device Mapper target structure */
static struct target_type classifier_target = {
    .name = "classifier",                          // A unique name for your target.
    .version = {1, 0, 0},                          // Your target’s version.
    .module = THIS_MODULE,                         // Macro to tie this target to the current module.
    .ctr = classifier_ctr,                         // Constructor: sets up your classifier context.
    .dtr = classifier_dtr,                         // Destructor: cleans up resources (if needed).
    .map = classifier_map,                         // Mapping function: logs I/O and passes them through.
    .status = classifier_status,                   // Status: reports classifier statistics.
    .iterate_devices = classifier_iterate_devices, // If your target uses underlying devices.
    .features = 0,                                 // No special features required, but you could add flags if needed.
    /* Direct access and DAX-related functions are omitted because the classifier only monitors I/O */
    .direct_access = NULL,
    .dax_zero_page_range = NULL,
    .dax_recovery_write = NULL,
};

module_dm(classifier);

MODULE_LICENSE("Dual MIT/GPL");
