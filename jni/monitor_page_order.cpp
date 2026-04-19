// Task B: dump a histogram of page-allocation `order` values captured by the
// kmem:mm_page_alloc tracepoint program in src/page_order.c.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "bpf_util.h"

namespace {
const char* kProgPath = "/sys/fs/bpf/prog_page_order_tracepoint_kmem_mm_page_alloc";
const char* kMapPath  = "/sys/fs/bpf/map_page_order_order_hist";
constexpr uint32_t kSlots = 12;
}  // namespace

static void print_bar(uint64_t count, uint64_t max_count) {
    constexpr int kBarWidth = 50;
    int fill = 0;
    if (max_count > 0) {
        fill = (int)((double)count / (double)max_count * kBarWidth);
        if (fill > kBarWidth) fill = kBarWidth;
    }
    for (int i = 0; i < fill; ++i) std::fputc('#', stdout);
}

int main(int argc, char** argv) {
    unsigned window_s = 10;
    if (argc > 1) window_s = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (window_s == 0) window_s = 10;

    bpfutil::check_environment();

    int tp_id = bpfutil::read_tp_id("kmem", "mm_page_alloc");
    if (tp_id < 0) {
        std::fprintf(stderr, "Error: cannot read kmem:mm_page_alloc id\n");
        return 1;
    }

    int pfd = bpfutil::attach_tp_prog(kProgPath, tp_id);
    if (pfd < 0) return 1;

    std::printf("Attached. Sampling kmem:mm_page_alloc for %u s...\n", window_s);
    sleep(window_s);

    int map_fd = bpfutil::bpf_obj_get(kMapPath, BPF_F_RDONLY);
    if (map_fd < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET %s: %s\n", kMapPath, strerror(errno));
        bpfutil::close_pfd(pfd);
        return 1;
    }

    uint64_t counts[kSlots] = {0};
    uint64_t total = 0, maxc = 0;
    for (uint32_t k = 0; k < kSlots; ++k) {
        uint64_t c = 0;
        if (bpfutil::bpf_lookup_elem(map_fd, &k, &c) == 0) {
            counts[k] = c;
            total += c;
            if (c > maxc) maxc = c;
        }
    }

    std::printf("\nPage allocation order histogram (window = %u s)\n", window_s);
    std::printf("order | pages/alloc |     count    |   %%    | histogram\n");
    std::printf("------+-------------+--------------+--------+-------------------------------\n");
    for (uint32_t k = 0; k < kSlots; ++k) {
        double pct = total ? 100.0 * counts[k] / (double)total : 0.0;
        const char* label = (k == kSlots - 1) ? ">=11" : "";
        char order_buf[8];
        if (label[0]) std::snprintf(order_buf, sizeof(order_buf), "%s", label);
        else          std::snprintf(order_buf, sizeof(order_buf), "%u", k);
        unsigned pages = (k < kSlots - 1) ? (1u << k) : 0;
        std::printf("%-5s | %-11u | %-12llu | %5.2f%% | ",
                    order_buf, pages,
                    (unsigned long long)counts[k], pct);
        print_bar(counts[k], maxc);
        std::printf("\n");
    }
    std::printf("------+-------------+--------------+--------+-------------------------------\n");
    std::printf("TOTAL allocations: %llu  (%.1f allocs/s)\n",
                (unsigned long long)total, (double)total / (double)window_s);

    close(map_fd);
    bpfutil::close_pfd(pfd);
    return 0;
}
