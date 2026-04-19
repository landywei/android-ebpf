// Mitigation loader / controller for src/coalesce.c.
//
// Program-loading strategy (important):
//   The stock-Android platform bpfloader at /system/bin/bpfloader (source:
//   system/bpf/loader/Loader.cpp) scans /system/etc/bpf/ and silently
//   skips any program section whose prefix is not in its allow-list
//   (kprobe/, kretprobe/, tracepoint/, perf_event/, skfilter/, uprobe/,
//   uretprobe/). It does NOT recognize cgroupskb/ — that support lives
//   only in the mainline NetBpfLoad inside the Tethering APEX, which we
//   cannot drop files into.
//
//   The side effect is convenient: the platform bpfloader still creates
//   and pins every map it finds in coalesce.o (at
//   /sys/fs/bpf/map_coalesce_<symbol>), but refuses to load the program
//   itself. So this binary does the program half of the work in user
//   space: read /data/local/tmp/coalesce.o, patch map-FD relocations
//   using the pinned map FDs, BPF_PROG_LOAD it, then attach it to a
//   cgroup-v2 directory (default: child cgroup coalesce_experiment).
//
// Responsibilities:
//   1. Open the pre-pinned maps.
//   2. Load the cgroup_skb/egress program from coalesce.o in user space
//      (see above).
//   3. Attach the loaded program: open cgroup O_RDONLY|O_DIRECTORY, try
//      BPF_LINK_CREATE then BPF_PROG_ATTACH (see attach_cgroup_skb()).
//   4. Write experiment config into coalesce_uids / coalesce_cfg.
//   5. Optionally clear per-UID state so each trial starts at zero.
//   6. Sleep for the sample window, then read + print per-UID counters
//      in a format the analyzer can parse.
//   7. Detach + free prog on exit.
//
// CLI:
//   monitor_coalesce [--obj PATH] [--uids UID[,UID]...] [--window-ns NS]
//                    [--enabled 0|1] [--no-attach] [--no-detach]
//                    [--no-clear] [duration_s]
//
// Typical use from collect_mitigation_data.sh:
//   # Arm A (gate off, baseline)
//   monitor_coalesce --uids 2000 --window-ns 30000000000 --enabled 0 120
//   # Arm B (gate on, coalesced)
//   monitor_coalesce --uids 2000 --window-ns 30000000000 --enabled 1 120

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/bpf.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "bpf_util.h"
#include "bpf_prog_loader.h"

namespace {

// Default location the collector script pushes the ELF to. Override
// with --obj if you want.
const char* kDefaultObj = "/data/local/tmp/coalesce.o";

// Section name for the program in coalesce.c (see DEFINE_BPF_PROG_EXT
// with SECTION "cgroupskb/egress/coalesce").
const char* kProgSection  = "cgroupskb/egress/coalesce";

// Pinned map paths (created + pinned by the platform bpfloader even
// though it skipped the program section — see file header).
struct MapSpec { const char* sym; const char* path; };
const MapSpec kMapSpecs[] = {
    {"coalesce_uids",  "/sys/fs/bpf/map_coalesce_coalesce_uids"},
    {"coalesce_cfg",   "/sys/fs/bpf/map_coalesce_coalesce_cfg"},
    {"next_allowed",   "/sys/fs/bpf/map_coalesce_next_allowed"},
    {"stats_passed",   "/sys/fs/bpf/map_coalesce_stats_passed"},
    {"stats_dropped",  "/sys/fs/bpf/map_coalesce_stats_dropped"},
    {"bytes_passed",   "/sys/fs/bpf/map_coalesce_bytes_passed"},
    {"bytes_dropped",  "/sys/fs/bpf/map_coalesce_bytes_dropped"},
};

// Attaching at /sys/fs/cgroup (the cgroup-v2 root) does not work on
// stock Pixel / AOSP 15: netd and the Tethering module have already
// bound their own cgroup_skb/egress programs there, frequently via
// BPF_LINK_CREATE, and the kernel refuses a PROG_ATTACH that cannot
// match the existing attach style (EPERM). A fresh child cgroup has
// no existing attacher, so a MULTI attach there is always allowed —
// and since the gate only runs for processes inside that cgroup, the
// experiment's scope is controlled by who we put into cgroup.procs
// rather than by UID filtering in the BPF program.
const char* kDefaultCgroup = "/sys/fs/cgroup/coalesce_experiment";

struct Args {
    std::string           obj_path    = kDefaultObj;
    std::string           cgroup_path = kDefaultCgroup;
    std::vector<uint32_t> uids;
    uint64_t              window_ns   = 30ULL * 1000000000ULL;
    int                   enabled     = 0;
    unsigned              duration_s  = 120;
    bool                  no_attach   = false;
    bool                  no_detach   = false;
    bool                  no_clear    = false;
};

bool parse_uids(const char* arg, std::vector<uint32_t>& out) {
    std::string s(arg);
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find(',', i);
        if (j == std::string::npos) j = s.size();
        std::string tok = s.substr(i, j - i);
        if (!tok.empty()) {
            char* end = nullptr;
            unsigned long v = std::strtoul(tok.c_str(), &end, 10);
            if (!end || *end != '\0') return false;
            out.push_back((uint32_t)v);
        }
        i = j + 1;
    }
    return true;
}

void usage(const char* p) {
    std::fprintf(stderr,
        "usage: %s [--obj PATH] [--cgroup PATH]\n"
        "           [--uids UID[,UID]...] [--window-ns NS] [--enabled 0|1]\n"
        "           [--no-attach] [--no-detach] [--no-clear] [duration_s]\n",
        p);
}

bool parse_args(int argc, char** argv, Args& a) {
    for (int i = 1; i < argc; ++i) {
        std::string k = argv[i];
        auto take = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (k == "--obj") {
            const char* v = take("--obj");
            if (!v) return false;
            a.obj_path = v;
        } else if (k == "--cgroup") {
            const char* v = take("--cgroup");
            if (!v) return false;
            a.cgroup_path = v;
        } else if (k == "--uids") {
            const char* v = take("--uids");
            if (!v || !parse_uids(v, a.uids)) return false;
        } else if (k == "--window-ns") {
            const char* v = take("--window-ns");
            if (!v) return false;
            a.window_ns = (uint64_t)std::strtoull(v, nullptr, 10);
        } else if (k == "--enabled") {
            const char* v = take("--enabled");
            if (!v) return false;
            a.enabled = std::atoi(v) ? 1 : 0;
        } else if (k == "--no-attach") {
            a.no_attach = true;
        } else if (k == "--no-detach") {
            a.no_detach = true;
        } else if (k == "--no-clear") {
            a.no_clear = true;
        } else if (k == "-h" || k == "--help") {
            usage(argv[0]);
            return false;
        } else {
            a.duration_s = (unsigned)std::strtoul(k.c_str(), nullptr, 10);
            if (a.duration_s == 0) a.duration_s = 120;
        }
    }
    return true;
}

// Open the requested cgroup-v2 directory, creating it first if
// necessary (a fresh child cgroup is what gives us a conflict-free
// place to attach our cgroup_skb program — see the comment on
// kDefaultCgroup above). The creation intentionally tolerates EEXIST
// so repeated invocations of this binary keep using the same cgroup,
// and anything already in cgroup.procs stays put.
int open_cgroup_path(const std::string& path) {
    if (mkdir(path.c_str(), 0755) < 0 && errno != EEXIST) {
        std::fprintf(stderr, "mkdir %s: %s\n"
                             "Hint: this binary needs to run as root "
                             "(adb root / su 0) and the parent cgroup "
                             "must exist.\n",
                     path.c_str(), strerror(errno));
        return -1;
    }
    // Linux allows only O_RDONLY (not O_RDWR) when opening a directory
    // via open(2); O_RDWR fails with EISDIR / EINVAL. cgroup BPF APIs
    // accept the resulting directory fd — same pattern as libcgroup /
    // bpftool.
    int fd = open(path.c_str(), O_DIRECTORY | O_RDONLY);
    if (fd < 0) {
        std::fprintf(stderr, "open %s (O_RDONLY|O_DIRECTORY): %s\n",
                     path.c_str(), strerror(errno));
        return -1;
    }
    std::fprintf(stderr, "cgroup v2 node: %s (fd=%d)\n", path.c_str(), fd);
    return fd;
}

// Parent directory of a cgroup path, e.g. /sys/fs/cgroup for
// /sys/fs/cgroup/coalesce_experiment
static std::string parent_cgroup_path(const std::string& p) {
    size_t end = p.size();
    while (end > 1u && p[end - 1] == '/') --end;
    size_t slash = p.rfind('/', end - 1);
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return p.substr(0, slash);
}

// Fail fast before BPF_PROG_LOAD when cgroup-BPF cannot work on this
// mount. Pixel-class Android often mounts cgroup2 at /sys/fs/cgroup
// beside cgroup-v1 hierarchies (/dev/cpuctl cpu, blkio, …); the v2
// cgroup.controllers file may be empty at every inode, meaning no
// controller (including bpf) is ever delegated — cgroup_skb attach
// always EPERM / EINVAL. diagnose_cgroup_v2.sh detects this layout.
static bool preflight_cgroup_skb_allowed(const Args& a) {
    if (a.no_attach) return true;

    const std::string parent = parent_cgroup_path(a.cgroup_path);
    const std::string ctrl   = parent + "/cgroup.controllers";

    std::string avail;
    {
        std::ifstream f(ctrl);
        if (!f) {
            std::fprintf(stderr,
                         "preflight: cannot read %s — cannot attach cgroup_skb\n",
                         ctrl.c_str());
            return false;
        }
        std::getline(f, avail);
    }

    if (avail.empty()) {
        std::fprintf(stderr,
                     "\n*** cgroup_skb attach is impossible on this device ***\n"
                     "%s is EMPTY at the cgroup-v2 root. On Pixel / AOSP builds\n"
                     "this commonly coexists with cgroup v1 mounts (/dev/cpuctl,\n"
                     "/dev/blkio, …): real controllers live outside this tree,\n"
                     "so cgroup.controllers never lists \"bpf\" and BPF cannot\n"
                     "bind to these cgroups.\n\n"
                     "Mitigation §7 via cgroup_skb cannot be measured here.\n"
                     "Confirm with: scripts/diagnose_cgroup_v2.sh\n\n",
                     ctrl.c_str());
        return false;
    }

    if (avail.find("bpf") == std::string::npos) {
        std::fprintf(stderr,
                     "\n*** cgroup_skb attach not supported on this kernel/mount ***\n"
                     "%s lists \"%s\" but NOT \"bpf\". cgroup-BPF requires the bpf\n"
                     "controller in cgroup.controllers (CONFIG_CGROUP_BPF).\n\n",
                     ctrl.c_str(), avail.c_str());
        return false;
    }

    return true;
}

// cgroup v2: attach/ link of BPF_PROG_TYPE_CGROUP_SK* to a child cgroup
// is rejected (often EPERM) until the "bpf" controller is turned on in
// the *parent's* cgroup.subtree_control. This is easy to miss on
// one-off test devices. See kernel doc: admin-guide/cgroup-v2.rst
// (subtree_control) and Documentation/bpf/cgroup_*.rst
static void try_enable_cgroup_bpf_subtree(const std::string& child_path) {
    const std::string parent   = parent_cgroup_path(child_path);
    const std::string ctrl     = parent + "/cgroup.controllers";
    const std::string sub_file = parent + "/cgroup.subtree_control";

    std::string avail;
    {
        std::ifstream f(ctrl);
        if (!f) {
            std::fprintf(stderr, "note: cannot read %s (%s)\n",
                         ctrl.c_str(), strerror(errno));
            return;
        }
        std::getline(f, avail);
    }
    if (avail.empty()) {
        std::fprintf(stderr,
                     "note: %s is EMPTY — %s is probably not the real "
                     "unified cgroup-v2 root (mixed v1+v2 mounts, wrong "
                     "namespace, or early boot). Run "
                     "`android-ebpf-prog/scripts/diagnose_cgroup_v2.sh` "
                     "via adb shell su 0 sh. cgroup_skb attach will fail.\n",
                     ctrl.c_str(), parent.c_str());
        return;
    }
    if (avail.find("bpf") == std::string::npos) {
        std::fprintf(stderr,
                     "note: cgroup v2 lists {%s} in %s — no 'bpf'. "
                     "Kernel built without cgroup-BPF or controller not "
                     "exposed; cgroup_skb attach will fail.\n",
                     avail.c_str(), ctrl.c_str());
        return;
    }

    std::string cur;
    {
        std::ifstream sf(sub_file);
        if (sf) std::getline(sf, cur);
    }
    if (cur.find("bpf") != std::string::npos) {
        std::fprintf(stderr,
                     "cgroup bpf subtree already enabled under %s\n",
                     parent.c_str());
        return;
    }

    int wfd = open(sub_file.c_str(), O_WRONLY | O_CLOEXEC);
    if (wfd < 0) {
        std::fprintf(stderr,
                     "note: open %s for write failed: %s "
                     "(SELinux / root?)\n",
                     sub_file.c_str(), strerror(errno));
        return;
    }
    static const char cmd[] = "+bpf\n";
    ssize_t nw = write(wfd, cmd, sizeof(cmd) - 1);
    close(wfd);
    if (nw != (ssize_t)(sizeof(cmd) - 1)) {
        std::fprintf(stderr,
                     "note: write '+bpf' to %s failed: %s "
                     "(need root; check SELinux)\n",
                     sub_file.c_str(), strerror(errno));
        return;
    }
    std::fprintf(stderr,
                 "enabled '+bpf' in %s — required for cgroup_skb BPF "
                 "attachments on descendant cgroups\n",
                 sub_file.c_str());
}

// Try every attach style stock Android might accept. BPF_LINK_CREATE
// with BPF_F_ALLOW_MULTI returns EINVAL on some kernels (invalid flag
// combo for cgroup links); try flags=0 before MULTI for that path.
bool attach_cgroup_skb(int prog_fd, int cgroup_fd, const std::string& path,
                       int* out_link_fd) {
    *out_link_fd = -1;

    int lf = bpfutil::bpf_link_create(prog_fd, cgroup_fd,
                                      BPF_CGROUP_INET_EGRESS, 0);
    if (lf >= 0) {
        std::fprintf(stderr,
                     "attached via BPF_LINK_CREATE flags=0 (link_fd=%d)\n",
                     lf);
        *out_link_fd = lf;
        return true;
    }
    std::fprintf(stderr, "BPF_LINK_CREATE(0) on %s: %s\n",
                 path.c_str(), strerror(errno));

    lf = bpfutil::bpf_link_create(prog_fd, cgroup_fd,
                                  BPF_CGROUP_INET_EGRESS,
                                  0x2u /* BPF_F_ALLOW_MULTI */);
    if (lf >= 0) {
        std::fprintf(stderr,
                     "attached via BPF_LINK_CREATE BPF_F_ALLOW_MULTI "
                     "(link_fd=%d)\n",
                     lf);
        *out_link_fd = lf;
        return true;
    }
    std::fprintf(stderr, "BPF_LINK_CREATE(MULTI) on %s: %s\n",
                 path.c_str(), strerror(errno));

    if (bpfutil::bpf_prog_attach_cgroup(prog_fd, cgroup_fd,
                                        BPF_CGROUP_INET_EGRESS,
                                        0x2u /* BPF_F_ALLOW_MULTI */) >= 0) {
        std::fprintf(stderr,
                     "attached via BPF_PROG_ATTACH BPF_F_ALLOW_MULTI\n");
        return true;
    }
    std::fprintf(stderr, "BPF_PROG_ATTACH(MULTI) on %s: %s\n",
                 path.c_str(), strerror(errno));

    if (bpfutil::bpf_prog_attach_cgroup(prog_fd, cgroup_fd,
                                        BPF_CGROUP_INET_EGRESS, 0) >= 0) {
        std::fprintf(stderr, "attached via BPF_PROG_ATTACH flags=0\n");
        return true;
    }
    std::fprintf(stderr, "BPF_PROG_ATTACH(0) on %s: %s\n",
                 path.c_str(), strerror(errno));

    std::fprintf(stderr,
                 "All cgroup_skb attach attempts failed for %s.\n"
                 "If EPERM persists: confirm '+bpf' was written to the "
                 "parent cgroup.subtree_control (this binary tries "
                 "automatically); run `adb shell cat "
                 "/sys/fs/cgroup/cgroup.subtree_control`; try "
                 "`setenforce 0` once to see if SELinux is blocking "
                 "{ bpf }; check `dmesg` for avc lines.\n",
                 path.c_str());
    return false;
}

// Walk a u64-valued HASH map keyed by u32 and accumulate into `out`,
// optionally deleting every entry along the way for the `clear` case.
void drain_u64_hash(int fd,
                    std::unordered_map<uint32_t, uint64_t>& out,
                    bool clear) {
    std::vector<uint32_t> keys_to_del;
    uint32_t prev = 0, next = 0;
    bool have_prev = false;
    while (true) {
        int rc = bpfutil::bpf_get_next_key(fd,
                                           have_prev ? &prev : nullptr,
                                           &next);
        if (rc != 0) break;
        uint64_t v = 0;
        if (bpfutil::bpf_lookup_elem(fd, &next, &v) == 0) {
            out[next] += v;
        }
        if (clear) keys_to_del.push_back(next);
        prev = next;
        have_prev = true;
    }
    for (uint32_t k : keys_to_del) bpfutil::bpf_delete_elem(fd, &k);
}

// Drain-and-clear a HASH map via its pinned path.
int clear_hash_map_by_path(const char* path) {
    int fd = bpfutil::bpf_obj_get(path, 0);
    if (fd < 0) {
        std::fprintf(stderr, "bpf_obj_get %s: %s\n", path, strerror(errno));
        return -1;
    }
    std::unordered_map<uint32_t, uint64_t> discard;
    drain_u64_hash(fd, discard, /*clear=*/true);
    close(fd);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    Args a;
    if (!parse_args(argc, argv, a)) return 1;

    bpfutil::check_environment();

    /* 1. Open every pre-pinned map. */
    std::unordered_map<std::string, int> map_fds;
    for (const auto& ms : kMapSpecs) {
        int fd = bpfutil::bpf_obj_get(ms.path, 0);
        if (fd < 0) {
            std::fprintf(stderr, "bpf_obj_get %s: %s\n"
                                 "Hint: push coalesce.o to /system/etc/bpf/ "
                                 "and reboot so the platform bpfloader pins "
                                 "the maps.\n",
                         ms.path, strerror(errno));
            for (auto& kv : map_fds) close(kv.second);
            return 1;
        }
        map_fds.emplace(ms.sym, fd);
    }

    /* 1b. Pixel / hybrid cgroup: cgroup.controllers may be empty — no bpf
           controller => cgroup_skb cannot attach. Exit before verifier. */
    if (!preflight_cgroup_skb_allowed(a)) {
        for (auto& kv : map_fds) close(kv.second);
        return 2;
    }

    /* 2. Load the cgroup_skb program from the .o in user space (see
          file header for why the platform bpfloader doesn't do this). */
    int prog_fd = bpfutil::load_bpf_prog_from_elf(
        a.obj_path.c_str(),
        kProgSection,
        BPF_PROG_TYPE_CGROUP_SKB,
        BPF_CGROUP_INET_EGRESS,
        map_fds);
    if (prog_fd < 0) {
        std::fprintf(stderr, "failed to load %s from %s\n",
                     kProgSection, a.obj_path.c_str());
        for (auto& kv : map_fds) close(kv.second);
        return 1;
    }
    std::fprintf(stderr, "loaded prog %s from %s (fd=%d)\n",
                 kProgSection, a.obj_path.c_str(), prog_fd);

    /* 3. Attach to the configured cgroup-v2 node. We deliberately use a
          dedicated child cgroup (see kDefaultCgroup) so we do not fight
          netd / Tethering at the cgroup-v2 root. The cgroup dir is opened
          read-only (Linux forbids O_RDWR on directories), then we try
          BPF_LINK_CREATE (what netd uses) before BPF_PROG_ATTACH — see
          attach_cgroup_skb(). */
    int cgroup_fd = -1;
    int link_fd   = -1;
    if (!a.no_attach) {
        try_enable_cgroup_bpf_subtree(a.cgroup_path);
        cgroup_fd = open_cgroup_path(a.cgroup_path);
        if (cgroup_fd < 0) {
            close(prog_fd);
            for (auto& kv : map_fds) close(kv.second);
            return 1;
        }
        if (!attach_cgroup_skb(prog_fd, cgroup_fd, a.cgroup_path,
                               &link_fd)) {
            close(cgroup_fd);
            close(prog_fd);
            for (auto& kv : map_fds) close(kv.second);
            return 1;
        }
    }

    /* 4. Configure coalesce_cfg (ARRAY<u32,u64>, idx 0=window,
          idx 1=enabled) and coalesce_uids. */
    int fd_cfg  = map_fds["coalesce_cfg"];
    int fd_uids = map_fds["coalesce_uids"];

    uint32_t idx; uint64_t val;
    idx = 0; val = a.window_ns;
    bpfutil::bpf_update_elem(fd_cfg, &idx, &val);
    idx = 1; val = (uint64_t)a.enabled;
    bpfutil::bpf_update_elem(fd_cfg, &idx, &val);

    // Clear any prior UID members so stale entries from a previous run
    // don't leak into this trial.
    if (!a.no_clear) {
        std::unordered_map<uint32_t, uint64_t> discard;
        drain_u64_hash(fd_uids, discard, /*clear=*/true);
    }

    uint8_t one8 = 1;
    for (uint32_t u : a.uids) {
        bpfutil::bpf_update_elem(fd_uids, &u, &one8);
    }

    /* 5. Clear per-UID state maps so counters reflect only this trial. */
    if (!a.no_clear) {
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_next_allowed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_stats_passed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_stats_dropped");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_bytes_passed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_bytes_dropped");
    }

    std::printf("config: window_ns=%llu enabled=%d uids={",
                (unsigned long long)a.window_ns, a.enabled);
    for (size_t i = 0; i < a.uids.size(); ++i) {
        std::printf("%s%u", i ? "," : "", a.uids[i]);
    }
    std::printf("}\n");
    std::printf("sampling for %u s...\n", a.duration_s);
    std::fflush(stdout);

    sleep(a.duration_s);

    /* 6. Read results. Use the pinned paths so we see any updates made
          via other FDs as well. */
    int fd_pass = bpfutil::bpf_obj_get(
                      "/sys/fs/bpf/map_coalesce_stats_passed", BPF_F_RDONLY);
    int fd_drop = bpfutil::bpf_obj_get(
                      "/sys/fs/bpf/map_coalesce_stats_dropped", BPF_F_RDONLY);
    int fd_bp   = bpfutil::bpf_obj_get(
                      "/sys/fs/bpf/map_coalesce_bytes_passed", BPF_F_RDONLY);
    int fd_bd   = bpfutil::bpf_obj_get(
                      "/sys/fs/bpf/map_coalesce_bytes_dropped", BPF_F_RDONLY);

    std::unordered_map<uint32_t, uint64_t> pass, drop, bp, bd;
    if (fd_pass >= 0) drain_u64_hash(fd_pass, pass, false);
    if (fd_drop >= 0) drain_u64_hash(fd_drop, drop, false);
    if (fd_bp   >= 0) drain_u64_hash(fd_bp,   bp,   false);
    if (fd_bd   >= 0) drain_u64_hash(fd_bd,   bd,   false);

    std::printf("\ncoalescer results "
                "(window_ns=%llu, enabled=%d, window=%us)\n",
                (unsigned long long)a.window_ns, a.enabled, a.duration_s);
    std::printf("UID    | passed     | dropped    | bytes_pass   | "
                "bytes_drop   | attempted  | drop_ratio\n");
    std::printf("-------+------------+------------+--------------+"
                "--------------+------------+-----------\n");

    std::vector<uint32_t> keys;
    keys.reserve(a.uids.size() + pass.size() + drop.size());
    for (uint32_t u : a.uids) keys.push_back(u);
    for (const auto& kv : pass) keys.push_back(kv.first);
    for (const auto& kv : drop) keys.push_back(kv.first);
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());

    uint64_t total_pass = 0, total_drop = 0, total_bp = 0, total_bd = 0;
    for (uint32_t u : keys) {
        uint64_t p = pass[u], d = drop[u];
        uint64_t bpv = bp[u], bdv = bd[u];
        total_pass += p; total_drop += d;
        total_bp   += bpv; total_bd  += bdv;
        uint64_t att = p + d;
        double ratio = att ? (double)d / (double)att : 0.0;
        std::printf("%-6u | %-10llu | %-10llu | %-12llu | %-12llu | "
                    "%-10llu | %7.2f%%\n",
                    u,
                    (unsigned long long)p,  (unsigned long long)d,
                    (unsigned long long)bpv,(unsigned long long)bdv,
                    (unsigned long long)att, 100.0 * ratio);
    }
    std::printf("-------+------------+------------+--------------+"
                "--------------+------------+-----------\n");
    uint64_t att_total = total_pass + total_drop;
    double ratio_total = att_total ? (double)total_drop / (double)att_total : 0.0;
    std::printf("TOTALS : passed=%llu dropped=%llu bytes_pass=%llu "
                "bytes_drop=%llu attempted=%llu drop_ratio=%.2f%%\n",
                (unsigned long long)total_pass,
                (unsigned long long)total_drop,
                (unsigned long long)total_bp,
                (unsigned long long)total_bd,
                (unsigned long long)att_total, 100.0 * ratio_total);

    if (fd_pass >= 0) close(fd_pass);
    if (fd_drop >= 0) close(fd_drop);
    if (fd_bp   >= 0) close(fd_bp);
    if (fd_bd   >= 0) close(fd_bd);

    /* 7. Detach, then close every FD we own. BPF_LINK_CREATE uses a
          link FD — closing it releases the attachment. BPF_PROG_ATTACH
          needs an explicit BPF_PROG_DETACH with the same prog+cgroup. */
    if (!a.no_detach) {
        if (link_fd >= 0) {
            close(link_fd);
            link_fd = -1;
        } else if (cgroup_fd >= 0) {
            bpfutil::bpf_prog_detach_cgroup(prog_fd, cgroup_fd,
                                            BPF_CGROUP_INET_EGRESS);
        }
    }
    if (cgroup_fd >= 0) close(cgroup_fd);
    close(prog_fd);
    for (auto& kv : map_fds) close(kv.second);
    return 0;
}
