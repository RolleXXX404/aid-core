// SPDX-License-Identifier: Apache-2.0
// Обычный wasm32-модуль без заголовков AID. Только WASI Preview 1.
typedef unsigned int u32;
typedef unsigned long long u64;
typedef struct { const char *base; u32 len; } Iov;

#define IMPORT(sym) __attribute__((import_module("wasi_snapshot_preview1"), import_name(#sym)))
IMPORT(proc_exit) __attribute__((noreturn)) void proc_exit(int);
IMPORT(args_sizes_get) int args_sizes_get(u32 *, u32 *);
IMPORT(args_get) int args_get(char **, char *);
IMPORT(fd_prestat_get) int fd_prestat_get(int, u32 *);
IMPORT(fd_prestat_dir_name) int fd_prestat_dir_name(int, char *, u32);
IMPORT(clock_time_get) int clock_time_get(int, u64, u64 *);
IMPORT(random_get) int random_get(char *, u32);
IMPORT(path_open) int path_open(int, int, const char *, u32, int, u64, u64, int, int *);
IMPORT(fd_write) int fd_write(int, const Iov *, u32, u32 *);
IMPORT(fd_read) int fd_read(int, const Iov *, u32, u32 *);
IMPORT(fd_seek) int fd_seek(int, long long, int, u64 *);
IMPORT(fd_close) int fd_close(int);

static void check(int ok, int code) {
    if (!ok) proc_exit(code);
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static void put(int fd, const char *s, u32 len) {
    Iov v = {s, len};
    u32 done;
    check(fd_write(fd, &v, 1, &done) == 0 && done == len, 30);
}

#define PRINT(s) put(1, s, sizeof(s) - 1)

static void file_work(char tag) {
    u32 pre[2], n;
    u64 off;
    char name, random[32], data[512], back[512];
    int fd;
    check(fd_prestat_get(3, pre) == 0 && pre[0] == 0 && pre[1] == 1, 31);
    check(fd_prestat_dir_name(3, &name, 1) == 0 && name == '.', 32);
    check(random_get(random, 32) == 0, 33);
    check(random_get(random, 1) == 6, 46); // EAGAIN: выданная порция исчерпана
    PRINT("WASI ready\n");
    Iov go = {back, 3};
    check(fd_read(0, &go, 1, &n) == 0 && n == 3 && back[0] == 'g' && back[1] == 'o', 45);
    check(path_open(3, 0, "../other", 8, 0, 2, 0, 0, &fd) != 0, 34);
    check(path_open(3, 0, "/other", 6, 0, 2, 0, 0, &fd) != 0, 35);
    // O_CREAT | O_EXCL; FD_READ | FD_SEEK | FD_TELL | FD_WRITE.
    check(path_open(3, 0, "data", 4, 5, 102, 0, 0, &fd) == 0, 36);
    for (u32 i = 0; i < sizeof(data); ++i) data[i] = tag + (i % 7);
    for (int i = 0; i < 16; ++i) put(fd, data, sizeof(data));
    check(fd_seek(fd, 0, 0, &off) == 0 && off == 0, 37);
    Iov v = {back, sizeof(back)};
    for (int i = 0; i < 16; ++i) {
        check(fd_read(fd, &v, 1, &n) == 0 && n == sizeof(back), 38);
        for (u32 j = 0; j < n; ++j) check(back[j] == data[j], 39);
    }
    check(fd_read(fd, &v, 1, &n) == 0 && n == 0, 40);
    check(fd_close(fd) == 0 && fd_close(fd) != 0, 41);
    check(path_open(3, 0, "data", 4, 0, 2, 0, 0, &fd) == 0, 42);
    check(fd_write(fd, &v, 1, &n) != 0, 43);
    check(fd_close(fd) == 0, 44);
    PRINT("WASI files ok\n");
}

static volatile u32 counter;

__attribute__((export_name("_start"))) void start(void) {
    u32 argc, bytes;
    char *args[32], buf[1024];
    u64 now;
    check(args_sizes_get(&argc, &bytes) == 0 && argc <= 32 && bytes <= sizeof(buf), 11);
    check(args_get(args, buf) == 0 && argc > 0, 12);
    check(clock_time_get(1, 1, &now) == 0 && now != 0, 13);
    const char *cmd = argc > 1 ? args[1] : "hello";
    if (same(cmd, "writer-a") || same(cmd, "writer-b")) {
        file_work(same(cmd, "writer-a") ? 'A' : 'K');
    } else if (same(cmd, "trap-open")) {
        int fd;
        check(random_get(buf, 1) == 6, 47);
        check(path_open(3, 0, "data", 4, 5, 64, 0, 0, &fd) == 0, 48);
        put(fd, "partial", 7);
        // Ловушка с незакрытым файлом. Родитель проверит содержимое и возврат пула.
        __builtin_trap();
    } else if (same(cmd, "memory")) {
        check(__builtin_wasm_memory_grow(0, 1) != (u32)-1, 14);
        check(__builtin_wasm_memory_grow(0, 8) == (u32)-1, 15);
        PRINT("WASI memory limited\n");
    } else if (same(cmd, "cpu")) {
        for (;;) ++counter;
    } else if (same(cmd, "trap")) {
        __builtin_trap();
    } else if (same(cmd, "exit")) {
        proc_exit(37);
    } else if (same(cmd, "input")) {
        u32 pre[2], n;
        check(fd_prestat_get(3, pre) == 8 && random_get(buf, 1) != 0, 16);
        PRINT("WASI input ready\n");
        Iov input = {buf, sizeof(buf)};
        check(fd_read(0, &input, 1, &n) == 0, 17);
        PRINT("WASI echo: ");
        put(1, buf, n);
    } else {
        PRINT("WASI hello from EL0\n");
    }
    proc_exit(0);
}
