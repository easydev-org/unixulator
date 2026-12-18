// real_sqlite.c — realistic SQLite workload guest (static, links libsqlite3.a).
// Usage: /bin/sqlite <dbpath>
// Creates a DB, inserts N rows in transactions, creates an index, runs queries,
// updates rows, deletes, then prints "SQLITE ms=<ms> status=0".
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sqlite3.h>

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void wr(const char *s) { fputs(s, stdout); fflush(stdout); }
static void put_long(long v) { printf("%ld", v); fflush(stdout); }

int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : "/tmp/sqlite_bench.db";
    remove(path);
    long t0 = now_ms();
    sqlite3 *db;
    if (sqlite3_open(path, &db)) { wr("SQLITE open fail\n"); return 1; }
    char *err = 0;
    sqlite3_exec(db, "PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF;", 0, 0, &err);
    sqlite3_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, score INT, blob BLOB)", 0, 0, &err);
    // 5000 inserts in 50 transactions
    const int N = 5000;
    for (int b = 0; b < 50; b++) {
        sqlite3_exec(db, "BEGIN", 0, 0, &err);
        sqlite3_stmt *st = 0;
        sqlite3_prepare_v2(db, "INSERT INTO t(id,name,score,blob) VALUES(?,?,?,?)", -1, &st, 0);
        for (int i = b * 100; i < b * 100 + 100; i++) {
            char name[32]; snprintf(name, sizeof name, "user%05d", i);
            char blob[64]; memset(blob, 'a' + (i % 26), sizeof blob);
            sqlite3_bind_int(st, 1, i + 1);
            sqlite3_bind_text(st, 2, name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(st, 3, (i * 37) % 100000);
            sqlite3_bind_blob(st, 4, blob, sizeof blob, SQLITE_TRANSIENT);
            sqlite3_step(st);
            sqlite3_reset(st);
        }
        sqlite3_finalize(st);
        sqlite3_exec(db, "COMMIT", 0, 0, &err);
    }
    sqlite3_exec(db, "CREATE INDEX idx_score ON t(score)", 0, 0, &err);
    // 200 queries: lookup by index + full scan
    long sum = 0;
    for (int q = 0; q < 200; q++) {
        sqlite3_stmt *st = 0;
        sqlite3_prepare_v2(db, "SELECT sum(score) FROM t WHERE score > ?", -1, &st, 0);
        sqlite3_bind_int(st, 1, (q * 500) % 100000);
        if (sqlite3_step(st) == SQLITE_ROW) sum += sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    // 500 updates + 100 deletes in a transaction
    sqlite3_exec(db, "BEGIN", 0, 0, &err);
    for (int i = 0; i < 500; i++) {
        char sql[96]; snprintf(sql, sizeof sql, "UPDATE t SET score = score + 1 WHERE id = %d", i * 7 + 1);
        sqlite3_exec(db, sql, 0, 0, &err);
    }
    for (int i = 0; i < 100; i++) {
        char sql[96]; snprintf(sql, sizeof sql, "DELETE FROM t WHERE id = %d", i * 13 + 2);
        sqlite3_exec(db, sql, 0, 0, &err);
    }
    sqlite3_exec(db, "COMMIT", 0, 0, &err);
    long count = 0;
    {
        sqlite3_stmt *st = 0;
        sqlite3_prepare_v2(db, "SELECT count(*), sum(score) FROM t", -1, &st, 0);
        if (sqlite3_step(st) == SQLITE_ROW) count = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    long t1 = now_ms();
    wr("SQLITE ms="); put_long(t1 - t0); wr(" rows="); put_long(count);
    wr(" qsum="); put_long(sum); wr(" status=0\n");
    return 0;
}
