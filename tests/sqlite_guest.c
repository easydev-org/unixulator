#include <stdio.h>
#include <sqlite3.h>
static int cb(void*o,int n,char**v,char**c){ for(int i=0;i<n;i++) printf("%s%s", v[i], i<n-1?" ":"\n"); return 0; }
int main(){
    sqlite3 *db;
    if(sqlite3_open("/tmp/lu_sqlite.db",&db)){ printf("open fail\n"); return 1; }
    char *err=0;
    sqlite3_exec(db,"CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, score INT)",0,0,&err);
    sqlite3_exec(db,"BEGIN",0,0,0);
    for(int i=1;i<=100;i++){ char s[128]; snprintf(s,sizeof s,"INSERT INTO t(id,name,score) VALUES(%d,'user%d',%d)",i,i,i*i); sqlite3_exec(db,s,0,0,0); }
    sqlite3_exec(db,"COMMIT",0,0,0);
    printf("-- count:\n");
    sqlite3_exec(db,"SELECT count(*), sum(score) FROM t",cb,0,&err);
    printf("-- top3:\n");
    sqlite3_exec(db,"SELECT name,score FROM t ORDER BY score DESC LIMIT 3",cb,0,&err);
    printf("-- version:\n");
    printf("%s\n", sqlite3_libversion());
    sqlite3_close(db);
    return 0;
}
