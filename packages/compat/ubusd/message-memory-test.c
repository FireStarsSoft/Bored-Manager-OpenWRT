/* D10 contract/resource tests against the actual private ubusd.c translation unit. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "ubusd.c"

void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_munmap(void *, size_t);
void *__real_calloc(size_t, size_t);
void __real_free(void *);
static unsigned maps,unmaps,heaps,frees;
static int fail_map,fail_heap;
static void *last_map;
static size_t last_len;
void *__wrap_mmap(void *a,size_t n,int p,int f,int fd,off_t off) {
    if(fail_map) {errno=ENOMEM;return MAP_FAILED;}
    void *v=__real_mmap(a,n,p,f,fd,off);
    if(v!=MAP_FAILED){maps++;last_map=v;last_len=n;}
    return v;
}
int __wrap_munmap(void *p,size_t n) {
    assert(p==last_map && n==last_len);
    int rc=__real_munmap(p,n);assert(!rc);unmaps++;return rc;
}
void *__wrap_calloc(size_t a,size_t b) {
    if(fail_heap){errno=ENOMEM;return NULL;}
    void *p=__real_calloc(a,b);if(p)heaps++;return p;
}
void __wrap_free(void *p){if(p)frees++;__real_free(p);}

int main(void) {
    static unsigned char payload[65536];
    for(size_t i=0;i<sizeof(payload);i++)payload[i]=(unsigned char)(i*31+7);
    assert(!ubus_msg_new(NULL,-1,false));assert(!maps && !heaps);
    const int lengths[]={0,4,2047-(int)sizeof(struct ubus_msg_buf),2048-(int)sizeof(struct ubus_msg_buf),8192,65536};
    for(size_t i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++) {
        unsigned m=maps,u=unmaps,h=heaps,f=frees;
        struct ubus_msg_buf *v=ubus_msg_new(payload,lengths[i],false);
        assert(v && v->len==lengths[i] && v->fd==-1 && v->refcount==1);
        assert(v->data==(void *)(v+1) && !memcmp(v->data,payload,(size_t)lengths[i]));
        assert(ubus_msg_ref(v)==v && v->refcount==2);
        ubus_msg_free(v);assert(v->refcount==1 && unmaps==u && frees==f);
        ubus_msg_free(v);
        if((size_t)lengths[i]+sizeof(*v)>=2048)assert(maps==m+1 && unmaps==u+1 && heaps==h && frees==f);
        else assert(heaps==h+1 && frees==f+1 && maps==m && unmaps==u);
    }
    struct ubus_msg_buf *v=ubus_msg_new(NULL,65536,false);assert(v);
    for(size_t i=0;i<65536;i++)assert(!((unsigned char *)v->data)[i]);
    int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=0);v->fd=fd;
    ubus_msg_ref(v);ubus_msg_free(v);assert(fcntl(fd,F_GETFD)>=0);
    ubus_msg_free(v);assert(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
    unsigned m=maps;
    v=ubus_msg_new(payload,65536,true);assert(v && v->data==(void *)payload && maps==m);
    struct ubus_msg_buf *copy=ubus_msg_ref(v);
    assert(copy && copy!=v && copy->data!=(void *)payload && !memcmp(copy->data,payload,65536));
    ubus_msg_free(v);assert(payload[0]==7);ubus_msg_free(copy);
    fail_map=1;errno=0;assert(!ubus_msg_new(NULL,8192,false) && errno==ENOMEM);fail_map=0;
    fail_heap=1;errno=0;assert(!ubus_msg_new(NULL,4,false) && errno==ENOMEM);fail_heap=0;
    assert(maps==unmaps && heaps==frees);
    puts("{\"complete\":true,\"payloadCopy\":true,\"zeroInitialized\":true,\"sharedBorrowAndDeepCopy\":true,\"lastReferenceClosesFd\":true,\"allocationFailures\":true,\"allMappingsReleased\":true,\"allHeapBlocksReleased\":true}");
    return 0;
}
