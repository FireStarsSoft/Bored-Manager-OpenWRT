/* Bounded protocol/resource probe for an owned private ubusd child only. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped;
static char problem[160];
static unsigned completed_requests;
static unsigned verified_echoes;
struct mem { long rss, anon, file, data, size, fds; };

static void on_signal(int sig) { stopped = sig; }
static int fail(const char *where) {
    if (!problem[0]) snprintf(problem, sizeof(problem), "%s (errno %d)", where, errno);
    return -1;
}
static double mono(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int transfer(int fd, void *buffer, size_t length, int writing) {
    unsigned char *p = buffer;
    double deadline = mono() + 5;
    while (length) {
        struct pollfd f = { .fd = fd, .events = writing ? POLLOUT : POLLIN };
        int remaining = (int)((deadline - mono()) * 1000);
        if (stopped || remaining <= 0) return fail("transfer stopped/deadline");
        int ready = poll(&f, 1, remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return fail("transfer poll");
        ssize_t n = writing ? send(fd, p, length, MSG_NOSIGNAL) : recv(fd, p, length, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return fail("transfer EOF/error");
        p += n; length -= (size_t)n;
    }
    return 0;
}
static uint32_t read32(const unsigned char *p) { uint32_t n; memcpy(&n,p,4); return ntohl(n); }
static void put32(unsigned char *p, uint32_t n) { n=htonl(n); memcpy(p,&n,4); }
static int send_frame(int fd, unsigned type, unsigned seq, size_t root, int partial) {
    if (root < 4 || root > 1048576 || root % 4) return fail("frame root length");
    unsigned char *b = calloc(1, root + 8);
    if (!b) return fail("frame allocation");
    b[1] = (unsigned char)type; b[2] = (unsigned char)(seq >> 8); b[3] = (unsigned char)seq;
    put32(b+8, (uint32_t)root);
    if (root > 4) put32(b+12, (uint32_t)(root-4));
    int rc = transfer(fd,b,partial ? 12 : root+8,1); free(b); return rc;
}
static int receive_status_expected(int fd, unsigned seq, size_t expected_root) {
    int echo_found=0;
    for (unsigned i=0;i<512;i++) {
        unsigned char header[12];
        if (transfer(fd,header,sizeof(header),0)) return -1;
        uint32_t root=read32(header+8)&0xffffff;
        if (root<4 || root>1048576) return fail("reply root length");
        size_t count=((root+3)&~(size_t)3)-4;
        unsigned char *b=malloc(count ? count : 1);
        if (!b) return fail("reply allocation");
        if (transfer(fd,b,count,0)) { free(b); return -1; }
        unsigned gotseq=((unsigned)header[2]<<8)|header[3];
        if (expected_root && header[1]==2 && gotseq==seq) {
            if (echo_found || read32(header+8)!=expected_root) {free(b);return fail("PING echo root/duplicate");}
            if (expected_root>4 && read32(b)!=expected_root-4) {free(b);return fail("PING echo attribute");}
            for(size_t j=4;j<count;j++) if(b[j]) {free(b);return fail("PING echo payload byte");}
            echo_found=1;verified_echoes++;
        }
        if (header[1]==1 && gotseq==seq) {
            if(expected_root && !echo_found){free(b);return fail("PING echo missing");}
            int found=0;
            for (size_t at=0;at+4<=count;) {
                uint32_t idlen=read32(b+at); size_t len=idlen&0xffffff;
                if (len<4 || at+len>count) { free(b); return fail("status attribute bounds"); }
                if (((idlen>>24)&0x7f)==1) {
                    if (len!=8 || read32(b+at+4)!=0) { free(b); return fail("nonzero private command status"); }
                    found=1;
                }
                at+=(len+3)&~(size_t)3;
            }
            free(b);
            if (!found) return fail("missing private command status");
            completed_requests++; return 0;
        }
        free(b);
    }
    return fail("reply frame count");
}
static int receive_status(int fd,unsigned seq) { return receive_status_expected(fd,seq,0); }
static int connect_bus(const char *path) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    if (strlen(path)>=sizeof(address.sun_path)) return fail("socket path length");
    strcpy(address.sun_path,path);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return fail("socket");
    if (connect(fd,(struct sockaddr *)&address,sizeof(address))) {
        if (errno!=EINPROGRESS) {close(fd);return fail("connect");}
        struct pollfd p={.fd=fd,.events=POLLOUT};int error=0;socklen_t length=sizeof(error);
        if(poll(&p,1,5000)<=0 || getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length) || error) {
            close(fd);return fail("connect readiness");
        }
    }
    unsigned char hello[12];
    if (transfer(fd,hello,sizeof(hello),0)) { close(fd); return -1; }
    uint32_t root=read32(hello+8)&0xffffff;
    if (hello[1]!=0 || root<4 || root>1048576) { close(fd); return fail("private HELLO"); }
    size_t rest=((root+3)&~(size_t)3)-4;
    unsigned char *data=malloc(rest ? rest : 1);
    if (!data) { close(fd); return fail("HELLO allocation"); }
    int rc=transfer(fd,data,rest,0);free(data);
    if (rc) {close(fd);return -1;}
    return fd;
}
static int ping(int fd,unsigned seq,size_t root) {
    return send_frame(fd,3,seq,root,0) || receive_status_expected(fd,seq,root) ? -1 : 0;
}
static int one_round(int control,const char *socket_path,const char *kind) {
    int clients[16];unsigned used=0;int rc=-1;
    for (unsigned i=0;i<16;i++) clients[i]=-1;
    if (!strcmp(kind,"full") || !strcmp(kind,"medium")) {
        for (unsigned seq=2;seq<18;seq++) if (ping(control,seq,!strcmp(kind,"full") ? 8192 : (seq&1) ? 2676 : 4032)) goto done;
    } else if (!strcmp(kind,"partial")) {
        for (unsigned i=0;i<16;i++) {
            int fd=connect_bus(socket_path);if (fd<0) goto done;
            clients[used++]=fd;
            if (send_frame(fd,3,2,8192,1)) goto done;
            usleep(2000);
        }
        usleep(20000);
    } else if (!strcmp(kind,"drain") || !strcmp(kind,"abort")) {
        int fd=connect_bus(socket_path);if(fd<0) goto done;
        clients[used++]=fd;
        if (send_frame(fd,3,2,524288,0)) goto done;
        for (unsigned seq=3;seq<35;seq++) if (send_frame(fd,4,seq,4,0)) goto done;
        usleep(50000);
        if (!strcmp(kind,"drain")) for (unsigned seq=2;seq<35;seq++) if(seq==2 ? receive_status_expected(fd,seq,524288) : receive_status(fd,seq)) goto done;
    } else { fail("unknown stimulus");goto done; }
    rc=0;
done:
    for (unsigned i=0;i<used;i++) close(clients[i]);
    usleep(20000);
    if (!rc && ping(control,99,4)) rc=-1;
    usleep(10000);
    return rc;
}
static int memory(pid_t pid,struct mem *value) {
    char path[80],line[256];
    *value=(struct mem){.rss=-1,.anon=-1,.file=-1,.data=-1,.size=-1,.fds=-1};
    snprintf(path,sizeof(path),"/proc/%ld/status",(long)pid);
    FILE *f=fopen(path,"r");if(!f)return fail("child status open");
    while(fgets(line,sizeof(line),f)) {
        long n;
        if(sscanf(line,"VmRSS: %ld kB",&n)==1)value->rss=n;
        if(sscanf(line,"RssAnon: %ld kB",&n)==1)value->anon=n;
        if(sscanf(line,"RssFile: %ld kB",&n)==1)value->file=n;
        if(sscanf(line,"VmData: %ld kB",&n)==1)value->data=n;
        if(sscanf(line,"VmSize: %ld kB",&n)==1)value->size=n;
    }
    fclose(f);snprintf(path,sizeof(path),"/proc/%ld/fd",(long)pid);
    DIR *d=opendir(path);if(!d)return fail("child FD directory");
    value->fds=0;struct dirent *entry;
    while((entry=readdir(d)))if(entry->d_name[0]!='.')value->fds++;
    closedir(d);
    if(value->rss<0 || value->anon<0 || value->file<0 || value->data<0 || value->size<0)return fail("child resource unread");
    if(value->rss>32768)return fail("private child 32MiB safety cap");
    return 0;
}
static void sample(FILE *f,unsigned round,const struct mem *v) {
    fprintf(f,"{\"round\":%u,\"VmRSS\":%ld,\"RssAnon\":%ld,\"RssFile\":%ld,\"VmData\":%ld,\"VmSize\":%ld,\"fdCount\":%ld}\n",
            round,v->rss,v->anon,v->file,v->data,v->size,v->fds);fflush(f);
}
int main(int argc,char **argv) {
    if(argc!=7 && argc!=8) {fprintf(stderr,"daemon socket acl kind rounds output-prefix [allow-asan-exit]\n");return 2;}
    const char *binary=argv[1],*sock=argv[2],*acl=argv[3],*kind=argv[4],*prefix=argv[6];
    int rounds=atoi(argv[5]);
    if(rounds<1 || rounds>64 || binary[0]!='/' || sock[0]!='/' || acl[0]!='/' || prefix[0]!='/')return 2;
    struct stat st;if(!lstat(sock,&st)){fprintf(stderr,"refuse existing socket\n");return 2;}
    char path[512];
    snprintf(path,sizeof(path),"%s.samples.jsonl",prefix);FILE *samples=fopen(path,"wx");if(!samples)return 2;
    snprintf(path,sizeof(path),"%s.daemon.log",prefix);int log=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    if(log<0){fclose(samples);return 2;}
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,on_signal);signal(SIGINT,on_signal);signal(SIGHUP,on_signal);signal(SIGALRM,on_signal);alarm(90);
    double began=mono();pid_t child=fork();
    if(!child) {
        signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);signal(SIGHUP,SIG_DFL);signal(SIGALRM,SIG_DFL);alarm(0);
        dup2(log,STDOUT_FILENO);dup2(log,STDERR_FILENO);close(log);
        execl(binary,binary,"-s",sock,"-A",acl,(char *)NULL);_exit(127);
    }
    close(log);
    int control=-1,rc=-1,child_status=0,exited=0,forced=0,completed=0;
    struct mem first={0},last={0},entry={0};int entry_read=0;
    if(child<0){fail("fork");goto cleanup;}
    for(unsigned i=0;i<300;i++) {
        if(stopped){fail("startup interrupted");goto cleanup;}
        if(!lstat(sock,&st) && S_ISSOCK(st.st_mode))break;
        if(waitpid(child,&child_status,WNOHANG)==child){exited=1;fail("private daemon startup exit");goto cleanup;}
        usleep(10000);
    }
    control=connect_bus(sock);if(control<0)goto cleanup;
    if(ping(control,1,4) || memory(child,&entry))goto cleanup;
    entry_read=1;
    if(one_round(control,sock,kind) || memory(child,&first))goto cleanup;
    sample(samples,0,&first);last=first;
    for(int i=1;i<=rounds;i++) {
        if(stopped || one_round(control,sock,kind) || memory(child,&last)){fail("round incomplete");goto cleanup;}
        sample(samples,(unsigned)i,&last);completed=i;
    }
    rc=0;
cleanup:
    if(control>=0)close(control);
    if(child>0 && !exited) {
        kill(child,SIGTERM);
        for(unsigned i=0;i<500;i++) {
            pid_t got=waitpid(child,&child_status,WNOHANG);
            if(got==child){exited=1;break;}
            if(got<0){fail("waitpid");break;}
            usleep(10000);
        }
        if(!exited){forced=1;kill(child,SIGKILL);if(waitpid(child,&child_status,0)==child)exited=1;}
    }
    int child_exit=exited?(WIFEXITED(child_status)?WEXITSTATUS(child_status):128+WTERMSIG(child_status)):-1;
    int daemon_removed=lstat(sock,&st)!=0 && errno==ENOENT;
    if(!daemon_removed && S_ISSOCK(st.st_mode))unlink(sock);
    int socket_removed=lstat(sock,&st)!=0 && errno==ENOENT;
    int allowed_exit=child_exit==0 || (argc==8 && !strcmp(argv[7],"allow-asan-exit") && child_exit==23);
    int complete=!rc && exited && !forced && allowed_exit && daemon_removed && socket_removed;
    char entry_rss[32]="null",entry_data[32]="null";
    if(entry_read){snprintf(entry_rss,sizeof(entry_rss),"%ld",entry.rss);snprintf(entry_data,sizeof(entry_data),"%ld",entry.data);}
    fclose(samples);snprintf(path,sizeof(path),"%s.json",prefix);FILE *report=fopen(path,"wx");if(!report)return 2;
    fprintf(report,"{\"complete\":%s,\"kind\":\"%s\",\"rounds\":%d,\"completedRounds\":%d,\"warmupRounds\":1,\"pid\":%ld,\"childExit\":%d,\"childrenStopped\":%s,\"forcedKill\":%s,\"daemonRemovedSocket\":%s,\"socketRemoved\":%s,\"completedRequests\":%u,\"rssBefore\":%ld,\"rssAfter\":%ld,\"rssDelta\":%ld,\"fdBefore\":%ld,\"fdAfter\":%ld,\"elapsedSeconds\":%.6f,\"error\":\"%s\",\"sanitizerClaim\":false,\"verifiedPingEchoes\":%u,\"initialRead\":%s,\"rssBeforeStimulus\":%s,\"dataBeforeStimulus\":%s}\n",
            complete?"true":"false",kind,rounds,completed,(long)child,child_exit,exited?"true":"false",forced?"true":"false",daemon_removed?"true":"false",socket_removed?"true":"false",completed_requests,first.rss,last.rss,last.rss-first.rss,first.fds,last.fds,mono()-began,problem,verified_echoes,entry_read?"true":"false",entry_rss,entry_data);
    fclose(report);return complete?0:1;
}
