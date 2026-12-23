/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/* One variant per process, argv[1] the XSAVE placement reservation the
 * backend was configured with. The handler only copies fixed fields (plus
 * the edit or query its variant names), advances the saved instruction
 * pointer past the known UD2, and returns; the checks run after the return,
 * against Linux's placement rule stated in check() and the backend's own
 * 832-byte image. Printed addresses are diagnostics. The failure bits are
 * the assertions. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#ifndef SS_AUTODISARM
#define SS_AUTODISARM ((int)0x80000000)
#endif

static uint64_t reservation;
static volatile uint64_t entry_rsp, handler_mxcsr, handler_xmm;
static volatile uint64_t rec[2][8]; /* entry info uc F rsp rip mask sig */
static volatile uint32_t fps[2][8]; /* magic1 extended xstate magic2 mxcsr */
static volatile uint64_t bv_[2], sw_[2], xcomp_[2], saved_xmm[2];
static volatile int seen, nested_seen, reserved_zero[2];
static int act; static volatile int disarmed; /*1 edit 2 redirect 3 null 4 nested 5 spare*/
static _Alignas(64) unsigned char redirected[836];
extern char ud2_site[], ud2_site_ymm[];
static _Alignas(32) unsigned char ymm_in[32], ymm_out[32], ymm_saved[32];
void c_handler(int, siginfo_t*, void*);
__asm__(".globl entry_stub\nentry_stub:\n mov %rsp,entry_rsp(%rip)\n"
        " stmxcsr handler_mxcsr(%rip)\n movq %xmm0,handler_xmm(%rip)\n jmp c_handler\n");
extern void entry_stub(void);
static uint32_t r32(uint64_t a){uint32_t v;memcpy(&v,(void*)a,4);return v;}
static uint64_t r64(uint64_t a){uint64_t v;memcpy(&v,(void*)a,8);return v;}
static void w32(uint64_t a,uint32_t v){memcpy((void*)a,&v,4);}
static void w64(uint64_t a,uint64_t v){memcpy((void*)a,&v,8);}

void c_handler(int sig, siginfo_t *info, void *ctx){
  ucontext_t *uc=ctx; uint64_t F=(uint64_t)uc->uc_mcontext.fpregs;
  int i = (sig==SIGUSR1 && act==4) ? 1 : 0;
  if(i) nested_seen=1; else seen++;
  rec[i][0]=entry_rsp; rec[i][1]=(uint64_t)info; rec[i][2]=(uint64_t)ctx; rec[i][3]=F;
  rec[i][4]=uc->uc_mcontext.gregs[REG_RSP]; rec[i][5]=uc->uc_mcontext.gregs[REG_RIP];
  rec[i][6]=*(uint64_t*)&uc->uc_sigmask; rec[i][7]=sig;
  fps[i][0]=r32(F+464); fps[i][1]=r32(F+468); fps[i][2]=r32(F+480);
  fps[i][3]=r32(F+832); fps[i][4]=r32(F+24);
  sw_[i]=r64(F+472); bv_[i]=r64(F+512); xcomp_[i]=r64(F+520); saved_xmm[i]=r64(F+160);
  reserved_zero[i]=1;
  for(int k=528;k<576;k++) if(((unsigned char*)F)[k]) reserved_zero[i]=0;
  for(int k=484;k<512;k++) if(((unsigned char*)F)[k]) reserved_zero[i]=0;
  if(sig==SIGILL){
    if(rec[i][5]!=(uint64_t)ud2_site && rec[i][5]!=(uint64_t)ud2_site_ymm) _exit(42);
    uc->uc_mcontext.gregs[REG_RIP]+=2;
  }
  if(!i && act==4) raise(SIGUSR1);
  if(!i && act==1){ w32(F+24,0x2380); w64(F+160,0xdeadbeefcafef00dULL); }
  if(!i && act==5){ /* spare stack past the image must not affect restore */
    for(int k=836;k<1200;k++) ((unsigned char*)F)[k]=0x5a;
    w32(F+24,0x2380); w64(F+160,0xdeadbeefcafef00dULL); }
  if(!i && act==2){ memcpy(redirected,(void*)F,836);
    w32((uint64_t)redirected+24,0x2380); w64((uint64_t)redirected+160,0xdeadbeefcafef00dULL);
    uc->uc_mcontext.fpregs=(void*)redirected; }
  if(!i && act==3) uc->uc_mcontext.fpregs=NULL;
  if(!i && act==7){ memcpy(ymm_saved,(void*)(F+576),32); memset((void*)(F+576),0x5a,16); }
  if(!i && act==6){ stack_t ss; memset(&ss,0,sizeof ss);
    disarmed = !sigaltstack(NULL,&ss) && (ss.ss_flags&SS_DISABLE); }
}
static uint64_t out_mxcsr, out_xmm;
__attribute__((noinline,noclone)) static void trigger(void){
  __asm__ volatile(
    "mov $0x2780,%%eax\n\tpush %%rax\n\tldmxcsr (%%rsp)\n\tpop %%rax\n\t"
    "movabs $0x1122334455667788,%%rax\n\tmovq %%rax,%%xmm0\n\t"
    ".globl ud2_site\nud2_site: ud2\n\t"
    "sub $8,%%rsp\n\tstmxcsr (%%rsp)\n\tmov (%%rsp),%%rax\n\tadd $8,%%rsp\n\t"
    "mov %%rax,%0\n\tmovq %%xmm0,%1\n\t"
    : "=m"(out_mxcsr), "=m"(out_xmm) :: "rax","xmm0","cc","memory");
}
__attribute__((noinline,noclone)) static void trigger_ymm(void){
  __asm__ volatile("vmovdqu %0,%%ymm0\n\t.globl ud2_site_ymm\nud2_site_ymm: ud2\n\t"
    "vmovdqu %%ymm0,%1\n\tvzeroupper" : : "m"(ymm_in), "m"(ymm_out) : "ymm0","memory");
}
static int check(int i, uint64_t C){
  uint64_t F=(C-reservation)&~63ULL, B=F-456; int f=0;
  if(rec[i][0]!=B) f|=1; if(rec[i][1]!=B+312) f|=2; if(rec[i][2]!=B+8) f|=4;
  if(rec[i][3]!=F) f|=8;
  if(fps[i][0]!=0x46505853||fps[i][1]!=836||fps[i][2]!=832||fps[i][3]!=0x46505845) f|=16;
  if(sw_[i]!=7||xcomp_[i]!=0||(bv_[i]&~7ULL)||(bv_[i]&3)!=3||!reserved_zero[i]) f|=32;
  return f;
}
static void install(int sig,int flags){
  struct sigaction sa; memset(&sa,0,sizeof sa); sa.sa_sigaction=(void*)entry_stub;
  sa.sa_flags=SA_SIGINFO|flags; sigemptyset(&sa.sa_mask);
  if(sigaction(sig,&sa,NULL)) _exit(43);
}
static char *altmem; static uint64_t alt_top;
static void make_alt(uint64_t residue,int flags){
  size_t n=1<<20; altmem=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(altmem==MAP_FAILED)_exit(44); memset(altmem,0xA5,n);
  alt_top=(uint64_t)altmem+65536+residue;
  stack_t ss; memset(&ss,0,sizeof ss); ss.ss_sp=altmem; ss.ss_size=alt_top-(uint64_t)altmem; ss.ss_flags=flags;
  if(sigaltstack(&ss,NULL))_exit(45);
}
static int ordinary(void){ install(SIGILL,0); trigger();
  int f=seen?check(0,rec[0][4]-128):64;
  if(fps[0][4]!=0x2780||saved_xmm[0]!=0x1122334455667788ULL) f|=128;
  if((handler_mxcsr&0xffff)!=0x1f80||handler_xmm!=0) f|=256;
  return f; }
static void *thread_body(void *x){ (void)x; int f=ordinary(); return (void*)(long)f; }
int main(int argc,char**argv){
  reservation=strtoull(argv[1],0,10); const char *v=argv[2]; int f=0;
  if(!strcmp(v,"alt0")||!strcmp(v,"alt8")||!strcmp(v,"spare")||!strcmp(v,"autodisarm")){
    if(!strcmp(v,"spare")) act=5; if(!strcmp(v,"autodisarm")) act=6;
    make_alt(!strcmp(v,"alt8")?8:0, !strcmp(v,"autodisarm")?SS_AUTODISARM:0);
    install(SIGILL,SA_ONSTACK); trigger(); f=seen?check(0,alt_top):64;
    if(act!=5){ for(uint64_t a=rec[0][3]+836;a<alt_top;a++) if(*(unsigned char*)a!=0xA5) f|=512;
      for(uint64_t a=rec[0][0]+440;a<rec[0][3];a++) if(*(unsigned char*)a!=0xA5) f|=1024; }
    if(act==5 && ((out_mxcsr&0xffff)!=0x2380||out_xmm!=0xdeadbeefcafef00dULL)) f|=2048;
    if(act==6 && !disarmed) f|=4096; /* disarmed in the handler; sigreturn restores the saved stack */
  } else if(!strcmp(v,"ordinary")||!strcmp(v,"execed")){ f=ordinary();
    if((out_mxcsr&0xffff)!=0x2780||out_xmm!=0x1122334455667788ULL) f|=2048;
  } else if(!strcmp(v,"edit")||!strcmp(v,"redirect")){ act=!strcmp(v,"edit")?1:2; f=ordinary();
    if((out_mxcsr&0xffff)!=0x2380||out_xmm!=0xdeadbeefcafef00dULL) f|=2048;
  } else if(!strcmp(v,"nullfp")){ act=3; f=ordinary();
    if((out_mxcsr&0xffff)!=0x1f80||out_xmm!=0) f|=2048;
  } else if(!strcmp(v,"nested")){ act=4; install(SIGUSR1,0); f=ordinary();
    if(!nested_seen) f|=8192; else f|=check(1,rec[1][4]-128)<<0;
  } else if(!strcmp(v,"ymm")){ act=7; for(int i=0;i<32;i++) ymm_in[i]=i+1;
    install(SIGILL,0); trigger_ymm(); f=seen?check(0,rec[0][4]-128):64;
    if(!(bv_[0]&4)) f|=128;
    for(int i=0;i<16;i++) if(ymm_out[i]!=i+1||ymm_saved[i]!=i+17) f|=256;
    for(int i=16;i<32;i++) if(ymm_out[i]!=0x5a) f|=512;
  } else if(!strcmp(v,"async")){ install(SIGUSR1,0); raise(SIGUSR1);
    f=seen?check(0,rec[0][4]-128):64;
  } else if(!strcmp(v,"fork")||!strcmp(v,"vfork")){
    install(SIGILL,0); pid_t p=!strcmp(v,"fork")?fork():vfork();
    if(p==0){ int c=ordinary(); _exit(c?10:0); }
    int st; if(p<0||waitpid(p,&st,0)!=p||!WIFEXITED(st)||WEXITSTATUS(st)) f=16384;
  } else if(!strcmp(v,"thread")){ pthread_t t; void *r;
    if(pthread_create(&t,NULL,thread_body,NULL)||pthread_join(t,&r)) f=16384; else f=(long)r;
  } else if(!strcmp(v,"failexec")){ char *a[]={(char*)"/no-such-frame-image",0};
    execve(a[0],a,NULL); f=ordinary();
  } else if(!strcmp(v,"exec")){ execl(argv[3],argv[3],argv[1],"execed",(char*)0); return 46;
  } else if(!strcmp(v,"boundary")){
    /* Fitting neighbor and exact base, one child each. Top is 64-aligned;
       the frame needs (top-B) bytes, and Linux keeps the base outside. */
    for(int exact=0;exact<2;exact++){
      pid_t p=fork(); if(p==0){
        size_t n=1<<20; char *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if(m==MAP_FAILED)_exit(44); uint64_t C=(uint64_t)m+65536;
        uint64_t F=(C-reservation)&~63ULL, B=F-456;
        stack_t ss; memset(&ss,0,sizeof ss);
        ss.ss_sp=(void*)(exact?B:B-1); ss.ss_size=C-(exact?B:B-1);
        if(sigaltstack(&ss,NULL))_exit(45);
        install(SIGILL,SA_ONSTACK); trigger(); _exit(seen&&!check(0,C)?0:10);
      }
      int st; if(p<0||waitpid(p,&st,0)!=p) f|=16384;
      else if(exact){ if(!WIFSIGNALED(st)||WTERMSIG(st)!=SIGSEGV) f|=32768; }
      else if(!WIFEXITED(st)||WEXITSTATUS(st)) f|=65536;
    }
  } else if(!strcmp(v,"guarded")){
    /* The kernel whose placement this reservation follows writes the whole
       span, so a guard or read-only page in the unwritten part kills the
       process before the handler, while a guard that only covers the
       alignment bytes above the image doesn't. One child each; the page
       boundary sits 1,024 bytes above F for the fatal cases, which leaves
       the frame and the full 836-byte image writable, and 2,496 above F
       for the survivor, whose stack top is four bytes into the guard. */
    for(int k=0;k<4;k++){
      pid_t p=fork(); if(p==0){
        size_t n=1<<20; char *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if(m==MAP_FAILED)_exit(44); uint64_t P=(uint64_t)m+65536;
        uint64_t C = k==3 ? P+4 : P-1024+reservation;
        if(k==1 && mprotect((void*)P,4096,PROT_NONE)) _exit(48);
        if(k==2 && mprotect((void*)P,4096,PROT_READ)) _exit(48);
        if(k==3 && mprotect((void*)P,4096,PROT_NONE)) _exit(48);
        stack_t ss; memset(&ss,0,sizeof ss); ss.ss_sp=m; ss.ss_size=C-(uint64_t)m;
        if(sigaltstack(&ss,NULL))_exit(45);
        install(SIGILL,SA_ONSTACK); trigger(); _exit(seen&&!check(0,C)?0:10);
      }
      int st; if(p<0||waitpid(p,&st,0)!=p) f|=16384;
      else if(k==1||k==2){ if(!WIFSIGNALED(st)||WTERMSIG(st)!=SIGSEGV) f|=32768<<k; }
      else if(!WIFEXITED(st)||WEXITSTATUS(st)) f|=65536;
    }
  } else return 47;
  printf("%s reservation=%llu failures=%d entry=0x%lx F=0x%lx ext=%u xstate=%u\n",v,
    (unsigned long long)reservation,f,(unsigned long)rec[0][0],(unsigned long)rec[0][3],fps[0][1],fps[0][2]);
  return f?1:0;
}
