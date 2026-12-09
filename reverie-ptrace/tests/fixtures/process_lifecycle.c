/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 *
 * Freestanding x86-64 fork/vfork/exec control. The shared-MM child never
 * returns through a C frame or writes its parent's stack.
 */
#include <stddef.h>
#if !defined(__x86_64__)
#error x86_64 only
#endif
static __attribute__((always_inline)) inline long call6(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d,r8 __asm__("r8")=e,r9 __asm__("r9")=f;
    long r;
    __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return r;
}
#define call4(n,a,b,c,d) call6(n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
__attribute__((noreturn)) static void finish(int c) {
    call4(60,c,0,0,0); __builtin_unreachable();
}
/* Child executes only this asm until exec/exit. No child C stack writes. */
static long spawn(long nr,const char *image,char *const *args,char *const *env,long exit_only) {
    register long mode __asm__("r8")=exit_only;
    __asm__ volatile(
        "syscall\n\t"
        "test %%rax,%%rax\n\t"
        "jnz 3f\n\t"
        "test %%r8,%%r8\n\t"
        "jnz 2f\n\t"
        "mov $59,%%eax\n\t"
        "syscall\n\t"
        "cmp $-2,%%rax\n\t"
        "jne 1f\n\t"
        "2: xor %%edi,%%edi\n\t"
        "jmp 4f\n\t"
        "1: mov $71,%%edi\n\t"
        "4: mov $60,%%eax\n\t"
        "syscall\n\t"
        "ud2\n\t"
        "3:"
        : "+a"(nr)
        : "D"(image),"S"(args),"d"(env),"r"(mode)
        : "rcx","r11","memory","cc");
    return nr;
}
struct ts { long sec,nsec; };
__attribute__((used,noreturn)) static void run(long *stack) {
    long argc=stack[0];char **argv=(char **)(stack+1);
    char **env=argv+argc+1;
    if(argc<2) finish(65);
    if(argv[1][0]=='c') {
        struct ts stamp;
        if(call4(228,1,&stamp,0,0)) finish(66);
        finish(0);
    }
    char *next[]={argv[0],"child",NULL};
    const char *image=argv[1][0]=='n'?"/no-such-reverie-process-lifecycle-image":argv[0];
    struct ts before,after;
    if(call4(228,1,&before,0,0)) finish(67);
    long child;
    if(argv[1][0]=='3') {
        unsigned long clone_args[11]={0};
        clone_args[4]=17;
        child=call4(435,clone_args,sizeof(clone_args),0,0);
        if(child==0) {
            call4(59,image,next,env,0);
            finish(71);
        }
    } else {
        child=spawn(argv[1][0]=='f'?57:58,image,next,env,argv[1][0]=='x');
    }
    if(child<=0) finish(68);
    int status=-1;
    if(call4(61,child,&status,0,0)!=child || status!=0) finish(69);
    if(call4(228,1,&after,0,0)) finish(70);
    if(after.sec<before.sec || (after.sec==before.sec && after.nsec<before.nsec)) finish(72);
    static const char output[]="process creation ok\n";
    if(call4(1,1,output,sizeof(output)-1,0)!=sizeof(output)-1) finish(73);
    finish(0);
}
__attribute__((naked,noreturn)) void _start(void) {
    __asm__ volatile("mov %rsp,%rdi\n\tand $-16,%rsp\n\tcall run\n\tud2");
}
