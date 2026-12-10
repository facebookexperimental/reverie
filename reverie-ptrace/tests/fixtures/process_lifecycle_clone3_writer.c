/* Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 * A real separate process rewrites a shared clone_args buffer.
 */
#include <stddef.h>
#if !defined(__x86_64__)
#error x86_64 only
#endif
static inline long call6(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d,r8 __asm__("r8")=e,r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
#define call4(n,a,b,c,d) call6(n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
__attribute__((noreturn)) static void finish(int code) {
    call4(60,code,0,0,0); __builtin_unreachable();
}
__attribute__((used,noreturn)) static void run(long *stack) {
    long argc=stack[0]; char **argv=(char **)(stack+1); char **env=argv+argc+1;
    if(argc<2) finish(65);
    if(argv[1][0]=='c') finish(0);
    long mapping=call6(9,0,4096,3,0x21,-1,0);
    if(mapping<0) finish(66);
    volatile unsigned long *shared=(void *)mapping;
    shared[4]=17;
    long writer=call4(57,0,0,0,0);
    if(writer<0) finish(67);
    if(!writer) {
        do {
            shared[4]=0; shared[13]++; shared[4]=17; shared[12]=1;
        } while(!shared[11]);
        finish(0);
    }
    while(!shared[12]) __asm__ volatile("pause" ::: "memory");
    long child=call4(435,shared,88,0,0);
    if(!child) {
        char *next[]={argv[0],"child",NULL};
        call4(59,argv[0],next,env,0); finish(71);
    }
    shared[11]=1;
    if(child<0 || !shared[13]) finish(68);
    int status=-1;
    if(call4(61,writer,&status,0,0)!=writer || status) finish(69);
    status=-1;
    if(call4(61,child,&status,0x40000000,0)!=child || status) finish(70);
    static const char output[]="clone3 writer ok\n";
    if(call4(1,1,output,sizeof(output)-1,0)!=sizeof(output)-1) finish(72);
    finish(0);
}
__attribute__((naked,noreturn)) void _start(void) {
    __asm__ volatile("mov %rsp,%rdi\n\tand $-16,%rsp\n\tcall run\n\tud2");
}
