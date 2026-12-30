/* Included by socket_uaccess_test.py's real ring/SCM_RIGHTS harness. */
static void record_pair(int flags)
{
    reset_real();
    memset(s_unix, 0, sizeof(s_unix));
    pair_pages = 0;
    int pair[2] = {-1, -1};
    assert(sys_socketpair(AF_UNIX, SOCK_SEQPACKET | flags, 0, (uintptr_t)pair) == SYS_ERR(ENOCAP));
    assert(!pair_pages && pair[0] == -1 && pair[1] == -1);
    process.caps = CAP_KIND_IPC;
    assert(sys_socketpair(AF_UNIX, SOCK_SEQPACKET | 0x100, 0, (uintptr_t)pair) == SYS_ERR(EPROTONOSUPPORT));
    assert(sys_socketpair(AF_UNIX, SOCK_SEQPACKET | flags, 0, (uintptr_t)pair) == 0);
    assert(pair[0] == 0 && pair[1] == 1 && pair_pages == 2);
    for (int i=0; i<2; i++) {
        assert(s_unix[i].seqpacket && s_unix[i].peer_id == (uint32_t)(1-i));
        assert(table.fds[i].ops == &g_unix_sock_ops);
        assert(!!(table.fds[i].flags & VFS_FD_CLOEXEC) == !!(flags & SOCK_FLAG_CLOEXEC));
        assert(!!(table.fds[i].flags & VFS_O_NONBLOCK) == !!(flags & SOCK_FLAG_NONBLOCK));
        assert(s_unix[i].nonblocking == !!(flags & SOCK_FLAG_NONBLOCK));
    }
    assert(read_int(SOL_SOCKET,SO_TYPE) == SOCK_SEQPACKET);
    uint32_t name_size = 4, addr = 0xffffffff;
    assert(!sys_getsockname(0,(uintptr_t)&addr,(uintptr_t)&name_size));
    assert(name_size == 2 && addr == (0xffff0000 | AF_UNIX));
    addr = 0xffffffff; name_size = 1;
    assert(!sys_getpeername(1,(uintptr_t)&addr,(uintptr_t)&name_size));
    assert(name_size == 2 && addr == (0xffffff00 | AF_UNIX));
}

static void drain_one(void)
{
    char buf[4];
    assert(unix_sock_read(1,buf,sizeof(buf),1) == 4 && !memcmp(buf,"head",4));
}

static void test_seqpacket(void)
{
    record_pair(SOCK_FLAG_NONBLOCK | SOCK_FLAG_CLOEXEC);
    char data[UNIX_BUF_SIZE+1], out[UNIX_BUF_SIZE];
    for (size_t i=0; i<sizeof(data); i++) data[i]=(char)(i * 17);
    void *dst=(void *)(uintptr_t)1;
    assert(unix_vfs_read(dst,out,sizeof(out),sizeof(out)) == -EAGAIN);
    assert(unix_vfs_write(NULL,data,sizeof(data)) == -EMSGSIZE);
    assert(sys_sendto(0,(uintptr_t)data,sizeof(data),0,0,0) == SYS_ERR(EMSGSIZE));
    assert(!(unix_vfs_poll(dst) & 1));
    /* Full-size records and a free-running 16-bit cursor wrapping through zero. */
    assert(unix_vfs_write(NULL,"x",1) == 1);
    assert(unix_vfs_read(dst,out,0,sizeof(out)) == 1 && *out=='x');
    for (int i=0; i<18; i++) {
        assert(unix_vfs_write(NULL,data,sizeof(out)) == (int)sizeof(out));
        assert(!(unix_vfs_poll(NULL)&4) && (unix_vfs_poll(dst)&1));
        assert(unix_vfs_write(NULL,"x",1) == -EAGAIN);
        assert(unix_vfs_read(dst,out,0,sizeof(out)) == (int)sizeof(out));
        assert(!memcmp(out,data,sizeof(out)) && (unix_vfs_poll(NULL)&4));
    }

    /* Zero-byte packets are queued individually and wake poll. */
    for (int i=0; i<300; i++) {
        assert(sys_sendto(0,(uintptr_t)data,0,0,0,0) == 0);
        assert(unix_vfs_poll(dst)&1);
        assert(unix_sock_read(1,out,sizeof(out),1) == 0);
        assert(!(unix_vfs_poll(dst)&1));
    }
    for (int i=0; i<UNIX_RECORD_SLOTS; i++)
        assert(unix_sock_write(0,"x",1,1)==1);
    assert(unix_sock_write(0,"x",1,1)==-EAGAIN && !(unix_vfs_poll(NULL)&4));
    for (int i=0; i<UNIX_RECORD_SLOTS; i++)
        assert(unix_sock_read(1,out,sizeof(out),1)==1 && out[0]=='x');

    /* No partial write into a nonempty ring and no spin when only some
     * bytes fit. The scheduler hook drains the first record while blocked. */
    record_pair(SOCK_FLAG_CLOEXEC);
    assert(unix_sock_write(0,"head",4,0)==4);
    assert(unix_sock_write(0,data,sizeof(out),1)==-EAGAIN);
    assert(unix_sock_write(0,data,sizeof(out),0)==-EINTR);
    wait_hook=drain_one;
    assert(unix_sock_write(0,data,sizeof(out),0)==(int)sizeof(out));
    assert(waits==2 && unix_sock_read(1,out,3,1)==3 && !memcmp(out,data,3));
    assert(unix_sock_read(1,out,sizeof(out),1)==-EAGAIN);

    /* Two iovecs, attached fd, neighboring records with no fd. */
    k_iovec_t source[]={{"ab",2},{"cdef",4}}, destination[]={{out,1},{out+1,2}};
    struct control { k_cmsghdr_t header; int fd; };
    struct control c={{sizeof(k_cmsghdr_t)+sizeof(int),SOL_SOCKET,SCM_RIGHTS},3}, got;
    k_msghdr_t tx={.msg_iov=source,.msg_iovlen=2,.msg_control=&c,.msg_controllen=sizeof(c)};
    k_msghdr_t rx={.msg_iov=destination,.msg_iovlen=2,.msg_control=&got,.msg_controllen=sizeof(got)};
    table.fds[3].ops=&right_ops;
    table.fds[3].priv=(void *)(uintptr_t)42;
    assert(unix_sock_write(0,"A",1,0)==1);
    assert(sys_sendmsg(0,(uintptr_t)&tx,MSG_NOSIGNAL)==6);
    assert(unix_sock_write(0,"B",1,0)==1);
    assert(sys_recvmsg(1,(uintptr_t)&rx,MSG_NOSIGNAL)==1);
    assert(out[0]=='A' && !rx.msg_controllen && !rx.msg_flags && !closes);
    rx.msg_controllen=sizeof(got);
    assert(sys_recvmsg(1,(uintptr_t)&rx,MSG_TRUNC|MSG_CMSG_CLOEXEC)==6);
    assert(rx.msg_flags==MSG_TRUNC && !memcmp(out,"abc",3));
    assert(got.fd==2 && table.fds[2].ops==&right_ops && table.fds[2].priv==table.fds[3].priv);
    assert(table.fds[2].flags & VFS_FD_CLOEXEC);
    assert(unix_sock_read(1,out,sizeof(out),1)==1 && out[0]=='B');

    /* A short control buffer and an ordinary read both discard precisely
     * this message's descriptors. A payload fault never installs them. */
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==6);
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==6);
    assert(s_unix[1].passed_fd_count==2);
    rx.msg_controllen=0;
    assert(sys_recvmsg(1,(uintptr_t)&rx,0)==3 && rx.msg_flags==(MSG_TRUNC|MSG_CTRUNC));
    assert(closes==1 && s_unix[1].passed_fd_count==1);
    assert(unix_sock_read(1,out,sizeof(out),1)==6 && closes==2);
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==6);
    fault_ptr=(uintptr_t)out; fault_left=1; rx.msg_controllen=sizeof(got);
    assert(sys_recvmsg(1,(uintptr_t)&rx,0)==SYS_ERR(EFAULT));
    assert(closes==3 && !table.fds[4].ops && !s_unix[1].passed_fd_count);
    fault_ptr=UINT64_MAX;

    /* Bad rights or a bad second iovec must never publish a prefix. */
    c.fd=-1;
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==SYS_ERR(EBADF));
    table.fds[3].ops=&other_ops; c.fd=3;
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==SYS_ERR(EPERM));
    table.fds[3].ops=&right_ops;
    input_fault_ptr=(uintptr_t)source[1].iov_base;
    assert(sys_sendmsg(0,(uintptr_t)&tx,0)==SYS_ERR(EFAULT));
    assert(!(unix_vfs_poll(dst)&1) && s_unix[1].passed_fd_count==0);

    /* A lingering peer's last record remains readable, followed by EOF. */
    assert(unix_sock_write(0,"last",4,1)==4);
    s_unix[0].state=UNIX_CLOSED;
    assert((unix_vfs_poll(dst)&(1|16))==(1|16));
    assert(unix_sock_read(1,out,sizeof(out),1)==4 && !memcmp(out,"last",4));
    assert(unix_sock_read(1,out,sizeof(out),1)==0);
    assert(unix_sock_write(1,"x",1,1)==-EPIPE);
    assert(!held && !pins);
}
