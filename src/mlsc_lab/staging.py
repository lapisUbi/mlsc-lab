"""Linux descriptor-relative staging. The attacker never owns this directory."""
import errno
import os
from pathlib import Path
import stat
import tempfile
from .common import Infrastructure, Rejected, PAYLOAD, canonical, sha

DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
FILE_FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC

def _uid_mapped(uid):
    """Whether an inside UID exists in this process' user namespace."""
    try:
        lines=Path('/proc/self/uid_map').read_text().splitlines()
        return any(int(start)<=uid<int(start)+int(count) for start,_outside,count in (line.split() for line in lines))
    except (OSError,ValueError):
        return True

def _safe_protected_ancestor(st):
    if st.st_uid in (0,os.getuid()): return True
    # In a single-user namespace, host-owned ancestors are shown as overflow UID
    # 65534. They are immutable from this namespace; still reject writable ones.
    return st.st_uid==65534 and not _uid_mapped(0) and not st.st_mode & 0o022

def open_directory(path, protected=False):
    # Walk EVERY component; O_NOFOLLOW on just the final pathname is insufficient.
    path=os.path.abspath(path)
    fd=os.open('/',DIR_FLAGS)
    try:
        for part in Path(path).parts[1:]:
            if protected:
                st=os.fstat(fd)
                # Sticky /tmp is safe only because every child is also owned by us/root.
                if not _safe_protected_ancestor(st) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
                    raise Infrastructure('UNPROTECTED_STAGING_ANCESTOR')
            new=os.open(part,DIR_FLAGS,dir_fd=fd); os.close(fd); fd=new
        return fd
    except BaseException:
        os.close(fd); raise

def bounded_names(fd,limit):
    names=[]
    with os.scandir(fd) as it:
        for item in it:
            names.append(item.name)
            if len(names)>limit: raise Rejected('FILE_COUNT_LIMIT')
    return set(names)

def stage(source, staging_root, limits):
    root=Path(staging_root)
    root.mkdir(parents=True,exist_ok=True,mode=0o700)
    rootfd=open_directory(root,protected=True)
    try:
        st=os.fstat(rootfd)
        if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
            raise Infrastructure('STAGING_MUST_BE_PRIVATE_0700')
    finally: os.close(rootfd)
    target=Path(tempfile.mkdtemp(prefix='snapshot-',dir=root)); (target/'payload').mkdir(mode=0o700)
    sizes={}; total=0; count=0
    def copy_file(fd,name,dest,label):
        nonlocal total,count
        count+=1
        if count>limits['max_files']: raise Rejected('FILE_COUNT_LIMIT')
        f=os.open(name,FILE_FLAGS,dir_fd=fd)
        try:
            before=os.fstat(f)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1: raise Rejected('UNSAFE_FILE_TYPE')
            if before.st_size>limits['max_file_bytes']: raise Rejected('FILE_SIZE_LIMIT')
            n=0
            out=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(out,'wb') as w:
                while chunk:=os.read(f,65536):
                    n+=len(chunk); total+=len(chunk)
                    if n>limits['max_file_bytes']: raise Rejected('FILE_SIZE_LIMIT')
                    if total>limits['max_total_bytes']: raise Rejected('TOTAL_SIZE_LIMIT')
                    w.write(chunk)
            after=os.fstat(f)
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns) or after.st_nlink!=1:
                raise Rejected('SOURCE_CHANGED_DURING_COPY')
            sizes[label]=n
        finally: os.close(f)
    try:
        srcfd=open_directory(source)
        try:
            outer=bounded_names(srcfd,2)
            if not {'payload'}<=outer or not outer<={'payload','signature.json'}: raise Rejected('INVALID_RELEASE_FILE_SET')
            payloadfd=os.open('payload',DIR_FLAGS,dir_fd=srcfd)
            try:
                if bounded_names(payloadfd,4)!=PAYLOAD: raise Rejected('INVALID_PAYLOAD_FILE_SET')
                for name in sorted(PAYLOAD): copy_file(payloadfd,name,target/'payload'/name,'payload/'+name)
                if bounded_names(payloadfd,4)!=PAYLOAD: raise Rejected('SOURCE_CHANGED_DURING_COPY')
            finally: os.close(payloadfd)
            if 'signature.json' in outer: copy_file(srcfd,'signature.json',target/'signature.json','signature.json')
            if bounded_names(srcfd,2)!=outer: raise Rejected('SOURCE_CHANGED_DURING_COPY')
        finally: os.close(srcfd)
    except OSError as e:
        if e.errno in (errno.ELOOP,errno.ENOTDIR,errno.ENOENT,errno.ENXIO): raise Rejected('UNSAFE_OR_MISSING_PATH') from e
        raise Infrastructure('STAGING_IO_FAILURE') from e
    hashes={str(p.relative_to(target)):sha(p.read_bytes()) for p in sorted(target.rglob('*')) if p.is_file()}
    return target,sizes,sha(canonical(hashes))
