"""Unprivileged Pi tools with enforced path and per-command OS restrictions."""
import base64
import hashlib
import selectors
import shlex
import struct
import time
import difflib
import io
import ctypes
import fcntl
import json
import math
import os
import re
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

LIMIT = 2 * 1024 * 1024


def private_roots(policy):
    # Trusted host configuration, never model arguments. Resolve aliases as well.
    roots = [Path.home()/name for name in ('.codex', '.pi/agent', '.ssh', '.aws', '.gnupg', '.config/gh', '.local/share/pi-codex/agent')]
    roots += [Path(value) for value in policy.get('privateRoots', []) if isinstance(value, str) and value.startswith('/')]
    return list(dict.fromkeys(path.resolve() for path in roots))


def protected_sources():
    return [Path(__file__).resolve()]


def policy_denial(policy, reason, remedy):
    # Only the selected workspace and public policy fields, never private roots,
    # credentials, command contents or session identifiers.
    return PermissionError(reason + '\nEffective workspace: ' + policy['cwd'] +
        '\nPermission mode: ' + policy['mode'] + '\nNext step: ' + remedy)


def permitted(path, policy, write=False, *, reviewed_path=None):
    if not isinstance(path, str) or not path or len(path) > 4096 or '\0' in path:
        raise ValueError('Invalid local file path')
    target = Path(os.path.abspath(os.path.expanduser(os.path.join(policy['cwd'], path))))
    resolved = target.resolve()
    if any(resolved.is_relative_to(root) for root in private_roots(policy)):
        raise PermissionError('Agent credentials, conversations and control paths are private; models cannot access them')
    if write:
        if resolved in protected_sources():
            raise PermissionError('Models cannot modify their running tool isolation implementation')
        if policy['mode'] == 'read-only':
            raise policy_denial(policy, 'Read-only permissions prohibit file changes',
                'Select a workspace-write mode for the next message if editing is intended.')
        if (resolved != reviewed_path
                and not resolved.is_relative_to(Path(policy['cwd']).resolve())):
            raise policy_denial(policy, 'File changes are restricted to the selected workspace (symlink targets are resolved)',
                'Write inside the selected workspace, or start a conversation in the intended target folder. Existing turns keep their policy.')
    return resolved


def open_file(path, flags, create_parents=False):
    # Walk with directory descriptors: a concurrent symlink replacement cannot
    # redirect a validated file operation outside the selected directory.
    parts = path.parts
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[1:-1]:
            if create_parents:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=directory)
                except FileExistsError:
                    pass
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        return os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    finally:
        os.close(directory)


def review_source(policy, pathname):
    """Read bounded workspace code for review, never execute it or follow aliases."""
    root = Path(policy['cwd']).resolve()
    target = Path(os.path.abspath(os.path.join(str(root), pathname)))
    resolved = permitted(str(target), policy)
    if resolved != target or not resolved.is_relative_to(root):
        raise PermissionError('Review source must be an unaliased workspace file')
    fd = open_file(resolved, os.O_RDONLY)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 32768:
            raise ValueError('Review source must be a bounded regular file')
        chunks = []; count = 0
        while count <= 32768:
            chunk = os.read(fd, 32769 - count)
            if not chunk: break
            chunks.append(chunk); count += len(chunk)
        data = b''.join(chunks); after = os.fstat(fd)
        if count > 32768 or after.st_nlink != 1 or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns or count != after.st_size:
            raise ValueError('Review source changed while reading')
        text = data.decode('utf-8')
        if '\0' in text: raise ValueError('Review source is not text')
        return dict(path=str(resolved), sha256=hashlib.sha256(data).hexdigest(), text=text)
    finally:
        os.close(fd)


def image_info(data):
    """Read raster dimensions without decoding or allocating pixel buffers."""
    try:
        if data.startswith(b'\x89PNG\r\n\x1a\n') and data[12:16] == b'IHDR':
            return 'image/png', *struct.unpack('>II', data[16:24])
        if data.startswith((b'GIF87a', b'GIF89a')):
            return 'image/gif', *struct.unpack('<HH', data[6:10])
        if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
            kind = data[12:16]
            if kind == b'VP8X':
                return 'image/webp', 1+int.from_bytes(data[24:27], 'little'), 1+int.from_bytes(data[27:30], 'little')
            if kind == b'VP8 ' and data[23:26] == b'\x9d\x01\x2a':
                w,h = struct.unpack('<HH',data[26:30]);return 'image/webp', w & 16383, h & 16383
            if kind == b'VP8L' and data[20] == 47:
                bits = int.from_bytes(data[21:25], 'little')
                return 'image/webp', (bits & 16383)+1, ((bits >> 14) & 16383)+1
            raise ValueError('Unsupported WebP header')
        if data.startswith(b'\xff\xd8'):
            i=2
            while i+4 <= len(data):
                if data[i] != 255: break
                while i < len(data) and data[i] == 255: i+=1
                marker=data[i];i+=1
                if marker in (0xd9,0xda): break
                if marker == 1 or 0xd0 <= marker <= 0xd8: continue
                length=int.from_bytes(data[i:i+2],'big')
                if length < 2: break
                if marker in (0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf):
                    h,w=struct.unpack('>HH',data[i+3:i+7]);return 'image/jpeg',w,h
                i+=length
            raise ValueError('Invalid JPEG header')
    except (IndexError,struct.error):
        raise ValueError('Invalid image header') from None
    return None


def file_scope(policy, operation, filename):
    """Return metadata only. Never read the external file before a decision."""
    if (operation not in ('read', 'write', 'edit') or policy.get('approval') != 'auto-review'
            or policy.get('mode') not in ('workspace-write', 'workspace-network', 'read-only')):
        raise PermissionError('File review is unavailable for this policy')
    path = permitted(filename, policy)
    if path.is_relative_to(Path(policy['cwd']).resolve()):
        raise PermissionError('File scope changed before review')
    if operation != 'read':
        permitted(filename, policy, write=True, reviewed_path=path)
    try:
        identity = file_identity(path.lstat())
    except FileNotFoundError:
        if operation != 'write':
            raise
        identity = None
    return dict(operation=operation, path=str(path), exists=identity is not None, identity=identity)


def file_identity(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PermissionError('An external target must be a regular, unshared file')
    # Strings preserve nanoseconds and inode numbers across the JS bridge.
    return [str(n) for n in (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size)]


def check_opened_file(grant, info):
    if grant is None:
        return
    identity = file_identity(info)
    if grant['exists'] and grant['identity'] != identity:
        raise PermissionError('The reviewed file changed before it was opened')


def read_range(path, args, grant=None):
    offset, limit = args.get('offset', 1), args.get('limit', 2000)
    if type(offset) is not int or type(limit) is not int or offset < 1 or not 1 <= limit <= 10000:
        raise ValueError('Invalid read range')
    with os.fdopen(open_file(path, os.O_RDONLY), 'rb') as stream:
        info=os.fstat(stream.fileno())
        check_opened_file(grant, info)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Only regular files are supported')
        header=stream.read(32);stream.seek(0)
        if header.startswith((b'\x89PNG',b'\xff\xd8',b'GIF87a',b'GIF89a')) or header[:4]==b'RIFF' and header[8:12]==b'WEBP':
            data=stream.read(LIMIT+1)
            if len(data)>LIMIT: raise ValueError('Image exceeds 2 MiB; resize it before reading')
            image=image_info(data)
            if not image: raise ValueError('Invalid image header')
            mime,w,h=image
            if not 0<w<=16384 or not 0<h<=16384 or w*h>16000000:
                raise ValueError('Image exceeds the 16 megapixel limit; resize it before reading')
            return dict(content=[dict(type='image',mimeType=mime,data=base64.b64encode(data).decode('ascii'))],
                        details=dict(path=str(path),width=w,height=h))
        # Bound memory AND scanning work. Never read the full file to count lines.
        scanned=0
        for _ in range(offset-1):
            while True:
                line=stream.readline(128001);scanned+=len(line)
                if scanned>64*1024*1024: raise ValueError('Read offset exceeds the 64 MiB scan budget; use a targeted shell search')
                if not line or line.endswith(b'\n'): break
            if not line: return dict(text='',details=dict(path=str(path),eof=True,truncated=False))
        lines=[];size=0;next_offset=offset
        for _ in range(limit):
            line=stream.readline(128001)
            if not line: break
            if len(line)>128000:
                raise ValueError('A line exceeds 128000 bytes; use a targeted shell command to read this file')
            if size+len(line)>128000: break
            lines.append(line);size+=len(line);next_offset+=1
        else:
            line=stream.read(1)
        more=bool(line)
        value=b''.join(lines)
        if b'\0' in value: raise ValueError('Binary file is not a supported image or UTF-8 text')
        try: text=value.decode('utf-8')
        except UnicodeDecodeError: raise ValueError('File is not UTF-8 text or a supported image') from None
        details=dict(path=str(path),truncated=more,eof=not more)
        if more: details['nextOffset']=next_offset
        return dict(text=text,details=details)


def sandbox(command, policy, temporary):
    if re.match(r'^\s*(?:/usr/bin/)?ssh(?:\s|$)', command):
        raise PermissionError('The terminal sandbox does not provide host SSH access.')
    mode = policy['mode']
    # Seatbelt matches canonical paths: /tmp is a symlink on macOS. A literal
    # /tmp grant leaves Node/mktemp unable to use the per-command scratch root.
    roots = [] if mode == 'read-only' else [str(Path(policy['cwd']).resolve()), str(Path(temporary).resolve())]
    network = mode == 'workspace-network'
    private = private_roots(policy)
    if sys.platform == 'darwin' and Path('/usr/bin/sandbox-exec').exists():
        forms = ['(version 1)', '(allow default)']
        forms += ['(deny file-write*)']
        # Shell redirection and Git need the sink device even in read-only mode.
        # Permit data writes only, not device creation or arbitrary /dev writes.
        forms += ['(allow file-write-data (literal "/dev/null"))']
        if roots:
            forms += ['(allow file-write* ' + ' '.join('(subpath ' + json.dumps(root,ensure_ascii=False) + ')' for root in roots) + ')']
        forms += ['(deny file-read* file-write* ' + ' '.join('(subpath '+json.dumps(str(root),ensure_ascii=False)+')' for root in private) + ')']
        forms += ['(deny file-write* ' + ' '.join('(literal '+json.dumps(str(source),ensure_ascii=False)+')' for source in protected_sources()) + ')']
        # Socket clients, GUI automation and process inspection must not become
        # alternate transports for commands to an existing user's agent.
        forms += ['(deny network-outbound (remote unix-socket))', '(deny appleevent-send)',
                  '(deny process-info*)', '(allow process-info* (target self))',
                  '(deny mach-lookup (global-name \"com.apple.coreservices.appleevents\"))']
        if network:
            # macOS getaddrinfo uses this system service, unlike dig's direct DNS.
            # Keep every other UNIX socket (including agent control sockets) denied.
            forms += ['(allow network-outbound (literal "/private/var/run/mDNSResponder"))']
        else:
            forms += ['(deny network*)']
        return ['/usr/bin/sandbox-exec', '-p', '\n'.join(forms), '/bin/bash', '-c', command]
    bubblewrap = shutil.which('bwrap')
    if sys.platform.startswith('linux') and bubblewrap:
        args = [bubblewrap, '--die-with-parent', '--unshare-all', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc']
        if network:
            args += ['--share-net']
        # Hide common host control sockets, then restore selected work roots.
        args += ['--tmpfs', '/tmp', '--tmpfs', '/run']
        for root in roots:
            args += ['--bind', root, root]
        args += ['--bind', temporary, temporary]
        for source in protected_sources():
            if source.exists(): args += ['--ro-bind', str(source), str(source)]
        for root in private:
            if root.is_dir(): args += ['--tmpfs', str(root), '--remount-ro', str(root)]
        return [*args, '--chdir', policy['cwd'], '/bin/bash', '-c', command]
    if sys.platform.startswith('linux') and shutil.which('unshare') and shutil.which('mount'):
        args = [shutil.which('unshare'), '--user', '--map-root-user', '--mount', '--pid', '--fork', '--kill-child']
        if not network:
            args += ['--net']
        return [*args, sys.executable, '-I', str(Path(__file__).resolve()), '--linux-sandbox',
                json.dumps(policy), temporary, '/bin/bash', '-c', command]
    raise PermissionError('A working OS command sandbox is required (sandbox-exec on macOS; bwrap or user namespaces on Linux)')


def linux_sandbox(policy, temporary, argv):
    """Private user/mount/PID/network namespace, then permanently drop caps.

    This helper is invoked only by unshare. Mount changes affect this child
    namespace; they never remount the host's filesystems.
    """
    def mount(*args):
        subprocess.run([shutil.which('mount'), *args], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    roots = [] if policy['mode'] == 'read-only' else [Path(policy['cwd']).resolve(), Path(temporary).resolve()]
    mount('--make-rprivate', '/')
    mount('--rbind', '/', '/')
    # Apply RO recursively at the VFS layer, including inaccessible Docker
    # submounts. Walking paths with mount(8) cannot safely cover those trees.
    libc = ctypes.CDLL(None, use_errno=True)
    class MountAttr(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint64) for name in ('attr_set','attr_clr','propagation','userns_fd')]
    attributes = MountAttr(1, 0, 0, 0)  # MOUNT_ATTR_RDONLY
    # mount_setattr is syscall 442 on the supported Linux worker architectures.
    if os.uname().machine not in ('x86_64','aarch64','riscv64'):
        raise PermissionError('Install bwrap for this Linux architecture')
    if libc.syscall(442, -100, b'/', 0x8000, ctypes.byref(attributes), ctypes.sizeof(attributes)):
        raise PermissionError('Recursive read-only mounts require Linux 5.12+ or bwrap: ' + os.strerror(ctypes.get_errno()))
    for root in roots:
        mount('--bind', str(root), str(root))
        mount('-o', 'remount,bind,rw', str(root))
    for source in protected_sources():
        if source.exists():
            mount('--bind', str(source), str(source))
            mount('-o', 'remount,bind,ro', str(source))
    for root in private_roots(policy):
        if root.is_dir(): mount('-t', 'tmpfs', '-o', 'ro,nosuid,nodev,noexec,size=4096', 'tmpfs', str(root))
    mount('-t', 'proc', '-o', 'ro,nosuid,nodev,noexec', 'proc', '/proc')
    # Empty bounding/permitted/effective sets prevent commands from undoing RO
    # mounts. no_new_privs prevents file capabilities/SUID from restoring them.
    for capability in range(64):
        libc.prctl(24, capability, 0, 0, 0)  # PR_CAPBSET_DROP
    if any(libc.prctl(23, capability, 0, 0, 0) == 1 for capability in range(64)):
        raise PermissionError('Unable to remove namespace capability bounding set')
    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32), ('inheritable', ctypes.c_uint32)]
    values = (Data * 2)()
    header = Header(0x20080522, 0)
    if libc.capset(ctypes.byref(header), ctypes.byref(values)) or libc.prctl(38, 1, 0, 0, 0):
        raise PermissionError('Unable to drop namespace privileges')
    # Refresh cwd after bind mounts: the inherited directory descriptor still
    # refers to the original read-only mount rather than the writable leaf.
    os.chdir(policy['cwd'])
    os.execv(argv[0], argv)


def agent_control_command(command):
    # An early, readable error for direct invocations, not the security boundary.
    # Quoted search strings such as rg 'codex queue' are ordinary arguments.
    lexer = shlex.shlex(command, posix=True, punctuation_chars=';&|()')
    lexer.whitespace = ' \t\r'
    expecting = True
    try:
        for token in lexer:
            if token in (';', '&&', '||', '|', '&', '(', ')', '\n'):
                expecting = True
            elif expecting:
                if token in ('exec', 'command', 'env', 'sudo', 'then', 'do') or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', token):
                    continue
                if Path(token).name.lower() in ('codex', 'tmux', 'osascript'):
                    return True
                expecting = False
    except ValueError:
        pass  # The shell reports malformed input under the same OS restrictions.
    return False


def command_environment(temporary):
    env = {key:value for key,value in os.environ.items() if key in ('PATH','HOME','USER','LANG','LC_ALL')}
    env.update(TMPDIR=temporary,PAGER='cat',GIT_PAGER='cat',TERM='dumb',NO_COLOR='1')
    return env


def bash(args, policy, update=None):
    command = args.get('command')
    if not isinstance(command, str) or not command.strip() or len(command) > 16000:
        raise ValueError('Invalid shell command')
    if agent_control_command(command):
        raise PermissionError('Models cannot control another agent or terminal. Send messages from the user interface yourself.')
    timeout = args.get('timeout')
    if timeout is not None and (type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError('Invalid command timeout')
    with tempfile.TemporaryDirectory(prefix='pi-tool-') as temporary:
        argv = sandbox(command, policy, temporary)
        env = command_environment(temporary)
        process = subprocess.Popen(argv, cwd=policy['cwd'], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        def kill():
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        def abort(_signal, _frame):
            kill();raise KeyboardInterrupt()
        previous = signal.signal(signal.SIGTERM, abort)
        tail=bytearray();length=0;last=0;started=time.monotonic();dirty=False
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout,selectors.EVENT_READ)
                while selector.get_map():
                    if timeout is not None and time.monotonic()-started >= timeout:
                        raise RuntimeError('Command timed out after '+str(timeout)+' seconds; process group stopped')
                    for key,_ in selector.select(.1):
                        chunk=os.read(key.fd,16384)
                        if not chunk: selector.unregister(key.fileobj);break
                        length+=len(chunk);tail.extend(chunk);del tail[:-128000];dirty=True
                    now=time.monotonic()
                    if update and dirty and now-last>=.25:
                        update(dict(text=bytes(tail[-16000:]).decode('utf-8',errors='replace'),
                            details=dict(running=True,outputBytes=length,truncated=length>16000)))
                        last=now;dirty=False
                process.wait(timeout=None if timeout is None else max(.01,timeout-(time.monotonic()-started)))
        except (KeyboardInterrupt,subprocess.TimeoutExpired):
            raise RuntimeError('Command aborted or timed out; process group stopped') from None
        finally:
            kill();process.wait();process.stdout.close();signal.signal(signal.SIGTERM,previous)
        text=bytes(tail).decode('utf-8',errors='replace')
        if process.returncode:
            raise RuntimeError('Command exited with status '+str(process.returncode)+'\n'+text[-12000:])
        return dict(text=text,details=dict(exitCode=0,outputBytes=length,truncated=length>128000))


def search(tool, args, policy, update=None):
    target=permitted(args.get('path') or '.',policy)
    limit=args.get('limit',100)
    if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Search limit must be 1–1000')
    if tool=='ls':
        entries=[]
        with os.scandir(target) as directory:
            for item in directory:
                entries.append(item.name+('/' if item.is_dir(follow_symlinks=False) else ''))
                if len(entries)>limit:break
        return dict(text='\n'.join(sorted(entries[:limit])),details=dict(path=str(target),truncated=len(entries)>limit))
    binary=shutil.which('rg')
    # Some installations keep Pi's ripgrep inside the protected agent directory.
    # Keep that directory masked and use fixed OS tools in the same sandbox.
    if binary and any(Path(binary).resolve().is_relative_to(root) for root in private_roots(policy)):
        binary = None
    pattern=args.get('pattern')
    if not isinstance(pattern,str) or not pattern or len(pattern)>4000:raise ValueError('Enter a search pattern of 1–4000 characters')
    if tool == 'find':
        if binary:
            argv = [binary,'--files','--hidden','-g','!.git','-g',pattern,'--',str(target)]
        else:
            argv = ['/usr/bin/find',str(target),'-name','.git','-prune','-o','-type','f']
            if '/' in pattern:
                argv += ['(', '-path', str(target / pattern.lstrip('/'))]
                if pattern.startswith('**/'):
                    argv += ['-o', '-path', str(target / pattern[3:])]
                argv.append(')')
            else:
                argv += ['-name',pattern]
            argv.append('-print')
    else:
        if binary:
            argv = [binary,'--line-number','--no-heading','--color','never','--max-columns','500','--max-columns-preview']
        else:
            argv = ['/usr/bin/grep','-r','-n','-H','-I','--exclude-dir=.git']
            if not args.get('literal'):
                argv.append('-E')
        if args.get('ignoreCase'):argv.append('-i')
        if args.get('literal'):argv.append('-F')
        if args.get('glob'):
            if not isinstance(args['glob'],str) or len(args['glob'])>1000:raise ValueError('Invalid file glob')
            argv += ['-g',args['glob']] if binary else ['--include='+args['glob']]
        context=args.get('context',0)
        if type(context) is not int or not 0<=context<=20:raise ValueError('Context must be 0–20 lines')
        if context:argv+=['-C',str(context)]
        argv+=['--',pattern,str(target)]
    # Quote every argument; search tools never execute model-supplied shell text.
    # head bounds emitted rows and closes the producer on large result sets.
    result=bash(dict(command=shlex.join(argv)+' | head -n '+str(limit+1)+'; r=${PIPESTATUS[0]}; if [ "$r" -ne 0 ] && [ "$r" -ne 1 ] && [ "$r" -ne 141 ]; then exit "$r"; fi',timeout=30),dict(policy,mode='read-only'),update)
    lines=result['text'].splitlines();result['text']='\n'.join(lines[:limit])
    result['details'].update(path=str(target),truncated=len(lines)>limit or result['details']['truncated'])
    return result


def run(request, update=None):
    policy, args, tool = request['policy'], request['args'], request['tool']
    if policy.get('mode') not in ('read-only','workspace-write','workspace-network'):
        raise ValueError('Invalid permission mode')
    if not isinstance(policy.get('cwd'), str) or not policy['cwd'].startswith('/'):
        raise ValueError('Invalid workspace')
    followup = args.get('then_run') if tool in ('write','edit') else None
    if followup is not None:
        if not isinstance(followup, dict) or set(followup)-{'command','timeout'}:
            raise ValueError('Invalid follow-up command')
        command, timeout = followup.get('command'), followup.get('timeout')
        if not isinstance(command,str) or not command.strip() or len(command)>16000 or (timeout is not None and (type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0)):
            raise ValueError('Invalid follow-up command')
        if agent_control_command(command):raise PermissionError('Models cannot control another agent or terminal')
    if tool == 'bash':
        return bash(args, policy, update)
    if tool in ('grep','find','ls'):return search(tool,args,policy,update)
    if tool == 'file_scope':
        return dict(details=file_scope(policy, args.get('operation'), args.get('path')))
    grant = policy.get('reviewedFile')
    reviewed_path = None
    if grant is not None:
        if followup is not None or grant != file_scope(policy, tool, args.get('path')):
            raise PermissionError('The reviewed file or operation changed')
        reviewed_path = Path(grant['path'])
    path = permitted(args.get('path'), policy, write=tool != 'read', reviewed_path=reviewed_path)
    if reviewed_path is not None and path != reviewed_path:
        raise PermissionError('The reviewed path changed')
    if tool == 'read':
        if (policy.get('approval') == 'auto-review'
                and grant is None and not path.is_relative_to(Path(policy['cwd']).resolve())):
            raise PermissionError('Reading another workspace requires a one-time review')
        return read_range(path, args, grant)
    if tool not in ('write','edit'):
        raise ValueError('Unsupported tool')
    # Serialize read/modify/write in this account using a stable inode lock.
    flags = os.O_RDWR | (os.O_CREAT if tool == 'write' else 0)
    if grant is not None and tool == 'write':
        flags = os.O_RDWR if grant['exists'] else os.O_RDWR | os.O_CREAT | os.O_EXCL
    with os.fdopen(open_file(path, flags, create_parents=tool=='write'), 'r+b') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('Only regular files are supported')
        fcntl.flock(stream, fcntl.LOCK_EX)
        check_opened_file(grant, os.fstat(stream.fileno()))
        original = stream.read(LIMIT + 1)
        if len(original) > LIMIT:
            raise ValueError('File exceeds the 2 MiB text limit')
        before = original.decode('utf-8')
        if tool == 'write':
            after = args.get('content')
        else:
            old, new = args.get('oldText'), args.get('newText')
            if not isinstance(old, str) or not old or not isinstance(new, str) or before.count(old) != 1:
                raise ValueError('oldText must match exactly one occurrence')
            after = before.replace(old, new, 1)
        if not isinstance(after, str) or len(after.encode()) > LIMIT:
            raise ValueError('Invalid or oversized file content')
        stream.seek(0)
        stream.write(after.encode())
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
        lines = difflib.unified_diff(list(io.StringIO(before)), list(io.StringIO(after)),
                                     fromfile=str(path), tofile=str(path))
        # Keep the complete patch in the tool receipt, separate from model text.
        diff = ''.join(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n'
                       for line in lines)
        result = dict(text='Updated ' + str(path),
                      details=dict(changes=[dict(path=str(path), kind='update', diff=diff)]))
        if followup is not None:
            try:
                # Another writer may have modified/replaced the path after our mutation.
                with os.fdopen(open_file(path,os.O_RDONLY),'rb') as check:
                    if check.read(LIMIT+1)!=after.encode():raise RuntimeError('File changed before follow-up; command skipped')
                command_result=bash(followup,policy)
                result['text']+='\n[then_run:succeeded]\n'+command_result.get('text','')
                result['details']['fusion']=dict(status='succeeded',command=followup['command'])
            except (OSError,ValueError,RuntimeError) as error:
                result['text']+='\n[then_run:failed] File change retained.\n'+str(error)
                result['isError']=True
                result['details']['fusion']=dict(status='failed',command=followup['command'])
        return result


def command_session():
    """One sandboxed child; private stdio belongs only to its spawning Pi runtime."""
    import codecs
    import pty
    stream = os.fdopen(os.dup(0), 'rb', buffering=0)
    raw = stream.readline(100000)
    if len(raw) >= 100000: raise ValueError('Command request too large')
    request = json.loads(raw)
    policy, args = request['policy'], request['args']
    if policy.get('mode') not in ('read-only','workspace-write','workspace-network') or not isinstance(policy.get('cwd'), str) or not policy['cwd'].startswith('/'):
        raise ValueError('Invalid command policy')
    command = args.get('cmd')
    if not isinstance(command, str) or not command.strip() or len(command)>16000: raise ValueError('Invalid command')
    if agent_control_command(command): raise PermissionError('Models cannot control another agent or terminal')
    def emit(value): print(json.dumps(value), flush=True)
    with tempfile.TemporaryDirectory(prefix='pi-command-') as temporary:
        argv = sandbox(command, policy, temporary)
        env = command_environment(temporary)
        env['TERM'] = 'xterm-256color' if args.get('tty') else 'dumb'
        master,slave=pty.openpty() if args.get('tty') else (None,None)
        process=subprocess.Popen(argv,cwd=policy['cwd'],env=env,stdin=slave if slave is not None else subprocess.PIPE,
            stdout=slave if slave is not None else subprocess.PIPE,stderr=slave if slave is not None else subprocess.STDOUT,start_new_session=True)
        if slave is not None:os.close(slave)
        os.set_blocking(master if master is not None else process.stdin.fileno(), False)
        output=master if master is not None else process.stdout.fileno()
        def kill(*_):
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        def abort(*_):kill();raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,abort)
        decoder=codecs.getincrementaldecoder('utf-8')(errors='replace');buffer=b'';
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(output,selectors.EVENT_READ,'output');selector.register(stream,selectors.EVENT_READ,'input')
                # Closed stdout does not mean the owned process has exited.
                # Keep watching parent EOF/cancellation while it finishes.
                while output in selector.get_map() or process.poll() is None:
                    for key,_ in selector.select(.1):
                        if key.data=='output':
                            try:chunk=os.read(output,16384)
                            except OSError as error:
                                if error.errno==5 and master is not None:chunk=b''
                                else:raise
                            if not chunk:selector.unregister(output);break
                            emit(dict(output=decoder.decode(chunk)))
                        else:
                            chunk=os.read(stream.fileno(),16384)
                            if not chunk:return  # Parent died: finally kills the owned process group.
                            buffer+=chunk
                            if len(buffer)>100000:raise ValueError('Input frame too large')
                            while b'\n' in buffer:
                                line,buffer=buffer.split(b'\n',1);packet=json.loads(line);chars=packet.get('chars','')
                                if not isinstance(chars,str) or len(chars)>16000:raise ValueError('Invalid command input')
                                if chars=='\x03':kill();continue
                                fd=master if master is not None else process.stdin.fileno()
                                data=chars.encode()
                                while data:
                                    written=os.write(fd,data);data=data[written:]
                emit(dict(output=decoder.decode(b'',final=True)))
                process.wait(timeout=1);emit(dict(exit_code=process.returncode))
        finally:
            kill();process.wait();stream.close()
            if master is not None:os.close(master)
            for pipe in (process.stdin,process.stdout):
                if pipe:pipe.close()


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--command-session']:
            command_session();sys.exit(0)
        if len(sys.argv) >= 7 and sys.argv[1] == '--linux-sandbox':
            linux_sandbox(json.loads(sys.argv[2]), sys.argv[3], sys.argv[4:])
            sys.exit(0)
        raw = sys.stdin.buffer.read(3 * LIMIT + 1)
        if len(raw) > 3 * LIMIT:
            raise ValueError('Tool request too large')
        if sys.argv[1:] == ['--review-source']:
            request = json.loads(raw)
            print(json.dumps(review_source(request['policy'], request['path'])), flush=True)
            sys.exit(0)
        def update(value):
            print(json.dumps(dict(update=value)),flush=True)
        print(json.dumps(run(json.loads(raw),update)),flush=True)
    except Exception as error:
        print(json.dumps(dict(error=str(error)[:16000])))
        sys.exit(1)
