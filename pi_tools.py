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
    roots = [Path.home()/'.codex', Path.home()/'.pi/agent', Path.home()/'.codex-web-viewer-runtime',
             Path.home()/'.local/share/viewer-spannercg',
             Path('/tmp')/('codex-web-worker-' + str(os.getuid()))]
    roots.append(Path.home()/'.local/share/pi-codex/agent')
    roots.extend(Path(value) for value in policy.get('denyRoots', []))
    roots += [Path(value) for value in policy.get('privateRoots', []) if isinstance(value, str) and value.startswith('/')]
    return list(dict.fromkeys(path.resolve() for path in roots))


def skill_directories(policy):
    # These roots are provided by the extension, never accepted as tool input.
    # Never expose neighbouring auth, histories, control files or symlink targets.
    private = private_roots(policy)
    denied = {Path(name).resolve() for name in policy.get('denyRoots', [])}
    homes = [Path.home()/'.codex', Path.home()/'.pi/agent']
    homes.extend(Path(v) for v in policy.get('skillHomes', []) if isinstance(v, str) and v.startswith('/'))
    result = []
    for home in dict.fromkeys(directory.resolve() for directory in homes):
        if home in denied or home not in private or any(home.is_relative_to(parent) for parent in private if home != parent):
            continue
        skills = home/'skills'
        try:
            info = skills.lstat()
        except OSError:
            continue
        if (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
                and not any(parent.is_relative_to(skills) for parent in private)):
            result.append(skills)
    return result


def protected_sources():
    return [Path(__file__).resolve()]


def policy_denial(policy, reason, remedy):
    # Only the selected workspace and public policy fields, never private roots,
    # credentials, command contents or session identifiers.
    return PermissionError(reason + '\nEffective workspace: ' + policy['cwd'] +
        '\nPermission mode: ' + policy['mode'] + '\nNext step: ' + remedy)


METADATA_NAMES = ('.git', '.agents', '.codex', '.aws')


def workspace_roots(policy):
    return tuple(dict.fromkeys([Path(policy['cwd']).resolve(),
                                *(Path(name) for name in policy.get('workspaceRoots', []))]))


def protected_workspace_paths(policy, targets=()):
    roots = list(workspace_roots(policy))
    roots.extend(Path(t['path']) for t in targets if t.get('directory'))
    protected = [root / name for root in roots for name in METADATA_NAMES]
    protected.extend(Path(name) for name in policy.get('readOnlyRoots', []))
    return tuple(protected)


def workspace_writable(path, policy):
    if any(path.is_relative_to(Path(name)) for name in policy.get('readOnlyRoots', [])):
        return False
    inside = False
    for root in workspace_roots(policy):
        if path.is_relative_to(root):
            inside = True
            relative = path.relative_to(root)
            if relative.parts and relative.parts[0].casefold() in METADATA_NAMES:
                return False
    return inside


def permitted(path, policy, write=False, *, reviewed_path=None):
    if not isinstance(path, str) or not path or len(path) > 4096 or '\0' in path:
        raise ValueError('Invalid local file path')
    target = Path(os.path.abspath(os.path.join(policy['cwd'], os.path.expanduser(path))))
    resolved = target.resolve()
    if any(resolved.is_relative_to(root) for root in private_roots(policy)):
        if write or not any(resolved.is_relative_to(root) for root in skill_directories(policy)):
            raise PermissionError('Agent credentials, conversations and control paths are private; models cannot access them')
    if write:
        if resolved in protected_sources():
            raise PermissionError('Models cannot modify their running tool isolation implementation')
        if policy['mode'] == 'read-only':
            raise policy_denial(policy, 'Read-only permissions prohibit file changes',
                'Select a workspace-write mode for the next message if editing is intended.')
        if (policy['mode'] != 'danger-full-access' and resolved != reviewed_path
                and not workspace_writable(resolved, policy)):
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


def review_source(policy, pathname, *, direct=False):
    root = Path(policy['cwd']).resolve()
    target = Path(os.path.abspath(os.path.join(str(root), pathname)))
    resolved = permitted(str(target), policy)
    workspace_entry = resolved == target and resolved.is_relative_to(root)
    if direct:
        if not workspace_entry:
            # A legacy home alias may resolve to the same user's real bin.
            # Never follow a symlink for the executable or inspect arbitrary PATH entries.
            user_bin = Path.home().resolve() / '.local' / 'bin'
            if resolved != user_bin / target.name or target.parent.resolve() != user_bin:
                return None
            folder = user_bin.stat()
            if folder.st_uid != os.getuid() or folder.st_mode & 0o022:
                return None
        if not resolved.is_file():
            return None
    elif not workspace_entry:
        raise PermissionError('Review source must be an unaliased workspace file')
    fd = open_file(resolved, os.O_RDONLY)
    try:
        before = os.fstat(fd)
        if direct and (before.st_uid != os.getuid() or not before.st_mode & stat.S_IXUSR
                       or before.st_mode & 0o022 or before.st_nlink != 1
                       or before.st_size > 32768 or not stat.S_ISREG(before.st_mode)):
            return None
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
        if direct and not data.startswith(b'#!'):
            return None
        text = data.decode('utf-8')
        if '\0' in text: raise ValueError('Review source is not text')
        return dict(path=str(target), sha256=hashlib.sha256(data).hexdigest(), text=text)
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
    """Return metadata only for a mutation outside the writable area."""
    if (operation not in ('write', 'edit') or policy.get('approval') not in ('auto-review', 'on-request', 'untrusted')
            or policy.get('mode') not in ('workspace-write', 'workspace-network')):
        raise PermissionError('File review is unavailable for this policy')
    path = permitted(filename, policy)
    permitted(filename, policy, write=True, reviewed_path=path)
    if workspace_writable(path, policy):
        return dict(inWorkspace=True)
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


def read_range(path, args, *, external=False):
    offset, limit = args.get('offset', 1), args.get('limit', 2000)
    if type(offset) is not int or type(limit) is not int or offset < 1 or not 1 <= limit <= 10000:
        raise ValueError('Invalid read range')
    with os.fdopen(open_file(path, os.O_RDONLY), 'rb') as stream:
        info=os.fstat(stream.fileno())
        if external and info.st_nlink != 1:
            raise PermissionError('An external target must be a regular, unshared file')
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


def writer_lease(identifier):
    if os.getuid() == 0 or not re.fullmatch('[a-zA-Z0-9_-]{1,80}', identifier):
        raise PermissionError('Invalid member session lease')
    directory = Path.home() / '.pi/agent/web-writers'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('Unsafe session lease directory')
    with os.fdopen(open_file(directory / (identifier + '.lock'), os.O_RDWR | os.O_CREAT), 'r+b') as stream:
        lock = os.fstat(stream.fileno())
        if not stat.S_ISREG(lock.st_mode) or lock.st_uid != os.getuid() or lock.st_mode & 0o077:
            raise PermissionError('Unsafe session lease file')
        # The previous Pi may have exited just before its stdio lease helper
        # receives EOF. Wait for that bounded handoff; never unlink or steal a
        # live writer's lock, and never proceed without the actual flock.
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.025)
        print('ready', flush=True)
        sys.stdin.buffer.read()  # EOF when the member-owned Pi process exits.


def codex_path_settings(config, profile, cwd):
    """Resolve user-owned workspace additions and per-path restrictions."""
    name = profile.get('default_permissions', config.get('default_permissions'))
    profiles = config.get('permissions', {})
    chain = []
    seen = set()
    while name and not name.startswith(':'):
        if name in seen or name not in profiles:
            raise ValueError('Unresolved permission profile')
        seen.add(name)
        chain.append(profiles[name])
        name = profiles[name].get('extends')

    roots = {}
    paths = {}
    if not chain:
        legacy = profile.get('sandbox_workspace_write', config.get('sandbox_workspace_write', {}))
        roots.update(dict.fromkeys(legacy.get('writable_roots', []), True))
    for entry in reversed(chain):
        roots.update(entry.get('workspace_roots', {}))
        for base, access in entry.get('filesystem', {}).items():
            if base == 'glob_scan_max_depth':
                continue
            scoped = access if isinstance(access, dict) else {'.': access}
            for suffix, mode in scoped.items():
                paths[base, suffix] = mode

    def absolute(value):
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise ValueError('Workspace roots must be absolute')
        return path.resolve()

    workspaces = [Path(cwd).resolve(), *(absolute(key) for key, on in roots.items() if on is True)]
    writable = set(workspaces[1:]) if name == ':workspace' or not chain else set()
    readonly, denied = set(), set()
    for (base, suffix), access in paths.items():
        if base == ':workspace_roots':
            parents = workspaces
        elif base == ':root':
            parents = [Path('/')]
        elif base.startswith(':'):
            continue
        else:
            parents = [absolute(base)]
        for parent in parents:
            if Path(suffix).is_absolute() or '..' in Path(suffix).parts:
                raise ValueError('Invalid scoped permission path')
            path = (parent / suffix).resolve()
            if access == 'deny':
                denied.add(path)
            elif access == 'read' and path != Path('/'):
                readonly.add(path)
            elif access == 'write' and path not in (Path('/'), workspaces[0]):
                writable.add(path)
    return dict(workspaceRoots=sorted(map(str, writable)), readOnlyRoots=sorted(map(str, readonly)),
                denyRoots=sorted(map(str, denied)))


def codex_service_policy(agent_dir, cwd):
    """Project only user service rules. Never return transports, tokens or headers."""
    import tomllib

    def load(file, parse):
        # macOS exposes these system directories through /private. Preserve
        # the no-follow walk for every component beneath the system alias.
        if sys.platform == 'darwin' and file.is_absolute() and file.parts[1] in ('var', 'tmp', 'etc'):
            alias = Path('/') / file.parts[1]
            canonical = Path('/private') / alias.name
            if alias.resolve() == canonical:
                file = canonical / file.relative_to(alias)
        try:
            stream = open_file(file, os.O_RDONLY)
        except FileNotFoundError:
            return {}
        with os.fdopen(stream, 'rb') as handle:
            info = os.fstat(stream)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                    info.st_mode & 0o022 or info.st_size > 2 * 1024 * 1024):
                raise PermissionError('Unsafe user service settings')
            return parse(handle)

    config_home = Path(os.environ.get('CODEX_HOME') or Path.home()/'.codex')
    config = load(config_home/'config.toml', tomllib.load)
    profile_name = config.get('profile')
    profile = config.get('profiles', {}).get(profile_name, {})
    search = profile.get('web_search', config.get('web_search'))
    result = {'servers':{}, **codex_path_settings(config, profile, cwd)}
    if search in ('disabled', 'cached', 'live'):
        result['webSearch'] = search
    servers = config.get('mcp_servers', {})
    if not servers:
        return result
    installed = load(Path(agent_dir)/'mcp.json', json.load).get('mcpServers', {})
    project_config = Path(cwd)/'.pi/mcp.json'

    def mode(value, matched):
        if value not in ('auto', 'prompt', 'writes', 'approve'):
            raise ValueError('Unknown MCP approval policy')
        # A same-named project or a different endpoint cannot borrow an allow.
        return 'auto' if value == 'approve' and not matched else value

    for name, server in servers.items():
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', name):
            continue
        peer = installed.get(name) or {}
        same_endpoint = (bool(server.get('url')) and server['url'] == peer.get('url') or
                         bool(server.get('command')) and os.path.isabs(server['command']) and
                         server['command'] == peer.get('command') and
                         server.get('args', []) == peer.get('args', []) and
                         server.get('cwd') == peer.get('cwd'))
        matched = same_endpoint and not os.path.lexists(project_config)
        tools = {}
        for tool_name, tool in server.get('tools', {}).items():
            if 'approval_mode' in tool:
                tools[tool_name] = mode(tool['approval_mode'], matched)
        result['servers'][name] = {
            'enabled':server.get('enabled', True),
            'allow':server.get('enabled_tools'),
            'deny':server.get('disabled_tools', []),
            'mode':mode(server.get('default_tools_approval_mode', 'auto'), matched),
            'tools':tools,
        }
    return result


def command_scope(policy, requested):
    """Resolve explicit additional write targets without granting their parents."""
    if policy.get('mode') not in ('workspace-write', 'workspace-network'):
        raise PermissionError('This policy cannot expand writable paths')
    if not isinstance(requested, list):
        raise ValueError('Provide a list of write paths')
    workspace = Path(policy['cwd']).resolve()
    result = []
    for name in requested:
        path = permitted(name, policy)
        permitted(name, policy, write=True, reviewed_path=path)
        if path == Path.home().resolve() or path == Path('/') or workspace.is_relative_to(path):
            raise PermissionError('Request only a specific target outside the workspace')
        if any(part.casefold() in METADATA_NAMES for part in path.parts):
            raise PermissionError('Use a reviewed file edit for protected metadata')
        if any(root.is_relative_to(path) for root in private_roots(policy)):
            raise PermissionError('A write grant cannot contain private directories')
        parent = path.parent.stat()
        directory = False
        try:
            info = path.lstat()
        except FileNotFoundError:
            if sys.platform != 'darwin':
                raise PermissionError('Use the write tool to create an external file on this platform')
            identity = None
        else:
            directory = stat.S_ISDIR(info.st_mode)
            identity = [str(info.st_dev), str(info.st_ino)] if directory else file_identity(info)
        result.append(dict(path=str(path), parent=[str(parent.st_dev), str(parent.st_ino)],
                           identity=identity, directory=directory))
    return result


def command_targets(policy):
    targets = policy.get('reviewedTargets', [])
    if targets and targets != command_scope(policy, [entry['path'] for entry in targets]):
        raise PermissionError('The requested write target changed after approval')
    return targets


def sandbox(command, policy, temporary, *, agent_socket=None):
    mode = policy['mode']
    # Seatbelt matches canonical paths: /tmp is a symlink on macOS. A literal
    # /tmp grant leaves Node/mktemp unable to use the per-command scratch root.
    roots = [] if mode == 'read-only' else [*map(str, workspace_roots(policy)), str(Path(temporary).resolve())]
    full = mode == 'danger-full-access'
    network = mode in ('workspace-network', 'danger-full-access') or policy.get('networkAccess') is True
    targets = command_targets(policy)
    private = private_roots(policy)
    readonly = protected_workspace_paths(policy, targets) if roots and not full else ()
    if sys.platform == 'darwin' and Path('/usr/bin/sandbox-exec').exists():
        forms = ['(version 1)', '(allow default)']
        if not full: forms += ['(deny file-write*)']
        # Shell redirection and Git need the sink device even in read-only mode.
        # Permit data writes only, not device creation or arbitrary /dev writes.
        forms += ['(allow file-write-data (literal "/dev/null"))']
        if roots:
            forms += ['(allow file-write* ' + ' '.join('(subpath ' + json.dumps(root,ensure_ascii=False) + ')' for root in roots) + ')']
        for target in targets:
            kind = 'subpath' if target.get('directory') else 'literal'
            forms.append(f'(allow file-write* ({kind} ' + json.dumps(target['path'], ensure_ascii=False) + '))')
        if readonly:
            forms.append('(deny file-write* ' + ' '.join(
                '(subpath ' + json.dumps(str(item), ensure_ascii=False) + ')' for item in readonly) + ')')
        forms += ['(deny file-read* file-write* ' + ' '.join('(subpath '+json.dumps(str(root),ensure_ascii=False)+')' for root in private) + ')']
        for directory in skill_directories(policy):
            forms.append('(allow file-read* (subpath ' + json.dumps(str(directory),ensure_ascii=False) + '))')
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
            if agent_socket:
                forms.append('(allow network-outbound (literal ' +
                             json.dumps(os.path.realpath(agent_socket), ensure_ascii=False) + '))')
        else:
            forms += ['(deny network*)']
        return ['/usr/bin/sandbox-exec', '-p', '\n'.join(forms), '/bin/bash', '-c', command]
    bubblewrap = shutil.which('bwrap')
    if sys.platform.startswith('linux') and bubblewrap:
        args = [bubblewrap, '--die-with-parent', '--unshare-all', '--bind' if full else '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc']
        if network:
            args += ['--share-net']
        # Hide common host control sockets, then restore selected work roots.
        args += ['--tmpfs', '/tmp', '--tmpfs', '/run']
        for root in [*roots, *(entry['path'] for entry in targets)]:
            args += ['--bind', root, root]
        args += ['--bind', temporary, temporary]
        for source in (*readonly, *protected_sources()):
            if source.exists() and not source.is_symlink(): args += ['--ro-bind', str(source), str(source)]
        skills = skill_directories(policy)
        for root in private:
            if not root.is_dir():
                continue
            args += ['--tmpfs', str(root)]
            if root/'skills' in skills:
                args += ['--ro-bind', str(root/'skills'), str(root/'skills')]
            args += ['--remount-ro', str(root)]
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
    roots = [] if policy['mode'] == 'read-only' else [*workspace_roots(policy), Path(temporary).resolve()]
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
    if policy['mode'] != 'danger-full-access' and libc.syscall(442, -100, b'/', 0x8000, ctypes.byref(attributes), ctypes.sizeof(attributes)):
        raise PermissionError('Recursive read-only mounts require Linux 5.12+ or bwrap: ' + os.strerror(ctypes.get_errno()))
    for root in [*roots, *(entry['path'] for entry in command_targets(policy))]:
        mount('--bind', str(root), str(root))
        mount('-o', 'remount,bind,rw', str(root))
    readonly = protected_workspace_paths(policy, policy.get('reviewedTargets', [])) if roots and policy['mode'] != 'danger-full-access' else ()
    for source in (*readonly, *protected_sources()):
        if source.exists() and not source.is_symlink():
            mount('--bind', str(source), str(source))
            mount('-o', 'remount,bind,ro', str(source))
    skills = skill_directories(policy)
    for root in private_roots(policy):
        if not root.is_dir():
            continue
        if root/'skills' not in skills:
            mount('-t', 'tmpfs', '-o', 'ro,nosuid,nodev,noexec,size=4096', 'tmpfs', str(root))
            continue
        # Preserve only this directory handle across the mask. The mount has no
        # access to the parent, and the handle is closed before the command.
        fd = os.open(root/'skills', os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            mount('-t', 'tmpfs', '-o', 'nosuid,nodev,noexec,size=4096', 'tmpfs', str(root))
            (root/'skills').mkdir(mode=0o500)
            subprocess.run([shutil.which('mount'), '--no-canonicalize', '--bind',
                            f'/proc/self/fd/{fd}', str(root/'skills')], pass_fds=(fd,),
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
            mount('-o', 'remount,bind,ro,nosuid,nodev,noexec', str(root/'skills'))
            mount('-o', 'remount,ro,nosuid,nodev,noexec', str(root))
        finally:
            os.close(fd)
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


def approved_sandbox(command, policy, temporary, env):
    """Hand a single reviewed command to the local Codex sandbox, without starting a model."""
    locations = ['/opt/homebrew/bin/codex', '/usr/local/bin/codex', '/usr/bin/codex',
                 str(Path.home()/'.local/bin/codex')]
    program = next((Path(p).resolve() for p in locations if os.access(p, os.X_OK)), None)
    if not program or not program.is_file():
        raise PermissionError('This expansion needs codex sandbox. Specify only network or individual paths instead.')
    if policy['mode'] not in ('workspace-write', 'workspace-network') or policy.get('approval') == 'never':
        raise PermissionError('One-command expansion is unavailable for this policy')
    # Match Codex for_approved_command. A command grant expires with the child.
    # Keep the viewer's private transport, credentials, source and denied paths
    # protected even for a reviewed command. Do not load the user's chat state.
    entries = [dict(path=dict(type='special', value=dict(kind='root')), access='write')]
    for item in [*protected_workspace_paths(policy), *protected_sources()]:
        entries.append(dict(path=dict(type='path', path=str(item)), access='read'))
    for item in private_roots(policy):
        entries.append(dict(path=dict(type='path', path=str(item)), access='deny'))
    state = dict(sandboxCwd=Path(policy['cwd']).resolve().as_uri(), permissionProfile=dict(
        type='managed', file_system=dict(type='restricted', entries=entries),
        network='enabled' if policy.get('networkAccess') else 'restricted'))
    home = Path(temporary)/'codex'
    home.mkdir(mode=0o700)
    env['CODEX_HOME'] = str(home)
    args = [str(program), 'sandbox', '--sandbox-state-json', json.dumps(state)]
    if env.get('SSH_AUTH_SOCK'):
        args.extend(['--allow-unix-socket', env['SSH_AUTH_SOCK']])
    return [*args, '--', '/bin/bash', '-c', command]


def command_process(command, policy, temporary):
    network = policy.get('networkAccess') is True or policy.get('mode') in ('workspace-network', 'danger-full-access')
    env = command_environment(temporary, ssh=network)
    if policy.get('approvedCommand') is True:
        argv = approved_sandbox(command, policy, temporary, env)
    elif 'SSH_AUTH_SOCK' in env:
        argv = sandbox(command, policy, temporary, agent_socket=env['SSH_AUTH_SOCK'])
    else:
        argv = sandbox(command, policy, temporary)
    return argv, env


def command_environment(temporary, ssh=False):
    env = {key:value for key,value in os.environ.items() if key in ('PATH','HOME','USER','LANG','LC_ALL')}
    if ssh and os.getuid() != 0 and os.getuid() == os.geteuid():
        # Preserve the caller's HOME and PATH. Only expose an owned socket
        # to commands with network access. No separate SSH parser or launcher.
        endpoint = os.environ.get('SSH_AUTH_SOCK','')
        try:
            info = os.stat(endpoint)
            if os.path.isabs(endpoint) and stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
                env['SSH_AUTH_SOCK'] = endpoint
        except (OSError, ValueError): pass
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
    with tempfile.TemporaryDirectory(prefix='pi-web-tool-') as temporary:
        argv, env = command_process(command, policy, temporary)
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


# Official fff-mcp 0.12.1 release assets. No project-supplied extension,
# configuration, watcher, persistent index or model-controlled command line.
FFF_DIGESTS = {
    ('darwin', 'arm64'): 'a4516eed7c82bcfef6e72b59f63d67d09e2c8e07d010d06897962a709b76ed7a',
    ('linux', 'x86_64'): '2ef46d026f1235191fd9ffddbac1394f7689e4bc35a24c99cb79da500e375b98',
}


def fff_search(args, policy):
    query = args.get('query')
    limit = args.get('limit', 20)
    kind = args.get('kind', 'files')
    if (set(args) - {'kind', 'query', 'limit'} or kind not in ('files', 'text') or
            type(limit) is not int or not 1 <= limit <= 50 or
            not isinstance(query, str) or not query.strip() or len(query) > 300 or
            not query.isprintable()):
        raise ValueError('Use a short printable search query, files or text, and a limit of 1–50.')
    root = permitted('.', policy)
    if (len(root.parts) < 3 or Path.home().resolve().is_relative_to(root) or
            any(private.is_relative_to(root) for private in private_roots(policy))):
        raise PermissionError('Select a project directory for FFF search.')
    binary = Path.home()/'.local/share/viewer-pi/fff/0.12.1/fff-mcp'
    expected = FFF_DIGESTS.get((sys.platform, os.uname().machine))
    info = binary.lstat()
    if (not expected or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o022 or info.st_size > 20 * 1024**2
            or hashlib.sha256(binary.read_bytes()).hexdigest() != expected):
        raise PermissionError('Unverified FFF executable. Use find or grep.')
    argv = [str(binary), '--no-watch', '--no-update-check', '--no-warmup',
            '--no-content-indexing', '--max-cached-files', '0', '--idle-timeout-secs', '15', str(root)]
    empty = str(binary.parent/'empty')
    command = sandbox('exec ' + shlex.join(argv), dict(policy, mode='read-only'), empty)
    packets = [
        dict(id=1, method='initialize', params=dict(protocolVersion='2025-06-18',
             capabilities={}, clientInfo=dict(name='viewer', version='1'))),
        dict(method='notifications/initialized'),
        dict(id=2, method='tools/call', params=dict(name='find_files' if kind == 'files' else 'grep',
             arguments=dict(query=query, maxResults=limit))),
    ]
    request = ''.join(json.dumps(dict(jsonrpc='2.0', **item)) + '\n' for item in packets)
    env = dict(HOME=empty, PATH='/usr/bin:/bin', RAYON_NUM_THREADS='2', TOKIO_WORKER_THREADS='2')
    with subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as process:
        def stop(*_):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        previous = signal.signal(signal.SIGTERM, stop)
        try:
            output, _ = process.communicate(request.encode(), timeout=12)
        finally:
            if process.poll() is None:
                stop()
            signal.signal(signal.SIGTERM, previous)
    if process.returncode or len(output) > 512 * 1024:
        raise RuntimeError('FFF could not complete a bounded search. Use find or grep.')
    for line in output.splitlines():
        packet = json.loads(line)
        if packet.get('id') != 2:
            continue
        result = packet.get('result', {})
        if result.get('isError') or 'content' not in result:
            break
        text = '\n'.join(p['text'] for p in result['content'] if p.get('type') == 'text')
        return dict(text=text[:32000], details=dict(kind=kind, truncated=len(text) > 32000))
    raise RuntimeError('FFF did not return a search result. Use find or grep.')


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
    # Some SSH hosts keep Pi's ripgrep inside the protected agent directory.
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
    if policy.get('mode') not in ('read-only','workspace-write','workspace-network','danger-full-access'):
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
    if tool == 'fff_search':
        return fff_search(args, policy)
    if tool in ('grep','find','ls'):return search(tool,args,policy,update)
    if tool == 'command_scope':
        # Workspace-write already includes ordinary reads. Explicit read
        # requests still pass through the same deny and symlink checks.
        for name in args.get('read', []):
            permitted(name, policy)
        return dict(details=dict(targets=command_scope(policy, args.get('write', []))))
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
        # A normal read uses the same private-root checks as ls/find/grep.
        return read_range(path, args, external=not path.is_relative_to(Path(policy['cwd']).resolve()))
    if tool == 'save_image':
        encoded = args.get('data')
        if not isinstance(encoded, str) or len(encoded) > (LIMIT+2)//3*4:
            raise ValueError('Image exceeds 2 MiB')
        data = base64.b64decode(encoded, validate=True)
        info = image_info(data)
        if not info or not 0 < info[1] <= 16384 or not 0 < info[2] <= 16384 or info[1]*info[2] > 16000000:
            raise ValueError('Invalid or oversized image')
        # Never overwrite an existing image or follow a last-component symlink.
        with os.fdopen(open_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, create_parents=True), 'wb') as stream:
            stream.write(data)
        return dict(text='Saved image to '+str(path), details=dict(path=str(path), width=info[1], height=info[2]))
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
    if policy.get('mode') not in ('read-only','workspace-write','workspace-network','danger-full-access') or not isinstance(policy.get('cwd'), str) or not policy['cwd'].startswith('/'):
        raise ValueError('Invalid command policy')
    command = args.get('cmd')
    if not isinstance(command, str) or not command.strip() or len(command)>16000: raise ValueError('Invalid command')
    if agent_control_command(command): raise PermissionError('Models cannot control another agent or terminal')
    def emit(value): print(json.dumps(value), flush=True)
    with tempfile.TemporaryDirectory(prefix='pi-command-') as temporary:
        argv, env = command_process(command, policy, temporary)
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
        if len(sys.argv) == 3 and sys.argv[1] == '--lease':
            writer_lease(sys.argv[2])
            sys.exit(0)
        if len(sys.argv) == 4 and sys.argv[1] == '--service-policy':
            print(json.dumps(codex_service_policy(sys.argv[2], sys.argv[3])))
            sys.exit(0)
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
            evidence = review_source(request['policy'], request['path'], direct=request.get('direct') is True)
            print(json.dumps(evidence), flush=True)
            sys.exit(0)
        def update(value):
            print(json.dumps(dict(update=value)),flush=True)
        print(json.dumps(run(json.loads(raw),update)),flush=True)
    except Exception as error:
        print(json.dumps(dict(error=str(error)[:16000])))
        sys.exit(1)
