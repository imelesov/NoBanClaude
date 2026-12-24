# -*- coding: utf-8 -*-
"""
NoBanClaude 1.0 by melesov
Защита аккаунта Claude от отключения VPN.

Запуск:  python noban.py
Windows 10 / 11, Python 3.8+
"""

import ctypes
from ctypes import wintypes
import glob
import os
import re
import shutil
import socket
import subprocess
import sys
import time

try:
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
except Exception:
    pass


# ============================================================
#  Консоль и цвета
# ============================================================

STD_OUTPUT_HANDLE = -11
COLORS = {
    'default': 7,
    'green': 10,
    'cyan': 11,
    'red': 12,
    'yellow': 14,
    'gray': 8,
    'white': 15,
}

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
kernel32.GetStdHandle.restype = wintypes.HANDLE
kernel32.SetConsoleTextAttribute.argtypes = [wintypes.HANDLE, wintypes.WORD]
kernel32.SetConsoleTextAttribute.restype = wintypes.BOOL
kernel32.SetConsoleTitleW.argtypes = [wintypes.LPCWSTR]
kernel32.SetConsoleTitleW.restype = wintypes.BOOL


def set_color(name):
    try:
        handle = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        if handle:
            kernel32.SetConsoleTextAttribute(handle, COLORS.get(name, 7))
    except Exception:
        pass


def out(text='', color=None):
    if color:
        set_color(color)
    try:
        print(text)
    except Exception:
        pass
    if color:
        set_color('default')
    try:
        sys.stdout.flush()
    except Exception:
        pass


def ok(text):
    out(text, 'green')


def warn(text):
    out(text, 'yellow')


def bad(text):
    out(text, 'red')


def ask(prompt):
    try:
        return input(prompt)
    except EOFError:
        return None


def mode_title(mode):
    return 'Claude Desktop' if mode == 'desktop' else 'Claude Code'


def setup_console():
    try:
        kernel32.SetConsoleTitleW('NoBanClaude 1.0 by melesov — защита Claude от отключения VPN')
    except Exception:
        pass


def print_header():
    line = '=' * 60
    ok(line)
    ok('  NoBanClaude 1.0 by melesov')
    ok('  Telegram-канал: @melesovcrmp')
    ok(line)


def print_footer():
    print()
    line = '=' * 60
    ok(line)
    ok('  NoBanClaude 1.0 by melesov')
    ok('  Telegram-канал: @melesovcrmp')
    ok(line)


# ============================================================
#  Определение VPN (WinAPI GetAdaptersAddresses)
# ============================================================

AF_INET = 2
ERROR_SUCCESS = 0
ERROR_BUFFER_OVERFLOW = 111
IF_OPER_STATUS_UP = 1
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_PPP = 23
GAA_FLAGS = 0x0002 | 0x0004 | 0x0008  # skip anycast / multicast / dns

VPN_PATTERN = re.compile(
    r'(vpn|wintun|wireguard|openvpn|hiddify|happ|incy|sing-box|xray|tun\d'
    r'|(^|[-_\s])tun($|[-_\s])|tun2proxy|tap-windows|tap\d|mullvad|clash|mihomo'
    r'|v2ray|nekoray|outline|amnezia|proton|nordlynx|surfshark|hotspot\s*shield'
    r'|radmin|hamachi|zerotier|tailscale|wan\s*miniport\s*\((ikev2|sstp|l2tp|pptp))',
    re.IGNORECASE,
)


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ('lpSockaddr', ctypes.c_void_p),
        ('iSockaddrLength', ctypes.c_int),
    ]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ('Length', wintypes.ULONG),
    ('Flags', wintypes.DWORD),
    ('Next', ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ('Address', SOCKET_ADDRESS),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ('Length', wintypes.ULONG),
    ('IfIndex', wintypes.DWORD),
    ('Next', ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ('AdapterName', ctypes.c_char_p),
    ('FirstUnicastAddress', ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ('FirstAnycastAddress', ctypes.c_void_p),
    ('FirstMulticastAddress', ctypes.c_void_p),
    ('FirstDnsServerAddress', ctypes.c_void_p),
    ('DnsSuffix', ctypes.c_wchar_p),
    ('Description', ctypes.c_wchar_p),
    ('FriendlyName', ctypes.c_wchar_p),
    ('PhysicalAddress', ctypes.c_ubyte * 8),
    ('PhysicalAddressLength', wintypes.ULONG),
    ('Flags', wintypes.ULONG),
    ('Mtu', wintypes.ULONG),
    ('IfType', wintypes.ULONG),
    ('OperStatus', ctypes.c_int),
]

_iphlpapi = ctypes.WinDLL('iphlpapi')
_get_adapters_addresses = _iphlpapi.GetAdaptersAddresses
_get_adapters_addresses.argtypes = [
    wintypes.ULONG,
    wintypes.ULONG,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.ULONG),
]
_get_adapters_addresses.restype = wintypes.ULONG


def _sockaddr_to_ipv4(ptr):
    if not ptr:
        return None
    try:
        raw = ctypes.string_at(ptr, 8)
        if len(raw) < 8:
            return None
        family = int.from_bytes(raw[0:2], 'little')
        if family != AF_INET:
            return None
        return socket.inet_ntoa(raw[4:8])
    except Exception:
        return None


def get_adapters():
    """Список сетевых адаптеров: имя, описание, тип, статус, IPv4-адреса."""
    result = []
    try:
        size = wintypes.ULONG(32768)
        buf = ctypes.create_string_buffer(size.value)
        ret = _get_adapters_addresses(
            AF_INET, GAA_FLAGS, None,
            ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size)
        )
        if ret == ERROR_BUFFER_OVERFLOW:
            buf = ctypes.create_string_buffer(size.value)
            ret = _get_adapters_addresses(
                AF_INET, GAA_FLAGS, None,
                ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size)
            )
        if ret != ERROR_SUCCESS:
            return result

        node = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while node:
            a = node.contents
            ips = []
            u = a.FirstUnicastAddress
            while u:
                ip = _sockaddr_to_ipv4(u.contents.Address.lpSockaddr)
                if ip:
                    ips.append(ip)
                u = u.contents.Next
            result.append({
                'name': a.FriendlyName or '',
                'description': a.Description or '',
                'if_type': int(a.IfType),
                'status': int(a.OperStatus),
                'ips': ips,
            })
            node = a.Next
    except Exception:
        return result
    return result


def is_vpn_label(label):
    return bool(label and VPN_PATTERN.search(label))


def get_vpn_status():
    """Возвращает (активен_ли_VPN, список_имён_активных_VPN_адаптеров)."""
    names = []
    for a in get_adapters():
        if a['status'] != IF_OPER_STATUS_UP:
            continue
        if a['if_type'] == IF_TYPE_SOFTWARE_LOOPBACK:
            continue
        label = a['name'] + ' | ' + a['description']
        is_vpn = is_vpn_label(label)
        if not is_vpn and a['if_type'] == IF_TYPE_PPP and 'pppoe' not in label.lower():
            is_vpn = True
        if not is_vpn:
            continue
        has_ip = any(ip and not ip.startswith('169.254.') for ip in a['ips'])
        if has_ip and a['name'] not in names:
            names.append(a['name'])
    return (len(names) > 0, names)


def is_local_proxy_enabled():
    try:
        import winreg
        path = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            try:
                enabled, _ = winreg.QueryValueEx(key, 'ProxyEnable')
            except OSError:
                enabled = 0
            try:
                server, _ = winreg.QueryValueEx(key, 'ProxyServer')
            except OSError:
                server = ''
        if enabled == 1 and isinstance(server, str):
            low = server.lower()
            return ('127.0.0.1' in low) or ('localhost' in low)
    except Exception:
        pass
    return False


# ============================================================
#  Процессы Windows (Toolhelp32 + QueryFullProcessImageNameW)
# ============================================================

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ('dwSize', wintypes.DWORD),
        ('cntUsage', wintypes.DWORD),
        ('th32ProcessID', wintypes.DWORD),
        ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wintypes.DWORD),
        ('cntThreads', wintypes.DWORD),
        ('th32ParentProcessID', wintypes.DWORD),
        ('pcPriClassBase', ctypes.c_long),
        ('dwFlags', wintypes.DWORD),
        ('szExeFile', wintypes.WCHAR * 260),
    ]


kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL


def list_processes():
    """Список (pid, имя_файла) всех процессов."""
    result = []
    try:
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return result
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok_first = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok_first:
                result.append((int(entry.th32ProcessID), entry.szExeFile))
                ok_first = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
    except Exception:
        return result
    return result


def get_process_path(pid):
    try:
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value
            return None
        finally:
            kernel32.CloseHandle(h)
    except Exception:
        return None


def terminate_process(pid):
    try:
        h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
        if not h:
            return False
        try:
            return bool(kernel32.TerminateProcess(h, 1))
        finally:
            kernel32.CloseHandle(h)
    except Exception:
        return False


def normalize_path(path):
    if not path:
        return ''
    try:
        return os.path.normcase(os.path.abspath(path)).rstrip('\\')
    except Exception:
        return path.rstrip('\\').lower()


def running_claude_paths():
    paths = []
    for pid, name in list_processes():
        if name.lower() != 'claude.exe':
            continue
        p = get_process_path(pid)
        if p:
            paths.append(p)
    return paths


def get_claude_processes(mode, exe_path):
    """Процессы claude.exe, относящиеся к выбранной программе."""
    target = normalize_path(exe_path)
    result = []
    for pid, name in list_processes():
        if name.lower() != 'claude.exe':
            continue
        path = get_process_path(pid)
        if not path:
            continue
        norm = normalize_path(path)
        match = False
        if target and norm == target:
            match = True
        elif mode == 'desktop':
            if re.search(r'\\windowsapps\\claude_[^\\]+\\app\\claude\.exe$', norm):
                match = True
        else:
            if '@anthropic-ai\\claude-code\\' in norm and norm.endswith('\\claude.exe'):
                match = True
            elif norm.endswith('\\.local\\bin\\claude.exe'):
                match = True
        if match:
            result.append({'pid': pid, 'path': path})
    return result


def stop_claude_processes(mode, exe_path):
    found = get_claude_processes(mode, exe_path)
    killed = len(found)
    system_root = os.environ.get('SystemRoot', r'C:\Windows')
    taskkill = os.path.join(system_root, 'System32', 'taskkill.exe')
    creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

    for p in found:
        try:
            subprocess.run(
                [taskkill, '/F', '/T', '/PID', str(p['pid'])],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags,
                timeout=5,
            )
        except Exception:
            pass

    if found:
        time.sleep(0.12)
    remaining = get_claude_processes(mode, exe_path)
    for p in remaining:
        terminate_process(p['pid'])
    if remaining:
        time.sleep(0.12)

    still = get_claude_processes(mode, exe_path)
    return killed, len(still)


# ============================================================
#  Поиск установленных программ
# ============================================================

def get_desktop_exe_candidates():
    cands = []

    # 1) Если Claude Desktop уже запущен — берём путь у процесса
    for p in running_claude_paths():
        low = normalize_path(p)
        if '\\windowsapps\\claude_' in low and low.endswith('\\app\\claude.exe'):
            cands.append(p)

    # 2) MSIX-пакет (Microsoft Store / установщик .msix)
    roots = []
    for env_name in ('ProgramFiles', 'ProgramW6432'):
        v = os.environ.get(env_name)
        if v and v not in roots:
            roots.append(v)
    for root in roots:
        try:
            found = glob.glob(os.path.join(root, 'WindowsApps', 'Claude_*', 'app', 'Claude.exe'))
            found.sort(key=lambda x: os.path.getmtime(x), reverse=True)
            cands.extend(found)
        except Exception:
            pass

    # 3) Обычная установка / старые версии
    la = os.environ.get('LOCALAPPDATA', '')
    if la:
        cands += [
            os.path.join(la, 'AnthropicClaude', 'claude.exe'),
            os.path.join(la, 'AnthropicClaude', 'Claude.exe'),
            os.path.join(la, 'Programs', 'Claude', 'Claude.exe'),
            os.path.join(la, 'Programs', 'Claude', 'claude.exe'),
            os.path.join(la, 'Programs', 'AnthropicClaude', 'Claude.exe'),
        ]
        patterns = [
            os.path.join(la, 'AnthropicClaude', 'app-*', 'claude.exe'),
            os.path.join(la, 'Programs', 'Claude', 'app-*', 'Claude.exe'),
            os.path.join(la, 'Programs', 'Claude', 'app-*', 'claude.exe'),
        ]
        for pattern in patterns:
            try:
                found = glob.glob(pattern)
                found.sort(key=lambda x: os.path.getmtime(x), reverse=True)
                cands.extend(found)
            except Exception:
                pass

    for env_name in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)'):
        pf = os.environ.get(env_name)
        if pf:
            cands += [
                os.path.join(pf, 'Claude', 'Claude.exe'),
                os.path.join(pf, 'Claude', 'claude.exe'),
                os.path.join(pf, 'AnthropicClaude', 'claude.exe'),
                os.path.join(pf, 'AnthropicClaude', 'Claude.exe'),
            ]
    return cands


def get_code_exe_candidates():
    cands = []

    # 1) Команда claude в PATH (npm / native установка)
    for name in ('claude.exe', 'claude.cmd', 'claude.ps1', 'claude'):
        try:
            p = shutil.which(name)
        except Exception:
            p = None
        if not p:
            continue
        if p.lower().endswith('.exe'):
            cands.append(p)
        else:
            d = os.path.dirname(p)
            cands.append(os.path.join(d, 'node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe'))

    # 2) Стандартные места установки
    appdata = os.environ.get('APPDATA')
    if appdata:
        cands.append(os.path.join(
            appdata, 'npm', 'node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe'
        ))
    profile = os.environ.get('USERPROFILE')
    if profile:
        cands.append(os.path.join(profile, '.local', 'bin', 'claude.exe'))
        cands.append(os.path.join(profile, '.claude', 'local', 'claude.exe'))
    la = os.environ.get('LOCALAPPDATA')
    if la:
        cands.append(os.path.join(la, 'Programs', 'claude', 'claude.exe'))
        cands.append(os.path.join(la, 'Programs', 'Claude', 'Claude.exe'))

    # 3) Если Claude Code уже запущен — берём путь у процесса
    for p in running_claude_paths():
        low = normalize_path(p)
        if '@anthropic-ai\\claude-code\\' in low or low.endswith('\\.local\\bin\\claude.exe'):
            cands.append(p)

    return cands


def find_target_path(mode):
    candidates = get_desktop_exe_candidates() if mode == 'desktop' else get_code_exe_candidates()
    for c in candidates:
        try:
            if c and os.path.isfile(c):
                return os.path.abspath(c)
        except Exception:
            pass
    return None


def resolve_manual_path(mode):
    title = mode_title(mode)
    print()
    warn('Не удалось найти %s автоматически.' % title)
    if mode == 'desktop':
        print(r'Введите полный путь к файлу Claude.exe (например: C:\Users\...\AppData\Local\AnthropicClaude\claude.exe)')
    else:
        print(r'Введите полный путь к файлу claude.exe (например: C:\Users\...\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe)')
    print('Можно вставить путь в кавычках. Пустой ввод — выход.')

    while True:
        raw = ask('Путь: ')
        if raw is None:
            return None
        p = raw.strip()
        if len(p) > 1 and p.startswith('"') and p.endswith('"'):
            p = p[1:-1]
        if len(p) > 1 and p.startswith("'") and p.endswith("'"):
            p = p[1:-1]
        p = p.strip()
        if not p:
            return None
        p = os.path.expandvars(p)

        if os.path.isdir(p):
            if mode == 'desktop':
                tries = [
                    os.path.join(p, 'app', 'Claude.exe'),
                    os.path.join(p, 'Claude.exe'),
                    os.path.join(p, 'claude.exe'),
                    os.path.join(p, 'app', 'claude.exe'),
                ]
            else:
                tries = [
                    os.path.join(p, 'claude.exe'),
                    os.path.join(p, 'bin', 'claude.exe'),
                    os.path.join(p, 'Claude.exe'),
                    os.path.join(p, 'node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe'),
                ]
            found = next((t for t in tries if os.path.isfile(t)), None)
            if found:
                return os.path.abspath(found)
            bad('В этой папке подходящий файл не найден. Укажите путь к самому файлу (например, claude.exe).')
            continue

        if os.path.isfile(p):
            if mode == 'code' and p.lower().endswith(('.cmd', '.bat', '.ps1')):
                alt = os.path.join(
                    os.path.dirname(p), 'node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe'
                )
                if os.path.isfile(alt):
                    return os.path.abspath(alt)
                bad('Это файл-запускатор, а не сама программа. Нужен claude.exe (обычно ...\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe).')
                continue
            return os.path.abspath(p)

        bad('Файл не найден: ' + p)
        print('Попробуйте ещё раз или нажмите Enter, чтобы выйти.')


# ============================================================
#  Основной сценарий
# ============================================================

def main():
    if sys.stdout.isatty():
        try:
            os.system('cls')
        except Exception:
            pass

    print_header()
    print()
    print('Скрипт следит за VPN и сразу закрывает Claude, если VPN пропал,')
    print('чтобы Claude не успел выйти в интернет с вашим обычным IP.')
    print()

    mode = None
    while mode is None:
        print('Что будем защищать?')
        print('  1 — Claude Desktop')
        print('  2 — Claude Code')
        ans = ask('Введите 1 или 2: ')
        if ans is None:
            return
        ans = ans.strip()
        if ans == '1':
            mode = 'desktop'
        elif ans == '2':
            mode = 'code'
        else:
            bad('Пожалуйста, введите 1 или 2.')

    title = mode_title(mode)
    print()
    print('Ищу %s ...' % title)
    exe = find_target_path(mode)
    if exe:
        ok('Найдено: ' + exe)
    else:
        exe = resolve_manual_path(mode)
        if not exe:
            warn('Путь не указан. Скрипт остановлен.')
            return
        ok('Выбран путь: ' + exe)
    print()

    already = get_claude_processes(mode, exe)
    if already:
        bad('!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!')
        bad('!!! ВНИМАНИЕ: %s уже запущен БЕЗ ЗАЩИТЫ !!!' % title)
        bad('!!! Пока защита не включена, при отключённом VPN аккаунт в опасности. !!!')
        bad('!!! Лучше закройте Claude, включите VPN и запустите защиту заново. !!!')
        bad('!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!')
        print()

    start = None
    while start is None:
        ans = ask('Запустить защиту? (y/n): ')
        if ans is None:
            return
        a = ans.strip().lower()
        if a in ('y', 'yes', 'д', 'да'):
            start = True
        elif a in ('n', 'no', 'н', 'нет'):
            start = False
        else:
            bad('Введите y (да) или n (нет).')
    if not start:
        warn('Защита не запущена. Выход.')
        return

    print()
    out('Защита запускается...', 'cyan')
    print()

    ever_vpn = False
    last_vpn_active = None
    vpn_off_msg_shown = False
    proxy_hint_shown = False
    claude_was_running = False

    while True:
        active, names = get_vpn_status()
        procs = get_claude_processes(mode, exe)
        ts = time.strftime('%H:%M:%S')

        if active:
            if not ever_vpn:
                vpn_names = ', '.join(dict.fromkeys(names))
                ok('[%s] VPN обнаружен: %s' % (ts, vpn_names))
                print()
                if mode == 'desktop':
                    out('Теперь запустите Claude Desktop (VPN уже включён).', 'white')
                else:
                    out('Теперь откройте терминал и запустите Claude Code командой: claude', 'white')
                out('Защита работает: проверка каждые 0,5 секунды. Не закрывайте это окно (можно свернуть).', 'white')
                out('Остановить защиту: нажмите Ctrl+C.', 'gray')
            elif last_vpn_active is False:
                ok('[%s] VPN снова включён. Можно запускать Claude.' % ts)
            ever_vpn = True
            vpn_off_msg_shown = False

            if procs:
                if not claude_was_running:
                    out('[%s] Claude запущен — слежу за VPN.' % ts, 'cyan')
                    claude_was_running = True
            else:
                if claude_was_running:
                    out('[%s] Claude закрыт.' % ts, 'gray')
                claude_was_running = False
            last_vpn_active = True
        else:
            last_vpn_active = False

            if procs:
                killed, remaining = stop_claude_processes(mode, exe)
                bad('')
                bad('[%s] !!! VPN ОТКЛЮЧЁН — %s немедленно закрыт (процессов: %d) !!!' % (ts, title, killed))
                if remaining > 0:
                    bad('!!! Не удалось закрыть все процессы Claude — закройте его вручную прямо сейчас !!!')
                bad('Включите VPN, затем запустите Claude заново.')
                claude_was_running = False
                vpn_off_msg_shown = True
            elif not vpn_off_msg_shown:
                bad('')
                if not ever_vpn:
                    bad('[%s] VPN не обнаружен. Включите VPN (Happ / Hiddify / Incy или VPN Windows) — скрипт ждёт.' % ts)
                else:
                    bad('[%s] VPN отключён. Пока VPN нет, Claude запускать нельзя — скрипт закроет его сразу.' % ts)
                if not proxy_hint_shown and is_local_proxy_enabled():
                    warn('Внимание: включён системный прокси. Если VPN-клиент работает в режиме «прокси», а не «VPN/TUN», скрипт его не увидит. Включите в клиенте режим VPN (TUN).')
                    proxy_hint_shown = True
                vpn_off_msg_shown = True

        time.sleep(0.5)


def run():
    setup_console()
    try:
        main()
    except KeyboardInterrupt:
        print()
        out('Защита остановлена.', 'yellow')
    except Exception as exc:
        print()
        bad('Ошибка: %s' % exc)
    finally:
        print_footer()


if __name__ == '__main__':
    run()
