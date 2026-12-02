import datetime, re
A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
SYS = '11111111111111111111111111111111'
SQUADS = 'SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf'


def b58d(s):
    n = 0
    for c in s:
        n = n * 58 + A.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b'\0' * (len(s) - len(s.lstrip('1'))) + b


def b58e(b):
    n = int.from_bytes(b, 'big')
    o = ''
    while n:
        n, r = divmod(n, 58)
        o = A[r] + o
    return '1' * (len(b) - len(b.lstrip(b'\0'))) + o


def utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%m-%d %H:%M:%S')


def utc_full(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def mask_urls(s):
    """Server/network messages may echo the RPC URL (API key): never print or store one."""
    return re.sub(r'https?://\S+', '<url>', str(s))
