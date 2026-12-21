"""Public paper metadata for the viewer. No account or arbitrary URL input."""
import fcntl
import http.client
import json
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree


def fetch(host, route, params):
    # A fixed HTTPS origin, no cookies, redirects, proxy or credential lookup.
    connection = http.client.HTTPSConnection(host, timeout=16)
    try:
        connection.request('GET', route + '?' + urlencode(params),
                           headers={'User-Agent': 'PiViewerPaperSearch/1.0'})
        response = connection.getresponse()
        if response.status == 429:
            raise SystemExit(8)
        if response.status != 200:
            raise ValueError('Paper metadata unavailable')
        data = response.read(1024**2 + 1)
        if len(data) > 1024**2:
            raise ValueError('Oversized response')
        return data
    finally:
        connection.close()


def clean(text, limit):
    return ' '.join((text or '').split())[:limit]


def arxiv(query):
    # One connection at a time across an account's web and Study processes.
    # Only a timestamp is persisted. No query or answer is written to disk.
    gate = Path.cwd()/'.arxiv-rate'
    with os.fdopen(os.open(gate, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+b') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(8)
        previous = lock.read(32)
        if previous:
            time.sleep(max(0, min(3.1, float(previous) + 3.1 - time.time())))
        lock.seek(0)
        lock.write(str(time.time()).encode())
        lock.truncate()
        lock.flush()
        data = fetch('export.arxiv.org', '/api/query',
                     dict(search_query='all:' + query, start=0, max_results=5))
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('Unexpected XML declaration')
    feed = ElementTree.fromstring(data)
    for entry in feed.findall('{http://www.w3.org/2005/Atom}entry')[:5]:
        identifier = urlsplit(entry.findtext('{*}id') or '')
        if identifier.hostname != 'arxiv.org' or not identifier.path.startswith('/abs/'):
            continue
        names = [clean(a.findtext('{*}name'), 100) for a in entry.findall('{*}author')[:4]]
        yield dict(title=clean(entry.findtext('{*}title'), 500),
                   url='https://arxiv.org' + identifier.path, authors=names,
                   published=clean(entry.findtext('{*}published'), 10),
                   text=clean(entry.findtext('{*}summary'), 2200))


def openalex(query):
    data = fetch('api.openalex.org', '/works', {
        'search': query, 'per_page': 5,
        'select': 'id,doi,title,publication_year,cited_by_count,primary_location',
    })
    for work in json.loads(data)['results'][:5]:
        url = work.get('doi') or work.get('id') or ''
        if not url.startswith(('https://doi.org/', 'https://openalex.org/')):
            continue
        location = work.get('primary_location') or {}
        yield dict(title=clean(work.get('title'), 500), url=url[:1000],
                   year=work.get('publication_year'), citations=work.get('cited_by_count'),
                   journal=clean((location.get('source') or {}).get('display_name'), 200))


def main():
    request = json.loads(sys.stdin.buffer.read(16384))
    query = request['query'].strip()
    if set(request) != {'query', 'name'} or not 0 < len(query) <= 800 or not query.isprintable():
        raise ValueError('Invalid paper query')
    search = {'arxiv_search': arxiv, 'openalex_search': openalex}[request['name']]
    print(json.dumps(list(search(query)), ensure_ascii=True))


if __name__ == '__main__':
    try:
        main()
    except TimeoutError:
        raise SystemExit(4)
    except Exception:
        raise SystemExit(2)
