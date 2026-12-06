"""Propose README links only for a complete, verified, published stable release."""

import argparse
import base64
import binascii
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

import publish_release
import release

START = '<!-- vulman-downloads-start -->'
END = '<!-- vulman-downloads-end -->'


def published_assets(client, tag, commit):
    publish_release.check_tag(client, tag, commit)
    current = publish_release.find_release(client, tag)
    if not current or current.get('draft') is not False or current.get('tag_name') != tag or current.get('prerelease'):
        raise ValueError('README links require a published stable release.')
    return publish_release.list_assets(client, current['id'])


def download_url(asset, tag, repository, name):
    expected = f'https://github.com/{repository}/releases/download/{quote(tag, safe="")}/{quote(name, safe="")}'
    if asset.get('state') != 'uploaded' or asset.get('browser_download_url') != expected:
        raise ValueError('Published asset name, state, or URL does not match: ' + name)
    return expected


def retrieve_published(client, tag, commit, repository, directory):
    """README-only recovery verifies actual published bytes, not rebuilt ones."""
    release.version(tag)
    release.check_repository(repository)
    assets = published_assets(client, tag, commit)
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError('Published-download verification requires an empty directory.')
    names = [release.archive_name(tag, platform, arch) for platform, arch in release.TARGETS] + ['SHA256SUMS']
    for name in names:
        asset = assets.get(name, {})
        url = download_url(asset, tag, repository, name)
        limit = 4096 if name == 'SHA256SUMS' else 512 << 20
        size = asset.get('size')
        if not isinstance(size, int) or not 0 < size <= limit or not re.fullmatch(r'sha256:[0-9a-f]{64}', asset.get('digest', '')):
            raise ValueError('Published asset has an invalid size or digest: ' + name)
        digest, length = hashlib.sha256(), 0
        # A failed read leaves no partial file under a release asset's name.
        with tempfile.NamedTemporaryFile(dir=directory, prefix='.download-') as temporary:
            request = Request(url, headers={'User-Agent': 'Vulman-release-workflow'})
            with build_opener(DownloadRedirect()).open(request, timeout=30) as response:
                if response.status != 200:
                    raise ValueError('A published asset could not be downloaded.')
                while chunk := response.read(1 << 20):
                    length += len(chunk)
                    if length > size:
                        raise ValueError('Published download exceeds its verified size.')
                    digest.update(chunk)
                    temporary.write(chunk)
            if length != size or 'sha256:' + digest.hexdigest() != asset['digest']:
                raise ValueError('Published download bytes do not match their SHA-256 digest.')
            temporary.flush()
            # Publish the fully verified file atomically, without replacing
            # an existing destination. Both names are on the same filesystem.
            os.link(temporary.name, directory / name)
    expected = {}
    for line in (directory / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^/\\]+)', line)
        if not match or match[2] in expected:
            raise ValueError('Published SHA256SUMS is invalid.')
        expected[match[2]] = match[1]
    paths = release.release_assets(tag, commit, directory)
    if set(expected) != {path.name for path in paths}:
        raise ValueError('Published SHA256SUMS must cover exactly five archives.')
    for path in paths:
        with path.open('rb') as downloaded:
            if hashlib.file_digest(downloaded, 'sha256').hexdigest() != expected[path.name]:
                raise ValueError('An archive does not match published SHA256SUMS.')
    publish_release.check_tag(client, tag, commit)


class DownloadRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != 'https' or not (url.hostname == 'github.com' or (url.hostname or '').endswith('.githubusercontent.com')):
            raise ValueError('A release download redirected outside GitHub HTTPS hosts.')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_available(url):
    # No Authorization header is sent to download/CDN hosts. HEAD checks do not
    # download archives or expose signed redirect URLs in workflow logs.
    for attempt in range(3):
        try:
            request = Request(url, method='HEAD', headers={'User-Agent': 'Vulman-release-workflow'})
            with build_opener(DownloadRedirect()).open(request, timeout=15) as response:
                if response.status == 200:
                    return
        except (HTTPError, URLError, TimeoutError):
            pass
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise ValueError('A published download is not reachable; README was not updated.')


def verify_published(client, tag, commit, repository, directory, check_url):
    paths = release.checksums(tag, commit, directory)
    assets = published_assets(client, tag, commit)
    for path in paths:
        asset = assets.get(path.name, {})
        expected_url = download_url(asset, tag, repository, path.name)
        if not publish_release.asset_matches(asset, path.read_bytes()):
            raise ValueError('Published asset name, size, digest, or download URL does not match: ' + path.name)
        check_url(expected_url)
    publish_release.check_tag(client, tag, commit)


def download_section(tag, repository):
    release.version(tag)
    release.check_repository(repository)
    base = f'https://github.com/{repository}/releases/download/{quote(tag, safe="")}/'
    link = lambda platform, arch, label: f'[{label}]({base}{quote(release.archive_name(tag, platform, arch), safe="")})'
    return f'''{START}
<!-- vulman-downloads-version: {tag} -->
Download **{tag}**, extract the archive, and launch Vulman. No Go installation or compilation is required.

| Platform | Download | Start |
| --- | --- | --- |
| macOS | {link('macos', 'universal', 'Universal ZIP — Apple Silicon + Intel')} | Drag `Vulman.app` into Applications and open it. |
| Windows | {link('windows', 'amd64', 'x64')} · {link('windows', 'arm64', 'ARM64')} | Open `Vulman.exe`. |
| Linux | {link('linux', 'amd64', 'x64')} · {link('linux', 'arm64', 'ARM64')} | Run `./vulman` from the extracted folder. |

Requires macOS 13+, WebView2 Runtime on Windows, or GTK4 and WebKitGTK 6.0 on Linux. See the [release notes](https://github.com/{repository}/releases/tag/{quote(tag, safe="")}) and [SHA-256 checksums]({base}SHA256SUMS).
{END}'''


def replace_downloads(text, tag, repository):
    heading = '## Download\n'
    if text.count(heading) != 1:
        raise ValueError('README must have exactly one Download section.')
    start = text.index(heading) + len(heading)
    end = text.find('\n## ', start)
    end = len(text) if end < 0 else end
    section = text[start:end]
    versions = re.findall(r'<!-- vulman-downloads-version: (v[^\s]+) -->', section)
    if len(versions) > 1:
        raise ValueError('README has conflicting verified-download versions.')
    if versions and tuple(map(int, release.version(versions[0])[0].split('.'))) > tuple(map(int, release.version(tag)[0].split('.'))):
        return text  # Recovering an older release must not downgrade downloads.
    block = download_section(tag, repository)
    if START in text or END in text:
        if text.count(START) != 1 or text.count(END) != 1 or START not in section or END not in section or section.index(START) > section.index(END):
            raise ValueError('README download markers are invalid; no content was changed.')
        section = section[:section.index(START)] + block + section[section.index(END) + len(END):]
    else:
        section = '\n' + block + '\n'
    return text[:start] + section + text[end:]


def readme(client, ref):
    record = client.request('GET', '/contents/README.md?' + urlencode({'ref': ref}))
    if record.get('type') != 'file' or record.get('encoding') != 'base64' or record.get('size', 0) > 2 << 20:
        raise ValueError('README contents could not be read safely.')
    try:
        return record, base64.b64decode(''.join(record['content'].split()), validate=True).decode('utf-8')
    except (KeyError, ValueError, UnicodeError, binascii.Error):
        raise ValueError('README must be valid UTF-8 text.') from None


def update(client, tag, commit, repository, directory, check_url=download_available):
    release.check_repository(repository)
    if release.version(tag)[1]:
        print('Prerelease: stable README downloads were left unchanged.')
        return None
    verify_published(client, tag, commit, repository, directory, check_url)
    repo = client.request('GET', '/')
    default = repo['default_branch']
    _, original = readme(client, default)
    if replace_downloads(original, tag, repository) == original:
        print('README already contains these or newer verified downloads.')
        return None
    # A deterministic branch makes publication/README recovery idempotent. No
    # default-branch writes, force pushes, tag moves, or auto-merges are used.
    branch = 'codex/release-downloads-' + tag
    ref_path = '/git/ref/heads/' + quote(branch, safe='')
    try:
        client.request('GET', ref_path)
    except publish_release.APIError as error:
        if error.status != 404:
            raise
        head = client.request('GET', '/git/ref/heads/' + quote(default, safe=''))['object']
        if head.get('type') != 'commit':
            raise ValueError('The default branch does not resolve to a commit.')
        client.request('POST', '/git/refs', {'ref': 'refs/heads/' + branch, 'sha': release.source_commit(head['sha'])})
    record, original = readme(client, branch)
    updated = replace_downloads(original, tag, repository)
    if updated != original:
        client.request('PUT', '/contents/README.md', {
            'message': 'docs: update verified downloads for ' + tag, 'branch': branch,
            'sha': record['sha'], 'content': base64.b64encode(updated.encode()).decode(),
        })
    query = urlencode({'state': 'open', 'head': repository.split('/')[0] + ':' + branch, 'base': default})
    existing = client.request('GET', '/pulls?' + query)
    if existing:
        print('README update PR: ' + existing[0]['html_url'])
        return existing[0]
    try:
        result = client.request('POST', '/pulls', {
            'title': 'docs: update verified downloads for ' + tag, 'head': branch, 'base': default,
            'body': f'Update only the managed README download section for {tag}.\n\nAll five platform archives and SHA256SUMS are published; uploaded sizes and SHA-256 digests match the verified packages, and all six download URLs are reachable. Source commit: `{commit}`.\n\nMerge this PR to activate the README links.',
        })
    except publish_release.APIError as error:
        if error.status == 403:
            raise ValueError('Release assets are verified, but GitHub refused to create the README PR. Allow GitHub Actions to create pull requests in Settings → Actions → General, then rerun README-only recovery.') from None
        raise
    print('README update PR: ' + result['html_url'])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--directory', type=Path, default=release.ROOT / 'dist/release')
    parser.add_argument('--download-published', action='store_true', help='Verify published packages directly for README-only recovery.')
    args = parser.parse_args()
    client = publish_release.GitHub(args.repository, os.environ.get('GITHUB_TOKEN', ''))
    if args.download_published and not release.version(args.tag)[1]:
        retrieve_published(client, args.tag, release.source_commit(args.commit), args.repository, args.directory)
    update(client, args.tag, release.source_commit(args.commit), args.repository, args.directory)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, publish_release.APIError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
