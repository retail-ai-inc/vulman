import hashlib
import io
import json
import plistlib
import stat
import struct
import tarfile
from urllib.parse import parse_qs, urlsplit
import zipfile

import publish_release
import release

COMMIT = 'a' * 40

TAG = 'v1.3.0'

REPOSITORY = 'example/vulman'

def binary(platform, arch, tag=TAG):
    data = bytearray(256)
    if platform == 'linux':
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', data, 18, {'amd64': 62, 'arm64': 183}[arch])
    elif platform == 'windows':
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 60, 80)
        data[80:84] = b'PE\0\0'
        struct.pack_into('<H', data, 84, {'amd64': 0x8664, 'arm64': 0xAA64}[arch])
    else:
        data[:4] = b'\xca\xfe\xba\xbe'
        struct.pack_into('>I', data, 4, 2)
        struct.pack_into('>I', data, 8, 0x01000007)
        struct.pack_into('>I', data, 28, 0x0100000C)
    return bytes(data) + f'<small>{tag}</small>'.encode()

def archive(directory, platform, arch, tag=TAG, commit=COMMIT, omit=None, executable=True):
    path = directory / release.archive_name(tag, platform, arch)
    prefix = path.name.removesuffix('.tar.gz').removesuffix('.zip') + '/'
    files = {name: b'fixture' for name in release.expected_files(platform)}
    files['BUILD-INFO.json'] = json.dumps({'version': tag, 'source_commit': commit, 'os': platform, 'architecture': arch}).encode()
    for name in release.executable_files(platform):
        files[name] = binary(platform, arch, tag)
    if platform == 'macos':
        files['Vulman.app/Contents/Info.plist'] = plistlib.dumps({'CFBundleShortVersionString': release.version(tag)[0]})
    files.pop(omit, None)

    if platform == 'linux':
        with tarfile.open(path, 'w:gz') as package:
            for name, data in files.items():
                item = tarfile.TarInfo(prefix + name)
                item.size = len(data)
                item.mode = 0o755 if executable and name in release.executable_files(platform) else 0o644
                package.addfile(item, io.BytesIO(data))
    else:
        with zipfile.ZipFile(path, 'w') as package:
            for name, data in files.items():
                item = zipfile.ZipInfo(prefix + name)
                item.external_attr = (stat.S_IFREG | (0o755 if executable and name in release.executable_files(platform) else 0o644)) << 16
                package.writestr(item, data)
    return path

class FakeGitHub:
    def __init__(self, tag=TAG):
        self.tag = tag
        self.commit = COMMIT
        self.current = None
        self.assets = {}
        self.calls = []
        self.fail_name = None
        self.bad_digest = False
        self.next_asset_id = 1

    def request(self, method, path, data=None, **options):
        self.calls.append((method, path, data))
        if path.startswith('/git/ref/tags/'):
            return {'object': {'type': 'commit', 'sha': self.commit}}
        if path.startswith('/releases/tags/'):
            if self.current is None or self.current['draft']:
                raise publish_release.APIError(404)
            return dict(self.current)
        if path.startswith('/releases?'):
            return [dict(self.current)] if self.current else []
        if path == '/releases/generate-notes':
            return {'body': 'Existing changelog'}
        if path == '/releases' and method == 'POST':
            self.current = dict(data, id=7, html_url='https://github.com/example/vulman/releases/tag/' + self.tag)
            return dict(self.current)
        if path.startswith('/releases/7/assets?') and method == 'GET':
            page = int(parse_qs(urlsplit(path).query)['page'][0])
            return list(self.assets.values())[(page - 1) * 100:page * 100]
        if path.startswith('/releases/7/assets?') and method == 'POST':
            name = parse_qs(urlsplit(path).query)['name'][0]
            if name == self.fail_name:
                raise publish_release.APIError(502)
            asset = {'id': self.next_asset_id, 'name': name, 'state': 'uploaded', 'size': len(data),
                     'digest': 'sha256:' + ('0' * 64 if self.bad_digest else hashlib.sha256(data).hexdigest())}
            self.next_asset_id += 1
            self.assets[name] = asset
            return asset
        if path.startswith('/releases/assets/') and method == 'DELETE':
            identifier = int(path.rsplit('/', 1)[1])
            self.assets = {name: asset for name, asset in self.assets.items() if asset['id'] != identifier}
            return None
        if path == '/releases/7' and method == 'PATCH':
            if data.get('draft') is False:
                assert len(self.assets) >= 6, 'Publication happened before every asset was uploaded.'
            self.current.update(data)
            return dict(self.current)
        if path == '/releases/7' and method == 'GET':
            return dict(self.current)
        raise AssertionError((method, path, options))
