import contextlib
import hashlib
import io
import json
from pathlib import Path
import plistlib
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
import zipfile

import publish_release
import release
from .fixtures import archive, binary, FakeGitHub, COMMIT, TAG, REPOSITORY


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def all_archives(self, tag=TAG):
        for platform, arch in release.TARGETS:
            archive(self.directory, platform, arch, tag)

    def publish(self, client, tag=TAG):
        with contextlib.redirect_stdout(io.StringIO()):
            return publish_release.publish(client, tag, COMMIT, REPOSITORY, self.directory)

    def test_semver_and_prerelease_validation(self):
        self.assertEqual(release.version('v1.3.0'), ('1.3.0', False))
        self.assertEqual(release.version('v1.3.0-rc.1+build.2'), ('1.3.0', True))
        for tag in ['latest', '1.3.0', 'v01.3.0', 'v1.3', 'v1.3.0/../../data', 'v1.3.0-rc..1', 'v1.3.0-01', 'v1.3.0+.', 'v1.3.0\necho unsafe']:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.version(tag)

    def test_tag_must_match_ui_and_macos_metadata(self):
        root = self.directory
        (root / 'cmd/vulman/ui').mkdir(parents=True)
        (root / 'packaging/macos').mkdir(parents=True)
        ui = root / 'cmd/vulman/ui/index.html'
        plist = root / 'packaging/macos/Info.plist'
        ui.write_text('<button id="help-button"><span>About</span><small>v1.3.0-rc.1</small></button>')
        plist.write_bytes(plistlib.dumps({'CFBundleShortVersionString': '1.3.0'}))
        (root / 'go.mod').write_text('module example\n\ngo 1.27.3\n')
        self.assertEqual(release.validate('v1.3.0-rc.1', root), '1.27.x')
        with self.assertRaisesRegex(ValueError, 'UI version'):
            release.validate(TAG, root)
        ui.write_text('<button id="help-button"><small>v1.3.0</small></button>')
        plist.write_bytes(plistlib.dumps({'CFBundleShortVersionString': '1.2.0'}))
        with self.assertRaisesRegex(ValueError, 'CFBundleShortVersionString'):
            release.validate(TAG, root)

    def test_all_five_formats_and_checksum_manifest(self):
        self.all_archives()
        paths = release.checksums(TAG, COMMIT, self.directory)
        self.assertEqual(len(paths), 6)
        manifest = (self.directory / 'SHA256SUMS').read_text().splitlines()
        self.assertEqual(len(manifest), 5)
        for line in manifest:
            checksum, name = line.split('  ')
            self.assertEqual(checksum, hashlib.sha256((self.directory / name).read_bytes()).hexdigest())

    def test_missing_platform_prevents_remote_mutations(self):
        archive(self.directory, 'windows', 'amd64')
        client = FakeGitHub()
        with self.assertRaisesRegex(ValueError, 'five platform'):
            self.publish(client)
        self.assertEqual(client.calls, [])

    def test_wrong_build_commit_missing_files_and_permissions_are_rejected(self):
        for options in [{'commit': 'b' * 40}, {'omit': 'README.txt'}, {'executable': False}]:
            path = archive(self.directory, 'windows', 'arm64', **options)
            with self.subTest(options=options), self.assertRaises(ValueError):
                release.verify_archive(path, TAG, COMMIT, 'windows', 'arm64')

    def test_wrong_architecture_and_version_are_rejected(self):
        for platform, arch in release.TARGETS:
            if platform != 'macos':
                with self.assertRaises(ValueError):
                    release.check_binary(binary(platform, arch), platform, 'arm64' if arch == 'amd64' else 'amd64')
        path = archive(self.directory, 'windows', 'amd64')
        prefix = path.name.removesuffix('.zip')
        with zipfile.ZipFile(path) as package:
            files = {item.filename: (item, package.read(item)) for item in package.infolist()}
        with zipfile.ZipFile(path, 'w') as package:
            for name, (item, data) in files.items():
                package.writestr(item, binary('windows', 'amd64', 'v0.0.0') if name == prefix + '/Vulman.exe' else data)
        with self.assertRaisesRegex(ValueError, 'wrong application version'):
            release.verify_archive(path, TAG, COMMIT, 'windows', 'amd64')

    def test_archive_paths_and_links_are_not_accepted(self):
        for name, mode in [('../outside', stat.S_IFREG), ('../outside/', stat.S_IFDIR), ('link', stat.S_IFLNK)]:
            path = archive(self.directory, 'windows', 'amd64')
            with zipfile.ZipFile(path, 'a') as package:
                item = zipfile.ZipInfo(name)
                item.external_attr = (mode | 0o755) << 16
                package.writestr(item, 'not an allowed release file')
            with self.subTest(name=name), self.assertRaises(ValueError):
                release.verify_archive(path, TAG, COMMIT, 'windows', 'amd64')

    def test_new_release_is_draft_until_all_checksums_are_verified(self):
        self.all_archives()
        client = FakeGitHub()
        result = self.publish(client)
        creation = next(data for method, path, data in client.calls if method == 'POST' and path == '/releases')
        self.assertTrue(creation['draft'])
        self.assertFalse(result['draft'])
        self.assertEqual(len(client.assets), 6)
        self.assertEqual(result['make_latest'], 'legacy')
        self.assertIn('Existing changelog', result['body'])

    def test_failed_upload_keeps_draft_and_rerun_finishes_without_duplicates(self):
        self.all_archives()
        client = FakeGitHub()
        client.fail_name = release.archive_name(TAG, 'windows', 'arm64')
        with self.assertRaises(publish_release.APIError):
            self.publish(client)
        self.assertTrue(client.current['draft'])
        uploaded = dict(client.assets)
        client.fail_name = None
        self.publish(client)
        for name, original in uploaded.items():
            self.assertEqual(client.assets[name], original)
        self.assertEqual(sum(method == 'POST' and path == '/releases' for method, path, _ in client.calls), 1)
        before = len(client.calls)
        self.publish(client)
        self.assertTrue(all(method == 'GET' for method, _, _ in client.calls[before:]))

    def test_unpublished_partial_asset_can_be_replaced_but_public_asset_cannot(self):
        self.all_archives()
        client = FakeGitHub()
        self.publish(client)
        damaged = next(iter(client.assets.values()))
        damaged['digest'] = 'sha256:' + '0' * 64
        before = len(client.calls)
        with self.assertRaisesRegex(ValueError, 'not overwritten'):
            self.publish(client)
        self.assertTrue(all(method == 'GET' for method, _, _ in client.calls[before:]))
        client.current['draft'] = True
        self.publish(client)
        self.assertTrue(any(method == 'DELETE' for method, _, _ in client.calls))
        self.assertFalse(client.current['draft'])

    def test_remote_tag_move_prevents_release_creation(self):
        self.all_archives()
        client = FakeGitHub()
        client.commit = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'remote tag'):
            self.publish(client)
        self.assertIsNone(client.current)

    def test_tag_move_during_upload_leaves_the_release_as_a_draft(self):
        self.all_archives()
        client = FakeGitHub()
        original = client.request
        tag_reads = 0
        def request(method, path, *args, **options):
            nonlocal tag_reads
            if path.startswith('/git/ref/tags/'):
                tag_reads += 1
                if tag_reads > 1:
                    client.commit = 'b' * 40
            return original(method, path, *args, **options)
        client.request = request
        with self.assertRaisesRegex(ValueError, 'remote tag'):
            self.publish(client)
        self.assertTrue(client.current['draft'])

    def test_permission_errors_are_not_mistaken_for_a_missing_release(self):
        self.all_archives()
        client = FakeGitHub()
        original = client.request
        def request(method, path, *args, **options):
            if path.startswith('/releases/tags/'):
                raise publish_release.APIError(403)
            return original(method, path, *args, **options)
        client.request = request
        with self.assertRaises(publish_release.APIError):
            self.publish(client)
        self.assertIsNone(client.current)
        self.assertTrue(all(method == 'GET' for method, _, _ in client.calls))

    def test_digest_mismatch_never_publishes(self):
        self.all_archives()
        client = FakeGitHub()
        client.bad_digest = True
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.publish(client)
        self.assertTrue(client.current['draft'])

    def test_prerelease_is_not_marked_latest(self):
        tag = 'v1.3.0-rc.1'
        self.all_archives(tag)
        result = self.publish(FakeGitHub(tag), tag)
        self.assertTrue(result['prerelease'])
        self.assertEqual(result['make_latest'], 'false')

    def test_asset_pagination_and_existing_release_notes_are_preserved(self):
        self.all_archives()
        client = FakeGitHub()
        self.publish(client)
        client.current['body'] = 'Release notes edited by the maintainer'
        for index in range(101):
            client.assets['other-' + str(index)] = {'id': 1000 + index, 'name': 'other-' + str(index)}
        result = self.publish(client)
        self.assertIn('Release notes edited by the maintainer', result['body'])
        self.assertTrue(any('page=2' in path for _, path, _ in client.calls))

    def test_annotated_tag_resolves_to_the_verified_commit(self):
        client = FakeGitHub()
        original = client.request
        def request(method, path, *args, **options):
            if path.startswith('/git/ref/tags/'):
                return {'object': {'type': 'tag', 'sha': 'b' * 40}}
            if path.startswith('/git/tags/'):
                return {'object': {'type': 'commit', 'sha': COMMIT}}
            return original(method, path, *args, **options)
        client.request = request
        publish_release.check_tag(client, TAG, COMMIT)

    def test_notes_and_authenticated_requests_validate_the_repository(self):
        for repository in ['../other/repository', 'owner/..', './repo', 'owner/repo\nAuthorization: value', 'https://example.com/owner/repo']:
            with self.assertRaises(ValueError):
                publish_release.GitHub(repository, 'fixture')
        client = publish_release.GitHub(REPOSITORY, 'fixture')
        with self.assertRaises(ValueError):
            client.request('GET', 'https://example.com/')
        self.assertIsNone(publish_release.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.com/'))

    def test_repository_metadata_uses_canonical_url_without_trailing_slash(self):
        class Response(io.BytesIO):
            status = 200
        with patch.object(publish_release, 'build_opener') as opener:
            opener.return_value.open.return_value = Response(b'{"default_branch":"main"}')
            client = publish_release.GitHub(REPOSITORY, 'fixture')
            self.assertEqual(client.request('GET', '/'), {'default_branch': 'main'})
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, 'https://api.github.com/repos/' + REPOSITORY)
            self.assertEqual(request.method, 'GET')

    def test_api_errors_identify_endpoint_without_credentials_or_query_strings(self):
        with patch.object(publish_release, 'build_opener') as opener:
            opener.return_value.open.side_effect = HTTPError('https://api.github.com', 404, 'Not found', {}, None)
            client = publish_release.GitHub(REPOSITORY, 'secret-fixture')
            with self.assertRaises(publish_release.APIError) as failure:
                client.request('GET', '/contents/README.md?ref=private-query')
            self.assertIn('GET /contents/README.md', str(failure.exception))
            self.assertNotIn('secret-fixture', str(failure.exception))
            self.assertNotIn('private-query', str(failure.exception))


if __name__ == '__main__':
    unittest.main()
