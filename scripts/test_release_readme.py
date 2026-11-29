import base64
import contextlib
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, unquote, urlsplit

import publish_release
import release
import update_release_readme as readme
from test_release import archive, FakeGitHub, COMMIT, TAG, REPOSITORY

ORIGINAL = '# Vulman\n\nIntro unchanged.\n\n## Download\n\nOld download links.\n\n## Build from source\n\nBuild instructions unchanged.\n'


class ReadmeGitHub(FakeGitHub):
    def __init__(self):
        super().__init__()
        self.readmes = {'main': ORIGINAL}
        self.prs = []
        self.conflict = False

    def request(self, method, path, data=None, **options):
        if path == '/':
            self.calls.append((method, path, data))
            return {'default_branch': 'main'}
        if path.startswith('/git/ref/heads/'):
            self.calls.append((method, path, data))
            branch = unquote(path.removeprefix('/git/ref/heads/'))
            if branch not in self.readmes:
                raise publish_release.APIError(404)
            return {'object': {'type': 'commit', 'sha': COMMIT}}
        if path == '/git/refs' and method == 'POST':
            self.calls.append((method, path, data))
            self.readmes[data['ref'].removeprefix('refs/heads/')] = self.readmes['main']
            return {}
        if path.startswith('/contents/README.md'):
            self.calls.append((method, path, data))
            if method == 'GET':
                branch = parse_qs(urlsplit(path).query)['ref'][0]
                content = self.readmes[branch].encode()
                return {'type': 'file', 'encoding': 'base64', 'size': len(content), 'sha': hashlib.sha1(content).hexdigest(), 'content': base64.b64encode(content).decode()}
            if method == 'PUT':
                content = self.readmes[data['branch']].encode()
                if self.conflict or data['sha'] != hashlib.sha1(content).hexdigest():
                    raise publish_release.APIError(409)
                self.readmes[data['branch']] = base64.b64decode(data['content']).decode()
                return {}
        if path.startswith('/pulls'):
            self.calls.append((method, path, data))
            if method == 'GET':
                return self.prs
            result = {'html_url': 'https://github.com/example/vulman/pull/1', **data}
            self.prs.append(result)
            return result
        return super().request(method, path, data, **options)


class ReleaseReadmeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        for platform, arch in release.TARGETS:
            archive(self.directory, platform, arch)
        self.client = ReadmeGitHub()
        with contextlib.redirect_stdout(io.StringIO()):
            publish_release.publish(self.client, TAG, COMMIT, REPOSITORY, self.directory)
        for asset in self.client.assets.values():
            asset['browser_download_url'] = f'https://github.com/{REPOSITORY}/releases/download/{TAG}/' + quote(asset['name'], safe='')
        self.client.calls.clear()
        self.checked = []

    def check_url(self, url):
        self.checked.append(url)
        self.client.calls.append(('HEAD', url, None))

    def update(self, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return readme.update(self.client, TAG, COMMIT, REPOSITORY, self.directory, kwargs.get('check_url', self.check_url))

    def assert_no_writes(self):
        self.assertTrue(all(method in {'GET', 'HEAD'} for method, _, _ in self.client.calls))
        self.assertEqual(self.client.readmes['main'], ORIGINAL)

    def test_all_six_published_downloads_are_verified_before_creating_readme_pr(self):
        result = self.update()
        self.assertEqual(len(self.checked), 6)
        mutation = next(i for i, (method, _, _) in enumerate(self.client.calls) if method not in {'GET', 'HEAD'})
        self.assertEqual(sum(method == 'HEAD' for method, _, _ in self.client.calls[:mutation]), 6)
        branch = result['head']
        updated = self.client.readmes[branch]
        self.assertIn('vulman-downloads-version: ' + TAG, updated)
        self.assertIn('Intro unchanged.', updated)
        self.assertTrue(updated.endswith('## Build from source\n\nBuild instructions unchanged.\n'))
        self.assertEqual(self.client.readmes['main'], ORIGINAL)
        self.assertEqual(result['base'], 'main')
        for url in self.checked:
            self.assertIn(url, updated)

    def test_rerun_reuses_branch_and_pr_without_duplicate_commits(self):
        first = self.update()
        self.client.calls.clear()
        self.assertEqual(self.update(), first)
        self.assert_no_writes()
        self.assertEqual(len(self.client.prs), 1)

    def test_draft_missing_asset_bad_digest_or_foreign_url_never_changes_readme(self):
        asset = next(iter(self.client.assets.values()))
        for key, value in [('draft', True), ('digest', 'sha256:' + '0' * 64), ('browser_download_url', 'https://example.invalid/archive')]:
            record = self.client.current if key == 'draft' else asset
            original = record[key]
            record[key] = value
            self.client.calls.clear()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.update()
            self.assert_no_writes()
            record[key] = original
        self.client.assets.pop(asset['name'])
        with self.assertRaises(ValueError):
            self.update()
        self.assert_no_writes()

    def test_unreachable_download_and_moved_tag_prevent_readme_writes(self):
        def fail(url):
            raise ValueError('Not reachable')
        with self.assertRaisesRegex(ValueError, 'Not reachable'):
            self.update(check_url=fail)
        self.assert_no_writes()
        self.client.commit = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'remote tag'):
            self.update()
        self.assert_no_writes()

    def test_tag_move_after_url_checks_prevents_branch_creation(self):
        def move(url):
            self.client.commit = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'remote tag'):
            self.update(check_url=move)
        self.assert_no_writes()

    def test_prereleases_never_replace_stable_downloads(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = readme.update(self.client, 'v2.0.0-rc.1', COMMIT, REPOSITORY, self.directory, self.check_url)
        self.assertIsNone(result)
        self.assertEqual(self.client.calls, [])

    def test_existing_newer_or_identical_verified_readme_is_not_downgraded(self):
        for tag in [TAG, 'v99.0.0']:
            self.client.readmes['main'] = readme.replace_downloads(ORIGINAL, tag, REPOSITORY)
            self.client.calls.clear()
            self.assertIsNone(self.update())
            self.assertTrue(all(method in {'GET', 'HEAD'} for method, _, _ in self.client.calls))

    def test_branch_edits_outside_download_block_are_preserved(self):
        result = self.update()
        branch = result['head']
        self.client.readmes[branch] = self.client.readmes[branch].replace('Intro unchanged.', 'Maintainer edit.')
        self.update()
        self.assertIn('Maintainer edit.', self.client.readmes[branch])

    def test_conflicting_readme_write_stops_without_opening_a_pr(self):
        self.client.conflict = True
        with self.assertRaises(publish_release.APIError):
            self.update()
        self.assertEqual(self.client.prs, [])
        self.assertEqual(self.client.readmes['main'], ORIGINAL)
        self.client.conflict = False
        self.assertIsNotNone(self.update())

    def test_disabled_bot_prs_have_actionable_error_and_can_resume_without_duplicate_commit(self):
        original = self.client.request
        def denied(method, path, *args, **options):
            if method == 'POST' and path == '/pulls':
                raise publish_release.APIError(403)
            return original(method, path, *args, **options)
        self.client.request = denied
        with self.assertRaisesRegex(ValueError, 'Settings → Actions → General'):
            self.update()
        self.assertEqual(self.client.readmes['main'], ORIGINAL)
        self.client.request = original
        self.client.calls.clear()
        self.assertIsNotNone(self.update())
        self.assertFalse(any(method == 'PUT' for method, _, _ in self.client.calls))

    def test_managed_replacement_preserves_other_content_and_rejects_broken_markers(self):
        updated = readme.replace_downloads(ORIGINAL, TAG, REPOSITORY)
        self.assertEqual(readme.replace_downloads(updated, TAG, REPOSITORY), updated)
        for text in [updated.replace(readme.END, ''), updated + '\n' + readme.START, updated.replace('## Download', '## Other')]:
            with self.assertRaises(ValueError):
                readme.replace_downloads(text, TAG, REPOSITORY)

    def test_public_head_checks_have_no_authorization_and_reject_foreign_redirects(self):
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): pass
        with patch.object(readme, 'build_opener') as opener:
            opener.return_value.open.return_value = Response()
            readme.download_available('https://github.com/example/vulman/releases/download/v1.0.0/file.zip')
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.method, 'HEAD')
            self.assertNotIn('Authorization', request.headers)
        for url in ['http://github.com/file', 'https://example.invalid/file', 'https://github.com.example.invalid/file']:
            with self.assertRaises(ValueError):
                readme.DownloadRedirect().redirect_request(None, None, 302, '', {}, url)

    def test_public_head_checks_retry_transient_missing_downloads_before_failing_closed(self):
        url = 'https://github.com/example/vulman/releases/download/v1.0.0/file.zip'
        with patch.object(readme, 'build_opener') as opener, patch.object(readme.time, 'sleep') as sleep:
            opener.return_value.open.side_effect = HTTPError(url, 404, 'Not found', {}, None)
            with self.assertRaisesRegex(ValueError, 'README was not updated'):
                readme.download_available(url)
            self.assertEqual(opener.return_value.open.call_count, 3)
            self.assertEqual(sleep.call_count, 2)

    def downloaded(self, directory, mutate=None):
        payloads = {asset['browser_download_url']: (self.directory / name).read_bytes() for name, asset in self.client.assets.items()}
        if mutate:
            mutate(payloads)
        class Response(io.BytesIO):
            status = 200
        with patch.object(readme, 'build_opener') as opener:
            opener.return_value.open.side_effect = lambda request, **options: Response(payloads[request.full_url])
            readme.retrieve_published(self.client, TAG, COMMIT, REPOSITORY, directory)

    def test_readme_only_recovery_verifies_published_bytes_manifests_and_build_identity(self):
        directory = self.directory / 'recovery'
        self.downloaded(directory)
        paths = release.release_assets(TAG, COMMIT, directory)
        self.assertEqual(len(paths), 5)
        self.assertEqual((directory / 'SHA256SUMS').read_bytes(), (self.directory / 'SHA256SUMS').read_bytes())
        self.assert_no_writes()
        self.assertFalse(list(directory.glob('.download-*')))

    def test_damaged_published_bytes_never_create_a_partial_named_archive(self):
        directory = self.directory / 'damaged'
        first = release.archive_name(TAG, *release.TARGETS[0])
        def damage(payloads):
            url = self.client.assets[first]['browser_download_url']
            payloads[url] = b'damaged'
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.downloaded(directory, damage)
        self.assertFalse(list(directory.iterdir()))
        self.assert_no_writes()

    def test_wrong_published_checksum_manifest_is_rejected_even_with_valid_asset_digest(self):
        directory = self.directory / 'bad-manifest'
        manifest = self.client.assets['SHA256SUMS']
        def damage(payloads):
            url = manifest['browser_download_url']
            payloads[url] = payloads[url].replace(payloads[url][:64], b'0' * 64, 1)
            manifest['size'] = len(payloads[url])
            manifest['digest'] = 'sha256:' + hashlib.sha256(payloads[url]).hexdigest()
        with self.assertRaisesRegex(ValueError, 'published SHA256SUMS'):
            self.downloaded(directory, damage)
        self.assert_no_writes()


if __name__ == '__main__':
    unittest.main()
