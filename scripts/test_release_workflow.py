import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest

import release
import release_workflow


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.metadata('v2.0.0')
        self.old = self.commit()
        self.git('tag', '-a', 'v2.0.0', '-m', 'Old release')
        self.metadata('v2.0.1')
        self.current = self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True, stderr=subprocess.DEVNULL).strip()

    def metadata(self, tag):
        for directory in ['cmd/vulman/ui', 'packaging/macos']:
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / 'cmd/vulman/ui/index.html').write_text(f'<button id="help-button"><small>{tag}</small></button>')
        (self.root / 'packaging/macos/Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString': release.version(tag)[0]}))
        (self.root / 'go.mod').write_text('module fixture\n\ngo 1.27.3\n')

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'Fixture metadata')
        return self.git('rev-parse', 'HEAD')

    def prepare(self, name, event, ref, sha=None):
        return release_workflow.prepare(name, event, ref, sha or self.current, self.root)

    def test_pr_checks_validate_proposed_version_without_requiring_a_tag(self):
        # PR payloads cannot opt out of build checks using manual-only inputs.
        result = self.prepare('pull_request', {'inputs': {'tag': 'v99.0.0', 'phase': 'readme'}}, 'refs/pull/12/merge')
        self.assertEqual(result, {'tag': 'v2.0.1', 'commit': self.current, 'tooling-commit': self.current, 'go-version': '1.27.x', 'phase': 'release'})
        with self.assertRaisesRegex(ValueError, 'merge commit'):
            self.prepare('pull_request', {}, 'refs/pull/12/merge', self.old)

    def test_manual_recovery_resolves_annotated_tag_and_keeps_workflow_helpers_current(self):
        event = {'repository': {'default_branch': 'main'}, 'inputs': {'tag': 'v2.0.0'}}
        result = self.prepare('workflow_dispatch', event, 'refs/heads/main')
        self.assertEqual(result['tag'], 'v2.0.0')
        self.assertEqual(result['commit'], self.old)
        self.assertEqual(result['tooling-commit'], self.current)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.current)
        self.assertEqual(release.application_tag(self.root), 'v2.0.1')
        event['inputs']['phase'] = 'readme'
        self.assertEqual(self.prepare('workflow_dispatch', event, 'refs/heads/main')['phase'], 'readme')
        event['inputs']['phase'] = 'unsafe'
        with self.assertRaisesRegex(ValueError, 'Choose release or readme'):
            self.prepare('workflow_dispatch', event, 'refs/heads/main')

    def test_tag_push_uses_exact_event_and_checkout_commit(self):
        self.git('checkout', '-q', '--detach', self.old)
        result = self.prepare('push', {}, 'refs/tags/v2.0.0', self.old)
        self.assertEqual(result['commit'], self.old)
        with self.assertRaisesRegex(ValueError, 'must match'):
            self.prepare('push', {}, 'refs/tags/v2.0.0', self.current)

    def test_manual_recovery_requires_default_branch_and_existing_version_tag(self):
        event = {'repository': {'default_branch': 'main'}, 'inputs': {'tag': 'v2.0.0'}}
        with self.assertRaisesRegex(ValueError, 'default branch'):
            self.prepare('workflow_dispatch', event, 'refs/heads/other')
        for tag in ['v99.0.0', 'main', '--help', 'v2.0.0\ncommit=unsafe', 'v2.0.0/../../outside']:
            event['inputs']['tag'] = tag
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                self.prepare('workflow_dispatch', event, 'refs/heads/main')
        self.assertEqual(self.git('tag', '--list'), 'v2.0.0')

    def test_deleted_tags_branch_pushes_and_unsupported_events_are_rejected(self):
        for name, event, ref in [('push', {'deleted': True}, 'refs/tags/v2.0.0'), ('push', {}, 'refs/heads/main'), ('pull_request_target', {}, 'refs/heads/main')]:
            with self.subTest(name=name, ref=ref), self.assertRaises(ValueError):
                self.prepare(name, event, ref)

    def test_mismatched_metadata_prevents_pr_checks(self):
        (self.root / 'packaging/macos/Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString': '0.0.0'}))
        with self.assertRaisesRegex(ValueError, 'CFBundleShortVersionString'):
            self.prepare('pull_request', {}, 'refs/pull/12/merge')

    def test_missing_or_duplicate_application_versions_are_rejected(self):
        ui = self.root / 'cmd/vulman/ui/index.html'
        for text in ['', '<button id="help-button"><small>v2.0.0</small><small>v2.0.1</small></button>']:
            ui.write_text(text)
            with self.assertRaisesRegex(ValueError, 'Exactly one'):
                release.application_tag(self.root)


if __name__ == '__main__':
    unittest.main()
