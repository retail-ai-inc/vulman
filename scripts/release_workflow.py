"""Resolve validation checks or a release tag without executing code from a manual input."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import release


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, text=True, stderr=subprocess.DEVNULL).strip()


def prepare(event_name, event, ref, sha, root=release.ROOT):
    tooling = release.source_commit(git(root, 'rev-parse', 'HEAD'))
    sha = release.source_commit(sha)
    phase = 'release'
    if event_name == 'pull_request' or (event_name == 'push' and ref == 'refs/heads/main' and not event.get('deleted')):
        if tooling != sha:
            raise ValueError('Validation checks must use the checked-out event commit.')
        phase = 'checks'
        tag = release.application_tag(root)
        commit, go = tooling, release.validate(tag, root)
    else:
        if event_name == 'workflow_dispatch':
            default = event.get('repository', {}).get('default_branch')
            if not default or ref != 'refs/heads/' + default:
                raise ValueError('Run recovery from the default branch; select the source using the tag input.')
            tag = event.get('inputs', {}).get('tag', '')
            phase = event.get('inputs', {}).get('phase', 'release')
            if phase not in {'release', 'readme'}:
                raise ValueError('Choose release or readme recovery.')
        elif event_name == 'push' and not event.get('deleted') and ref.startswith('refs/tags/'):
            tag = ref.removeprefix('refs/tags/')
        else:
            raise ValueError('Only pull requests, main pushes, version-tag pushes, and manual recovery are supported.')
        if not isinstance(tag, str):
            raise ValueError('A version tag is required.')
        release.version(tag)
        try:
            commit = release.source_commit(git(root, 'rev-parse', '--verify', 'refs/tags/' + tag + '^{commit}'))
        except subprocess.CalledProcessError:
            raise ValueError('The requested tag does not exist. Recovery never creates or moves tags.') from None
        if event_name == 'push' and (commit != sha or tooling != commit):
            raise ValueError('The tag, event commit, and checkout must match.')
        # Read only metadata from the selected tag. Workflow helpers stay at
        # the workflow commit, even when recovering an older tagged release.
        with tempfile.TemporaryDirectory(prefix='vulman-release-metadata-') as temporary:
            metadata = Path(temporary)
            for name in ['cmd/vulman/ui/index.html', 'packaging/macos/Info.plist', 'go.mod']:
                destination = metadata / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(subprocess.check_output(['git', 'show', commit + ':' + name], cwd=root))
            go = release.validate(tag, metadata)
    return {'tag': tag, 'commit': commit, 'tooling-commit': tooling, 'go-version': go, 'phase': phase}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--github-output', type=Path, required=True)
    args = parser.parse_args()
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
    outputs = prepare(os.environ['GITHUB_EVENT_NAME'], event, os.environ['GITHUB_REF'], os.environ['GITHUB_SHA'])
    with args.github_output.open('a', encoding='utf-8') as output:
        for key, value in outputs.items():
            output.write(f'{key}={value}\n')
    print('Checked release metadata: ' + outputs['tag'] + ' at ' + outputs['commit'])


if __name__ == '__main__':
    try:
        main()
    except (KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
