"""Install the signed platform's assembly jobs in the caller's GitHub Actions context."""

import argparse
import hashlib
import re
from pathlib import Path

import yaml

from lanrith.contracts.release.release import require

SOURCE = Path(__file__).resolve().parents[2] / '.github/workflows/consumer.yml'
BEGIN = '# BEGIN Lanrith release jobs (generated from the pinned platform)\n'
END = '# END Lanrith release jobs\n'


def release_jobs(commit: str) -> str:
    """Bind each checkout and admission step to the authenticated reusable workflow revision."""
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'Invalid workflow revision.')
    source = SOURCE.read_text()
    start = source.index('\n  sign:\n') + 1
    jobs = source[start:]
    require(
        set(yaml.safe_load(jobs)) == {'sign', 'evidence', 'publish'}, 'Unexpected release jobs.'
    )
    jobs = jobs.replace('inputs.publish && ', '').replace(
        'inputs.signing-profile', 'vars.LANRITH_SIGNING_PROFILE'
    )
    jobs = jobs.replace('needs: preflight', 'needs: image').replace(
        'needs.preflight.', 'needs.image.'
    )
    jobs = jobs.replace('${{ job.workflow_repository }}', 'Lanrith/lanrith')
    jobs = jobs.replace('${{ job.workflow_sha }}', "'" + commit + "'")
    jobs = jobs.replace(
        '      GH_TOKEN: ',
        "      LANRITH_OWNER_WORKFLOW: 'true'\n"
        '      LANRITH_SIGNING_PROFILE: ${{ vars.LANRITH_SIGNING_PROFILE }}\n      GH_TOKEN: ',
    )
    body = jobs.rstrip() + '\n'
    digest = hashlib.sha256(body.encode()).hexdigest()
    return BEGIN + '# body sha256 ' + digest + '\n' + body + END


def caller(text: str) -> str:
    """Return the owner-maintained part of the workflow, checking the generated boundaries."""
    if BEGIN not in text and END not in text:
        return text
    require(
        text.count(BEGIN) == text.count(END) == 1 and text.endswith(END),
        'Expected the generated release jobs at the end of build.yml.',
    )
    prefix, generated = text.split(BEGIN, maxsplit=1)
    header, _, body = generated.removesuffix(END).partition('\n')
    require(
        header == '# body sha256 ' + hashlib.sha256(body.encode()).hexdigest(),
        'Refresh build.yml after reviewing local edits inside the generated release jobs.',
    )
    return prefix


def validate(path: Path, commit: str, *, required: bool) -> None:
    """Check the actual jobs and reject overrides or duplicate release job definitions."""
    validate_text(path.read_text(), commit, required=required)


def validate_text(text: str, commit: str, *, required: bool) -> None:
    """Compare a rendered or proposed workflow before writing any files."""
    base = caller(text)
    if text == base and not required:
        return
    require(
        text == base + release_jobs(commit), 'Refresh build.yml with the pinned platform updater.'
    )
    workflow = yaml.safe_load(base)
    jobs = workflow['jobs']
    image = jobs.get('image', {})
    require(
        not {'sign', 'evidence', 'publish'}.intersection(jobs)
        and image.get('uses') == 'Lanrith/lanrith/.github/workflows/consumer.yml@' + commit
        and image.get('with', {}).get('publish') is False
        and not image.get('secrets'),
        'Owner release jobs require secret-free platform admission.',
    )


def install(owner: Path, commit: str) -> None:
    """Upgrade the legacy caller once, preserving custom jobs and owner build triggers."""
    path = owner / '.github/workflows/build.yml'
    require(path.resolve() == path.absolute(), 'Expected an ordinary build workflow.')
    base = caller(path.read_text())
    match = re.search(r'^  image:\s*\n(?:^(?: {3,}[^\n]*| *#.*| *)\n)*', base, flags=re.MULTILINE)
    require(match is not None, 'Expected an image admission job in build.yml.')
    content = match[0]
    job = yaml.safe_load(content)['image']
    require(
        job.get('uses') == 'Lanrith/lanrith/.github/workflows/consumer.yml@' + commit,
        'Owner build pin differs from selected release.',
    )
    require(
        all(
            value == '${{ secrets.' + name + ' }}'
            for name, value in (job.get('secrets') or {}).items()
        ),
        'Review custom caller secrets before adopting owner-local release jobs.',
    )
    content = re.sub(r'^    secrets:\s*\n(?:^      [^\n]+\n)*', '', content, flags=re.MULTILINE)
    content = re.sub(
        r'^    # update-platform.py adds the release secrets.*\n', '', content, flags=re.MULTILINE
    )
    content = content.replace('      publish: true', '      publish: false')
    text = (base[: match.start()] + content + base[match.end() :]).rstrip() + '\n'
    proposed = text + release_jobs(commit)
    validate_text(proposed, commit, required=True)
    path.write_text(proposed)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner', type=Path, required=True)
    parser.add_argument('--workflow-commit', required=True)
    args = parser.parse_args()
    install(args.owner.resolve(), args.workflow_commit)
