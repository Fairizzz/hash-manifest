"""Create and verify SHA-256 manifests without following symbolic links."""

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def inventory(root, excluded=None):
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('The root must be a directory')
    result = []
    pending = [root]
    while pending:
        directory = pending.pop()
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction()):
                continue
            if path.name == '.git':
                continue
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError('A path escapes the root')
            if resolved == excluded:
                continue
            if path.is_dir():
                pending.append(path)
            elif path.is_file():
                result.append({'path': path.relative_to(root).as_posix(), 'size': path.stat().st_size, 'sha256': sha256(path)})
    return sorted(result, key=lambda row: row['path'])


def verify(root, document):
    root = root.resolve(strict=True)
    if document.get('version') != 1 or document.get('algorithm') != 'sha256':
        raise ValueError('Unsupported manifest format')
    failures = []
    seen = set()
    for row in document['files']:
        name = row['path']
        relative = PurePosixPath(name)
        if not relative.parts or relative.is_absolute() or '..' in relative.parts or '\\' in name or ':' in name or name in seen:
            raise ValueError(f'Unsafe or duplicate path: {name}')
        seen.add(name)
        path = root
        for part in relative.parts:
            path = path / part
            if path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction()):
                raise ValueError(f'Linked path is not allowed: {name}')
        if not path.resolve().is_relative_to(root):
            raise ValueError(f'Path escapes the root: {name}')
        if not path.is_file():
            failures.append((name, 'missing'))
        elif path.stat().st_size != row['size'] or sha256(path) != row['sha256']:
            failures.append((name, 'changed'))
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('create')
    create.add_argument('directory', type=Path)
    create.add_argument('-o', '--output', type=Path, required=True)
    check = sub.add_parser('verify')
    check.add_argument('directory', type=Path)
    check.add_argument('manifest', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'create':
            document = {'version': 1, 'algorithm': 'sha256', 'files': inventory(args.directory, args.output.resolve())}
            args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
            print(f"Recorded {len(document['files'])} files")
            return 0
        document = json.loads(args.manifest.read_text(encoding='utf-8-sig'))
        failures = verify(args.directory, document)
        for name, reason in failures:
            print(f'{reason}: {name}')
        print(f"Checked {len(document['files'])} files; {len(failures)} mismatches")
        return int(bool(failures))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'Error: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
