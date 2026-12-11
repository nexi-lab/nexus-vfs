"""Build a release executable, optionally retaining its linker map for size analysis."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def windows_target_flags(target, env):
    # Cargo's RUSTFLAGS variables take precedence over every target setting.
    # Append CI flags through target configuration so the repository still
    # supplies the executable's CRT linkage.
    encoded = env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    plain = env.pop('RUSTFLAGS', '')
    flags = plain.split() if encoded is None else list(filter(None, encoded.split(chr(31))))
    metadata = subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--format-version', '1', '--filter-platform', target],
        env=env,
    )
    # Use Cargo's resolved paths, including a non-default CARGO_HOME. A package
    # path in diagnostics keeps its crate name, version and source file.
    sources = sorted({
        (pkg['source'], Path(pkg['manifest_path']).parent.parent)
        for pkg in json.loads(metadata)['packages']
        if (pkg['source'] or '').startswith('registry+')
    })
    for index, (_, path) in enumerate(sources):
        prefix = '/cargo' if len(sources) == 1 else f'/cargo/{index}'
        flags.extend(['--remap-path-prefix', f'{path}={prefix}'])
    return ['--config', f'target.{target}.rustflags={json.dumps(flags)}']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True)
    parser.add_argument('--bin', required=True)
    parser.add_argument('--map', type=Path, help='Write the linker map to this file')
    parser.add_argument('--features', default='')
    parser.add_argument('--target', default='')
    args = parser.parse_args()
    env = os.environ.copy()
    command = ['cargo']
    if sys.platform == 'win32':
        host = subprocess.check_output(['rustc', '-vV'], text=True)
        triple = args.target or next(line.removeprefix('host: ') for line in host.splitlines()
                                     if line.startswith('host: '))
        if triple.endswith('-windows-msvc'):
            command.extend(windows_target_flags(triple, env))
    command += ['rustc' if args.map else 'build', '--locked', '--release',
                '-p', args.package, '--bin', args.bin]
    if args.features:
        command += ['--features', args.features]
    if args.target:
        command += ['--target', args.target]
    if args.map:
        path = args.map.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform == 'win32':
            link_arg = '/MAP:' + str(path)
        elif sys.platform == 'darwin':
            link_arg = '-Wl,-map,' + str(path)
        else:
            link_arg = '-Wl,-Map=' + str(path)
        command += ['--', '-C', 'link-arg=' + link_arg]
    return subprocess.run(command, env=env, check=False).returncode


if __name__ == '__main__':
    sys.exit(main())
