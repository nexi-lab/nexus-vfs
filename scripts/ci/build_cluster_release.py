"""Build a release executable, optionally retaining its linker map for size analysis."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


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


def external_symbols(nm, binary):
    output = subprocess.check_output([*nm, '-g', '-P', str(binary)], text=True)
    return sorted(tuple(line.split()[:2]) for line in output.splitlines() if line.strip())


def finalize_release_symbols(binary, platform):
    # The release profile can retain private symbols after linking. Strip only
    # local symbols, leaving globals and the ELF loader's symbol table intact.
    native_tools = ['xcrun'] if platform == 'darwin' else []
    with tempfile.TemporaryDirectory(dir=binary.parent) as staging:
        candidate = Path(staging) / binary.name
        subprocess.run([*native_tools, 'strip', '-x', '-o', str(candidate), str(binary)], check=True)
        nm = [*native_tools, 'nm']
        if external_symbols(nm, candidate) != external_symbols(nm, binary):
            raise SystemExit(f'{binary.name}: stripping changed the external symbol table')
        if platform == 'linux':
            dynsym = ['readelf', '--dyn-syms', '--wide']
            if subprocess.check_output([*dynsym, str(candidate)]) != subprocess.check_output(
                [*dynsym, str(binary)]
            ):
                raise SystemExit(f'{binary.name}: stripping changed the dynamic symbol table')
        candidate.chmod(binary.stat().st_mode & 0o777)
        print(f'{binary.name}: removed private symbols ({binary.stat().st_size} → '
              f'{candidate.stat().st_size} bytes)', flush=True)
        candidate.replace(binary)


def build_release_artifact(command, env, binary_name, platform):
    # Cargo reports the actual output path even with a configured target
    # triple or a custom target directory.
    binaries = set()
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True) as cargo:
        assert cargo.stdout is not None
        for line in cargo.stdout:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                print(line, end='', flush=True)
                continue
            if (
                message.get('reason') == 'compiler-artifact'
                and message.get('target', {}).get('name') == binary_name
                and message.get('executable')
            ):
                binaries.add(Path(message['executable']))
        status = cargo.wait()
    if status:
        return status
    if len(binaries) != 1:
        raise SystemExit(f'Expected one Cargo executable for {binary_name}, got {len(binaries)}')
    finalize_release_symbols(binaries.pop(), platform)
    return 0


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
    finalize_symbols = sys.platform in ('darwin', 'linux')
    if finalize_symbols:
        command.append('--message-format=json-render-diagnostics')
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
    if finalize_symbols:
        return build_release_artifact(command, env, args.bin, sys.platform)
    return subprocess.run(command, env=env, check=False).returncode


if __name__ == '__main__':
    sys.exit(main())
