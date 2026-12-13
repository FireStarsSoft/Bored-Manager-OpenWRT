"""Select only candidate packages; do not build unrelated SDK kernel modules."""
import pathlib
import re
import sys


def configure(text, packages):
    if not packages or any(not re.fullmatch(r'[a-zA-Z0-9_+.-]+', name) for name in packages):
        raise ValueError('invalid package selection')
    # Keep firmware/target/compiler options. Package choices are recomputed by
    # defconfig from this explicit set and its dependencies.
    lines = [line for line in text.splitlines()
             if not re.match(r'^(?:# )?CONFIG_(?:PACKAGE_|ALL(?:=|_| ))', line)]
    lines += ['# CONFIG_ALL is not set', '# CONFIG_ALL_NONSHARED is not set',
              '# CONFIG_ALL_KMODS is not set']
    lines += ['CONFIG_PACKAGE_' + name + '=m' for name in packages]
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    config = pathlib.Path(sys.argv[1]) / '.config'
    config.write_text(configure(config.read_text(), sys.argv[2:]))
