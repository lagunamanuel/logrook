# Installation

**Moving from LogSentry?** Starting with 1.6.5, the package and command are
`logrook`. Install it separately, run `logrook --demo`, then update scripts
and scheduled jobs before removing the old installation. `pipx upgrade logsentry`
will not switch packages. Existing CLI options and report formats are unchanged.

### PyPI (recommended)

Install LogRook from [PyPI](https://pypi.org/project/logrook/) with
[pipx](https://pipx.pypa.io/) and **Python 3.9+**:

```bash
pipx install logrook
logrook --help
```

To update an installation from PyPI:

```bash
pipx upgrade logrook
```

### Debian package

Download the LogRook `.deb` from
[GitHub Releases](https://github.com/lagunamanuel/logrook/releases).
In a directory containing only the intended LogRook package, run:

```bash
sudo apt install ./logrook_*_all.deb
```

APT installs the dependencies. This is a standalone package distributed
by the project. To upgrade, install the newer `.deb` the same way.
To uninstall, run `sudo apt remove logrook`.

Choose one installation method so an older executable on your `PATH`
does not take precedence. `command -v logrook` shows which one will run.

<details>
<summary>Install a wheel from GitHub Releases</summary>

Download the `.whl` file from
[the latest release](https://github.com/lagunamanuel/logrook/releases/latest)
and run the following from the download directory:

```bash
# Keep only the intended LogRook wheel in this directory.
pipx install ./logrook-*-py3-none-any.whl
logrook --help
```

To replace a previous wheel installation, download the new wheel and run
`pipx install --force ./logrook-*-py3-none-any.whl` in a directory with just that wheel.

</details>

<details>
<summary>Install from source instead</summary>

These shell examples use a Linux/macOS-style environment.

```bash
git clone https://github.com/lagunamanuel/logrook.git
cd logrook
pipx install .
logrook --help
```

For an editable development environment and tests, see [Development](development.md).

</details>
