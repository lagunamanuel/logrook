# Development

From a source checkout, use a separate virtual environment for editable
development and tests. The released CLI installation above uses `pipx`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m pip install pytest
python -m pytest -q
```

Tests mock HTTP requests: no API key, network access or VT quota is needed.
On Linux, the suite includes short benchmark checks. The full performance
measurements are separate and do not run in CI.

<details>
<summary>Continuous integration and packaging</summary>

GitHub Actions runs tests on Python **3.9 and 3.14** for pushes and pull requests targeting `main` or `develop`. It builds the source distribution and wheel on Python 3.14 and checks their metadata, license and PyPI description. It then installs the wheel in a clean Python 3.9 environment and verifies the CLI and matching CSV and JSON evidence outside the repository.

CI also builds a Debian package on Debian 13, runs Lintian and autopkgtest,
and installs the same `.deb` in Debian 13, Ubuntu 24.04, Ubuntu 26.04 and
Kali Rolling containers. Each installation runs the demo without network access
as an unprivileged user, checks the manual and exports, then tests package removal.

Python and Debian artifacts are retained separately for seven days.
The manually triggered release workflow checks the version tag, runs CI and
publishes the same wheel and source distribution to TestPyPI and then PyPI
using Trusted Publishing. The `pypi`
environment must have a required reviewer to pause for production approval.

</details>
