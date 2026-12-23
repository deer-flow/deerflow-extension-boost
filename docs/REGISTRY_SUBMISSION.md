# Publishing to PyPI & Submitting to `deer-flow/deer-flow-registry`

## 1. Local Verification

```powershell
.\.venv\Scripts\ruff check .
.\.venv\Scripts\pytest -v
.\.venv\Scripts\python -m build
```

Verify the wheel includes `deerflow_extension_boost/deerflow-extension.json`:

```powershell
python -c "import zipfile, glob; z = zipfile.ZipFile(glob.glob('dist/*.whl')[0]); print([n for n in z.namelist() if 'deerflow-extension.json' in n])"
```

## 2. Publish to PyPI (Org-Managed `release.yml`)

Releases are published automatically via `.github/workflows/release.yml` (PyPI OIDC Trusted Publishing + GitHub Release) when pushing a signed/annotated `v<version>` tag on `main` matching `project.version` in `pyproject.toml`:

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

## 3. Official Extension Proposal Issue

Tracked at [bytedance/deer-flow#9672](https://github.com/bytedance/deer-flow/issues/9672) (archived draft in [`docs/EXTENSION_PROPOSAL.md`](./EXTENSION_PROPOSAL.md)).

## 4. Submit Entry to `deer-flow/deer-flow-registry`

Fork `https://github.com/deer-flow/deer-flow-registry` and add `catalog/extensions/deer-flow--deerflow-extension-boost.json`:

```json
{
  "id": "deer-flow/deerflow-extension-boost",
  "repository_url": "https://github.com/deer-flow/deerflow-extension-boost",
  "issues_url": "https://github.com/deer-flow/deerflow-extension-boost/issues",
  "distribution": {
    "type": "pypi",
    "package": "deerflow-extension-boost"
  },
  "documentation": {
    "manifest_path": "deerflow_extension_boost/deerflow-extension.json",
    "docs_url": "https://github.com/deer-flow/deerflow-extension-boost#readme"
  },
  "support": {
    "level": "community-listed",
    "maintainers": ["jiuyueQ"]
  }
}
```

Validate with `python scripts/build.py --validate` inside `deer-flow-registry` before opening the PR.
