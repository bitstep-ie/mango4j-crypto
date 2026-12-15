# Documentation dependencies

The release workflow uses Python 3.12 and installs the pinned, hash-checked
dependencies in `requirements.txt` from wheels only. To build locally:

```shell
python -m pip install --require-hashes --only-binary=:all: -r documentation/requirements.txt
python -m mkdocs build -f documentation/mkdocs.yml
```

To update dependencies, edit `requirements.in` as needed, then regenerate the
lock from the repository root with [uv](https://docs.astral.sh/uv/):

```shell
uv pip compile documentation/requirements.in --universal --python-version 3.12 --only-binary :all: --generate-hashes --upgrade -o documentation/requirements.txt
```

Review the resolved versions and hashes, then verify the documentation build
and wheel-only installation before releasing.
