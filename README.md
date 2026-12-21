# ga4gh-sdk-agents

A monorepo of SDKs for GA4GH services, with an agentic layer on top. The goal: a lab
that wants to run federated analysis can stand up everything it needs in under five
minutes.

## Layout

```
packages/        one SDK per GA4GH service; each is an independent Python package
  ga4gh-aai/     AAI OIDC Profile + Passports: client flows and clearinghouse validation
agents/          the agentic layer that composes the SDKs (not started)
```

| Package | Standard | Status |
| --- | --- | --- |
| [ga4gh-aai](packages/ga4gh-aai/) | [AAI OIDC Profile](https://ga4gh.github.io/aai/) 1.2 / 1.0, Passport 1.2 | alpha |

## Development

The repository is a [uv](https://docs.astral.sh/uv/) workspace. Python 3.10+.

```sh
uv sync              # creates .venv with every package installed in editable mode
uv run pytest        # all packages
uv run ruff check .
uv run mypy
```

## Adding an SDK

1. Create `packages/<name>/` with a `pyproject.toml`, `src/<import_name>/`, `tests/`
   and a `README.md`. The workspace picks it up through `packages/*`.
2. Add it to the `dev` dependency group and `[tool.uv.sources]` in the root
   `pyproject.toml`, and to `files` under `[tool.mypy]`.
3. Packages must not import each other's internals. A package that needs credentials
   takes them from `ga4gh-aai` through its public API.

## Security

See [SECURITY.md](SECURITY.md).

## License

Apache-2.0.
