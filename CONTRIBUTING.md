# Contributing

Bug reports, ideas and pull requests are welcome.

## Ground rules

- Python 3.10+ and the standard library only, no dependencies
- The tools only read from GitHub
- One tool or one fix per pull request
- Tokens come from `GITHUB_TOKEN`, never from the code or an argument

## Adding a tool

1. Reuse `api_get` and `paged` from `repo_stats.py`, and `api_try` from `repo_health.py` when a 404 is a normal answer.
2. Keep fetching, processing and printing in separate functions, so the processing can be tested without a network.
3. Print plain text by default and support `--markdown` and `--json`.
4. Add offline tests in `tests/`, with the API replaced by fixtures.
5. Add a row to the table in the README and a section with an example and the endpoints used.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The same tests run on every pull request.
