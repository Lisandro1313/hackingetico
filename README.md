# Security lab

A Flask app to practice web security: a few small tools, and a page with holes left open on purpose. The interface is in English, the code is from when I was learning this.

**Run it only on your own machine.** `/vulnerable` can be used to read files and upload anything. The server listens on `127.0.0.1` for that reason.

## Run it

```bash
pip install -r requirements.txt
python app.py
```

Open http://localhost:5000.

## What works

| | In the browser | As an API |
| --- | --- | --- |
| Port scanner | `/scanner` | `POST /api/scan` |
| Password strength | `/password-checker` | `POST /api/check-password` |
| Secrets in code | | `POST /api/hunt-secrets` |
| Path fuzzer | | `POST /api/fuzz` |
| Log analyzer | | `POST /api/analyze-logs` |
| HTML or JSON report | | `POST /api/generate-report` |

The scanner and the fuzzer refuse targets outside the local network.

```bash
curl -X POST localhost:5000/api/scan -H 'Content-Type: application/json' -d '{"target": "127.0.0.1", "ports": "1-1000"}'
```

## Holes to practice with

The code is in `vulnerable_app/vulnerable_routes.py`, with a comment on each one.

- **SQL injection:** log in at `/vulnerable/login` with the user `admin'--` and any password.
- **Missing permission check:** `/vulnerable/api/user/1` answers without a session.
- Also in the code: path traversal, a file upload with no checks, an admin flag in the URL and unescaped comments.

## What is missing

The pages for the last four tools and for most of the vulnerable section were never written, so those links fail with an error. There are no tests.
