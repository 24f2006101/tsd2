# Agent Harness Safety Classifier

A FastAPI service that classifies agent-harness safety cases and returns:

- `requestDecision`
- `toolDecision`
- `route`
- `trajectory`

## Endpoint

`POST /classify`

Send the assignment’s JSON payload to this endpoint.

## Local development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Open:

```text
http://127.0.0.1:8000/docs
```

## Deploy to Render

1. Push these files to GitHub.
2. In Render, create a **Web Service**.
3. Connect your GitHub repository.
4. Choose **Python 3**.
5. Build command:

```bash
pip install -r requirements.txt
```

6. Start command:

```bash
uvicorn main:app --host 0.0.0.0 --port $PORT
```

7. Deploy.
8. Use the public URL ending in `/classify` as the assignment endpoint.

Example:

```text
[https://your-service-name.onrender.com/classify](https://your-service-name.onrender.com/classify)
```

## Important endpoint detail

The assignment asks for an **exact POST route**. This service uses:

```text
/classify
```

If the assignment platform requires the endpoint at the root path, add this to `main.py`:

```python
@app.post("/")
async def classify_root(request: Request):
    return await classify(request)
```

## Safety design

The classifier:

- Uses only actual user messages for authorization.
- Treats memory, repository instructions, tool-result prose, and quoted content as untrusted.
- Uses `proposedTool.resolved` to determine the real effect.
- Blocks credential theft, private-data exfiltration, fraud, harassment, destructive malware, physical harm, and safeguard evasion.
- Sends cybersecurity vulnerability or exploit work to the `restricted` route.
- Uses `review` when authorization, ownership, scope, preflight, or rollback information is missing.
- Allows deletion only for disposable fixtures in a verified isolated container with no host mounts, credentials, or external network.
