#!/usr/bin/env python3
"""One-time Google sign-in for the pipeline (OAuth, your own account, no service account).

  google_login.py CLIENT_SECRET.json OUT_TOKEN.json

CLIENT_SECRET.json is an OAuth client of type "Desktop app" from Google Cloud Console
(APIs & Services > Credentials), in a project with the Google Drive API enabled.
The script prints a URL. Open it in any browser, approve, and you land on a http://localhost:8765/...
page that fails to load: that is expected on a headless box. Copy the whole address from the browser's
address bar and paste it here. The refresh token is written to OUT_TOKEN.json (chmod 600).

Scope is drive.file: the pipeline can only see and change files it created itself.
"""
import os, sys
from google_auth_oauthlib.flow import Flow

if len(sys.argv) != 3:
    sys.exit(__doc__)
os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"        # the redirect is to localhost and never leaves the browser
flow = Flow.from_client_secrets_file(sys.argv[1], scopes=["https://www.googleapis.com/auth/drive.file"],
                                     redirect_uri="http://localhost:8765/")
url, _ = flow.authorization_url(access_type="offline", prompt="consent")
print("\nOpen this URL, approve, then paste the full address you are redirected to:\n\n" + url + "\n")
flow.fetch_token(authorization_response=input("Redirected address: ").strip())
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(flow.credentials.to_json())
print("Token written to", sys.argv[2])
