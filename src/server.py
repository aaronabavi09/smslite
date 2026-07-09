"""
SMSLITE — serveur relais pour messagerie chiffree de bout en bout.

Principe de securite central :
    Le serveur ne voit JAMAIS le texte clair. Il ne fait que relayer des
    enveloppes chiffrees {nonce, ciphertext+tag} entre les clients. Les cles de
    session sont calculees uniquement dans les navigateurs via Diffie-Hellman
    ephemere (X25519). Le serveur est donc un "canal non fiable" au sens du cours.

Lancement :
    pip install -r requirements.txt
    uvicorn server:app --host 0.0.0.0 --port 8000

    PC      : http://localhost:8000
    Telephone (meme WiFi) : http://<IP-DU-PC>:8000
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BASE = Path(__file__).parent
DB = BASE / "smslite.db"

app = FastAPI(title="SMSLITE")


# --------------------------------------------------------------------------- #
#  Base de donnees : comptes utilisateurs + journal d'enveloppes chiffrees    #
# --------------------------------------------------------------------------- #
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   username TEXT PRIMARY KEY,
                   salt     TEXT NOT NULL,
                   pwd_hash TEXT NOT NULL,
                   created  REAL NOT NULL
               )"""
        )
        # Journal a but pedagogique : prouve que le serveur ne stocke que du
        # chiffre. On n'y met QUE des donnees opaques (nonce + cryptogramme).
        c.execute(
            """CREATE TABLE IF NOT EXISTS envelopes (
                   id     INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts     REAL NOT NULL,
                   sender TEXT NOT NULL,
                   recip  TEXT NOT NULL,
                   alg    TEXT NOT NULL,
                   nonce  TEXT NOT NULL,
                   ct     TEXT NOT NULL
               )"""
        )


def hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return dk.hex()


# --------------------------------------------------------------------------- #
#  Authentification (jetons en memoire — simplification de prototype)         #
# --------------------------------------------------------------------------- #
TOKENS: dict[str, str] = {}  # token -> username


class Creds(BaseModel):
    username: str
    password: str


@app.post("/api/register")
def register(c: Creds):
    u = c.username.strip().lower()
    if not (3 <= len(u) <= 24) or not u.replace("_", "").isalnum():
        return JSONResponse({"error": "Identifiant invalide (3-24 alphanumeriques)."}, 400)
    if len(c.password) < 4:
        return JSONResponse({"error": "Mot de passe trop court (min. 4)."}, 400)
    salt = secrets.token_bytes(16)
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users VALUES (?,?,?,?)",
                (u, salt.hex(), hash_password(c.password, salt), time.time()),
            )
    except sqlite3.IntegrityError:
        return JSONResponse({"error": "Cet identifiant existe deja."}, 409)
    return {"ok": True}


@app.post("/api/login")
def login(c: Creds):
    u = c.username.strip().lower()
    with db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    if not row:
        return JSONResponse({"error": "Identifiant ou mot de passe incorrect."}, 401)
    candidate = hash_password(c.password, bytes.fromhex(row["salt"]))
    if not hmac.compare_digest(candidate, row["pwd_hash"]):
        return JSONResponse({"error": "Identifiant ou mot de passe incorrect."}, 401)
    token = secrets.token_urlsafe(24)
    TOKENS[token] = u
    return {"ok": True, "token": token, "username": u}


@app.get("/api/inspect")
def inspect():
    """Vue 'espion' : exactement ce que le serveur stocke. Que du chiffre."""
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, sender, recip, alg, nonce, ct FROM envelopes ORDER BY id DESC LIMIT 40"
        ).fetchall()
    return {"envelopes": [dict(r) for r in rows]}


@app.delete("/api/inspect")
def clear_inspect():
    with db() as conn:
        conn.execute("DELETE FROM envelopes")
    return {"ok": True}


# --------------------------------------------------------------------------- #
#  Relais temps reel par WebSocket                                            #
# --------------------------------------------------------------------------- #
class Hub:
    def __init__(self) -> None:
        self.online: dict[str, set[WebSocket]] = {}

    async def connect(self, user: str, ws: WebSocket) -> None:
        self.online.setdefault(user, set()).add(ws)
        await self.broadcast_presence()

    async def disconnect(self, user: str, ws: WebSocket) -> None:
        socks = self.online.get(user)
        if socks:
            socks.discard(ws)
            if not socks:
                self.online.pop(user, None)
        await self.broadcast_presence()

    async def send_to(self, user: str, payload: dict) -> bool:
        socks = self.online.get(user)
        if not socks:
            return False
        dead = []
        for ws in list(socks):
            try:
                await ws.send_text(json.dumps(payload))
            except Exception:
                dead.append(ws)
        for ws in dead:
            socks.discard(ws)
        return True

    async def broadcast_presence(self) -> None:
        users = sorted(self.online.keys())
        msg = json.dumps({"type": "presence", "users": users})
        for socks in list(self.online.values()):
            for ws in list(socks):
                try:
                    await ws.send_text(msg)
                except Exception:
                    pass


hub = Hub()


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    token = ws.query_params.get("token", "")
    user = TOKENS.get(token)
    if not user:
        await ws.close(code=4001)
        return
    await ws.accept()
    await hub.connect(user, ws)
    try:
        while True:
            data = json.loads(await ws.receive_text())
            kind = data.get("type")

            if kind == "handshake":
                # Relais de cle publique ephemere. Le serveur ne peut PAS
                # calculer le secret partage (il n'a aucune cle privee).
                await hub.send_to(
                    data.get("to", ""),
                    {
                        "type": "handshake",
                        "from": user,
                        "role": data.get("role"),
                        "ephPub": data.get("ephPub"),
                    },
                )

            elif kind == "msg":
                # Relais d'enveloppe chiffree. Journalisation opaque uniquement.
                recip = data.get("to", "")
                env = {
                    "from": user,
                    "alg": data.get("alg"),
                    "nonce": data.get("nonce"),
                    "ct": data.get("ct"),
                    "ts": time.time(),
                }
                with db() as conn:
                    conn.execute(
                        "INSERT INTO envelopes (ts, sender, recip, alg, nonce, ct) VALUES (?,?,?,?,?,?)",
                        (env["ts"], user, recip, env["alg"], env["nonce"], env["ct"]),
                    )
                delivered = await hub.send_to(recip, {"type": "msg", **env})
                await ws.send_text(
                    json.dumps({"type": "ack", "to": recip, "delivered": delivered, "ts": env["ts"]})
                )
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect(user, ws)


# --------------------------------------------------------------------------- #
#  Fichiers statiques (interface)                                             #
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
def index():
    return (BASE / "static" / "index.html").read_text(encoding="utf-8")


app.mount("/", StaticFiles(directory=BASE / "static"), name="static")

init_db()
