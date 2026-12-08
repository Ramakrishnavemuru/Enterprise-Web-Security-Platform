"""Deliberately weak loopback fixture. Never deploy this application publicly."""

from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.responses import HTMLResponse
import sqlite3

app = FastAPI(title="Authorized Phase 2 test fixture")
revoked = set()


def identity(authorization):
    token = (authorization or "").removeprefix("Bearer ")
    if token in revoked:
        return None
    return {"lab-a-token": "a", "lab-b-token": "b"}.get(token)


@app.get("/")
def root(response: Response):
    response.headers["Server"] = "Fixture/1.0"
    return {"fixture": True}


@app.get("/protected")
def protected(authorization: str | None = Header(None)):
    if not identity(authorization):
        raise HTTPException(401)
    return {"ok": True}


@app.get("/users/a")
def a(authorization: str | None = Header(None)):
    if identity(authorization) != "a":
        raise HTTPException(403)
    return {"owner": "a"}


@app.get("/users/b")
def b(authorization: str | None = Header(None)):
    if identity(authorization) != "b":
        raise HTTPException(403)
    return {"owner": "b"}


@app.get("/admin")
def admin(authorization: str | None = Header(None)):
    if identity(authorization) != "b":
        raise HTTPException(403)
    return {"role": "admin"}


@app.post("/logout")
def logout(authorization: str | None = Header(None)):
    token = (authorization or "").removeprefix("Bearer ")
    if token not in ("lab-a-token", "lab-b-token"):
        raise HTTPException(401)
    revoked.add(token)
    return {"logged_out": True}


@app.get("/sql")
def sql(q: str = ""):
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE things (id INTEGER, name TEXT)")
    con.execute("INSERT INTO things VALUES (1, 'test')")
    try:
        rows = con.execute(
            f"SELECT id FROM things WHERE name = '{q}'"
        ).fetchall()  # deliberately unsafe fixture
        return {"rows": rows}
    except sqlite3.OperationalError as exc:
        return HTMLResponse("sqlite3.OperationalError: " + str(exc), status_code=500)
    finally:
        con.close()


@app.get("/reflect", response_class=HTMLResponse)
def reflect(q: str = ""):
    return "<html><body>" + q + "</body></html>"  # deliberately unescaped fixture
