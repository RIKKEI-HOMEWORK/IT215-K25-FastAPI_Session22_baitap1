import os
import sqlite3
import time

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel


load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY chưa được cấu hình trong file .env")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_SECONDS = 30 * 60


app = FastAPI(
    title="DevConnect Authentication API",
    description="Authentication system using Bcrypt and JWT",
    version="1.0.0"
)


DATABASE = "devconnect.db"


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            hashed_password TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


init_db()


class RegisterRequest(BaseModel):
    username: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/api/register")
def register(data: RegisterRequest):

    username = data.username.strip()
    password = data.password

    if not username or not password:
        raise HTTPException(
            status_code=400,
            detail="Username and password are required"
        )

    conn = get_db()

    existing_user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if existing_user:
        conn.close()

        raise HTTPException(
            status_code=400,
            detail="Username already exists"
        )

    hashed_password = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    conn.execute(
        """
        INSERT INTO users (username, hashed_password)
        VALUES (?, ?)
        """,
        (username, hashed_password.decode("utf-8"))
    )

    conn.commit()
    conn.close()

    return {
        "message": "Register successful",
        "username": username
    }


def create_access_token(username: str):

    now = int(time.time())
    expire = now + ACCESS_TOKEN_EXPIRE_SECONDS

    payload = {
        "sub": username,
        "iat": now,
        "exp": expire
    }

    token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token


@app.post("/api/login")
def login(data: LoginRequest):

    conn = get_db()

    user = conn.execute(
        """
        SELECT id, username, hashed_password
        FROM users
        WHERE username = ?
        """,
        (data.username,)
    ).fetchone()

    conn.close()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    password_valid = bcrypt.checkpw(
        data.password.encode("utf-8"),
        user["hashed_password"].encode("utf-8")
    )

    if not password_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    access_token = create_access_token(user["username"])

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_SECONDS
    }


def verify_token(token: str):

    try:

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        username = payload.get("sub")

        if not username:
            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        return username

    except jwt.ExpiredSignatureError:

        raise HTTPException(
            status_code=401,
            detail="Token has expired"
        )

    except jwt.InvalidTokenError:

        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )


@app.get("/api/profile")
def profile(authorization: str | None = Header(default=None)):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Authorization header is required"
        )

    # Kiểm tra dạng:
    # Authorization: Bearer <token>

    parts = authorization.split(" ")

    if len(parts) != 2 or parts[0].lower() != "bearer":

        raise HTTPException(
            status_code=401,
            detail="Invalid Authorization header"
        )

    token = parts[1]

    username = verify_token(token)

    return {
        "message": f"Welcome, {username}!",
        "username": username
    }


@app.get("/")
def root():

    return {
        "message": "DevConnect Authentication API is running"
    }